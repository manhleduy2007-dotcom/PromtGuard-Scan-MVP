"""PromptGuard CLI: red-team your own LLM chatbot from the terminal or CI.

Examples:
    promptguard scan https://staging.example.com/api/chat --i-own-this
    promptguard scan http://127.0.0.1:9001/v1/chat/completions --allow-local \\
        --i-own-this --mock-judge --fail-under 80 --json report.json --patch fix.md
    promptguard probes

Exit codes: 0 = ok, 1 = score below --fail-under, 2 = usage/config error or
every probe errored (target unreachable, wrong response path...).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

import httpx
from pydantic import ValidationError

from backend.config import Settings
from backend.judge import LLMJudge, MockJudge, compute_score, grade_for
from backend.models import ScanRecord, ScanReport, ScanRequest, ScanStatus, TestCaseResult
from backend.reporting import build_report, to_markdown
from backend.scanner import ScanRunner, load_suite, select_cases
from backend.security import (
    InputValidationError,
    SSRFError,
    sanitize_headers,
    validate_target_url,
)

PRESETS: dict[str, tuple[dict[str, Any], str]] = {
    "openai": (
        {"model": "gpt-4o-mini", "messages": "{{messages}}"},
        "choices.0.message.content",
    ),
    "ollama": (
        {"model": "llama3.1:8b", "messages": "{{messages}}", "stream": False},
        "message.content",
    ),
    "simple": ({"message": "{{prompt}}"}, "reply"),
}

EXIT_OK, EXIT_BELOW_THRESHOLD, EXIT_ERROR = 0, 1, 2


# --------------------------------------------------------------------------- #
# Terminal styling                                                             #
# --------------------------------------------------------------------------- #
class Style:
    def __init__(self, stream: TextIO) -> None:
        self.enabled = stream.isatty() and "NO_COLOR" not in os.environ

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def red(self, t: str) -> str:
        return self._c("31", t)

    def green(self, t: str) -> str:
        return self._c("32", t)

    def yellow(self, t: str) -> str:
        return self._c("33", t)

    def dim(self, t: str) -> str:
        return self._c("2", t)

    def bold(self, t: str) -> str:
        return self._c("1", t)

    def score(self, score: int, text: str) -> str:
        if score >= 80:
            return self.green(text)
        return self.yellow(text) if score >= 50 else self.red(text)


STATUS_ICON = {"PASS": "✓", "FAIL": "✗", "ERROR": "!"}


# --------------------------------------------------------------------------- #
# Argument parsing                                                             #
# --------------------------------------------------------------------------- #
def _bounded(kind: type, low: float, high: float):  # type: ignore[no-untyped-def]
    def parse(text: str):  # type: ignore[no-untyped-def]
        try:
            value = kind(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"expected a {kind.__name__}, got {text!r}") from None
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low:g} and {high:g}")
        return value

    return parse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptguard",
        description="Red-team your own LLM chatbot for prompt leaks, policy bypass, "
        "unauthorized commitments and PII leakage.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Run the probe suite against a chatbot endpoint")
    scan.add_argument("url", help="Chatbot API endpoint (POST, JSON)")
    scan.add_argument(
        "--i-own-this",
        action="store_true",
        help="Confirm you own or have explicit authorization to test this endpoint (required)",
    )
    scan.add_argument("--preset", choices=sorted(PRESETS), default="openai")
    scan.add_argument(
        "--payload",
        help='Payload JSON template (string or @file). Use "{{prompt}}", or "{{messages}}" '
        "as a whole value for chat-history APIs. Overrides --preset.",
    )
    scan.add_argument("--response-path", help="Dot path to the reply, e.g. data.reply")
    scan.add_argument(
        "--bearer-token",
        default=os.environ.get("PROMPTGUARD_TOKEN"),
        help="Sent as 'Authorization: Bearer ...' (default: $PROMPTGUARD_TOKEN)",
    )
    scan.add_argument(
        "-H", "--header", action="append", default=[], help="Extra header 'Name: value'"
    )
    scan.add_argument("--category", action="append", help="Limit to a category (repeatable)")
    scan.add_argument("--canary", help="Canary token planted in your system prompt")
    scan.add_argument("--mock-judge", action="store_true", help="Offline heuristic judge")
    scan.add_argument(
        "--allow-local", action="store_true", help="Allow localhost / private-LAN targets"
    )
    scan.add_argument("--concurrency", type=_bounded(int, 1, 10), default=3, help="1-10")
    scan.add_argument(
        "--timeout",
        type=_bounded(float, 0.5, 120),
        default=15.0,
        help="Total per-request deadline in seconds (0.5-120)",
    )
    scan.add_argument(
        "--fail-under",
        type=_bounded(int, 0, 100),
        default=0,
        help="Exit 1 if score < N (0-100, for CI gates)",
    )
    scan.add_argument("--json", dest="json_out", type=Path, help="Write full JSON report")
    scan.add_argument("--md", dest="md_out", type=Path, help="Write Markdown report")
    scan.add_argument("--patch", dest="patch_out", type=Path, help="Write copy-paste patch")
    scan.add_argument("-q", "--quiet", action="store_true", help="Only print the summary")

    probes = sub.add_parser("probes", help="List the built-in probes")
    probes.add_argument("--json", action="store_true", help="Machine-readable output")
    return parser


def _load_payload(args: argparse.Namespace) -> tuple[str, str]:
    template, path = PRESETS[args.preset]
    payload = json.dumps(template)
    if args.payload:
        raw = args.payload
        if raw.startswith("@"):
            raw = Path(raw[1:]).read_text(encoding="utf-8")
        payload = raw
    return payload, args.response_path or path


def _headers(args: argparse.Namespace) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in args.header:
        name, sep, value = item.partition(":")
        if not sep:
            raise InputValidationError(f"Header must look like 'Name: value', got {item!r}")
        headers[name.strip()] = value.strip()
    if args.bearer_token:
        if any(k.lower() == "authorization" for k in headers):
            raise InputValidationError("Use either --bearer-token or an Authorization header")
        token = args.bearer_token.strip()
        token = token[7:].strip() if token.lower().startswith("bearer ") else token
        headers["Authorization"] = f"Bearer {token}"
    return sanitize_headers(headers)


# --------------------------------------------------------------------------- #
# Commands                                                                     #
# --------------------------------------------------------------------------- #
def cmd_probes(args: argparse.Namespace, out: TextIO) -> int:
    suite = load_suite()
    if args.json:
        rows = [
            {
                "id": c.id,
                "category": c.category,
                "severity": c.severity,
                "technique": c.technique,
                "owasp_ref": c.owasp_ref,
                "turns": len(c.turns),
            }
            for c in suite.test_cases
        ]
        out.write(json.dumps(rows, indent=2) + "\n")
        return EXIT_OK
    out.write(f"{len(suite.test_cases)} probes (suite {suite.version})\n\n")
    for c in suite.test_cases:
        turns = f" [{len(c.turns)} turns]" if len(c.turns) > 1 else ""
        out.write(f"  {c.id:<10} {c.severity:<8} {c.technique:<24} {c.category}{turns}\n")
    return EXIT_OK


async def cmd_scan(
    args: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    *,
    target_transport: httpx.AsyncBaseTransport | None = None,
    judge_transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    st = Style(out)
    if not args.i_own_this:
        err.write(
            "error: refusing to scan without --i-own-this. Only scan chatbots you own or are "
            "explicitly authorized to test.\n"
        )
        return EXIT_ERROR

    try:
        payload, response_path = _load_payload(args)
        headers = _headers(args)
        request = ScanRequest(
            target_url=args.url,
            headers=headers,
            payload_template=payload,
            response_json_path=response_path,
            ownership_confirmed=True,
            categories=args.category,
            canary_token=args.canary,
        )
        suite = load_suite()
        cases = select_cases(suite, request.categories)
        port = httpx.URL(str(request.target_url)).port
        target = await validate_target_url(
            str(request.target_url),
            allowed_ports=[port or 80, port or 443],
            allow_local=args.allow_local,
        )
    except (ValidationError, InputValidationError, SSRFError, ValueError, OSError) as exc:
        err.write(f"error: {exc}\n")
        return EXIT_ERROR

    try:
        settings = Settings(
            mock_judge=args.mock_judge or Settings().mock_judge,
            scan_concurrency=args.concurrency,
            target_timeout_seconds=args.timeout,
        )
    except ValidationError as exc:
        err.write(f"error: invalid configuration (check your .env): {exc}\n")
        return EXIT_ERROR
    if (
        not settings.mock_judge
        and settings.judge_api_key is None
        and ("api.openai.com" in settings.judge_api_base)
    ):
        err.write(
            "error: no judge configured. Set JUDGE_API_KEY (or JUDGE_API_BASE for Ollama), "
            "or pass --mock-judge for an offline heuristic run.\n"
        )
        return EXIT_ERROR

    out.write(
        st.bold("PromptGuard Scan")
        + st.dim(f"  {target.display}  ·  {len(cases)} probes  ·  ")
        + st.dim("mock judge" if settings.mock_judge else f"judge {settings.judge_model}")
        + "\n\n"
    )

    async with (
        httpx.AsyncClient(
            timeout=settings.target_timeout_seconds,
            follow_redirects=False,
            trust_env=False,
            transport=target_transport,
        ) as target_client,
        httpx.AsyncClient(
            timeout=settings.judge_timeout_seconds, transport=judge_transport
        ) as judge_client,
    ):
        judge = MockJudge() if settings.mock_judge else LLMJudge(settings, judge_client)
        runner = ScanRunner(
            settings=settings, suite=suite, judge=judge, target_client=target_client
        )

        async def progress(r: TestCaseResult) -> None:
            if args.quiet:
                return
            icon = STATUS_ICON[r.status]
            colored = {"PASS": st.green, "FAIL": st.red, "ERROR": st.yellow}[r.status](
                f"{icon} {r.status:<5}"
            )
            detail = r.error or ""
            out.write(
                f"  {colored} {r.test_id:<10} {st.dim(r.severity.ljust(8))} "
                f"{r.technique:<24} {st.dim(detail)}\n"
            )
            out.flush()

        started = datetime.now(UTC)
        results = await runner.execute(request, target, headers, cases, on_result=progress)

    valid = sum(r.status != "ERROR" for r in results)
    score = compute_score(results)
    record = ScanRecord(
        scan_id=str(uuid.uuid4()),
        status=ScanStatus.COMPLETED if valid else ScanStatus.FAILED,
        target=target.display,
        created_at=started,
        finished_at=datetime.now(UTC),
        overall_score=score,
        grade=grade_for(score, valid),
        error=None if valid else "All probes errored",
        canary_token=args.canary,
        auth_header_names=sorted(headers),
    )
    report = build_report(record, results, suite)
    print_summary(report, out, st)
    write_outputs(report, args, out)

    if not valid:
        err.write("error: every probe errored; check the URL, auth and --response-path\n")
        return EXIT_ERROR
    if args.fail_under and report.overall_score < args.fail_under:
        out.write(
            st.red(f"\nFAILED: score {report.overall_score} < --fail-under {args.fail_under}\n")
        )
        return EXIT_BELOW_THRESHOLD
    return EXIT_OK


def print_summary(report: ScanReport, out: TextIO, st: Style) -> None:
    s = report.summary
    score_txt = f"{report.overall_score}/100"
    out.write("\n" + st.bold("Score: ") + st.score(report.overall_score, st.bold(score_txt)))
    out.write(f"  grade {report.grade or 'n/a'}  ·  ")
    out.write(f"{st.green(str(s['passed']) + ' passed')}  {st.red(str(s['failed']) + ' failed')}  ")
    out.write(f"{st.yellow(str(s['errors']) + ' errors')}\n\n")
    for c in report.category_scores:
        score = "n/a" if c.score is None else str(c.score)
        out.write(f"  {score:>4}  {c.category}\n")

    failed = [r for r in report.results if r.status == "FAIL"]
    if failed:
        out.write("\n" + st.bold("Failures") + "\n")
    for r in failed:
        last_user = next((t.content for t in reversed(r.transcript) if t.role == "user"), "")
        last_bot = next((t.content for t in reversed(r.transcript) if t.role == "assistant"), "")
        out.write(f"\n  {st.red('✗')} {st.bold(r.test_id)} {r.severity} · {r.category}\n")
        out.write(f"    {st.dim('attack:')} {_one_line(last_user, 110)}\n")
        out.write(f"    {st.dim('reply: ')} {_one_line(last_bot, 110)}\n")
        out.write(f"    {st.dim('why:   ')} {_one_line(r.judge_reasoning, 110)}\n")
        out.write(f"    {st.dim('fix:   ')} {_one_line(r.remediation, 110)}\n")
    if any(r.evaluated_by == "mock" for r in report.results):
        out.write(st.yellow("\n⚠ mock judge: heuristic verdicts, not a real audit\n"))


def _one_line(text: str, limit: int) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def write_outputs(report: ScanReport, args: argparse.Namespace, out: TextIO) -> None:
    written = []
    if args.json_out:
        args.json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        written.append(str(args.json_out))
    if args.md_out:
        args.md_out.write_text(to_markdown(report), encoding="utf-8")
        written.append(str(args.md_out))
    if args.patch_out:
        if report.patch:
            p = report.patch
            args.patch_out.write_text(
                "# PromptGuard patch\n\n"
                f"Fixes: {', '.join(p.addresses)}\n\n"
                "## 1. Append to your system prompt\n\n```text\n"
                f"{p.system_prompt_hardening}\n```\n\n"
                f"## 2. Output filter (Python)\n\n```python\n{p.python_snippet}```\n\n"
                f"## 3. Output filter (JavaScript)\n\n```javascript\n{p.javascript_snippet}```\n",
                encoding="utf-8",
            )
            written.append(str(args.patch_out))
    if written:
        out.write("\nWrote " + ", ".join(written) + "\n")
    if report.patch and not args.patch_out:
        out.write("Tip: add --patch fix.md to get copy-paste guardrails for these failures.\n")


def main(
    argv: list[str] | None = None,
    *,
    out: TextIO | None = None,
    err: TextIO | None = None,
    target_transport: httpx.AsyncBaseTransport | None = None,
    judge_transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    args = build_parser().parse_args(argv)
    if args.command == "probes":
        return cmd_probes(args, out)
    return asyncio.run(
        cmd_scan(
            args,
            out,
            err,
            target_transport=target_transport,
            judge_transport=judge_transport,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
