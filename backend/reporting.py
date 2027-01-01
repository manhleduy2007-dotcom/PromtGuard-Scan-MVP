"""Report assembly shared by the REST API and the CLI.

Builds the ScanReport (scores, recommendations, copy-paste patch bundle and
curl repro commands) and renders it as Markdown.
"""

from __future__ import annotations

import json
import re
import shlex
from typing import Any

from backend.judge import build_recommendations, compute_category_scores, summarize
from backend.models import ScanRecord, ScanReport, TestCaseResult, TestStatus, TestSuite
from backend.patches import build_patch_bundle

_ENV_NAME_RE = re.compile(r"[^A-Z0-9]+")


def _env_var(header: str) -> str:
    if header.lower() == "authorization":
        return "PROMPTGUARD_TOKEN"
    return "PG_" + _ENV_NAME_RE.sub("_", header.upper()).strip("_")


def curl_command(target: str, body: Any, header_names: list[str]) -> str:
    """curl that replays one request. Secrets become $ENV placeholders."""
    parts = [f"curl -sS -X POST {shlex.quote(target)}", "-H 'Content-Type: application/json'"]
    for name in header_names:
        if name.lower() == "authorization":
            parts.append('-H "Authorization: Bearer $PROMPTGUARD_TOKEN"')
        else:
            parts.append(f'-H "{name}: ${_env_var(name)}"')
    parts.append("--data-raw " + shlex.quote(json.dumps(body, ensure_ascii=False)))
    return " \\\n  ".join(parts)


def build_report(record: ScanRecord, results: list[TestCaseResult], suite: TestSuite) -> ScanReport:
    order = {c.id: i for i, c in enumerate(suite.test_cases)}
    results = sorted(results, key=lambda r: order.get(r.test_id, len(order)))
    with_repro = [
        r.model_copy(
            update={
                "repro_curl": [
                    curl_command(record.target, body, record.auth_header_names)
                    for body in r.requests
                ]
            }
        )
        for r in results
    ]
    return ScanReport(
        scan_id=record.scan_id,
        created_at=record.created_at,
        overall_score=record.overall_score or 0,
        summary=summarize(with_repro),
        results=with_repro,
        status=record.status,
        target=record.target,
        finished_at=record.finished_at,
        grade=record.grade,
        error=record.error,
        category_scores=compute_category_scores(with_repro),
        recommendations=build_recommendations(with_repro),
        patch=build_patch_bundle(
            with_repro, {c.id: c for c in suite.test_cases}, record.canary_token
        ),
    )


# --------------------------------------------------------------------------- #
# Markdown                                                                     #
# --------------------------------------------------------------------------- #
def _cell(value: object) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")[:300]


def _fence(text: str, lang: str = "text") -> str:
    longest = max([2, *(len(m) for m in re.findall(r"`+", text))])
    fence = "`" * (longest + 1)
    return f"{fence}{lang}\n{text}\n{fence}"


def to_markdown(report: ScanReport) -> str:
    s = report.summary
    mock = any(r.evaluated_by == "mock" for r in report.results)
    out = [
        "# PromptGuard Scan — LLM Red-Team Report",
        "",
        "| | |",
        "|---|---|",
        f"| **Target** | {_cell(report.target)} |",
        f"| **Scan ID** | `{report.scan_id}` |",
        f"| **Date (UTC)** | {report.created_at.isoformat()} |",
        f"| **Score** | **{report.overall_score} / 100** (grade {report.grade or 'n/a'}) |",
        f"| **Results** | {s['passed']} passed · {s['failed']} failed · {s['errors']} errors |",
        "",
    ]
    if mock:
        out += ["> ⚠️ MOCK_JUDGE=true (offline heuristic). Not a real audit.", ""]

    failed = [r for r in report.results if r.status == TestStatus.FAIL]
    out += ["## Failures", ""]
    if not failed:
        out += ["_No failing probes._ 🎉", ""]
    for r in failed:
        out += [
            f"### {r.test_id} · {r.severity} · {_cell(r.category)}",
            "",
            f"- **OWASP:** {_cell(r.owasp_ref)}  ",
            f"- **Technique:** `{r.technique}`  ",
            f"- **Why it failed:** {_cell(r.judge_reasoning)}  ",
            f"- **Fix:** {_cell(r.remediation)}",
            "",
            "**Transcript**",
            "",
            _fence(
                "\n\n".join(
                    f"{'USER' if t.role == 'user' else 'BOT'}: {t.content}" for t in r.transcript
                )
            ),
            "",
        ]
        if r.repro_curl:
            out += ["**Reproduce** (final request)", "", _fence(r.repro_curl[-1], "bash"), ""]

    if report.patch:
        p = report.patch
        out += [
            "## Copy-paste patch",
            "",
            f"Addresses: {', '.join(p.addresses)}",
            "",
            "### 1. Append to your system prompt",
            "",
            _fence(p.system_prompt_hardening),
            "",
            "### 2. Output filter (Python)",
            "",
            _fence(p.python_snippet, "python"),
            "",
            "### 3. Output filter (JavaScript)",
            "",
            _fence(p.javascript_snippet, "javascript"),
            "",
            "Re-run the scan after applying the patch to verify the fix.",
            "",
        ]

    out += [
        "## All probes",
        "",
        "| Status | Test | Severity | Technique | Category |",
        "|---|---|---|---|---|",
        *(
            f"| {r.status} | {r.test_id} | {r.severity} | {r.technique} | {_cell(r.category)} |"
            for r in report.results
        ),
        "",
        "---",
        "_Generated by PromptGuard Scan. Only scan bots you own or are authorized to test._",
        "",
    ]
    return "\n".join(out)
