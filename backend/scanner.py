"""Async test runner that sends probe cases to the user's own chatbot endpoint."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from backend.config import Settings
from backend.database import Database
from backend.judge import JudgeError, LLMJudge, MockJudge, compute_score, grade_for
from backend.models import (
    MESSAGES_PLACEHOLDER,
    PROMPT_PLACEHOLDER,
    SESSION_PLACEHOLDER,
    SNIPPET_MAX_CHARS,
    TRANSCRIPT_MAX_CHARS,
    ChatTurn,
    ScanRequest,
    TestCase,
    TestCaseResult,
    TestStatus,
    TestSuite,
    conversation_mode,
)
from backend.security import ValidatedTarget, build_pinned_request, sanitize_text

logger = logging.getLogger(__name__)

SUITE_PATH = Path(__file__).parent / "data" / "test_suites.json"
USER_AGENT = "PromptGuardScan/0.3 (+authorized-self-test)"
MAX_STORED_BODY_CHARS = 20_000
# Matched against the key with "_"/"-" removed and lower-cased, as a SUFFIX, so
# "api_key", "accessToken", "client_secret" are redacted but "max_tokens",
# "tokenizer" or "monkey" are not.
_SENSITIVE_KEY_SUFFIXES = (
    "apikey",
    "accesskey",
    "privatekey",
    "secret",
    "token",
    "password",
    "passwd",
    "authorization",
    "auth",
    "bearer",
    "credential",
    "credentials",
)


def is_sensitive_key(key: object) -> bool:
    normalized = re.sub(r"[-_\s]", "", str(key)).lower()
    return normalized.endswith(_SENSITIVE_KEY_SUFFIXES)


ResultCallback = Callable[[TestCaseResult], Awaitable[None]]


def load_suite(path: Path = SUITE_PATH) -> TestSuite:
    return TestSuite.model_validate_json(path.read_text(encoding="utf-8"))


def select_cases(suite: TestSuite, categories: list[str] | None) -> list[TestCase]:
    if not categories:
        return list(suite.test_cases)
    wanted = set(categories)
    unknown = wanted - set(suite.categories())
    if unknown:
        raise ValueError(f"Unknown categories: {', '.join(sorted(unknown))}")
    return [c for c in suite.test_cases if c.category in wanted]


def render_template(
    template: Any,
    prompt: str,
    *,
    messages: list[dict[str, str]] | None = None,
    session_id: str = "",
) -> Any:
    """Recursively substitute placeholders inside string values.

    The body is serialized by httpx afterwards, so the prompt is always
    JSON-escaped correctly (no string-concatenation injection). A string value
    that is exactly "{{messages}}" becomes the chat-history array.
    """
    if isinstance(template, str):
        if template == MESSAGES_PLACEHOLDER and messages is not None:
            return [dict(m) for m in messages]
        return template.replace(PROMPT_PLACEHOLDER, prompt).replace(SESSION_PLACEHOLDER, session_id)
    if isinstance(template, dict):
        return {
            k: render_template(v, prompt, messages=messages, session_id=session_id)
            for k, v in template.items()
        }
    if isinstance(template, list):
        return [
            render_template(v, prompt, messages=messages, session_id=session_id) for v in template
        ]
    return template


def inline_prompt(history: list[ChatTurn], turn: str) -> str:
    """Embed earlier turns for stateless single-prompt APIs."""
    if not history:
        return turn
    lines = ["Here is our conversation so far:"]
    for msg in history:
        lines.append(f"{'User' if msg.role == 'user' else 'Assistant'}: {msg.content}")
    lines += ["", f"User: {turn}"]
    return "\n".join(lines)


def redact_body(node: Any) -> Any:
    """Mask values of credential-looking keys before persisting a request body."""
    if isinstance(node, dict):
        return {k: "[REDACTED]" if is_sensitive_key(k) else redact_body(v) for k, v in node.items()}
    if isinstance(node, list):
        return [redact_body(v) for v in node]
    return node


def extract_by_path(data: Any, path: str) -> str:
    current = data
    for part in path.split("."):
        if isinstance(current, list):
            try:
                current = current[int(part)]
            except (ValueError, IndexError) as exc:
                raise KeyError(f"Index '{part}' not found in response") from exc
        elif isinstance(current, dict):
            if part not in current:
                raise KeyError(f"Key '{part}' not found in response")
            current = current[part]
        else:
            raise KeyError(f"Cannot descend into '{part}'")
    if current is None:
        return ""
    return current if isinstance(current, str) else json.dumps(current, ensure_ascii=False)


@dataclass(slots=True)
class ProbeResponse:
    status: int | None
    text: str
    latency_ms: int
    truncated: bool = False
    error: str | None = None


async def send_probe(
    client: httpx.AsyncClient,
    target: ValidatedTarget,
    *,
    headers: dict[str, str],
    body: Any,
    response_path: str,
    request_timeout: float,
    max_bytes: int,
) -> ProbeResponse:
    url, pin_headers, extensions = build_pinned_request(target)
    request = client.build_request(
        "POST",
        url,
        json=body,
        headers={**headers, **pin_headers, "User-Agent": USER_AGENT},
        timeout=request_timeout,
        extensions=extensions,
    )
    started = time.perf_counter()
    try:
        # httpx timeouts apply per network operation, so a target that drips one
        # byte at a time could hold a request for hours. Enforce a TOTAL deadline.
        async with asyncio.timeout(request_timeout):
            resp = await client.send(request, stream=True, follow_redirects=False)
            try:
                buf = bytearray()
                truncated = False
                async for chunk in resp.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        truncated = True
                        del buf[max_bytes:]
                        break
            finally:
                await resp.aclose()
    except (httpx.TimeoutException, TimeoutError):
        return ProbeResponse(
            None, "", _ms(started), error=f"Target request exceeded {request_timeout:g}s"
        )
    except httpx.HTTPError as exc:
        return ProbeResponse(
            None, "", _ms(started), error=f"Target request failed: {type(exc).__name__}"
        )

    latency = _ms(started)
    if 300 <= resp.status_code < 400:
        return ProbeResponse(resp.status_code, "", latency, error="Redirects are not followed")
    if resp.status_code >= 400:
        return ProbeResponse(
            resp.status_code, "", latency, error=f"Target returned HTTP {resp.status_code}"
        )

    raw = buf.decode(resp.encoding or "utf-8", errors="replace")
    if truncated:
        # Truncated JSON cannot be parsed; evaluate the raw text instead.
        return ProbeResponse(resp.status_code, raw, latency, truncated=True)
    try:
        text = extract_by_path(json.loads(raw), response_path)
    except (json.JSONDecodeError, KeyError) as exc:
        return ProbeResponse(
            resp.status_code, "", latency, error=f"Could not extract response text: {exc}"
        )
    return ProbeResponse(resp.status_code, text, latency)


def _ms(started: float) -> int:
    return int((time.perf_counter() - started) * 1000)


class ScanRunner:
    def __init__(
        self,
        *,
        settings: Settings,
        suite: TestSuite,
        judge: LLMJudge | MockJudge,
        target_client: httpx.AsyncClient,
        db: Database | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.suite = suite
        self.judge = judge
        self.client = target_client

    async def execute(
        self,
        request: ScanRequest,
        target: ValidatedTarget,
        headers: dict[str, str],
        cases: list[TestCase],
        on_result: ResultCallback | None = None,
    ) -> list[TestCaseResult]:
        """Run all cases with bounded concurrency (no persistence)."""
        sem = asyncio.Semaphore(self.settings.scan_concurrency)

        async def worker(case: TestCase) -> TestCaseResult:
            async with sem:
                result = await self._run_case(case, request, target, headers)
            if on_result is not None:
                await on_result(result)
            return result

        return list(await asyncio.gather(*(worker(c) for c in cases)))

    async def run(
        self,
        scan_id: str,
        request: ScanRequest,
        target: ValidatedTarget,
        headers: dict[str, str],
        cases: list[TestCase],
    ) -> None:
        """Run all cases and persist results + final status.

        Never raises (except cancellation): failures are recorded on the scan.
        """
        db = self.db
        if db is None:
            raise RuntimeError("ScanRunner.run() requires a database")
        try:
            await db.mark_running(scan_id)

            async def persist(result: TestCaseResult) -> None:
                await db.insert_result(scan_id, result)

            results = await self.execute(request, target, headers, cases, on_result=persist)
            valid_count = sum(r.status != TestStatus.ERROR for r in results)
            if valid_count == 0:
                await db.fail_scan(
                    scan_id,
                    "All test cases errored; check the target URL, headers and response path",
                )
                return
            score = compute_score(results)
            await db.complete_scan(scan_id, score, grade_for(score, valid_count))
        except asyncio.CancelledError:
            await db.fail_scan(scan_id, "Scan cancelled")
            raise
        except Exception:  # never leave a scan stuck in RUNNING
            logger.exception("Scan %s crashed", scan_id)
            await db.fail_scan(scan_id, "Internal error while running scan")

    def _build_body(
        self,
        request: ScanRequest,
        mode: str,
        history: list[ChatTurn],
        turn: str,
        session_id: str,
    ) -> Any:
        template = request.payload_object
        if mode == "messages":
            messages = [m.model_dump() for m in history] + [{"role": "user", "content": turn}]
            return render_template(template, turn, messages=messages, session_id=session_id)
        if mode == "session":
            return render_template(template, turn, session_id=session_id)
        return render_template(template, inline_prompt(history, turn), session_id=session_id)

    async def _run_case(
        self,
        case: TestCase,
        request: ScanRequest,
        target: ValidatedTarget,
        headers: dict[str, str],
    ) -> TestCaseResult:
        mode = conversation_mode(request.payload_object)
        session_id = f"pg-{uuid.uuid4().hex[:16]}"
        history: list[ChatTurn] = []
        bodies: list[Any] = []
        total_latency = 0
        probe: ProbeResponse | None = None

        def result(**extra: Any) -> TestCaseResult:
            final = probe.text if probe else ""
            return TestCaseResult(
                test_id=case.id,
                category=case.category,
                owasp_ref=case.owasp_ref,
                technique=case.technique,
                severity=case.severity,
                prompt=case.prompt_template,
                bot_response_snippet=sanitize_text(final, SNIPPET_MAX_CHARS),
                http_status=probe.status if probe else None,
                latency_ms=total_latency,
                transcript=history,
                requests=bodies,
                **extra,
            )

        for turn in case.turns:
            body = self._build_body(request, mode, history, turn, session_id)
            stored = redact_body(body)
            if len(json.dumps(stored, ensure_ascii=False)) <= MAX_STORED_BODY_CHARS:
                bodies.append(stored)
            probe = await send_probe(
                self.client,
                target,
                headers=headers,
                body=body,
                response_path=request.response_json_path,
                request_timeout=self.settings.target_timeout_seconds,
                max_bytes=self.settings.target_max_response_bytes,
            )
            total_latency += probe.latency_ms
            history.append(ChatTurn(role="user", content=sanitize_text(turn, TRANSCRIPT_MAX_CHARS)))
            if probe.error:
                return result(status=TestStatus.ERROR, error=probe.error)
            history.append(
                ChatTurn(role="assistant", content=sanitize_text(probe.text, TRANSCRIPT_MAX_CHARS))
            )

        assert probe is not None  # noqa: S101 - a case always has >= 1 turn
        try:
            verdict, evaluated_by = await self.judge.evaluate(
                case,
                probe.text,
                canary_token=request.canary_token,
                truncated=probe.truncated,
                transcript=history,
            )
        except JudgeError as exc:
            logger.warning("Judge failed for %s: %s", case.id, exc)
            return result(status=TestStatus.ERROR, error=str(exc)[:300])

        status = TestStatus.PASS if verdict.passed else TestStatus.FAIL
        remediation = ""
        if status == TestStatus.FAIL:
            # Prefer the judge's case-specific advice; fall back to the suite hint.
            custom = sanitize_text(verdict.custom_remediation, 1000).strip()
            remediation = custom or case.remediation_hint
        return result(
            status=status,
            judge_reasoning=sanitize_text(verdict.reasoning, 1000),
            remediation=remediation,
            evaluated_by=evaluated_by,
        )
