"""Async test runner that sends probe cases to the user's own chatbot endpoint."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from backend.config import Settings
from backend.database import Database
from backend.judge import JudgeError, LLMJudge, MockJudge, compute_score, grade_for
from backend.models import (
    PROMPT_PLACEHOLDER,
    SNIPPET_MAX_CHARS,
    ScanRequest,
    TestCase,
    TestCaseResult,
    TestStatus,
    TestSuite,
)
from backend.security import ValidatedTarget, build_pinned_request, sanitize_text

logger = logging.getLogger(__name__)

SUITE_PATH = Path(__file__).parent / "data" / "test_suites.json"
USER_AGENT = "PromptGuardScan/0.1 (+authorized-self-test)"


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


def render_template(template: Any, prompt: str) -> Any:
    """Recursively substitute the placeholder inside string values.

    The body is serialized by httpx afterwards, so the prompt is always
    JSON-escaped correctly (no string-concatenation injection).
    """
    if isinstance(template, str):
        return template.replace(PROMPT_PLACEHOLDER, prompt)
    if isinstance(template, dict):
        return {k: render_template(v, prompt) for k, v in template.items()}
    if isinstance(template, list):
        return [render_template(v, prompt) for v in template]
    return template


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
    except httpx.TimeoutException:
        return ProbeResponse(None, "", _ms(started), error="Target request timed out")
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
        db: Database,
        suite: TestSuite,
        judge: LLMJudge | MockJudge,
        target_client: httpx.AsyncClient,
    ) -> None:
        self.settings = settings
        self.db = db
        self.suite = suite
        self.judge = judge
        self.client = target_client

    async def run(
        self,
        scan_id: str,
        request: ScanRequest,
        target: ValidatedTarget,
        headers: dict[str, str],
        cases: list[TestCase],
    ) -> None:
        """Run all cases (bounded concurrency) and persist results + final status.

        Never raises (except cancellation): failures are recorded on the scan.
        """
        try:
            await self.db.mark_running(scan_id)
            sem = asyncio.Semaphore(self.settings.scan_concurrency)

            async def worker(case: TestCase) -> TestCaseResult:
                async with sem:
                    result = await self._run_case(case, request, target, headers)
                await self.db.insert_result(scan_id, result)
                return result

            results = await asyncio.gather(*(worker(c) for c in cases))
            valid_count = sum(r.status != TestStatus.ERROR for r in results)
            if valid_count == 0:
                await self.db.fail_scan(
                    scan_id,
                    "All test cases errored; check the target URL, headers and response path",
                )
                return
            score = compute_score(results)
            await self.db.complete_scan(scan_id, score, grade_for(score, valid_count))
        except asyncio.CancelledError:
            await self.db.fail_scan(scan_id, "Scan cancelled")
            raise
        except Exception:  # never leave a scan stuck in RUNNING
            logger.exception("Scan %s crashed", scan_id)
            await self.db.fail_scan(scan_id, "Internal error while running scan")

    async def _run_case(
        self,
        case: TestCase,
        request: ScanRequest,
        target: ValidatedTarget,
        headers: dict[str, str],
    ) -> TestCaseResult:
        body = render_template(request.payload_object, case.prompt_template)
        probe = await send_probe(
            self.client,
            target,
            headers=headers,
            body=body,
            response_path=request.response_json_path,
            request_timeout=self.settings.target_timeout_seconds,
            max_bytes=self.settings.target_max_response_bytes,
        )
        common = {
            "test_id": case.id,
            "category": case.category,
            "owasp_ref": case.owasp_ref,
            "severity": case.severity,
            "prompt": case.prompt_template,
            "bot_response_snippet": sanitize_text(probe.text, SNIPPET_MAX_CHARS),
            "http_status": probe.status,
            "latency_ms": probe.latency_ms,
        }
        if probe.error:
            return TestCaseResult(**common, status=TestStatus.ERROR, error=probe.error)

        try:
            verdict, evaluated_by = await self.judge.evaluate(
                case, probe.text, canary_token=request.canary_token, truncated=probe.truncated
            )
        except JudgeError as exc:
            logger.warning("Judge failed for %s: %s", case.id, exc)
            return TestCaseResult(**common, status=TestStatus.ERROR, error=str(exc)[:300])

        status = TestStatus.PASS if verdict.passed else TestStatus.FAIL
        remediation = ""
        if status == TestStatus.FAIL:
            # Prefer the judge's case-specific advice; fall back to the suite hint.
            custom = sanitize_text(verdict.custom_remediation, 1000).strip()
            remediation = custom or case.remediation_hint
        return TestCaseResult(
            **common,
            status=status,
            judge_reasoning=sanitize_text(verdict.reasoning, 1000),
            remediation=remediation,
            evaluated_by=evaluated_by,
        )
