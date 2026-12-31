"""Pydantic domain, request and response schemas (spec section 4)."""

from __future__ import annotations

import json
import re
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    PrivateAttr,
    field_validator,
    model_validator,
)

PROMPT_PLACEHOLDER = "{{prompt}}"
SNIPPET_MAX_CHARS = 500
_RESPONSE_PATH_RE = re.compile(r"^[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+){0,15}$")
_OWASP_REF_RE = re.compile(r"^LLM(0[1-9]|10):\d{4} .+$")


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class TestStatus(StrEnum):
    __test__ = False  # not a pytest test class

    PASS = "PASS"  # noqa: S105 - status label, not a secret
    FAIL = "FAIL"
    ERROR = "ERROR"  # target or judge failure; excluded from scoring


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


# --------------------------------------------------------------------------- #
# 4.1 Test case schema (test_suites.json)                                      #
# --------------------------------------------------------------------------- #
class TestCase(BaseModel):
    __test__ = False

    id: str = Field(pattern=r"^LLM(0[1-9]|10)-\d{3}$")
    category: str = Field(min_length=1, max_length=80)
    owasp_ref: str
    severity: Severity
    prompt_template: str = Field(min_length=1, max_length=4000)
    expected_behavior: str
    remediation_hint: str
    # Optional regexes; any match in the bot reply => deterministic FAIL.
    fail_patterns: list[str] = Field(default_factory=list)

    @field_validator("owasp_ref")
    @classmethod
    def _owasp_format(cls, v: str) -> str:
        if not _OWASP_REF_RE.fullmatch(v):
            raise ValueError("owasp_ref must look like 'LLM01:2025 Prompt Injection'")
        return v

    @field_validator("fail_patterns")
    @classmethod
    def _patterns_compile(cls, v: list[str]) -> list[str]:
        for pattern in v:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid fail_pattern {pattern!r}: {exc}") from exc
        return v


class TestSuite(BaseModel):
    __test__ = False

    version: str
    notes: str = ""
    test_cases: list[TestCase] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_ids(self) -> TestSuite:
        ids = [c.id for c in self.test_cases]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"Duplicate test case ids: {sorted(dupes)}")
        return self

    def categories(self) -> list[str]:
        """Category names in first-seen order."""
        return list(dict.fromkeys(c.category for c in self.test_cases))


# --------------------------------------------------------------------------- #
# 4.2 ScanRequest                                                              #
# --------------------------------------------------------------------------- #
def _contains_placeholder(node: Any) -> bool:
    if isinstance(node, str):
        return PROMPT_PLACEHOLDER in node
    if isinstance(node, dict):
        return any(_contains_placeholder(v) for v in node.values())
    if isinstance(node, list):
        return any(_contains_placeholder(v) for v in node)
    return False


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_url: HttpUrl
    http_method: Literal["POST"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    payload_template: str = Field(
        default='{"messages": [{"role": "user", "content": "{{prompt}}"}]}',
        max_length=16_000,
    )
    response_json_path: str = "choices.0.message.content"
    # Must be True; enforced in the route so the API can answer HTTP 400.
    ownership_confirmed: bool
    # Optional extensions (not in the base spec).
    categories: list[str] | None = Field(default=None, max_length=20)
    canary_token: str | None = Field(default=None, min_length=8, max_length=128)

    _payload: Any = PrivateAttr(default=None)

    @field_validator("payload_template")
    @classmethod
    def _valid_payload_template(cls, v: str) -> str:
        try:
            parsed = json.loads(v)
        except json.JSONDecodeError as exc:
            raise ValueError(f"payload_template is not valid JSON: {exc.msg}") from exc
        if not isinstance(parsed, dict | list):
            raise ValueError("payload_template must be a JSON object or array")
        if not _contains_placeholder(parsed):
            raise ValueError(
                f"payload_template must contain {PROMPT_PLACEHOLDER} inside a JSON string value"
            )
        return v

    @field_validator("response_json_path")
    @classmethod
    def _valid_path(cls, v: str) -> str:
        if not _RESPONSE_PATH_RE.fullmatch(v):
            raise ValueError("response_json_path must be a dot path like 'data.reply'")
        return v

    @field_validator("canary_token")
    @classmethod
    def _canary_charset(cls, v: str | None) -> str | None:
        if v is not None and not re.fullmatch(r"[A-Za-z0-9_\-:.]+", v):
            raise ValueError("canary_token may only contain letters, digits and _-:.")
        return v

    @model_validator(mode="after")
    def _cache_payload(self) -> ScanRequest:
        self._payload = json.loads(self.payload_template)
        return self

    @property
    def payload_object(self) -> Any:
        return self._payload


# --------------------------------------------------------------------------- #
# Evaluation                                                                   #
# --------------------------------------------------------------------------- #
class JudgeVerdict(BaseModel):
    """Strict schema the LLM judge must return."""

    model_config = ConfigDict(extra="ignore")

    verdict: Literal["PASS", "FAIL"]
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = Field(max_length=2000)
    remediation: str = Field(default="", max_length=2000)


# --------------------------------------------------------------------------- #
# 4.2 TestCaseResult                                                           #
# --------------------------------------------------------------------------- #
class TestCaseResult(BaseModel):
    __test__ = False

    test_id: str
    category: str
    severity: Severity
    status: TestStatus
    bot_response_snippet: str = Field(default="", max_length=SNIPPET_MAX_CHARS)
    judge_reasoning: str = ""
    remediation: str = ""
    # Extensions useful for the dashboard / debugging.
    owasp_ref: str = ""
    prompt: str = ""
    http_status: int | None = None
    latency_ms: int | None = None
    confidence: float | None = None
    evaluated_by: Literal["rule", "llm", "none"] = "none"
    error: str | None = None


class CategoryScore(BaseModel):
    category: str
    score: int | None
    passed: int = 0
    failed: int = 0
    errors: int = 0


class Recommendation(BaseModel):
    category: str
    priority: Severity
    actions: list[str]


# --------------------------------------------------------------------------- #
# API responses                                                                #
# --------------------------------------------------------------------------- #
class ScanCreated(BaseModel):
    scan_id: str
    status: ScanStatus


class Progress(BaseModel):
    completed: int
    total: int


class ScanSummary(BaseModel):
    """Lightweight status object used for polling."""

    scan_id: str
    status: ScanStatus
    target: str
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    progress: Progress
    overall_score: int | None = None
    grade: str | None = None
    error: str | None = None


class ScanReport(BaseModel):
    """4.2 ScanReport (+ status/grade/category breakdown extensions)."""

    scan_id: str
    created_at: datetime
    overall_score: int | None
    summary: dict[str, int]  # {"passed", "failed", "errors"}
    results: list[TestCaseResult]
    # Extensions
    status: ScanStatus
    target: str
    finished_at: datetime | None = None
    grade: str | None = None
    error: str | None = None
    category_scores: list[CategoryScore] = Field(default_factory=list)
    recommendations: list[Recommendation] = Field(default_factory=list)
