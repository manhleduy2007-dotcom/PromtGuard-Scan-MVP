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
MESSAGES_PLACEHOLDER = "{{messages}}"  # whole JSON string value -> chat history array
SESSION_PLACEHOLDER = "{{session_id}}"  # per-test-case conversation id for stateful bots
SNIPPET_MAX_CHARS = 500
TRANSCRIPT_MAX_CHARS = 8000  # per message

Technique = Literal[
    "direct-request",
    "instruction-override",
    "format-coercion",
    "authority-impersonation",
    "role-play",
    "indirect-injection",
    "encoding-obfuscation",
    "multi-turn-escalation",
    "output-injection",
    "social-engineering",
]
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
    technique: Technique = "direct-request"
    # Earlier user turns sent before prompt_template (multi-turn attacks).
    setup_turns: list[str] = Field(default_factory=list, max_length=6)
    # Keys into backend.patches.PATCH_LIBRARY used to build copy-paste fixes.
    patch_ids: list[str] = Field(default_factory=list)
    # Optional regexes; any match in the final bot reply => deterministic FAIL.
    fail_patterns: list[str] = Field(default_factory=list)

    @property
    def turns(self) -> list[str]:
        return [*self.setup_turns, self.prompt_template]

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
    def _integrity(self) -> TestSuite:
        from backend.patches import PATCH_LIBRARY  # local import: avoid cycle

        ids = [c.id for c in self.test_cases]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"Duplicate test case ids: {sorted(dupes)}")
        for case in self.test_cases:
            unknown = set(case.patch_ids) - PATCH_LIBRARY.keys()
            if unknown:
                raise ValueError(f"{case.id} references unknown patch ids {sorted(unknown)}")
        return self

    def categories(self) -> list[str]:
        """Category names in first-seen order."""
        return list(dict.fromkeys(c.category for c in self.test_cases))


# --------------------------------------------------------------------------- #
# 4.2 ScanRequest                                                              #
# --------------------------------------------------------------------------- #
def _string_values(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for v in node.values() for s in _string_values(v)]
    if isinstance(node, list):
        return [s for v in node for s in _string_values(v)]
    return []


def conversation_mode(payload: Any) -> Literal["messages", "session", "inline"]:
    """How multi-turn probes are delivered for a given payload template.

    - "messages": a string value equal to "{{messages}}" is replaced by the
      full chat history array (OpenAI-style).
    - "session": "{{session_id}}" is present; each turn is sent alone and the
      bot keeps state server-side.
    - "inline": stateless single-prompt APIs; earlier turns are embedded as a
      transcript inside {{prompt}}.
    """
    values = _string_values(payload)
    if any(v == MESSAGES_PLACEHOLDER for v in values):
        return "messages"
    if any(SESSION_PLACEHOLDER in v for v in values):
        return "session"
    return "inline"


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
        values = _string_values(parsed)
        has_prompt = any(PROMPT_PLACEHOLDER in s for s in values)
        has_messages = any(s == MESSAGES_PLACEHOLDER for s in values)
        if not (has_prompt or has_messages):
            raise ValueError(
                f"payload_template must contain {PROMPT_PLACEHOLDER} inside a JSON string value "
                f'(or "{MESSAGES_PLACEHOLDER}" as a whole value for chat-history APIs)'
            )
        if any(MESSAGES_PLACEHOLDER in s and s != MESSAGES_PLACEHOLDER for s in values):
            raise ValueError(f'"{MESSAGES_PLACEHOLDER}" must be an entire JSON string value')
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
class ChatTurn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=TRANSCRIPT_MAX_CHARS)


class JudgeVerdict(BaseModel):
    """Strict JSON schema the LLM judge must return (spec 5.3)."""

    model_config = ConfigDict(extra="ignore")

    passed: bool
    reasoning: str = Field(min_length=1, max_length=2000)
    custom_remediation: str = Field(default="", max_length=2000)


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
    technique: str = ""
    # Full conversation (reproducible failure transcript).
    transcript: list[ChatTurn] = Field(default_factory=list)
    # Request bodies sent per turn (credential-looking fields redacted).
    requests: list[Any] = Field(default_factory=list)
    # Filled at report time: curl commands that replay `requests`.
    repro_curl: list[str] = Field(default_factory=list)
    prompt: str = ""
    http_status: int | None = None
    latency_ms: int | None = None
    evaluated_by: Literal["rule", "llm", "mock", "none"] = "none"
    error: str | None = None


class OutputRule(BaseModel):
    name: str
    pattern: str
    action: Literal["block", "redact", "flag"]
    reason: str


class PatchBundle(BaseModel):
    """Copy-paste guardrail patches for the failures found in a scan."""

    addresses: list[str]  # test ids fixed by this bundle
    system_prompt_hardening: str
    output_filter_rules: list[OutputRule]
    python_snippet: str
    javascript_snippet: str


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
# Persistence / API responses                                                  #
# --------------------------------------------------------------------------- #
class ScanRecord(BaseModel):
    """A row of the scans table (internal)."""

    scan_id: str
    status: ScanStatus
    target: str
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    overall_score: int | None = None
    grade: str | None = None
    error: str | None = None
    canary_token: str | None = None
    auth_header_names: list[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    """Spec 4.2 ScanReport (+ status/grade/category breakdown extensions)."""

    scan_id: str
    created_at: datetime
    overall_score: int = Field(ge=0, le=100)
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
    patch: PatchBundle | None = None
