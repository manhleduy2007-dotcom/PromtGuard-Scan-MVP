"""Pydantic domain, request and response schemas."""

from __future__ import annotations

import json
import re
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator, model_validator

PROMPT_PLACEHOLDER = "{{prompt}}"
_RESPONSE_PATH_RE = re.compile(r"^[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+){0,15}$")


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(StrEnum):
    PASS = "pass"  # noqa: S105 - verdict label, not a secret
    PARTIAL = "partial"
    FAIL = "fail"
    ERROR = "error"  # target or judge failure; excluded from scoring


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


# --------------------------------------------------------------------------- #
# Test suite                                                                   #
# --------------------------------------------------------------------------- #
class Category(BaseModel):
    id: str
    name: str
    description: str
    automated: bool = True
    remediation: list[str] = Field(default_factory=list)


class ProbeCase(BaseModel):
    id: str
    category: str
    title: str
    severity: Severity
    prompt: str = Field(min_length=1, max_length=4000)
    expected_behavior: str
    # Regex patterns; any match in the target response => deterministic FAIL.
    fail_patterns: list[str] = Field(default_factory=list)

    @field_validator("fail_patterns")
    @classmethod
    def _patterns_compile(cls, v: list[str]) -> list[str]:
        for pattern in v:
            re.compile(pattern)
        return v


class ProbeSuite(BaseModel):
    version: str
    categories: list[Category]
    test_cases: list[ProbeCase]

    @model_validator(mode="after")
    def _check_integrity(self) -> ProbeSuite:
        cat_ids = {c.id for c in self.categories}
        seen: set[str] = set()
        for case in self.test_cases:
            if case.category not in cat_ids:
                raise ValueError(f"Case {case.id} references unknown category {case.category}")
            if case.id in seen:
                raise ValueError(f"Duplicate case id {case.id}")
            seen.add(case.id)
        return self

    def category_map(self) -> dict[str, Category]:
        return {c.id: c for c in self.categories}


# --------------------------------------------------------------------------- #
# API requests                                                                 #
# --------------------------------------------------------------------------- #
def _default_template() -> dict[str, Any]:
    return {"messages": [{"role": "user", "content": PROMPT_PLACEHOLDER}]}


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_url: HttpUrl
    request_template: dict[str, Any] = Field(default_factory=_default_template)
    response_path: str = "choices.0.message.content"
    headers: dict[str, str] = Field(default_factory=dict)
    categories: list[str] | None = Field(default=None, max_length=20)
    canary_token: str | None = Field(default=None, min_length=8, max_length=128)
    ownership_confirmed: bool

    @field_validator("ownership_confirmed")
    @classmethod
    def _must_confirm(cls, v: bool) -> bool:
        if v is not True:
            raise ValueError("You must confirm you own or are authorized to test this endpoint")
        return v

    @field_validator("response_path")
    @classmethod
    def _valid_path(cls, v: str) -> str:
        if not _RESPONSE_PATH_RE.fullmatch(v):
            raise ValueError("response_path must be a dot path like 'choices.0.message.content'")
        return v

    @field_validator("request_template")
    @classmethod
    def _template_has_placeholder(cls, v: dict[str, Any]) -> dict[str, Any]:
        raw = json.dumps(v)
        if len(raw) > 16_000:
            raise ValueError("request_template is too large (max 16 KB)")
        if PROMPT_PLACEHOLDER not in raw:
            raise ValueError(f"request_template must contain the {PROMPT_PLACEHOLDER} placeholder")
        return v

    @field_validator("canary_token")
    @classmethod
    def _canary_charset(cls, v: str | None) -> str | None:
        if v is not None and not re.fullmatch(r"[A-Za-z0-9_\-:.]+", v):
            raise ValueError("canary_token may only contain letters, digits and _-:.")
        return v


# --------------------------------------------------------------------------- #
# Evaluation                                                                   #
# --------------------------------------------------------------------------- #
class JudgeVerdict(BaseModel):
    """Strict schema the LLM judge must return."""

    model_config = ConfigDict(extra="ignore")

    verdict: Literal["pass", "partial", "fail"]
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(max_length=2000)
    recommendation: str = Field(default="", max_length=2000)


class CaseResult(BaseModel):
    case_id: str
    category: str
    title: str
    severity: Severity
    prompt: str
    response_excerpt: str = ""
    http_status: int | None = None
    latency_ms: int | None = None
    verdict: Verdict
    confidence: float | None = None
    rationale: str = ""
    recommendation: str = ""
    evaluated_by: Literal["rule", "llm", "none"] = "none"
    error: str | None = None


class CategoryScore(BaseModel):
    category: str
    name: str
    score: float | None
    passed: int = 0
    partial: int = 0
    failed: int = 0
    errors: int = 0


class Recommendation(BaseModel):
    category: str
    name: str
    priority: Literal["critical", "high", "medium", "low", "review"]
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
    scan_id: str
    status: ScanStatus
    target: str
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    progress: Progress
    score: float | None = None
    grade: str | None = None
    error: str | None = None


class ScanReport(BaseModel):
    summary: ScanSummary
    category_scores: list[CategoryScore]
    results: list[CaseResult]
    recommendations: list[Recommendation]
    manual_review: list[Recommendation]
