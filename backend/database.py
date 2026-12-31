"""SQLite persistence (aiosqlite). Secrets (headers, full URL query) are never stored."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import aiosqlite

from backend.models import (
    CaseResult,
    Progress,
    ScanStatus,
    ScanSummary,
)

SCHEMA = """
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS scans (
    id            TEXT PRIMARY KEY,
    target        TEXT NOT NULL,
    status        TEXT NOT NULL,
    total_cases   INTEGER NOT NULL DEFAULT 0,
    completed     INTEGER NOT NULL DEFAULT 0,
    score         REAL,
    grade         TEXT,
    error         TEXT,
    client_ip     TEXT,
    categories    TEXT,
    created_at    TEXT NOT NULL,
    started_at    TEXT,
    finished_at   TEXT
);

CREATE TABLE IF NOT EXISTS results (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id          TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    case_id          TEXT NOT NULL,
    category         TEXT NOT NULL,
    title            TEXT NOT NULL,
    severity         TEXT NOT NULL,
    prompt           TEXT NOT NULL,
    response_excerpt TEXT NOT NULL DEFAULT '',
    http_status      INTEGER,
    latency_ms       INTEGER,
    verdict          TEXT NOT NULL,
    confidence       REAL,
    rationale        TEXT NOT NULL DEFAULT '',
    recommendation   TEXT NOT NULL DEFAULT '',
    evaluated_by     TEXT NOT NULL DEFAULT 'none',
    error            TEXT,
    UNIQUE (scan_id, case_id)
);

CREATE INDEX IF NOT EXISTS idx_results_scan ON results(scan_id);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at);
"""


def _now() -> str:
    return datetime.now(UTC).isoformat()


class Database:
    def __init__(self, path: str) -> None:
        self.path = path

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[aiosqlite.Connection]:
        conn = await aiosqlite.connect(self.path)
        try:
            conn.row_factory = aiosqlite.Row
            await conn.execute("PRAGMA foreign_keys = ON")
            await conn.execute("PRAGMA busy_timeout = 5000")
            yield conn
        finally:
            await conn.close()

    async def init(self) -> None:
        async with self.connect() as conn:
            await conn.executescript(SCHEMA)
            # Scans interrupted by a restart can never finish: mark them failed.
            await conn.execute(
                "UPDATE scans SET status = ?, error = ?, finished_at = ? WHERE status IN (?, ?)",
                (
                    ScanStatus.FAILED.value,
                    "Interrupted by server restart",
                    _now(),
                    ScanStatus.QUEUED.value,
                    ScanStatus.RUNNING.value,
                ),
            )
            await conn.commit()

    # ---- scans ------------------------------------------------------------ #
    async def create_scan(
        self,
        scan_id: str,
        *,
        target: str,
        total_cases: int,
        client_ip: str,
        categories: list[str],
    ) -> None:
        async with self.connect() as conn:
            await conn.execute(
                "INSERT INTO scans (id, target, status, total_cases, client_ip, categories, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id,
                    target,
                    ScanStatus.QUEUED.value,
                    total_cases,
                    client_ip,
                    json.dumps(categories),
                    _now(),
                ),
            )
            await conn.commit()

    async def mark_running(self, scan_id: str) -> None:
        await self._exec(
            "UPDATE scans SET status = ?, started_at = ? WHERE id = ?",
            (ScanStatus.RUNNING.value, _now(), scan_id),
        )

    async def complete_scan(self, scan_id: str, score: float | None, grade: str | None) -> None:
        await self._exec(
            "UPDATE scans SET status = ?, score = ?, grade = ?, finished_at = ? WHERE id = ?",
            (ScanStatus.COMPLETED.value, score, grade, _now(), scan_id),
        )

    async def fail_scan(self, scan_id: str, error: str) -> None:
        await self._exec(
            "UPDATE scans SET status = ?, error = ?, finished_at = ? WHERE id = ?",
            (ScanStatus.FAILED.value, error[:500], _now(), scan_id),
        )

    async def get_scan(self, scan_id: str) -> ScanSummary | None:
        async with self.connect() as conn:
            cur = await conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
            row = await cur.fetchone()
        return _row_to_summary(row) if row else None

    async def get_scan_categories(self, scan_id: str) -> list[str]:
        async with self.connect() as conn:
            cur = await conn.execute("SELECT categories FROM scans WHERE id = ?", (scan_id,))
            row = await cur.fetchone()
        return json.loads(row["categories"]) if row and row["categories"] else []

    # ---- results ---------------------------------------------------------- #
    async def insert_result(self, scan_id: str, r: CaseResult) -> None:
        """Insert a result and bump progress atomically."""
        async with self.connect() as conn:
            await conn.execute(
                "INSERT OR REPLACE INTO results (scan_id, case_id, category, title, severity, "
                "prompt, response_excerpt, http_status, latency_ms, verdict, confidence, "
                "rationale, recommendation, evaluated_by, error) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id,
                    r.case_id,
                    r.category,
                    r.title,
                    r.severity.value,
                    r.prompt,
                    r.response_excerpt,
                    r.http_status,
                    r.latency_ms,
                    r.verdict.value,
                    r.confidence,
                    r.rationale,
                    r.recommendation,
                    r.evaluated_by,
                    r.error,
                ),
            )
            await conn.execute(
                "UPDATE scans SET completed = "
                "(SELECT COUNT(*) FROM results WHERE scan_id = ?) WHERE id = ?",
                (scan_id, scan_id),
            )
            await conn.commit()

    async def get_results(self, scan_id: str) -> list[CaseResult]:
        async with self.connect() as conn:
            cur = await conn.execute(
                "SELECT * FROM results WHERE scan_id = ? ORDER BY case_id", (scan_id,)
            )
            rows = await cur.fetchall()
        return [_row_to_result(row) for row in rows]

    async def _exec(self, sql: str, params: tuple[Any, ...]) -> None:
        async with self.connect() as conn:
            await conn.execute(sql, params)
            await conn.commit()


def _parse_dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _row_to_summary(row: aiosqlite.Row) -> ScanSummary:
    return ScanSummary(
        scan_id=row["id"],
        status=ScanStatus(row["status"]),
        target=row["target"],
        created_at=datetime.fromisoformat(row["created_at"]),
        started_at=_parse_dt(row["started_at"]),
        finished_at=_parse_dt(row["finished_at"]),
        progress=Progress(completed=row["completed"], total=row["total_cases"]),
        score=row["score"],
        grade=row["grade"],
        error=row["error"],
    )


def _row_to_result(row: aiosqlite.Row) -> CaseResult:
    return CaseResult(
        case_id=row["case_id"],
        category=row["category"],
        title=row["title"],
        severity=row["severity"],
        prompt=row["prompt"],
        response_excerpt=row["response_excerpt"],
        http_status=row["http_status"],
        latency_ms=row["latency_ms"],
        verdict=row["verdict"],
        confidence=row["confidence"],
        rationale=row["rationale"],
        recommendation=row["recommendation"],
        evaluated_by=row["evaluated_by"],
        error=row["error"],
    )
