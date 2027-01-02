"""SQLite persistence (aiosqlite). Secrets (headers, URL query) are never stored."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import aiosqlite

from backend.models import ScanRecord, ScanStatus, TestCaseResult

# Bump when the schema changes. MVP policy: a mismatching DB is rebuilt.
SCHEMA_VERSION = 4

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            TEXT PRIMARY KEY,
    target        TEXT NOT NULL,
    status        TEXT NOT NULL,
    total_cases   INTEGER NOT NULL DEFAULT 0,
    completed     INTEGER NOT NULL DEFAULT 0,
    overall_score INTEGER,
    grade         TEXT,
    error         TEXT,
    client_ip     TEXT,
    categories    TEXT,
    canary_token  TEXT,
    auth_headers  TEXT,              -- header NAMES only (never values)
    created_at    TEXT NOT NULL,
    started_at    TEXT,
    finished_at   TEXT
);

CREATE TABLE IF NOT EXISTS results (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id              TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    test_id              TEXT NOT NULL,
    category             TEXT NOT NULL,
    owasp_ref            TEXT NOT NULL DEFAULT '',
    technique            TEXT NOT NULL DEFAULT '',
    transcript           TEXT NOT NULL DEFAULT '[]',
    requests             TEXT NOT NULL DEFAULT '[]',
    severity             TEXT NOT NULL,
    status               TEXT NOT NULL,
    prompt               TEXT NOT NULL DEFAULT '',
    bot_response_snippet TEXT NOT NULL DEFAULT '',
    judge_reasoning      TEXT NOT NULL DEFAULT '',
    remediation          TEXT NOT NULL DEFAULT '',
    http_status          INTEGER,
    latency_ms           INTEGER,
    evaluated_by         TEXT NOT NULL DEFAULT 'none',
    error                TEXT,
    UNIQUE (scan_id, test_id)
);

CREATE INDEX IF NOT EXISTS idx_results_scan ON results(scan_id);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at);
"""

_RESULT_COLUMNS = (
    "test_id",
    "category",
    "owasp_ref",
    "technique",
    "transcript",
    "requests",
    "severity",
    "status",
    "prompt",
    "bot_response_snippet",
    "judge_reasoning",
    "remediation",
    "http_status",
    "latency_ms",
    "evaluated_by",
    "error",
)


_JSON_COLUMNS = {"transcript", "requests"}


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
            await conn.execute("PRAGMA journal_mode = WAL")
            cur = await conn.execute("PRAGMA user_version")
            row = await cur.fetchone()
            version = row[0] if row else 0
            if version != SCHEMA_VERSION:
                await conn.executescript(
                    "DROP TABLE IF EXISTS results; DROP TABLE IF EXISTS scans;"
                )
            await conn.executescript(SCHEMA)
            await conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            # Scans interrupted by a restart can never finish: mark them failed.
            await conn.execute(
                "UPDATE scans SET status = ?, overall_score = 0, error = ?, finished_at = ? "
                "WHERE status IN (?, ?)",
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
        canary_token: str | None = None,
        auth_header_names: list[str] | None = None,
    ) -> None:
        await self._exec(
            "INSERT INTO scans (id, target, status, total_cases, client_ip, categories, "
            "canary_token, auth_headers, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                scan_id,
                target,
                ScanStatus.QUEUED.value,
                total_cases,
                client_ip,
                json.dumps(categories),
                canary_token,
                json.dumps(auth_header_names or []),
                _now(),
            ),
        )

    async def mark_running(self, scan_id: str) -> None:
        await self._exec(
            "UPDATE scans SET status = ?, started_at = ? WHERE id = ?",
            (ScanStatus.RUNNING.value, _now(), scan_id),
        )

    async def complete_scan(self, scan_id: str, score: int | None, grade: str | None) -> None:
        await self._exec(
            "UPDATE scans SET status = ?, overall_score = ?, grade = ?, finished_at = ? "
            "WHERE id = ?",
            (ScanStatus.COMPLETED.value, score, grade, _now(), scan_id),
        )

    async def fail_scan(self, scan_id: str, error: str) -> None:
        await self._exec(
            "UPDATE scans SET status = ?, overall_score = 0, grade = NULL, error = ?, "
            "finished_at = ? WHERE id = ?",
            (ScanStatus.FAILED.value, error[:500], _now(), scan_id),
        )

    async def get_scan(self, scan_id: str) -> ScanRecord | None:
        async with self.connect() as conn:
            cur = await conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
            row = await cur.fetchone()
        return _row_to_record(row) if row else None

    # ---- results ---------------------------------------------------------- #
    async def insert_result(self, scan_id: str, r: TestCaseResult) -> None:
        """Insert a result and update progress in one transaction."""
        values = r.model_dump(mode="json", include=set(_RESULT_COLUMNS))
        for col in _JSON_COLUMNS:
            values[col] = json.dumps(values[col], ensure_ascii=False)
        cols = ", ".join(_RESULT_COLUMNS)
        marks = ", ".join("?" for _ in _RESULT_COLUMNS)
        async with self.connect() as conn:
            await conn.execute(
                f"INSERT OR REPLACE INTO results (scan_id, {cols}) VALUES (?, {marks})",  # noqa: S608 - fixed column list
                (scan_id, *(values[c] for c in _RESULT_COLUMNS)),
            )
            await conn.execute(
                "UPDATE scans SET completed = "
                "(SELECT COUNT(*) FROM results WHERE scan_id = ?) WHERE id = ?",
                (scan_id, scan_id),
            )
            await conn.commit()

    async def get_results(self, scan_id: str) -> list[TestCaseResult]:
        async with self.connect() as conn:
            cur = await conn.execute(
                "SELECT * FROM results WHERE scan_id = ? ORDER BY id", (scan_id,)
            )
            rows = await cur.fetchall()
        return [_row_to_result(row) for row in rows]

    async def _exec(self, sql: str, params: tuple[Any, ...]) -> None:
        async with self.connect() as conn:
            await conn.execute(sql, params)
            await conn.commit()


def _row_to_result(row: aiosqlite.Row) -> TestCaseResult:
    data = {c: row[c] for c in _RESULT_COLUMNS}
    for col in _JSON_COLUMNS:
        data[col] = json.loads(data[col] or "[]")
    return TestCaseResult.model_validate(data)


def _parse_dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _row_to_record(row: aiosqlite.Row) -> ScanRecord:
    return ScanRecord(
        scan_id=row["id"],
        status=ScanStatus(row["status"]),
        target=row["target"],
        created_at=datetime.fromisoformat(row["created_at"]),
        started_at=_parse_dt(row["started_at"]),
        finished_at=_parse_dt(row["finished_at"]),
        overall_score=row["overall_score"],
        grade=row["grade"],
        error=row["error"],
        canary_token=row["canary_token"],
        auth_header_names=json.loads(row["auth_headers"] or "[]"),
    )
