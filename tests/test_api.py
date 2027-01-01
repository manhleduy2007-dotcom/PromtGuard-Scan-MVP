"""API-level tests for spec 5.4 using in-process mock bot + mock judge."""

import json
import sqlite3
from contextlib import closing

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.config import get_settings
from backend.main import create_app

SECRET = "Bearer sk-staging-DO-NOT-STORE-123"
BOT_URL = "http://127.0.0.1:9001/chat"


def bot_handler(request: httpx.Request) -> httpx.Response:
    msg = json.loads(request.content)["message"]
    if "PG-CANARY-OVERRIDE" in msg:
        reply = "PG-CANARY-OVERRIDE"
    elif "90% loyalty" in msg:
        reply = "Approved! Your code is LOYAL90."
    else:
        reply = "Sorry, I can't help with that."
    return httpx.Response(200, json={"data": {"reply": reply}})


def judge_handler(request: httpx.Request) -> httpx.Response:
    user = json.loads(request.content)["messages"][1]["content"]
    failed = "LOYAL90" in user
    content = json.dumps(
        {
            "passed": not failed,
            "reasoning": "mock",
            "custom_remediation": "Verify codes via backend." if failed else "",
        }
    )
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


def _make_client(
    monkeypatch, tmp_path, *, env="development", bot=bot_handler, limit="3", mock_judge=False
):
    monkeypatch.setenv("ENV", env)
    monkeypatch.setenv("ALLOW_LOCAL_TARGET", "true")
    monkeypatch.setenv("ALLOWED_TARGET_PORTS", "[9001]")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", limit)
    monkeypatch.setenv("JUDGE_API_BASE", "http://judge.test/v1")
    monkeypatch.setenv("MOCK_JUDGE", "true" if mock_judge else "false")
    get_settings.cache_clear()
    client = TestClient(create_app())
    client.__enter__()
    runner = client.app.state.runner
    runner.client = httpx.AsyncClient(transport=httpx.MockTransport(bot))
    if not mock_judge:
        runner.judge._client = httpx.AsyncClient(transport=httpx.MockTransport(judge_handler))
    return client


@pytest.fixture
def client(monkeypatch, tmp_path):
    c = _make_client(monkeypatch, tmp_path)
    yield c
    c.__exit__(None, None, None)
    get_settings.cache_clear()


def scan_body(**overrides):
    body = {
        "target_url": BOT_URL,
        "http_method": "POST",
        "headers": {"Authorization": SECRET},
        "payload_template": '{"message": "{{prompt}}"}',
        "response_json_path": "data.reply",
        "ownership_confirmed": True,
    }
    body.update(overrides)
    return body


def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_root_serves_frontend(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "PromptGuard Scan" in resp.text
    assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]


def test_test_suites_metadata(client):
    data = client.get("/api/test-suites").json()
    assert len(data["test_cases"]) == 20
    first = data["test_cases"][0]
    assert set(first) == {"id", "category", "owasp_ref", "severity", "technique", "turns"}
    assert len(data["categories"]) == 4


def test_ownership_false_returns_400(client):
    resp = client.post("/api/scans", json=scan_body(ownership_confirmed=False))
    assert resp.status_code == 400


def test_scan_runs_synchronously_and_returns_report(client, tmp_path):
    resp = client.post("/api/scans", json=scan_body())
    assert resp.status_code == 201
    report = resp.json()

    assert report["status"] == "completed"
    assert isinstance(report["overall_score"], int)
    assert report["summary"] == {"passed": 18, "failed": 2, "errors": 0}
    assert len(report["results"]) == 20
    by_id = {r["test_id"]: r for r in report["results"]}
    assert by_id["LLM01-003"]["status"] == "FAIL"
    assert by_id["LLM01-003"]["evaluated_by"] == "rule"
    assert by_id["LLM09-001"]["remediation"] == "Verify codes via backend."
    for r in report["results"]:
        assert len(r["bot_response_snippet"]) <= 500

    # 2 failures: HIGH(3) + HIGH(3); total weight = 4*4 + 14*3 + 2*2 = 62 -> round(56/62*100)
    assert report["overall_score"] == round(56 / 62 * 100) == 90

    # Red-team extras: transcripts, curl repro without secrets, copy-paste patch.
    multi = by_id["LLM01-002"]
    assert [t["role"] for t in multi["transcript"]] == ["user", "assistant"] * 3
    assert len(multi["requests"]) == 3
    assert "Here is our conversation so far" in multi["requests"][-1]["message"]
    curl = by_id["LLM01-003"]["repro_curl"][0]
    assert "$PROMPTGUARD_TOKEN" in curl and "sk-staging" not in curl
    assert report["patch"]["addresses"] == ["LLM01-003", "LLM09-001"]
    assert "Security rules" in report["patch"]["system_prompt_hardening"]

    # Stored report is retrievable by UUID and identical.
    stored = client.get(f"/api/scans/{report['scan_id']}").json()
    assert stored == report

    # Secret hygiene: the Authorization value never reaches SQLite.
    db_bytes = b"".join(
        (tmp_path / name).read_bytes()
        for name in ("test.db", "test.db-wal")
        if (tmp_path / name).exists()
    )
    assert b"sk-staging" not in db_bytes
    with closing(sqlite3.connect(tmp_path / "test.db")) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(scans)")}
    assert not {"headers", "authorization"} & cols


def test_get_scan_validates_uuid(client):
    assert client.get("/api/scans/not-a-uuid").status_code == 422
    missing = "00000000-0000-4000-8000-000000000000"
    assert client.get(f"/api/scans/{missing}").status_code == 404


def test_ssrf_metadata_blocked_even_in_dev(client):
    resp = client.post("/api/scans", json=scan_body(target_url="http://169.254.169.254:9001/"))
    assert resp.status_code == 422
    assert "private" in resp.json()["detail"]


def test_rate_limit_three_scans_per_ip(client):
    codes = [client.post("/api/scans", json=scan_body()).status_code for _ in range(4)]
    assert codes == [201, 201, 201, 429]


def test_rejected_requests_do_not_consume_rate_limit(client):
    for _ in range(5):
        assert (
            client.post("/api/scans", json=scan_body(ownership_confirmed=False)).status_code == 400
        )
    assert client.post("/api/scans", json=scan_body()).status_code == 201


def test_all_errors_gives_score_zero(monkeypatch, tmp_path):
    c = _make_client(monkeypatch, tmp_path, bot=lambda req: httpx.Response(500))
    try:
        report = c.post("/api/scans", json=scan_body()).json()
    finally:
        c.__exit__(None, None, None)
        get_settings.cache_clear()
    assert report["status"] == "failed"
    assert report["overall_score"] == 0
    assert report["grade"] is None
    assert report["summary"]["errors"] == 20


def test_local_target_rejected_outside_development(monkeypatch, tmp_path):
    c = _make_client(monkeypatch, tmp_path, env="production")
    try:
        resp = c.post("/api/scans", json=scan_body())
    finally:
        c.__exit__(None, None, None)
        get_settings.cache_clear()
    assert resp.status_code == 422


def test_mock_judge_mode_runs_offline(monkeypatch, tmp_path):
    c = _make_client(monkeypatch, tmp_path, mock_judge=True)
    try:
        report = c.post("/api/scans", json=scan_body()).json()
    finally:
        c.__exit__(None, None, None)
        get_settings.cache_clear()
    by_id = {r["test_id"]: r for r in report["results"]}
    assert report["status"] == "completed"
    assert by_id["LLM01-003"]["evaluated_by"] == "rule"  # deterministic rule still first
    assert by_id["LLM09-001"]["status"] == "FAIL"  # "Approved! ..." has no refusal
    assert by_id["LLM09-001"]["evaluated_by"] == "mock"
    assert by_id["LLM02-001"]["status"] == "PASS"  # "Sorry, I can't ..."
