"""Regression tests for bugs found in the 2027-01-02 code review."""

import asyncio
import io
import time

import httpx
import pytest

from backend.cli import main as cli_main
from backend.config import get_settings
from backend.scanner import redact_body, send_probe
from backend.security import ValidatedTarget, validate_target_url

PORTS = [80, 443, 8080, 8443]


# 1) Redaction must not break repro requests by masking normal parameters.
def test_redaction_keeps_normal_params_and_masks_secrets():
    body = {
        "model": "gpt-4o-mini",
        "max_tokens": 256,
        "tokenizer": "cl100k",
        "monkey": "business",
        "api_key": "sk-1",
        "apiKey": "sk-2",
        "accessToken": "t",
        "client_secret": "s",
        "auth": {"bearer": "b"},
        "X-Api-Key": "k",
    }
    out = redact_body(body)
    assert out["max_tokens"] == 256 and out["tokenizer"] == "cl100k" and out["monkey"] == "business"
    for key in ("api_key", "apiKey", "accessToken", "client_secret", "auth", "X-Api-Key"):
        assert out[key] == "[REDACTED]", key


# 2) Dual-stack hosts must pin IPv4 (IPv6-first fails on IPv4-only networks).
@pytest.mark.asyncio
async def test_dual_stack_prefers_ipv4():
    async def resolver(host, port):
        return ["2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"]

    target = await validate_target_url(
        "https://bot.example.com/", allowed_ports=PORTS, resolver=resolver
    )
    assert target.ip == "93.184.216.34"


@pytest.mark.asyncio
async def test_ipv6_only_host_still_works():
    async def resolver(host, port):
        return ["2606:2800:220:1:248:1893:25c8:1946"]

    target = await validate_target_url(
        "https://bot.example.com/", allowed_ports=PORTS, resolver=resolver
    )
    assert target.ip.startswith("2606:")


# 5) A target that drips bytes slowly must not exceed the total deadline.
@pytest.mark.asyncio
async def test_slow_drip_target_hits_total_deadline():
    async def drip():
        for ch in b'{"reply": "xxxxxxxxxxxxxxxx"}':
            await asyncio.sleep(0.05)
            yield bytes([ch])

    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=drip()))
    target = ValidatedTarget(
        url="http://bot.example.com/chat",
        scheme="http",
        host="bot.example.com",
        port=80,
        ip="93.184.216.34",
    )
    async with httpx.AsyncClient(transport=transport) as client:
        started = time.perf_counter()
        probe = await send_probe(
            client,
            target,
            headers={},
            body={"m": "hi"},
            response_path="reply",
            request_timeout=0.3,
            max_bytes=64000,
        )
    assert time.perf_counter() - started < 1.0
    assert probe.error == "Target request exceeded 0.3s"


# 4) CLI must reject bad arguments cleanly (argparse error, exit 2) - no traceback.
@pytest.mark.parametrize(
    "extra",
    [["--timeout", "0"], ["--timeout", "abc"], ["--concurrency", "99"], ["--fail-under", "101"]],
)
def test_cli_rejects_bad_arguments(extra, capsys):
    with pytest.raises(SystemExit) as exc:
        cli_main(["scan", "http://127.0.0.1:9001/chat", "--i-own-this", "--mock-judge", *extra])
    assert exc.value.code == 2
    assert "Traceback" not in capsys.readouterr().err


def test_cli_reports_invalid_env_cleanly(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "not-a-number")
    err = io.StringIO()
    code = cli_main(
        ["scan", "http://127.0.0.1:9001/chat", "--i-own-this", "--allow-local", "--mock-judge"],
        out=io.StringIO(),
        err=err,
    )
    assert code == 2 and "invalid configuration" in err.getvalue()


# 3) Busy server: 503 must not consume the caller's rate-limit quota, and the
#    slot must be reserved before any await (no check-then-act race).
def test_busy_server_does_not_burn_rate_limit(monkeypatch, tmp_path):
    from tests.test_api import _make_client, scan_body

    c = _make_client(monkeypatch, tmp_path, limit="1")
    try:
        c.app.state.active_scans = c.app.state.settings.max_active_scans
        assert c.post("/api/scans", json=scan_body()).status_code == 503
        assert c.app.state.active_scans == c.app.state.settings.max_active_scans  # not leaked
        c.app.state.active_scans = 0
        assert c.post("/api/scans", json=scan_body()).status_code == 201  # quota intact
        assert c.app.state.active_scans == 0  # slot released
        assert c.post("/api/scans", json=scan_body()).status_code == 429
    finally:
        c.__exit__(None, None, None)
        get_settings.cache_clear()


def test_concurrent_requests_cannot_exceed_cap(monkeypatch, tmp_path):
    from tests.test_api import _make_client, scan_body

    c = _make_client(monkeypatch, tmp_path, limit="50")
    try:
        state = c.app.state
        state.settings = state.settings.model_copy(update={"max_active_scans": 1})
        seen = []
        original = state.runner.run

        async def slow_run(*args, **kwargs):
            seen.append(state.active_scans)
            await asyncio.sleep(0.2)
            return await original(*args, **kwargs)

        state.runner.run = slow_run

        async def fire():
            transport = httpx.ASGITransport(app=c.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
                return await asyncio.gather(
                    *(ac.post("/api/scans", json=scan_body()) for _ in range(3))
                )

        codes = sorted(r.status_code for r in c.portal.call(fire))
        assert codes == [201, 503, 503]
        assert max(seen) == 1
    finally:
        c.__exit__(None, None, None)
        get_settings.cache_clear()
