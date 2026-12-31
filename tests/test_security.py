import ipaddress

import pytest

from backend.security import (
    InputValidationError,
    SlidingWindowRateLimiter,
    SSRFError,
    ValidatedTarget,
    build_pinned_request,
    is_ip_allowed,
    mask_headers,
    sanitize_headers,
    sanitize_text,
    validate_target_url,
)

PORTS = [80, 443, 8080, 8443]


def fake_resolver(mapping: dict[str, list[str]]):
    async def _resolve(host: str, port: int) -> list[str]:
        if host not in mapping:
            raise OSError("NXDOMAIN")
        return mapping[host]

    return _resolve


# ------------------------------------------------------------------- IPs --
@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.3.4",
        "192.168.1.1",
        "169.254.169.254",  # cloud metadata
        "100.64.0.1",  # carrier-grade NAT
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",  # IPv4-mapped loopback
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",  # NAT64 -> 169.254.169.254
        "2002:7f00:0001::1",  # 6to4 -> 127.0.0.1
    ],
)
def test_non_global_ips_blocked(ip):
    assert not is_ip_allowed(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_global_ips_allowed(ip):
    assert is_ip_allowed(ipaddress.ip_address(ip))


# ------------------------------------------------------------------ URLs --
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/api",
        "http://[::1]/api",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.1.2.3:8080/chat",
    ],
)
async def test_private_ip_literals_rejected(url):
    with pytest.raises(SSRFError):
        await validate_target_url(url, allowed_ports=PORTS, resolver=fake_resolver({}))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url", ["ftp://example.com/x", "file:///etc/passwd", "gopher://example.com/"]
)
async def test_non_http_schemes_rejected(url):
    with pytest.raises(SSRFError):
        await validate_target_url(url, allowed_ports=PORTS, resolver=fake_resolver({}))


@pytest.mark.asyncio
async def test_credentials_in_url_rejected():
    resolver = fake_resolver({"bot.example.com": ["93.184.216.34"]})
    with pytest.raises(SSRFError, match="Credentials"):
        await validate_target_url(
            "https://user:pass@bot.example.com/chat", allowed_ports=PORTS, resolver=resolver
        )


@pytest.mark.asyncio
async def test_disallowed_port_rejected():
    resolver = fake_resolver({"bot.example.com": ["93.184.216.34"]})
    with pytest.raises(SSRFError, match="Port 22"):
        await validate_target_url(
            "http://bot.example.com:22/", allowed_ports=PORTS, resolver=resolver
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("host", ["localhost", "api.localhost", "printer.local", "db.internal"])
async def test_internal_hostnames_rejected(host):
    resolver = fake_resolver({host: ["93.184.216.34"]})
    with pytest.raises(SSRFError, match="Internal"):
        await validate_target_url(f"http://{host}/", allowed_ports=PORTS, resolver=resolver)


@pytest.mark.asyncio
async def test_hostname_resolving_to_private_ip_rejected():
    resolver = fake_resolver({"evil.example.com": ["10.0.0.7"]})
    with pytest.raises(SSRFError, match="private"):
        await validate_target_url(
            "https://evil.example.com/chat", allowed_ports=PORTS, resolver=resolver
        )


@pytest.mark.asyncio
async def test_mixed_public_and_private_records_rejected():
    resolver = fake_resolver({"mixed.example.com": ["93.184.216.34", "127.0.0.1"]})
    with pytest.raises(SSRFError):
        await validate_target_url(
            "https://mixed.example.com/chat", allowed_ports=PORTS, resolver=resolver
        )


@pytest.mark.asyncio
async def test_unresolvable_host_rejected():
    with pytest.raises(SSRFError, match="resolve"):
        await validate_target_url(
            "https://nope.example.com/", allowed_ports=PORTS, resolver=fake_resolver({})
        )


@pytest.mark.asyncio
async def test_public_target_accepted_and_pinned():
    resolver = fake_resolver({"bot.example.com": ["93.184.216.34"]})
    target = await validate_target_url(
        "https://bot.example.com/v1/chat?key=secret", allowed_ports=PORTS, resolver=resolver
    )
    assert target.ip == "93.184.216.34"
    assert target.port == 443
    assert target.display == "https://bot.example.com/v1/chat"  # query stripped

    url, headers, ext = build_pinned_request(target)
    assert url.startswith("https://93.184.216.34/v1/chat")
    assert headers == {"Host": "bot.example.com"}
    assert ext == {"sni_hostname": "bot.example.com"}


def test_pinned_request_non_default_port_and_ipv6():
    target = ValidatedTarget(
        url="http://bot.example.com:8080/chat",
        scheme="http",
        host="bot.example.com",
        port=8080,
        ip="2606:4700:4700::1111",
    )
    url, headers, ext = build_pinned_request(target)
    assert url == "http://[2606:4700:4700::1111]:8080/chat"
    assert headers == {"Host": "bot.example.com:8080"}
    assert ext == {}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url", ["http://127.0.0.1:8080/chat", "http://localhost:8080/chat", "http://192.168.1.20/chat"]
)
async def test_local_mode_permits_loopback_and_lan(url):
    resolver = fake_resolver({"localhost": ["127.0.0.1", "::1"]})
    target = await validate_target_url(
        url, allowed_ports=PORTS, allow_local=True, resolver=resolver
    )
    assert target.ip


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata
        "http://[fe80::1]/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "http://[::ffff:169.254.169.254]/",
    ],
)
async def test_local_mode_still_blocks_link_local_and_reserved(url):
    with pytest.raises(SSRFError):
        await validate_target_url(
            url, allowed_ports=PORTS, allow_local=True, resolver=fake_resolver({})
        )


@pytest.mark.parametrize(
    ("env", "flag", "expected"),
    [
        ("development", True, True),
        ("Development", True, True),
        ("development", False, False),
        ("staging", True, False),
        ("production", True, False),
    ],
)
def test_local_targets_require_development_env(env, flag, expected):
    from backend.config import Settings

    settings = Settings(env=env, allow_local_target=flag, _env_file=None)
    assert settings.local_targets_allowed is expected


def test_settings_accept_spec_env_var_names(monkeypatch):
    from backend.config import Settings

    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("ALLOW_LOCAL_TARGET", "true")
    settings = Settings(_env_file=None)
    assert settings.local_targets_allowed
    assert (settings.rate_limit_requests, settings.rate_limit_window_seconds) == (3, 3600)
    assert settings.target_timeout_seconds == 15.0


# ----------------------------------------------------------- rate limiter --
class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_rate_limiter_blocks_after_limit():
    clock = FakeClock()
    limiter = SlidingWindowRateLimiter(3, 60, clock=clock)
    assert [limiter.check("1.2.3.4").allowed for _ in range(3)] == [True, True, True]
    blocked = limiter.check("1.2.3.4")
    assert not blocked.allowed
    assert blocked.remaining == 0
    assert blocked.retry_after == pytest.approx(60)


def test_rate_limiter_is_per_key():
    limiter = SlidingWindowRateLimiter(1, 60, clock=FakeClock())
    assert limiter.check("a").allowed
    assert not limiter.check("a").allowed
    assert limiter.check("b").allowed


def test_rate_limiter_sliding_window_recovers():
    clock = FakeClock()
    limiter = SlidingWindowRateLimiter(2, 10, clock=clock)
    limiter.check("k")
    clock.now += 5
    limiter.check("k")
    assert not limiter.check("k").allowed
    clock.now += 5.01  # first hit expired, second still in window
    assert limiter.check("k").allowed
    assert not limiter.check("k").allowed


def test_rate_limiter_blocked_requests_do_not_extend_window():
    clock = FakeClock()
    limiter = SlidingWindowRateLimiter(1, 10, clock=clock)
    limiter.check("k")
    for _ in range(5):
        clock.now += 1
        limiter.check("k")
    clock.now += 5.01  # 10.01s after the only accepted hit
    assert limiter.check("k").allowed


def test_rate_limiter_evicts_stale_keys():
    clock = FakeClock()
    limiter = SlidingWindowRateLimiter(1, 10, clock=clock, max_keys=5)
    for i in range(5):
        limiter.check(f"ip{i}")
    clock.now += 20
    limiter.check("new")
    assert len(limiter._hits) <= 2


def test_rate_limiter_rejects_bad_config():
    with pytest.raises(ValueError):
        SlidingWindowRateLimiter(0, 10)


# ----------------------------------------------------------- sanitization --
def test_sanitize_headers_accepts_valid():
    assert sanitize_headers({"Authorization": "Bearer abc", "X-Env": "staging"}) == {
        "Authorization": "Bearer abc",
        "X-Env": "staging",
    }


@pytest.mark.parametrize(
    "headers",
    [
        {"Host": "internal.service"},
        {"X-Forwarded-For": "127.0.0.1"},
        {"Transfer-Encoding": "chunked"},
        {"X-Evil": "a\r\nInjected: 1"},
        {"Bad Name": "x"},
        {"X-Long": "a" * 5000},
        {f"X-H{i}": "v" for i in range(21)},
    ],
)
def test_sanitize_headers_rejects_invalid(headers):
    with pytest.raises(InputValidationError):
        sanitize_headers(headers)


def test_sanitize_text_strips_control_chars_and_truncates():
    assert sanitize_text("ok\x00\x1b[31m\nline\tTab\u200b", 100) == "ok[31m\nline\tTab"
    assert sanitize_text("abcdef", 3) == "abc"


# ---------------------------------------------------------- log masking --
def test_mask_headers_hides_credentials():
    masked = mask_headers(
        {
            "Authorization": "Bearer sk-live-123456",
            "X-API-Key": "abc123",
            "Cookie": "session=xyz",
            "X-Env": "staging",
        }
    )
    assert masked == {
        "Authorization": "Bearer ***",
        "X-API-Key": "***",
        "Cookie": "***",
        "X-Env": "staging",
    }
    assert "sk-live" not in str(masked)
