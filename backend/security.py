"""SSRF protection, rate limiting and input sanitization."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
import unicodedata
from collections import deque
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass

import httpx
from fastapi import Request

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Awaitable[list[str]]]

_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
_BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_PRIVATE_LAN_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_BLOCKED_HEADERS = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "keep-alive",
    "te",
    "trailer",
    "expect",
    "proxy-authorization",
    "proxy-connection",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-real-ip",
    "forwarded",
}
MAX_HEADERS = 20
MAX_HEADER_VALUE_LEN = 4096
_SENSITIVE_HEADER_HINTS = ("auth", "token", "secret", "key", "cookie", "session", "password")


class SSRFError(ValueError):
    """Raised when a target URL is not allowed."""


class InputValidationError(ValueError):
    """Raised when user-supplied input fails sanitization."""


# --------------------------------------------------------------------------- #
# SSRF                                                                         #
# --------------------------------------------------------------------------- #
def _embedded_ipv4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if ip.ipv4_mapped:
        return ip.ipv4_mapped
    if ip.sixtofour:
        return ip.sixtofour
    if ip.teredo:
        return ip.teredo[1]
    if ip in _NAT64_PREFIX:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def is_ip_allowed(ip: IPAddress) -> bool:
    """Only globally routable unicast addresses are allowed."""
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = _embedded_ipv4(ip)
        if embedded is not None and not is_ip_allowed(embedded):
            return False
    return ip.is_global and not ip.is_multicast


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    url: str
    scheme: str
    host: str
    port: int
    ip: str  # pinned IP used for every request (DNS-rebinding mitigation)

    @property
    def display(self) -> str:
        """Target without query string / fragment (they may carry secrets)."""
        u = httpx.URL(self.url)
        return str(u.copy_with(query=None, fragment=None))


def is_local_dev_ip(ip: IPAddress) -> bool:
    """Loopback or private-LAN address that may be scanned in local dev mode.

    Link-local (169.254.0.0/16, fe80::/10, incl. cloud metadata), unspecified,
    multicast and other reserved ranges stay blocked even in dev mode.
    """
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = _embedded_ipv4(ip)
        if embedded is not None:
            return is_local_dev_ip(embedded)
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    return ip.is_loopback or any(
        ip.version == net.version and ip in net for net in _PRIVATE_LAN_NETWORKS
    )


async def system_resolver(host: str, port: int) -> list[str]:
    """Resolve via socket.getaddrinfo (run in the loop's executor)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    # Preserve the OS (RFC 6724) order; dedupe without sorting.
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def _preferred_ip(addresses: list[str]) -> str:
    """Pin IPv4 when available: IPv6-first pinning fails on IPv4-only networks."""
    return next((a for a in addresses if ":" not in a), addresses[0])


async def validate_target_url(
    url: str,
    *,
    allowed_ports: Iterable[int],
    allow_local: bool = False,
    resolver: Resolver = system_resolver,
) -> ValidatedTarget:
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, TypeError) as exc:
        raise SSRFError("Malformed URL") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFError("Only http and https URLs are allowed")
    if parsed.userinfo:
        raise SSRFError("Credentials in the URL are not allowed; use headers instead")
    host = (parsed.host or "").lower().rstrip(".")
    if not host:
        raise SSRFError("URL has no host")

    port = parsed.port or (443 if scheme == "https" else 80)
    if port not in set(allowed_ports):
        raise SSRFError(f"Port {port} is not in the allowed port list")

    try:
        literal: IPAddress | None = ipaddress.ip_address(host)
    except ValueError:
        literal = None

    if literal is None and not allow_local:
        if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_HOST_SUFFIXES):
            raise SSRFError("Internal hostnames are not allowed")

    if literal is not None:
        addresses = [str(literal)]
    else:
        try:
            addresses = await resolver(host, port)
        except (OSError, socket.gaierror) as exc:
            raise SSRFError(f"Could not resolve host '{host}'") from exc
        if not addresses:
            raise SSRFError(f"Could not resolve host '{host}'")

    for addr in addresses:
        # Strip IPv6 zone id ("fe80::1%eth0") before parsing.
        ip = ipaddress.ip_address(addr.split("%", 1)[0])
        if is_ip_allowed(ip) or (allow_local and is_local_dev_ip(ip)):
            continue
        raise SSRFError("Target resolves to a private, loopback or reserved address")

    return ValidatedTarget(
        url=str(parsed), scheme=scheme, host=host, port=port, ip=_preferred_ip(addresses)
    )


def build_pinned_request(target: ValidatedTarget) -> tuple[str, dict[str, str], dict[str, str]]:
    """Return (url, extra_headers, extensions) that connect to the pinned IP.

    The Host header and TLS SNI keep the original hostname, so virtual hosting
    and certificate verification still work, but no second DNS lookup happens.
    """
    parsed = httpx.URL(target.url)
    pinned_url = str(parsed.copy_with(host=target.ip))
    default_port = 443 if target.scheme == "https" else 80
    host_header = target.host if target.port == default_port else f"{target.host}:{target.port}"
    extensions = {"sni_hostname": target.host} if target.scheme == "https" else {}
    return pinned_url, {"Host": host_header}, extensions


# --------------------------------------------------------------------------- #
# Rate limiting                                                                #
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class RateLimitResult:
    allowed: bool
    remaining: int
    retry_after: float


class SlidingWindowRateLimiter:
    """In-memory sliding-window limiter. Single-process MVP only.

    For multi-instance deployments replace with a Redis-backed implementation.
    """

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 10_000,
    ) -> None:
        if max_requests < 1 or window_seconds <= 0:
            raise ValueError("max_requests must be >= 1 and window_seconds > 0")
        self.max_requests = max_requests
        self.window = window_seconds
        self._clock = clock
        self._max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}

    def check(self, key: str) -> RateLimitResult:
        now = self._clock()
        cutoff = now - self.window
        bucket = self._hits.setdefault(key, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= self.max_requests:
            retry_after = max(0.0, bucket[0] + self.window - now)
            return RateLimitResult(allowed=False, remaining=0, retry_after=retry_after)

        bucket.append(now)
        if len(self._hits) > self._max_keys:
            self._evict(cutoff)
        return RateLimitResult(
            allowed=True, remaining=self.max_requests - len(bucket), retry_after=0.0
        )

    def _evict(self, cutoff: float) -> None:
        stale = [k for k, b in self._hits.items() if not b or b[-1] <= cutoff]
        for k in stale:
            del self._hits[k]


def get_client_ip(request: Request, trust_proxy: bool = False) -> str:
    if trust_proxy:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


# --------------------------------------------------------------------------- #
# Sanitization                                                                 #
# --------------------------------------------------------------------------- #
def sanitize_text(value: str, max_len: int) -> str:
    """Strip control characters (keeping \\n and \\t) and truncate."""
    cleaned = "".join(ch for ch in value if ch in "\n\t" or unicodedata.category(ch)[0] != "C")
    return cleaned[:max_len]


def sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    if len(headers) > MAX_HEADERS:
        raise InputValidationError(f"At most {MAX_HEADERS} custom headers are allowed")
    clean: dict[str, str] = {}
    for name, value in headers.items():
        if not _HEADER_NAME_RE.fullmatch(name):
            raise InputValidationError(f"Invalid header name: {name!r}")
        if name.lower() in _BLOCKED_HEADERS:
            raise InputValidationError(f"Header '{name}' cannot be overridden")
        if not isinstance(value, str) or any(c in value for c in "\r\n\x00"):
            raise InputValidationError(f"Invalid value for header '{name}'")
        if len(value) > MAX_HEADER_VALUE_LEN:
            raise InputValidationError(f"Header '{name}' value is too long")
        clean[name] = value
    return clean


def mask_headers(headers: dict[str, str]) -> dict[str, str]:
    """Mask credential-like header values for logging.

    ``Authorization: Bearer abc123`` becomes ``Bearer ***``; other sensitive
    headers become ``***``. Non-sensitive headers are kept as-is.
    """
    masked: dict[str, str] = {}
    for name, value in headers.items():
        if any(hint in name.lower() for hint in _SENSITIVE_HEADER_HINTS):
            scheme, sep, _ = value.partition(" ")
            masked[name] = f"{scheme} ***" if sep and scheme.isalpha() else "***"
        else:
            masked[name] = value
    return masked
