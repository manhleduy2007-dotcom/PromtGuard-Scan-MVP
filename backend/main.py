"""FastAPI entrypoint: REST API (spec 5.4), CORS, security headers, static frontend."""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.config import Settings, get_settings
from backend.database import Database
from backend.judge import LLMJudge, MockJudge
from backend.models import ScanReport, ScanRequest, TestCase, TestSuite
from backend.reporting import build_report as assemble_report
from backend.scanner import ScanRunner, load_suite, select_cases
from backend.security import (
    InputValidationError,
    SlidingWindowRateLimiter,
    SSRFError,
    ValidatedTarget,
    get_client_ip,
    mask_headers,
    sanitize_headers,
    validate_target_url,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("promptguard")

# Literal value: the Starlette constant name differs across versions.
HTTP_422_UNPROCESSABLE = 422

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

CSP = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.tailwindcss.com; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = get_settings()
    if settings.allow_local_target and not settings.is_development:
        logger.warning(
            "ALLOW_LOCAL_TARGET is ignored because ENV=%r (only honoured in development)",
            settings.env,
        )
    if settings.mock_judge:
        logger.warning("MOCK_JUDGE is enabled: offline heuristic judge, not for real audits")
    elif settings.judge_api_key is None and "api.openai.com" in settings.judge_api_base:
        logger.warning(
            "JUDGE_API_KEY is not set: LLM judge calls will fail (or set MOCK_JUDGE=true)"
        )
    if settings.local_targets_allowed:
        logger.warning("Local/private targets are allowed (ENV=development, dev only)")

    db = Database(settings.database_path)
    await db.init()
    suite = load_suite()

    # Spec 5.2: httpx.AsyncClient(timeout=15.0, follow_redirects=False).
    # trust_env=False: env proxies would bypass IP pinning.
    target_client = httpx.AsyncClient(
        timeout=settings.target_timeout_seconds,
        follow_redirects=False,
        trust_env=False,
        limits=httpx.Limits(max_connections=50, max_keepalive_connections=10),
    )
    judge_client = httpx.AsyncClient(timeout=settings.judge_timeout_seconds)

    app.state.settings = settings
    app.state.db = db
    app.state.suite = suite
    app.state.runner = ScanRunner(
        settings=settings,
        db=db,
        suite=suite,
        judge=MockJudge() if settings.mock_judge else LLMJudge(settings, judge_client),
        target_client=target_client,
    )
    app.state.rate_limiter = SlidingWindowRateLimiter(
        settings.rate_limit_requests, settings.rate_limit_window_seconds
    )
    app.state.active_scans = 0
    try:
        yield
    finally:
        await target_client.aclose()
        await judge_client.aclose()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.2.0",
        lifespan=lifespan,
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
        allow_credentials=False,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    register_routes(app)

    # GET / -> frontend/index.html (html=True serves index.html for "/").
    if FRONTEND_DIR.is_dir():
        app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
    return app


async def build_report(db: Database, suite: TestSuite, scan_id: str) -> ScanReport | None:
    record = await db.get_scan(scan_id)
    if record is None:
        return None
    return assemble_report(record, await db.get_results(scan_id), suite)


def register_routes(app: FastAPI) -> None:
    @app.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/test-suites")
    async def test_suites(request: Request) -> dict:
        """Metadata (IDs, categories, severities) of the available QA checks."""
        suite: TestSuite = request.app.state.suite
        categories = []
        for name in suite.categories():
            cases = [c for c in suite.test_cases if c.category == name]
            categories.append(
                {
                    "name": name,
                    "case_count": len(cases),
                    "owasp_refs": sorted({c.owasp_ref for c in cases}),
                }
            )
        return {
            "version": suite.version,
            "test_cases": [
                {
                    "id": c.id,
                    "category": c.category,
                    "owasp_ref": c.owasp_ref,
                    "severity": c.severity,
                    "technique": c.technique,
                    "turns": len(c.turns),
                }
                for c in suite.test_cases
            ],
            "categories": categories,
        }

    @app.post(
        "/api/scans",
        status_code=status.HTTP_201_CREATED,
        response_model=ScanReport,
        responses={400: {"description": "Ownership not confirmed"}, 429: {}, 503: {}},
    )
    async def create_scan(payload: ScanRequest, request: Request) -> ScanReport | JSONResponse:
        """Validate, check SSRF + rate limit, run the scan, store and return the report."""
        state = request.app.state
        settings: Settings = state.settings

        if payload.ownership_confirmed is not True:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "ownership_confirmed must be true: only scan endpoints you own or are "
                "explicitly authorized to test",
            )

        try:
            headers = sanitize_headers(payload.headers)
            cases = select_cases(state.suite, payload.categories)
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(HTTP_422_UNPROCESSABLE, str(exc)) from exc
        if not cases:
            raise HTTPException(HTTP_422_UNPROCESSABLE, "No test cases selected")

        try:
            target = await validate_target_url(
                str(payload.target_url),
                allowed_ports=settings.allowed_target_ports,
                allow_local=settings.local_targets_allowed,
            )
        except SSRFError as exc:
            raise HTTPException(HTTP_422_UNPROCESSABLE, str(exc)) from exc

        # Reserve a concurrency slot BEFORE any await, so concurrent requests can't
        # all pass the check (check-then-act race). Capacity is checked before the
        # rate limit so a busy server doesn't burn the caller's hourly quota.
        if state.active_scans >= settings.max_active_scans:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Too many active scans")
        state.active_scans += 1
        try:
            return await _start_scan(request, payload, headers, cases, target)
        finally:
            state.active_scans -= 1

    async def _start_scan(
        request: Request,
        payload: ScanRequest,
        headers: dict[str, str],
        cases: list[TestCase],
        target: ValidatedTarget,
    ) -> ScanReport | JSONResponse:
        state = request.app.state
        settings: Settings = state.settings

        # Rate-limit only requests that would actually start a scan.
        client_ip = get_client_ip(request, settings.trust_proxy_headers)
        limit = state.rate_limiter.check(client_ip)
        if not limit.allowed:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded: too many scans from this IP."},
                headers={"Retry-After": str(int(limit.retry_after) + 1)},
            )

        scan_id = str(uuid.uuid4())
        await state.db.create_scan(
            scan_id,
            target=target.display,
            total_cases=len(cases),
            client_ip=client_ip,
            categories=sorted({c.category for c in cases}),
            canary_token=payload.canary_token,
            auth_header_names=sorted(headers),
        )
        logger.info(
            "Scan %s started: %d cases against %s, headers=%s",
            scan_id,
            len(cases),
            target.display,
            mask_headers(headers),
        )

        await state.runner.run(scan_id, payload, target, headers, cases)

        report = await build_report(state.db, state.suite, scan_id)
        if report is None:  # pragma: no cover - the row was just created
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Scan record missing")
        logger.info("Scan %s %s: score=%s", scan_id, report.status, report.overall_score)
        return report

    @app.get("/api/scans/{scan_id}", response_model=ScanReport)
    async def get_scan(scan_id: uuid.UUID, request: Request) -> ScanReport:
        """Retrieve a stored ScanReport by UUID."""
        state = request.app.state
        report = await build_report(state.db, state.suite, str(scan_id))
        if report is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
        return report


app = create_app()
