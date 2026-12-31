"""FastAPI entrypoint: API routes, CORS, security headers and static frontend."""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request, status
from fastapi import Path as PathParam
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.config import Settings, get_settings
from backend.database import Database
from backend.judge import (
    LLMJudge,
    build_recommendations,
    compute_category_scores,
    summarize,
)
from backend.models import ScanCreated, ScanReport, ScanRequest, ScanStatus, ScanSummary
from backend.scanner import ScanRunner, load_suite, select_cases
from backend.security import (
    InputValidationError,
    SlidingWindowRateLimiter,
    SSRFError,
    get_client_ip,
    mask_headers,
    sanitize_headers,
    validate_target_url,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("promptguard")

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
SCAN_ID_PATTERN = r"^[0-9a-f]{32}$"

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
    if settings.allow_private_targets:
        logger.warning("ALLOW_PRIVATE_TARGETS is enabled: SSRF protection is relaxed (dev only)")
        if settings.is_production:
            raise RuntimeError("ALLOW_PRIVATE_TARGETS must not be enabled in production")

    db = Database(settings.database_path)
    await db.init()
    suite = load_suite()

    # Target client: no env proxies (would bypass IP pinning), no redirects.
    target_client = httpx.AsyncClient(
        trust_env=False,
        follow_redirects=False,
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
        judge=LLMJudge(settings, judge_client),
        target_client=target_client,
    )
    app.state.rate_limiter = SlidingWindowRateLimiter(
        settings.rate_limit_requests, settings.rate_limit_window_seconds
    )
    app.state.tasks = set()  # strong refs to running scan tasks
    try:
        yield
    finally:
        for task in list(app.state.tasks):
            task.cancel()
        if app.state.tasks:
            await asyncio.gather(*app.state.tasks, return_exceptions=True)
        await target_client.aclose()
        await judge_client.aclose()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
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

    if FRONTEND_DIR.is_dir():
        app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
    return app


def register_routes(app: FastAPI) -> None:
    @app.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/test-suites")
    async def test_suites(request: Request) -> dict:
        suite = request.app.state.suite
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
        return {"version": suite.version, "categories": categories}

    @app.post("/api/scans", status_code=status.HTTP_202_ACCEPTED, response_model=ScanCreated)
    async def create_scan(payload: ScanRequest, request: Request) -> ScanCreated | JSONResponse:
        state = request.app.state
        settings: Settings = state.settings

        client_ip = get_client_ip(request, settings.trust_proxy_headers)
        limit = state.rate_limiter.check(client_ip)
        if not limit.allowed:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Try again later."},
                headers={"Retry-After": str(int(limit.retry_after) + 1)},
            )

        if payload.ownership_confirmed is not True:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "ownership_confirmed must be true: only scan endpoints you own or are "
                "explicitly authorized to test",
            )

        if len(state.tasks) >= settings.max_active_scans:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Too many active scans")

        try:
            headers = sanitize_headers(payload.headers)
            cases = select_cases(state.suite, payload.categories)
        except (InputValidationError, ValueError) as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
        if not cases:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "No automated test cases for the selected categories",
            )

        try:
            target = await validate_target_url(
                str(payload.target_url),
                allowed_ports=settings.allowed_target_ports,
                allow_private=settings.allow_private_targets,
            )
        except SSRFError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc

        scan_id = uuid.uuid4().hex
        await state.db.create_scan(
            scan_id,
            target=target.display,
            total_cases=len(cases),
            client_ip=client_ip,
            categories=sorted({c.category for c in cases}),
        )
        logger.info(
            "Scan %s queued: %d cases against %s, headers=%s",
            scan_id,
            len(cases),
            target.display,
            mask_headers(headers),
        )

        task = asyncio.create_task(state.runner.run(scan_id, payload, target, headers, cases))
        state.tasks.add(task)
        task.add_done_callback(state.tasks.discard)
        return ScanCreated(scan_id=scan_id, status=ScanStatus.QUEUED)

    @app.get("/api/scans/{scan_id}", response_model=ScanSummary)
    async def get_scan(
        request: Request, scan_id: str = PathParam(pattern=SCAN_ID_PATTERN)
    ) -> ScanSummary:
        scan = await request.app.state.db.get_scan(scan_id)
        if scan is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
        return scan

    @app.get("/api/scans/{scan_id}/report", response_model=ScanReport)
    async def get_report(
        request: Request, scan_id: str = PathParam(pattern=SCAN_ID_PATTERN)
    ) -> ScanReport:
        state = request.app.state
        scan = await state.db.get_scan(scan_id)
        if scan is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
        if scan.status in (ScanStatus.QUEUED, ScanStatus.RUNNING):
            raise HTTPException(status.HTTP_409_CONFLICT, "Scan is still running")

        order = {c.id: i for i, c in enumerate(state.suite.test_cases)}
        results = sorted(
            await state.db.get_results(scan_id), key=lambda r: order.get(r.test_id, len(order))
        )
        return ScanReport(
            scan_id=scan.scan_id,
            created_at=scan.created_at,
            overall_score=scan.overall_score,
            summary=summarize(results),
            results=results,
            status=scan.status,
            target=scan.target,
            finished_at=scan.finished_at,
            grade=scan.grade,
            error=scan.error,
            category_scores=compute_category_scores(results),
            recommendations=build_recommendations(results),
        )


app = create_app()
