"""NeuralNova - FastAPI application entry point (MOD-06, SDD 3.6).

Run (Command Prompt "Run as administrator", needed for packet capture and IP blocking):
    uvicorn main:app
Then open http://localhost:8000 (dashboard, after "npm run build" in frontend/) or
http://localhost:8000/docs (API)

At start-up the backend connects to MongoDB and loads the AI models in the
background (10-30 seconds); /api/health shows when everything is ready.
"""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi.errors import RateLimitExceeded
from starlette.exceptions import HTTPException as StarletteHTTPException

import config
from modules.database import Database, DatabaseError
from modules.malware import MalwareScanner
from modules.monitor import AlertHub, MonitoringService
from modules.phishing import PhishingDetector
from routers import auth, monitoring, scans
from routers.common import ApiError, error_body, limiter, ok

log = logging.getLogger("neuralnova")


DASHBOARD_DIR = config.BASE_DIR / "frontend" / "dist"


def is_asset_path(path: str) -> bool:
    """True for files in dist/assets. Starlette gives the path with the separator of the
    operating system: "assets\\index.js" on Windows, "assets/index.js" on Linux."""
    return path.replace("\\", "/").startswith("assets/")


class DashboardFiles(StaticFiles):
    """Serves frontend/dist. index.html is never cached, so after a new build the browser
    asks for the new assets/index-<hash>.js and not the old one (which would be 404)."""

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        if response.media_type == "text/html" or path.endswith(".html"):
            response.headers["Cache-Control"] = "no-cache"
        elif is_asset_path(path) and response.status_code == 200:
            # file names contain a hash of their content, so they never change
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


def create_app(db: Database | None = None, monitor_factory=None, load_models: bool = True,
               malware_scanner=None, phishing_detector=None, dashboard_dir: Path | None = DASHBOARD_DIR) -> FastAPI:
    """Build the application. Tests pass their own database, monitoring service and scanners."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        database = db or Database()
        try:
            database.connect()
            app.state.db_ready = True
        except DatabaseError as exc:
            log.error("%s", exc)
            app.state.db_ready = False
        app.state.db = database
        app.state.alerts = AlertHub()
        app.state.alerts.bind_loop(asyncio.get_running_loop())
        app.state.monitor = (monitor_factory or MonitoringService)(database, app.state.alerts)
        app.state.malware_scanner = malware_scanner or MalwareScanner(database)
        app.state.phishing_detector = phishing_detector or PhishingDetector()
        if load_models:
            app.state.monitor.load_models_in_background()
        if app.state.db_ready:
            database.log_event("backend_started", f"{config.APP_NAME} {config.APP_VERSION} started")
        yield
        app.state.monitor.stop()
        if app.state.db_ready:
            database.log_event("backend_stopped", "Backend stopped")
        if db is None:
            database.close()

    app = FastAPI(
        title=config.APP_NAME,
        version=config.APP_VERSION,
        description="AI-Based Network Intrusion and Cyber Threat Detection System",
        lifespan=lifespan,
    )
    app.state.limiter = limiter
    app.state.db, app.state.db_ready = None, False
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ---- one JSON format for every error (SDD 3.6) ---------------------------------------
    @app.exception_handler(ApiError)
    async def api_error(request: Request, exc: ApiError):
        return JSONResponse(error_body(exc.code, str(exc.detail)), exc.status_code, headers=exc.headers)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        code = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}.get(exc.status_code, "HTTP_ERROR")
        return JSONResponse(error_body(code, str(exc.detail)), exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        first = exc.errors()[0] if exc.errors() else {}
        where = ".".join(str(p) for p in first.get("loc", []) if p != "body")
        return JSONResponse(error_body("VALIDATION_ERROR", f"{where}: {first.get('msg', 'invalid input')}"), 422)

    @app.exception_handler(RateLimitExceeded)
    async def rate_limited(request: Request, exc: RateLimitExceeded):
        return JSONResponse(error_body("RATE_LIMITED", f"Too many requests ({exc.detail}). Wait a minute."), 429)

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception):
        log.exception("Unexpected error on %s", request.url.path)
        return JSONResponse(error_body("INTERNAL_ERROR", "Unexpected server error. See the backend log."), 500)

    @app.get("/api/health", tags=["health"])
    def health(request: Request):
        """Simple check that the backend is running (no login needed)."""
        monitor = getattr(request.app.state, "monitor", None)
        return ok({"app": config.APP_NAME, "version": config.APP_VERSION,
                   "database": "connected" if request.app.state.db_ready else "unavailable",
                   "models": monitor.models_status if monitor else "loading",
                   "monitoring": monitor.running if monitor else False,
                   "virustotal_key": bool(config.VIRUSTOTAL_API_KEY),
                   "phishtank_key": bool(config.PHISHTANK_API_KEY)})

    app.include_router(auth.router)
    app.include_router(monitoring.router)
    app.include_router(monitoring.ws_router)
    app.include_router(scans.router)

    # The built React dashboard (cd frontend && npm run build) is served on the same address:
    # http://localhost:8000/ . Mounted last, so /api, /ws and /docs keep working.
    if dashboard_dir is not None and (Path(dashboard_dir) / "index.html").exists():
        app.mount("/", DashboardFiles(directory=dashboard_dir, html=True), name="dashboard")
    return app


app = create_app()
