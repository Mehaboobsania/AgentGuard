"""
AgentGuard FastAPI application.

Wires together the gateway, deterministic policy/threat/risk engines, human
approvals, the tamper-evident audit chain, alerting, AI planning (optional),
the protected company database explorer, and the live console.

Run (from ``backend/``):
    python seed.py
    uvicorn main:app --reload --port 8000

Console:  http://localhost:8000/
Docs:     http://localhost:8000/docs   (set DOCS_ENABLED=false in production)
Health:   GET /health/live  and  GET /health/ready
"""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

import company_database  # noqa: F401  -- initializes the protected company DB on import
import llm_providers
import seed as seed_module
from config import settings
from database import SessionLocal, init_db
from logging_config import configure_logging, request_id_var
from middleware import SecurityMiddleware
from models import Agent
from routers import agents, ai, alerts, approvals, audit as audit_router, auth as auth_router
from routers import chat, company, gateway as gateway_router, policies, system, ws
from ws_manager import manager

configure_logging(settings.log_level)
logger = logging.getLogger("agentguard.main")

FRONTEND_DIR = Path(settings.project_root) / "frontend"


def _startup_checks() -> None:
    problems = settings.validate()
    if problems:
        if settings.is_production():
            raise RuntimeError("Invalid production configuration: " + " | ".join(problems))
        for problem in problems:
            logger.warning("Configuration warning: %s", problem)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    manager.set_loop(asyncio.get_running_loop())
    _startup_checks()
    init_db()
    company_database.init_company_db()

    needs_seed = False
    db = SessionLocal()
    try:
        llm_providers.load_runtime_config(db)
        if settings.auto_seed and (db.query(Agent).count() == 0):
            needs_seed = True
    finally:
        db.close()
    if needs_seed:
        logger.info("Control-plane database is empty; running idempotent seed")
        seed_module.seed(show_keys=False)
        db = SessionLocal()
        try:
            llm_providers.load_runtime_config(db)
        finally:
            db.close()

    logger.info(
        "AgentGuard %s started (env=%s, docs=%s, auto_seed=%s)",
        settings.app_version, settings.app_env, settings.docs_enabled, settings.auto_seed,
    )
    try:
        yield
    finally:
        manager.set_loop(None)


def create_app() -> FastAPI:
    application = FastAPI(
        title="AgentGuard",
        description=(
            "The permission layer for autonomous AI. Deterministic policy enforcement, "
            "threat detection, explainable risk scoring, human approvals, and a tamper-evident audit chain."
        ),
        version=settings.app_version,
        lifespan=lifespan,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
    )

    # Middleware: SecurityMiddleware is added first so CORS wraps it (outermost).
    application.add_middleware(SecurityMiddleware)
    if settings.cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-Customer-Token", "X-Request-ID"],
            expose_headers=["X-Request-ID", "Retry-After"],
            max_age=600,
        )

    for module in (
        auth_router, gateway_router, agents, policies, approvals, audit_router, alerts,
        system, company, chat, ai, ws,
    ):
        application.include_router(module.router)

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        # Keep error responses concise and free of internal detail.
        errors = [
            {"loc": [str(part) for part in err.get("loc", [])][:6], "msg": str(err.get("msg", "Invalid value"))[:200]}
            for err in exc.errors()[:10]
        ]
        return JSONResponse(
            status_code=422,
            content={"detail": "Request validation failed", "errors": errors, "request_id": request_id_var.get()},
        )

    if (FRONTEND_DIR / "index.html").exists():
        application.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

        @application.get("/", include_in_schema=False)
        def serve_console():
            return FileResponse(str(FRONTEND_DIR / "index.html"), headers={"Cache-Control": "no-store"})

        @application.get("/favicon.svg", include_in_schema=False)
        def serve_favicon():
            favicon = FRONTEND_DIR / "favicon.svg"
            if favicon.exists():
                return FileResponse(str(favicon), media_type="image/svg+xml")
            return JSONResponse(status_code=404, content={"detail": "Not found"})

    return application


# Create tables at import so tooling (and tests using TestClient without the
# lifespan context) sees a ready schema. This call is idempotent.
init_db()

app = create_app()
