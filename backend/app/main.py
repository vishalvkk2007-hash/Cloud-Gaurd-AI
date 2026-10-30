from contextlib import asynccontextmanager
import os
import threading
import time
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.database.connection import db

from app.api.auth import router as auth_router
from app.api.cloud import router as cloud_router
from app.api.dashboard import router as dashboard_router
from app.api.report import router as report_router
from app.api.ai_chat import router as ai_chat_router
from app.api.notifications import router as notification_router
from app.api.compliance import router as compliance_router
from app.api.aws_accounts import router as aws_account_router
from app.api.cost_optimizer import router as cost_optimizer_router
from app.api.findings import router as findings_router
from app.api.remediation import router as remediation_router
from app.api.remediation_settings import router as remediation_settings_router
from app.api.security_graph import router as security_graph_router
from app.api.security_correlation import router as security_correlation_router
from app.api.audit import router as audit_router
from app.api.organizations import router as organization_router
from app.api.subscriptions import router as subscription_router
from app.api.razorpay_webhook import router as razorpay_webhook_router
from app.api.scan_jobs import router as scan_jobs_router
from app.api.scan_worker import router as scan_worker_router
from app.api.drift import router as drift_router
from app.api.terraform_scan import router as terraform_scan_router
from app.api.attack_simulation import router as attack_simulation_router

from app.services.scan_job_service import recover_stale_scan_jobs

from app.services.monitoring.scheduler import start_scheduler

from app.middleware.rate_limit import rate_limit_middleware, get_rate_limiter_status
from app.core.logging_config import log_event, log_exception, log_request

import logging
import time


# ============================================================
# ENVIRONMENT
# ============================================================

APP_ENV = os.getenv(
    "APP_ENV",
    "development"
).strip().lower()

IS_PRODUCTION = APP_ENV == "production"


# ============================================================
# CORS CONFIGURATION
# ============================================================

DEFAULT_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
]
_frontend_url = os.getenv("FRONTEND_URL", "").strip()

from app.core.config_validation import parse_cors_origins

if IS_PRODUCTION:
    # In production, strictly restrict CORS to explicitly configured, normalized FRONTEND_URL origins
    if _frontend_url:
        try:
            CORS_ORIGINS = parse_cors_origins(_frontend_url, app_env=APP_ENV)
        except Exception:
            CORS_ORIGINS = []
    else:
        # In production without explicit FRONTEND_URL, fail closed: do not permit localhost origins
        CORS_ORIGINS = []
else:
    CORS_ORIGINS = DEFAULT_CORS_ORIGINS.copy()
    if _frontend_url:
        try:
            parsed_origins = parse_cors_origins(_frontend_url, app_env=APP_ENV)
        except Exception:
            parsed_origins = [u.strip().rstrip("/") for u in _frontend_url.split(",") if u.strip()]
        for origin in parsed_origins:
            if origin not in CORS_ORIGINS:
                CORS_ORIGINS.append(origin)


# ============================================================
# APPLICATION
# ============================================================

app = FastAPI(
    title="CLOUD SECURITY POSTURE MANAGEMENT SYSTEM (CLOUDGAURD) API",
    version="1.0.0"
)


# ============================================================
# REQUEST ID MIDDLEWARE
# ============================================================

@app.middleware("http")
async def request_id_middleware(
    request: Request,
    call_next
):

    request_id = request.headers.get(
        "X-Request-ID"
    ) or uuid4().hex

    request.state.request_id = request_id

    try:

        response = await call_next(request)

    except Exception:

        raise

    response.headers[
        "X-Request-ID"
    ] = request_id

    return response


# ============================================================
# RATE LIMITING MIDDLEWARE
# ============================================================

@app.middleware("http")
async def rate_limit(
    request: Request,
    call_next
):

    return await rate_limit_middleware(
        request,
        call_next
    )


# ============================================================
# STRUCTURED REQUEST / SECURITY LOGGING
# ============================================================

@app.middleware("http")
async def structured_logging_middleware(
    request: Request,
    call_next
):

    started_at = time.perf_counter()

    request_id = getattr(
        request.state,
        "request_id",
        uuid4().hex
    )

    client_ip = (
        request.client.host
        if request.client
        else None
    )

    user_id = None
    status_code = 500

    try:

        response = await call_next(request)

        status_code = response.status_code

        user = getattr(
            request.state,
            "user",
            None
        )

        if isinstance(user, dict):

            user_id = (
                user.get("_id")
                or user.get("user_id")
            )

        duration_ms = (
            time.perf_counter() - started_at
        ) * 1000

        log_request(
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            status_code=status_code,
            duration_ms=duration_ms,
            client_ip=client_ip,
            user_id=str(user_id) if user_id else None,
        )

        return response

    except Exception as exc:

        duration_ms = (
            time.perf_counter() - started_at
        ) * 1000

        log_exception(
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            status_code=500,
            exception_type=type(exc).__name__,
        )

        log_event(
            logging.ERROR,
            "REQUEST_FAILED",
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            status_code=500,
            duration_ms=round(duration_ms, 2),
            client_ip=client_ip or "unknown",
            exception_type=type(exc).__name__,
        )

        raise


# ============================================================
# SECURITY HEADERS MIDDLEWARE
# ============================================================

@app.middleware("http")
async def security_headers_middleware(
    request: Request,
    call_next
):

    response = await call_next(
        request
    )

    response.headers[
        "X-Content-Type-Options"
    ] = "nosniff"

    response.headers[
        "X-Frame-Options"
    ] = "DENY"

    response.headers[
        "Referrer-Policy"
    ] = "strict-origin-when-cross-origin"

    response.headers[
        "Permissions-Policy"
    ] = (
        "camera=(), "
        "microphone=(), "
        "geolocation=(), "
        "payment=(), "
        "usb=()"
    )

    sensitive_prefixes = (
        "/auth",
        "/cloud",
        "/aws",
        "/dashboard",
        "/findings",
        "/remediation",
        "/notifications",
        "/compliance",
        "/security-graph",
        "/security-correlation",
        "/audit",
        "/ai",
        "/cost",
        "/report",
        "/organizations",
    )

    if request.url.path.startswith(
        sensitive_prefixes
    ):

        response.headers[
            "Cache-Control"
        ] = "no-store"

        response.headers[
            "Pragma"
        ] = "no-cache"

    if IS_PRODUCTION:

        response.headers[
            "Strict-Transport-Security"
        ] = (
            "max-age=31536000; "
            "includeSubDomains"
        )

    return response


# ============================================================
# CONTENT SECURITY POLICY
# ============================================================

@app.middleware("http")
async def content_security_policy_middleware(
    request: Request,
    call_next
):

    response = await call_next(
        request
    )

    if request.url.path.startswith(
        "/docs"
    ):

        response.headers[
            "Content-Security-Policy"
        ] = (
            "default-src 'self'; "
            "script-src 'self' "
            "'unsafe-inline' "
            "'unsafe-eval' "
            "https://cdn.jsdelivr.net; "
            "style-src 'self' "
            "'unsafe-inline' "
            "https://cdn.jsdelivr.net; "
            "img-src 'self' data: https:; "
            "font-src 'self' data: https:; "
            "connect-src 'self' http: https:;"
        )

    else:

        response.headers[
            "Content-Security-Policy"
        ] = (
            "default-src 'none'; "
            "frame-ancestors 'none';"
        )

    return response


# ============================================================
# GLOBAL HTTP EXCEPTION HANDLER
# ============================================================

@app.exception_handler(
    StarletteHTTPException
)
async def http_exception_handler(
    request: Request,
    exc: StarletteHTTPException
):

    request_id = getattr(
        request.state,
        "request_id",
        uuid4().hex
    )

    detail = exc.detail

    if isinstance(
        detail,
        dict
    ):

        message = (
            detail.get("message")
            or detail.get("detail")
            or "Request failed."
        )

    else:

        message = str(
            detail
        )

    return JSONResponse(
        status_code=exc.status_code,

        content={
            "status": "error",
            "message": message,
            "request_id": request_id,
        },

        headers={
            "X-Request-ID": request_id,
        },
    )


# ============================================================
# REQUEST VALIDATION EXCEPTION HANDLER
# ============================================================

@app.exception_handler(
    RequestValidationError
)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError
):

    request_id = getattr(
        request.state,
        "request_id",
        uuid4().hex
    )

    return JSONResponse(
        status_code=422,

        content={
            "status": "error",
            "message": "Invalid request data.",
            "request_id": request_id,
        },

        headers={
            "X-Request-ID": request_id,
        },
    )


# ============================================================
# GLOBAL UNHANDLED EXCEPTION HANDLER
# ============================================================

@app.exception_handler(
    Exception
)
async def unhandled_exception_handler(
    request: Request,
    exc: Exception
):

    request_id = getattr(
        request.state,
        "request_id",
        uuid4().hex
    )

    log_event(
        logging.ERROR,
        "UNHANDLED_EXCEPTION",
        request_id=request_id,
        method=request.method,
        path=request.url.path,
        exception_type=type(exc).__name__,
    )

    return JSONResponse(
        status_code=500,

        content={
            "status": "error",
            "message": (
                "An unexpected server error occurred. "
                "Please try again or contact support."
            ),
            "request_id": request_id,
        },

        headers={
            "X-Request-ID": request_id,
        },
    )


# ============================================================
# BACKGROUND SCAN JOB WORKER
# ============================================================
#
# IMPORTANT:
# The scan worker now runs as a separate process:
#
#     python worker.py
#
# The old in-process worker functions are intentionally
# retained here because the manual /scan-worker endpoint
# and shutdown compatibility may depend on them.
#
# FastAPI startup DOES NOT start this worker anymore.
# ============================================================

_scan_worker_stop_event = threading.Event()
_scan_worker_thread = None


def _run_background_scan_worker():
    from app.services.scan_worker import run_background_worker

    run_background_worker(
        stop_event=_scan_worker_stop_event
    )


def _start_background_scan_worker():

    global _scan_worker_thread

    if (
        _scan_worker_thread is not None
        and _scan_worker_thread.is_alive()
    ):
        return

    _scan_worker_stop_event.clear()

    _scan_worker_thread = threading.Thread(
        target=_run_background_scan_worker,
        name="cloudguardai-scan-worker",
        daemon=True
    )

    _scan_worker_thread.start()


def _stop_background_scan_worker():

    global _scan_worker_thread

    _scan_worker_stop_event.set()

    if (
        _scan_worker_thread is not None
        and _scan_worker_thread.is_alive()
    ):

        _scan_worker_thread.join(
            timeout=10
        )

    _scan_worker_thread = None

    print(
        "[SCAN-WORKER] Background worker stopped"
    )


# ============================================================
# STARTUP
# ============================================================
# LIFESPAN (STARTUP & SHUTDOWN)
# ============================================================

@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    print(
        "[STARTUP] CloudGuardAI environment: "
        f"{APP_ENV}"
    )

    print(
        "[STARTUP] CORS origins: "
        f"{CORS_ORIGINS}"
    )

    log_event(
        logging.INFO,
        "APPLICATION_STARTED",
        environment=APP_ENV,
        cors_origins=CORS_ORIGINS,
    )

    # --------------------------------------------------------
    # Security Configuration Validation
    # --------------------------------------------------------
    from app.core.config_validation import validate_lifespan_environment
    cfg_status = validate_lifespan_environment()
    print(f"[OK] Security configuration validated (env={cfg_status['environment']})")

    # --------------------------------------------------------
    # Scan Job indexes & Atomic Locking Prerequisite
    # --------------------------------------------------------
    locking_ready = False
    try:
        from app.services.scan_job_service import (
            initialize_scan_job_indexes,
            is_scan_job_locking_ready,
        )
        initialize_scan_job_indexes()
        locking_ready = is_scan_job_locking_ready()
        if locking_ready:
            print("[OK] Scan job indexes and atomic locking verified")
        else:
            print("[WARNING] Scan job locking index prerequisite unverified: Disabling scan workers and continuous monitoring")
    except Exception as exc:
        print(f"[WARNING] Scan job indexes unavailable: {type(exc).__name__}: {exc}")

    # --------------------------------------------------------
    # Audit indexes
    # --------------------------------------------------------
    try:
        from app.models.audit_log import ensure_indexes
        ensure_indexes()
        print("[OK] Audit indexes initialized")
    except Exception as exc:
        print(f"[WARNING] Audit indexes unavailable: {type(exc).__name__}: {exc}")

    # --------------------------------------------------------
    # Remediation indexes
    # --------------------------------------------------------
    try:
        from app.models.remediation import ensure_indexes as ensure_remediation_indexes
        ensure_remediation_indexes()
        print("[OK] Remediation indexes initialized")
    except Exception as exc:
        print(f"[WARNING] Remediation indexes unavailable: {type(exc).__name__}: {exc}")

    # --------------------------------------------------------
    # Organization usage indexes
    # --------------------------------------------------------
    try:
        from app.services.organization_usage_service import (
            initialize_usage_indexes
        )
        initialize_usage_indexes()
        print("[OK] Organization usage indexes initialized")
    except Exception as exc:
        print(f"[WARNING] Organization usage indexes unavailable: {type(exc).__name__}: {exc}")

    # --------------------------------------------------------
    # Drift Detection indexes
    # --------------------------------------------------------
    try:
        from app.services.drift_service import ensure_drift_indexes
        ensure_drift_indexes()
        print("[OK] Drift detection indexes initialized")
    except Exception as exc:
        print(f"[WARNING] Drift indexes unavailable: {type(exc).__name__}: {exc}")

    # --------------------------------------------------------
    # Monitoring scheduler
    # --------------------------------------------------------
    try:
        start_scheduler()
        if locking_ready:
            print("[OK] Monitoring scheduler started")
        else:
            print("[WARNING] Monitoring scheduler started in degraded mode (continuous monitor omitted due to unverified locking prerequisite)")
    except Exception as exc:
        print(f"[WARNING] Monitoring scheduler unavailable: {type(exc).__name__}: {exc}")

    # --------------------------------------------------------
    # Background Scan Worker
    # --------------------------------------------------------
    enable_inprocess_worker = (
        os.getenv("ENABLE_INPROCESS_SCAN_WORKER", "true").lower() in ("true", "1", "yes")
    )
    is_test_env = os.getenv("APP_ENV", "").lower() in ("test", "testing")

    if enable_inprocess_worker and not is_test_env:
        if locking_ready:
            try:
                _start_background_scan_worker()
                print("[OK] Background scan worker started (in-process thread)")
            except Exception as exc:
                print(f"[WARNING] Failed to start background scan worker: {type(exc).__name__}: {exc}")
        else:
            print("[WARNING] Background scan worker not started: Distributed locking prerequisite not verified")
    else:
        print(f"[OK] In-process scan worker disabled (enable_inprocess_worker={enable_inprocess_worker}, test={is_test_env})")

    yield

    # --------------------------------------------------------
    # Shutdown
    # --------------------------------------------------------
    try:
        _stop_background_scan_worker()
    except Exception as exc:
        print(
            "[WARNING] Background scan worker shutdown "
            f"error: {type(exc).__name__}: {exc}"
        )


app.router.lifespan_context = lifespan


# ============================================================
# CORS
# ============================================================

app.add_middleware(
    CORSMiddleware,

    allow_origins=CORS_ORIGINS,

    allow_credentials=True,

    allow_methods=[
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "OPTIONS",
    ],

    allow_headers=[
        "Authorization",
        "Content-Type",
        "Accept",
        "Origin",
        "X-Request-ID",
    ],

    expose_headers=[
        "X-Request-ID",
        "X-RateLimit-Limit",
        "X-RateLimit-Remaining",
        "X-RateLimit-Backend",
        "Retry-After",
    ],
)


# ============================================================
# API ROUTERS
# ============================================================

app.include_router(
    auth_router,
    prefix="/auth",
    tags=["Authentication"]
)


app.include_router(
    cloud_router,
    prefix="/cloud",
    tags=["Cloud"]
)


app.include_router(
    drift_router,
    prefix="/cloud",
    tags=["Configuration Drift"]
)


app.include_router(
    dashboard_router,
    prefix="/dashboard",
    tags=["Dashboard"]
)


app.include_router(
    report_router,
    prefix="/report",
    tags=["Reports"]
)


app.include_router(
    ai_chat_router,
    prefix="/ai",
    tags=["AI Assistant"]
)


app.include_router(
    notification_router,
    prefix="/notifications",
    tags=["Notifications"]
)


app.include_router(
    compliance_router,
    prefix="/compliance",
    tags=["Compliance"]
)


app.include_router(
    aws_account_router,
    prefix="/aws",
    tags=["AWS Accounts"]
)


app.include_router(
    cost_optimizer_router,
    prefix="/cost",
    tags=["Cost Optimizer"]
)


# ============================================================
# FINDINGS
# ============================================================

app.include_router(
    findings_router
)


# ============================================================
# REMEDIATION
# ============================================================

app.include_router(
    remediation_router
)


# ============================================================
# REMEDIATION SETTINGS
# ============================================================

app.include_router(
    remediation_settings_router
)


# ============================================================
# SECURITY GRAPH
# ============================================================

app.include_router(
    security_graph_router
)


# ============================================================
# SECURITY CORRELATION
# ============================================================

app.include_router(
    security_correlation_router
)


# ============================================================
# AUDIT
# ============================================================

app.include_router(
    audit_router,
    tags=["Audit"]
)


# ============================================================
# ORGANIZATIONS
# ============================================================

app.include_router(
    organization_router
)


# ============================================================
# SUBSCRIPTIONS
# ============================================================

app.include_router(
    subscription_router
)


# ============================================================
# RAZORPAY WEBHOOKS
# ============================================================

app.include_router(
    razorpay_webhook_router
)


# ============================================================
# SCAN JOBS
# ============================================================

app.include_router(
    scan_jobs_router
)


# ============================================================
# SCAN WORKER
# ============================================================

app.include_router(
    scan_worker_router
)


# ============================================================
# TERRAFORM SECURITY SCAN
# ============================================================

app.include_router(
    terraform_scan_router
)


# ============================================================
# ATTACK SIMULATION & SAFE REMEDIATION PLANNING
# ============================================================

app.include_router(
    attack_simulation_router
)


# ============================================================
# HOME
# ============================================================

@app.get("/")
def home():

    return {
        "status": "success",
        "message": "Welcome to CloudGuardAI Backend"
    }


# ============================================================
# MONGODB TEST
# ============================================================

@app.get("/test-db")
def test_db():

    db.command(
        "ping"
    )

    return {
        "status": "success",
        "message": "MongoDB Connected Successfully"
    }


# ============================================================
# HEALTH & READINESS PROBES
# ============================================================

@app.get("/health", tags=["Health"])
def health_liveness():
    """
    Lightweight liveness probe for orchestrators and load balancers.
    Fails closed only if the web server process itself is non-responsive.
    """
    return {
        "status": "healthy",
        "service": "cloudguardai-api",
        "version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/health/ready", tags=["Health"])
def health_readiness():
    """
    Readiness probe validating database connectivity safely.
    Fails closed with HTTP 503 without leaking internal stack traces or connection strings.
    """
    try:
        db.command("ping")
        return {
            "status": "ready",
            "service": "cloudguardai-api",
            "database": "connected",
            "rate_limiter": get_rate_limiter_status(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Service dependencies unavailable",
        )