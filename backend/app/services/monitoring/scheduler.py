# ============================================================
# CLOUD SECURITY POSTURE MANAGEMENT SYSTEM (CLOUDGAURD)
# Continuous Monitoring Background Scheduler
# ============================================================

import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from apscheduler.schedulers.background import BackgroundScheduler

from app.services.monitoring.cloud_monitor import run_cloud_monitor
from app.services.trial_service import expire_trials

logger = logging.getLogger("cloudguardai.monitoring.scheduler")

# ============================================================
# CONSTANTS & CONFIGURATION
# ============================================================

DEFAULT_MONITORING_INTERVAL_MINUTES = 30
MIN_INTERVAL_MINUTES = 5
MAX_INTERVAL_MINUTES = 1440

scheduler = BackgroundScheduler()

# In-memory runtime telemetry state for continuous monitoring
_monitoring_state: Dict[str, Any] = {
    "is_running": False,
    "interval_minutes": DEFAULT_MONITORING_INTERVAL_MINUTES,
    "last_run_at": None,
    "next_run_at": None,
    "last_outcome": "pending",
    "last_summary": {},
}


def _resolve_configured_interval(interval_minutes: Any = None) -> int:
    """
    Resolve and clamp monitoring interval to safe boundaries [5, 1440] minutes.
    Defensively handles None, non-numeric strings, floats, and arbitrary objects.
    """
    parsed: Optional[int] = None

    if interval_minutes is not None:
        try:
            if isinstance(interval_minutes, str):
                cleaned = interval_minutes.strip()
                parsed = int(float(cleaned))
            elif isinstance(interval_minutes, (int, float)):
                parsed = int(interval_minutes)
        except (ValueError, TypeError, OverflowError):
            parsed = None

    if parsed is None:
        try:
            raw = os.getenv("MONITORING_INTERVAL_MINUTES", str(DEFAULT_MONITORING_INTERVAL_MINUTES))
            parsed = int(float(str(raw).strip()))
        except (ValueError, TypeError, AttributeError, OverflowError):
            parsed = DEFAULT_MONITORING_INTERVAL_MINUTES

    return max(MIN_INTERVAL_MINUTES, min(MAX_INTERVAL_MINUTES, parsed))


def record_monitoring_run(outcome: str, summary: Optional[Dict[str, Any]] = None) -> None:
    """Record execution completion and outcome for telemetry and health status."""
    now_iso = datetime.now(timezone.utc).isoformat()
    _monitoring_state["last_run_at"] = now_iso
    _monitoring_state["last_outcome"] = str(outcome or "completed")
    _monitoring_state["last_summary"] = dict(summary or {})


def update_monitoring_interval(minutes: Any) -> int:
    """
    Update continuous monitoring job interval dynamically without disturbing
    unrelated scheduler jobs (e.g. trial expiry).
    """
    clamped = _resolve_configured_interval(minutes)
    _monitoring_state["interval_minutes"] = clamped
    if scheduler.running:
        job = scheduler.get_job("aws_security_monitor")
        if job:
            scheduler.reschedule_job(
                "aws_security_monitor",
                trigger="interval",
                minutes=clamped,
            )
            logger.info("Rescheduled aws_security_monitor job with interval=%s minutes", clamped)
    return clamped


def get_monitoring_status(organization_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Get current continuous monitoring engine health, interval, and last/next execution times.
    If organization_id is provided, includes tenant-scoped account count.
    """
    from app.services.scan_job_service import is_scan_job_locking_ready
    locking_healthy = is_scan_job_locking_ready()

    job = scheduler.get_job("aws_security_monitor") if scheduler.running else None
    next_run_iso = None
    if job and getattr(job, "next_run_time", None):
        try:
            next_run_iso = job.next_run_time.isoformat()
        except Exception:
            next_run_iso = str(job.next_run_time)

    status_label = "healthy" if (scheduler.running and locking_healthy) else (
        "degraded_locking_unavailable" if (scheduler.running and not locking_healthy) else "stopped"
    )

    status_data = {
        "status": status_label,
        "is_running": scheduler.running,
        "locking_prerequisite_healthy": locking_healthy,
        "interval_minutes": _monitoring_state.get("interval_minutes", DEFAULT_MONITORING_INTERVAL_MINUTES),
        "last_run_at": _monitoring_state.get("last_run_at"),
        "next_run_at": next_run_iso,
        "last_outcome": _monitoring_state.get("last_outcome", "pending"),
        "last_summary": _monitoring_state.get("last_summary", {}),
    }

    if not locking_healthy:
        status_data["locking_message"] = (
            "Scan execution and continuous monitoring disabled: Distributed locking index prerequisite unavailable."
        )

    if organization_id:
        try:
            from app.models.aws_account import get_organization_accounts
            org_accounts = get_organization_accounts(organization_id)
            connected_accounts = [
                acc for acc in org_accounts
                if acc.get("status") == "connected"
            ]
            status_data["organization_id"] = organization_id
            status_data["connected_accounts_count"] = len(connected_accounts)
        except Exception as exc:
            logger.warning("Failed to collect organization account metrics: %s", exc)

    return status_data


def start_scheduler(interval_minutes: Optional[int] = None) -> None:
    """
    Start background monitoring jobs.
    Reuses existing APScheduler instance.
    Only schedules security monitor when distributed locking prerequisite is verified.
    """
    effective_interval = _resolve_configured_interval(interval_minutes)
    _monitoring_state["interval_minutes"] = effective_interval

    from app.services.scan_job_service import is_scan_job_locking_ready
    locking_ready = is_scan_job_locking_ready()

    if locking_ready:
        scheduler.add_job(
            run_cloud_monitor,
            "interval",
            minutes=effective_interval,
            id="aws_security_monitor",
            max_instances=1,
            coalesce=True,
            replace_existing=True,
        )
        _monitoring_state["locking_prerequisite_healthy"] = True
    else:
        logger.warning(
            "Continuous security monitor job omitted from scheduler: Distributed locking prerequisite not verified"
        )
        _monitoring_state["locking_prerequisite_healthy"] = False

    scheduler.add_job(
        expire_trials,
        "interval",
        hours=1,
        id="free_trial_expiry",
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )

    if not scheduler.running:
        scheduler.start()
        _monitoring_state["is_running"] = True

    if locking_ready:
        print(f"[OK] Continuous Monitoring Scheduler Started (interval={effective_interval}m)")
    else:
        print(f"[WARNING] Continuous Monitoring Scheduler Started in degraded mode (locking prerequisite unverified)")
    print("[OK] Trial Expiry Job Started")


def stop_scheduler() -> None:
    """Stop the background scheduler cleanly if running."""
    if scheduler.running:
        scheduler.shutdown(wait=False)
        _monitoring_state["is_running"] = False