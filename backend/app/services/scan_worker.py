# ============================================================
# CloudGuardAI - Scan Worker
# Production Background Scan Execution
# ============================================================

import logging
import threading
import time
import uuid
from typing import Any, Dict, Optional

from app.database.connection import db
from app.services.scan_job_service import (
    get_scan_job,
    claim_scan_job,
    claim_next_scan_job,
    complete_scan_job,
    fail_scan_job,
    recover_stale_scan_jobs,
)
from app.api.cloud import scan_aws

logger = logging.getLogger("cloudguardai.scan_worker")


# ============================================================
# PROCESS ONE SCAN JOB
# ============================================================

def process_scan_job(
    job_id: str,
    organization_id: str,
    claimed_job: Optional[Dict[str, Any]] = None,
    worker_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Process one queued/retryable scan job.

    The worker:
        1. Atomically claims the job if not already claimed.
        2. Executes the existing AWS scan engine with verified tenant context.
        3. Marks the job completed with scan_id and duration.
        4. Marks the job retrying/failed on error with clear diagnostics.

    The existing scan engine remains the source of truth
    for AWS scanning, quota handling, findings, audit logs,
    notifications, and scan persistence.
    """
    if not worker_id:
        worker_id = f"worker-{uuid.uuid4().hex[:12]}"

    from app.services.scan_job_service import is_scan_job_locking_ready
    if not is_scan_job_locking_ready():
        logger.warning(
            "SCAN_JOB_LOCKING_UNAVAILABLE job_id=%s organization_id=%s",
            job_id,
            organization_id,
        )
        return {
            "status": "locking_unavailable",
            "job_id": job_id,
            "error": "Distributed locking index prerequisite is not verified.",
        }

    # ========================================================
    # 1. CLAIM JOB IF NOT ALREADY CLAIMED
    # ========================================================
    if claimed_job is None:
        job = get_scan_job(
            job_id=job_id,
            organization_id=organization_id,
        )

        if not job:
            logger.warning(
                "SCAN_JOB_NOT_FOUND job_id=%s organization_id=%s",
                job_id,
                organization_id,
            )
            return {
                "status": "not_found",
                "job_id": job_id,
            }

        claimed_job = claim_scan_job(
            job_id=job_id,
            organization_id=organization_id,
            worker_id=worker_id,
        )

        if not claimed_job:
            logger.info(
                "SCAN_JOB_NOT_CLAIMED job_id=%s organization_id=%s worker_id=%s",
                job_id,
                organization_id,
                worker_id,
            )
            return {
                "status": "not_claimed",
                "job_id": job_id,
            }

    account_id = str(claimed_job.get("account_id"))
    user_id = str(claimed_job.get("user_id"))
    attempts = claimed_job.get("attempts", 1)

    logger.info(
        "SCAN_JOB_STARTED job_id=%s worker_id=%s organization_id=%s account_id=%s attempt=%s",
        job_id,
        worker_id,
        organization_id,
        account_id,
        attempts,
    )

    start_time = time.monotonic()

    # ========================================================
    # 2. EXECUTE AWS SCAN ENGINE
    # ========================================================
    try:
        worker_user = {
            "_id": user_id,
            "organization": organization_id,
        }

        result = scan_aws(
            account_id=account_id,
            current_user=worker_user,
            job_id=job_id,
        )

        scan = {}
        total_resources = None
        findings_count = None
        resource_counts = None
        if isinstance(result, dict):
            scan = result.get("scan", {})
            if isinstance(scan, dict):
                total_resources = scan.get("total_resources") or scan.get("protected_resources")
                findings = scan.get("findings")
                if isinstance(findings, list):
                    findings_count = len(findings)
                resource_counts = scan.get("resources")

        scan_id = None
        if isinstance(scan, dict):
            scan_id = scan.get("_id")

        # ====================================================
        # 3. COMPLETE JOB
        # ====================================================
        completed_job = complete_scan_job(
            job_id=job_id,
            organization_id=organization_id,
            scan_id=str(scan_id) if scan_id else None,
            total_resources=total_resources,
            findings_count=findings_count,
            resource_counts=resource_counts,
        )

        duration_sec = round(time.monotonic() - start_time, 2)

        logger.info(
            "SCAN_JOB_COMPLETED job_id=%s worker_id=%s organization_id=%s scan_id=%s duration_sec=%.2f",
            job_id,
            worker_id,
            organization_id,
            scan_id,
            duration_sec,
        )

        return {
            "status": "completed",
            "job": completed_job,
            "scan": scan,
            "duration_sec": duration_sec,
        }

    except Exception as exc:
        duration_sec = round(time.monotonic() - start_time, 2)

        logger.exception(
            "SCAN_JOB_FAILED job_id=%s worker_id=%s organization_id=%s duration_sec=%.2f error=%s",
            job_id,
            worker_id,
            organization_id,
            duration_sec,
            exc,
        )

        # ====================================================
        # 4. RETRY / FAIL
        # ====================================================
        error_msg = f"{type(exc).__name__}: {str(exc)}"
        failed_job = fail_scan_job(
            job_id=job_id,
            organization_id=organization_id,
            error_message=error_msg,
        )

        final_status = failed_job.get("status") if isinstance(failed_job, dict) else "failed"

        return {
            "status": final_status,
            "job": failed_job,
            "error": error_msg,
            "duration_sec": duration_sec,
        }


# ============================================================
# BACKGROUND WORKER LOOP
# ============================================================

def run_background_worker(
    stop_event: Optional[threading.Event] = None,
    poll_interval: float = 2.0,
    stale_check_interval: float = 60.0,
):
    """
    Continuously process queued/retryable scan jobs.

    Features:
    - Atomic single-query job claiming (`claim_next_scan_job`) preventing race conditions.
    - Periodic recovery of stale in-flight jobs (`recover_stale_scan_jobs`).
    - Cooperative graceful shutdown on `stop_event` signal.
    - Respects retry backoff timestamps without spinning.
    - Structured error logging with worker identification.
    """
    worker_id = f"worker-{uuid.uuid4().hex[:12]}"
    mode = "in-process" if stop_event is not None else "standalone"

    logger.info(
        "SCAN_WORKER_STARTED worker_id=%s mode=%s poll_interval=%.1fs stale_check_interval=%.1fs",
        worker_id,
        mode,
        poll_interval,
        stale_check_interval,
    )
    print(f"[SCAN-WORKER] Worker {worker_id} started ({mode} mode, poll={poll_interval}s)")

    last_stale_recovery = 0.0

    while True:
        if stop_event is not None and stop_event.is_set():
            logger.info("SCAN_WORKER_STOPPING worker_id=%s", worker_id)
            print(f"[SCAN-WORKER] Worker {worker_id} stopping cleanly on shutdown signal.")
            break

        now_ts = time.time()

        # ----------------------------------------------------
        # 1. Periodic stale job recovery
        # ----------------------------------------------------
        if now_ts - last_stale_recovery >= stale_check_interval:
            try:
                recovery = recover_stale_scan_jobs(stale_after_seconds=600)
                if recovery.get("recovered") or recovery.get("failed"):
                    logger.warning(
                        "SCAN_WORKER_STALE_RECOVERY worker_id=%s recovered=%s failed=%s",
                        worker_id,
                        recovery.get("recovered"),
                        recovery.get("failed"),
                    )
                    print(
                        f"[SCAN-WORKER] Stale recovery: recovered={recovery.get('recovered')}, failed={recovery.get('failed')}"
                    )
            except Exception as rec_err:
                logger.error("SCAN_WORKER_STALE_RECOVERY_ERROR worker_id=%s error=%s", worker_id, rec_err)

            last_stale_recovery = now_ts

        # ----------------------------------------------------
        # 2. Claim next available job atomically
        # ----------------------------------------------------
        try:
            claimed_job = claim_next_scan_job(worker_id=worker_id)

            if claimed_job:
                job_id = str(claimed_job["_id"])
                organization_id = str(claimed_job["organization_id"])

                print(f"[SCAN-WORKER] Worker {worker_id} claimed job {job_id} (attempts={claimed_job.get('attempts')})")

                process_scan_job(
                    job_id=job_id,
                    organization_id=organization_id,
                    claimed_job=claimed_job,
                    worker_id=worker_id,
                )

                # Immediately check for next queued job without sleeping
                continue

            else:
                # No job ready; sleep for poll_interval
                if stop_event is not None:
                    stop_event.wait(poll_interval)
                else:
                    time.sleep(poll_interval)

        except KeyboardInterrupt:
            print(f"[SCAN-WORKER] Worker {worker_id} stopped by user.")
            break

        except Exception as loop_err:
            logger.exception("SCAN_WORKER_LOOP_ERROR worker_id=%s error=%s", worker_id, loop_err)
            if stop_event is not None:
                stop_event.wait(5.0)
            else:
                time.sleep(5.0)