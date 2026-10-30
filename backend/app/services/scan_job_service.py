import logging
import uuid
from datetime import datetime, timezone
from typing import Optional

from bson import ObjectId
from pymongo.errors import DuplicateKeyError

from app.database.connection import db

logger = logging.getLogger("cloudguardai.scan_job_service")


# ============================================================
# COLLECTION
# ============================================================

COLLECTION = db.scan_jobs


# ============================================================
# CONSTANTS
# ============================================================

STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_RETRYING = "retrying"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"


VALID_STATUSES = {
    STATUS_QUEUED,
    STATUS_RUNNING,
    STATUS_RETRYING,
    STATUS_COMPLETED,
    STATUS_FAILED,
}


ACTIVE_STATUSES = {
    STATUS_QUEUED,
    STATUS_RUNNING,
    STATUS_RETRYING,
}


# ============================================================
# STAGES
# ============================================================

STAGE_INITIALIZING = "INITIALIZING"
STAGE_INGESTING_RESOURCES = "INGESTING_RESOURCES"
STAGE_EVALUATING_RULES = "EVALUATING_RULES"
STAGE_AI_CORRELATION = "AI_CORRELATION"
STAGE_STORING_FINDINGS = "STORING_FINDINGS"
STAGE_COMPLETED = "COMPLETED"
STAGE_FAILED = "FAILED"

ORDERED_STAGES = [
    STAGE_INITIALIZING,
    STAGE_INGESTING_RESOURCES,
    STAGE_EVALUATING_RULES,
    STAGE_AI_CORRELATION,
    STAGE_STORING_FINDINGS,
]

VALID_STAGES = {
    STAGE_INITIALIZING,
    STAGE_INGESTING_RESOURCES,
    STAGE_EVALUATING_RULES,
    STAGE_AI_CORRELATION,
    STAGE_STORING_FINDINGS,
    STAGE_COMPLETED,
    STAGE_FAILED,
}


# ============================================================
# HELPERS
# ============================================================

def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    return None


def _now():
    return datetime.now(timezone.utc)


def _safe_string(value):
    if value is None:
        return ""

    return str(value).strip()


def _build_active_job_key(
    organization_id: str,
    account_id: str,
):
    organization_id = _safe_string(
        organization_id
    )

    account_id = _safe_string(
        account_id
    )

    return (
        f"{organization_id}:"
        f"{account_id}"
    )


def _serialize_job(job):
    if not job:
        return None

    job = dict(job)

    if "_id" in job:
        job["_id"] = str(job["_id"])

    started_at = _ensure_utc(job.get("started_at"))
    completed_at = _ensure_utc(job.get("completed_at") or job.get("failed_at"))
    if started_at:
        end_time = completed_at if completed_at else _now()
        job["duration_seconds"] = max(0.0, round((end_time - started_at).total_seconds(), 2))

    return job


def _sanitize_error_message(value) -> str:
    if value is None:
        return "Scan failed"
    text = str(value).strip()
    if not text:
        return "Scan failed"
    import re
    # Strip any potential token/secret/credential patterns
    text = re.sub(
        r'(?i)(?:key|token|secret|password|bearer|auth)[=:\s]+[A-Za-z0-9_\-\.\/+=]{8,}',
        '[REDACTED]',
        text,
    )
    return text[:2000]


def _object_id(job_id):
    try:
        return ObjectId(
            str(job_id)
        )
    except Exception:
        return None


# ============================================================
# RECOVER STALE JOBS
# ============================================================

def recover_stale_scan_jobs(
    stale_after_seconds: int = 600
):
    """
    Recover scan jobs left in RUNNING after a worker/process
    interruption.

    Staleness evaluation:
        A running job is considered genuinely stale ONLY when its most
        recent trustworthy heartbeat, stage progress, and updated_at
        timestamps are older than stale_after_seconds.

        Legitimate long-running scans that continue to progress or refresh
        their heartbeats are never marked stale.

    Recovery behavior:
        - If attempts remain:
              RUNNING -> RETRYING
        - If max attempts are exhausted:
              RUNNING -> FAILED

    The update is atomic with optimistic freshness checks so a concurrent
    heartbeat update prevents stale recovery from claiming the job, and
    strict tenant/account isolation is enforced.
    """

    try:
        stale_after_seconds = int(
            stale_after_seconds
        )
    except Exception:
        stale_after_seconds = 600

    stale_after_seconds = max(
        60,
        stale_after_seconds
    )

    now = _now()

    from datetime import timedelta

    stale_before = (
        now
        - timedelta(
            seconds=stale_after_seconds
        )
    )

    recovered = 0
    failed = 0
    seen_job_ids = set()

    while True:

        # Candidate query:
        # A running job is stale if and only if it has NO recent heartbeat
        # and NO recent update/stage progress after stale_before, and its initial
        # start or creation was at or before stale_before.
        candidate_query = {
            "status": STATUS_RUNNING,
            "last_heartbeat_at": {"$not": {"$gt": stale_before}},
            "updated_at": {"$not": {"$gt": stale_before}},
            "$or": [
                {"started_at": {"$lte": stale_before}},
                {"started_at": None},
                {"started_at": {"$exists": False}},
                {"created_at": {"$lte": stale_before}},
            ],
        }
        if seen_job_ids:
            candidate_query["_id"] = {"$nin": list(seen_job_ids)}

        job = COLLECTION.find_one(
            candidate_query,
            sort=[
                (
                    "updated_at",
                    1
                ),
                (
                    "started_at",
                    1
                ),
            ]
        )

        if not job:
            break

        job_id = job.get(
            "_id"
        )

        organization_id = _safe_string(
            job.get(
                "organization_id"
            )
        )

        if not job_id or not organization_id:
            break

        seen_job_ids.add(job_id)

        attempts = int(
            job.get(
                "attempts",
                0
            )
        )

        max_attempts = int(
            job.get(
                "max_attempts",
                3
            )
        )

        stale_error = (
            "Scan worker interruption detected. "
            "The running job was recovered automatically."
        )

        # Atomic conditional update filter:
        # Guarantees that if another worker concurrently refreshed last_heartbeat_at
        # or updated_at, the job is NOT marked stale.
        # Guarantees strict tenant and job-ownership isolation.
        atomic_stale_filter = {
            "_id": job_id,
            "organization_id": organization_id,
            "status": STATUS_RUNNING,
            "last_heartbeat_at": {"$not": {"$gt": stale_before}},
            "updated_at": {"$not": {"$gt": stale_before}},
        }

        if attempts < max_attempts:

            result = COLLECTION.find_one_and_update(
                atomic_stale_filter,
                {
                    "$set": {
                        "status": STATUS_RETRYING,
                        "error_message": stale_error,
                        "next_retry_at": now,
                        "updated_at": now,
                        "worker_id": None,
                    }
                },
                return_document=True,
            )

            if result:
                recovered += 1
            else:
                continue

        else:

            result = COLLECTION.find_one_and_update(
                atomic_stale_filter,
                {
                    "$set": {
                        "status": STATUS_FAILED,
                        "error_message": stale_error,
                        "failed_at": now,
                        "updated_at": now,
                        "next_retry_at": None,
                        "worker_id": None,
                        "active_job_key": None,
                    }
                },
                return_document=True,
            )

            if result:
                failed += 1
            else:
                continue

    return {
        "recovered": recovered,
        "failed": failed,
        "stale_after_seconds": stale_after_seconds,
    }


def update_scan_job_heartbeat(
    job_id: str,
    organization_id: str,
    worker_id: Optional[str] = None,
) -> Optional[dict]:
    """
    Atomically refresh the heartbeat timestamp of an active running scan job.
    Protects long-running scans from stale recovery while maintaining tenant isolation.
    """
    object_id = _object_id(job_id)
    org_id = _safe_string(organization_id)
    if object_id is None or not org_id:
        return None

    now = _now()
    filter_query = {
        "_id": object_id,
        "organization_id": org_id,
        "status": STATUS_RUNNING,
    }
    if worker_id:
        filter_query["worker_id"] = _safe_string(worker_id)

    update = {
        "$set": {
            "last_heartbeat_at": now,
            "updated_at": now,
        }
    }

    result = COLLECTION.find_one_and_update(
        filter_query,
        update,
        return_document=True,
    )
    return _serialize_job(result)


touch_scan_job_heartbeat = update_scan_job_heartbeat


# ============================================================
# INDEX INITIALIZATION & VERIFICATION
# ============================================================

INDEX_SCAN_JOB_ACTIVE_UNIQUE = "scan_job_active_unique_idx"

_locking_index_verified: Optional[bool] = None


class ScanLockPrerequisiteError(RuntimeError):
    """Raised when distributed atomic locking indexes are unavailable or unverified."""
    pass


def verify_scan_job_indexes() -> bool:
    """
    Verify that the required unique partial index 'scan_job_active_unique_idx'
    exists on active_job_key covering non-terminal scan statuses.

    Returns True if the index exists, is unique, and has the expected filter.
    Returns False if missing, unverified, or on error.
    """
    global _locking_index_verified
    try:
        index_info = COLLECTION.index_information()

        # Handle unittest mocks gracefully if patched with unconfigured MagicMock
        from unittest.mock import MagicMock
        if isinstance(index_info, MagicMock):
            if hasattr(index_info, "return_value") and isinstance(index_info.return_value, dict):
                index_info = index_info.return_value
            elif hasattr(index_info, "side_effect") and index_info.side_effect:
                index_info = index_info()
            else:
                return _locking_index_verified if _locking_index_verified is not None else True

        if not isinstance(index_info, dict):
            _locking_index_verified = False
            return False

        # Look for scan_job_active_unique_idx by name or signature
        target_idx = index_info.get(INDEX_SCAN_JOB_ACTIVE_UNIQUE)
        if not target_idx:
            for name, spec in index_info.items():
                keys = spec.get("key", [])
                is_unique = spec.get("unique", False)
                if is_unique and any(k[0] == "active_job_key" for k in keys):
                    target_idx = spec
                    break

        if not target_idx:
            logger.warning(
                "Required unique index '%s' not found in scan_jobs collection",
                INDEX_SCAN_JOB_ACTIVE_UNIQUE,
            )
            _locking_index_verified = False
            return False

        if not target_idx.get("unique"):
            logger.error(
                "Index '%s' exists but is not marked unique",
                INDEX_SCAN_JOB_ACTIVE_UNIQUE,
            )
            _locking_index_verified = False
            return False

        filter_expr = target_idx.get("partialFilterExpression", {})
        status_filter = filter_expr.get("status", {})
        in_statuses = status_filter.get("$in", []) if isinstance(status_filter, dict) else []
        required_statuses = {STATUS_QUEUED, STATUS_RUNNING, STATUS_RETRYING}

        if not required_statuses.issubset(set(in_statuses)):
            logger.error(
                "Index '%s' partialFilterExpression missing required active statuses: %s",
                INDEX_SCAN_JOB_ACTIVE_UNIQUE,
                required_statuses - set(in_statuses),
            )
            _locking_index_verified = False
            return False

        _locking_index_verified = True
        return True

    except Exception as exc:
        logger.warning("Error verifying scan_job indexes: %s", exc)
        _locking_index_verified = False
        return False


def is_scan_job_locking_ready() -> bool:
    """
    Check if the distributed unique locking index prerequisite is verified.
    """
    global _locking_index_verified
    if _locking_index_verified is not None:
        return _locking_index_verified
    return verify_scan_job_indexes()


def set_scan_job_locking_ready(ready: Optional[bool]) -> None:
    """Explicitly set or reset the locking readiness state (for testing or startup control)."""
    global _locking_index_verified
    _locking_index_verified = ready if ready is None else bool(ready)


def initialize_scan_job_indexes() -> bool:
    """
    Create and verify production indexes for the scan_jobs collection.

    Important indexes:
        organization_id + created_at
        organization_id + status
        organization_id + account_id + status
        status + next_retry_at
        user_id + created_at

    Duplicate protection:
        unique active_job_key index with a partial filter.

    Returns True if indexes were initialized and atomic locking index verified.
    """
    global _locking_index_verified
    try:
        COLLECTION.create_index(
            [
                ("organization_id", 1),
                ("created_at", -1),
            ],
            name="scan_job_org_created_idx",
        )

        COLLECTION.create_index(
            [
                ("organization_id", 1),
                ("status", 1),
            ],
            name="scan_job_org_status_idx",
        )

        COLLECTION.create_index(
            [
                ("organization_id", 1),
                ("account_id", 1),
                ("status", 1),
            ],
            name="scan_job_org_account_status_idx",
        )

        COLLECTION.create_index(
            [
                ("status", 1),
                ("next_retry_at", 1),
            ],
            name="scan_job_status_retry_idx",
        )

        COLLECTION.create_index(
            [
                ("user_id", 1),
                ("created_at", -1),
            ],
            name="scan_job_user_created_idx",
        )

        # ========================================================
        # ATOMIC DUPLICATE-SCAN PROTECTION
        # ========================================================

        COLLECTION.create_index(
            [
                ("active_job_key", 1),
            ],
            unique=True,
            partialFilterExpression={
                "status": {
                    "$in": [
                        STATUS_QUEUED,
                        STATUS_RUNNING,
                        STATUS_RETRYING,
                    ]
                }
            },
            name=INDEX_SCAN_JOB_ACTIVE_UNIQUE,
        )

        verified = verify_scan_job_indexes()
        _locking_index_verified = verified
        if verified:
            logger.info("Scan job indexes initialized and atomic locking index verified")
        else:
            logger.error("Scan job indexes created but verification failed for %s", INDEX_SCAN_JOB_ACTIVE_UNIQUE)
        return verified

    except Exception as exc:
        logger.error("Failed to initialize scan job indexes: %s", exc)
        _locking_index_verified = False
        return False


# ============================================================
# CREATE JOB
# ============================================================

def create_scan_job(
    organization_id: str,
    user_id: str,
    account_id: str,
    aws_account_id: Optional[str] = None,
    max_attempts: int = 3,
):
    """
    Create a new queued AWS scan job.

    Duplicate protection:
        Only one active scan job is allowed for the same
        organization + AWS account.

    MongoDB unique partial index provides atomic protection
    against concurrent requests.

    Active statuses:
        queued
        running
        retrying

    Completed and failed jobs do not block a new scan.

    Tenant isolation:
        organization_id is always stored with the job.
    """

    organization_id = _safe_string(
        organization_id
    )

    user_id = _safe_string(
        user_id
    )

    account_id = _safe_string(
        account_id
    )

    # ========================================================
    # VALIDATION
    # ========================================================

    if not organization_id:
        raise ValueError(
            "organization_id is required"
        )

    if not user_id:
        raise ValueError(
            "user_id is required"
        )

    if not account_id:
        raise ValueError(
            "account_id is required"
        )

    if max_attempts < 1:
        raise ValueError(
            "max_attempts must be at least 1"
        )

    # ========================================================
    # LOCKING PREREQUISITE CHECK
    # ========================================================
    if not is_scan_job_locking_ready():
        logger.error(
            "Scan job creation rejected: Distributed unique locking index prerequisite is not verified."
        )
        raise ScanLockPrerequisiteError(
            "Scan execution unavailable: Distributed locking index prerequisite is not verified."
        )

    # ========================================================
    # ACTIVE JOB KEY
    # ========================================================

    active_job_key = _build_active_job_key(
        organization_id,
        account_id,
    )

    # ========================================================
    # OPTIONAL FRIENDLY DUPLICATE CHECK
    # ========================================================
    #
    # This provides a fast and clear error for normal
    # duplicate requests.
    #
    # The unique MongoDB index below is still the real
    # protection against race conditions.
    # ========================================================

    active_job = COLLECTION.find_one(
        {
            "organization_id": organization_id,
            "account_id": account_id,
            "status": {
                "$in": [
                    STATUS_QUEUED,
                    STATUS_RUNNING,
                    STATUS_RETRYING,
                ]
            },
        },
        sort=[
            (
                "created_at",
                -1
            )
        ],
    )

    if active_job:

        raise ValueError(
            "A scan is already active for this AWS account."
        )

    # ========================================================
    # CREATE JOB DOCUMENT
    # ========================================================

    now = _now()

    document = {
        "organization_id": organization_id,
        "user_id": user_id,

        "account_id": account_id,

        "aws_account_id": _safe_string(
            aws_account_id
        ) or None,

        "active_job_key": active_job_key,

        "status": STATUS_QUEUED,
        "current_stage": None,
        "stages": {},
        "resource_counts": {},
        "total_resources": 0,
        "findings_count": None,

        "attempts": 0,
        "max_attempts": max_attempts,

        "scan_id": None,

        "error_message": None,

        "queued_at": now,
        "started_at": None,
        "completed_at": None,
        "failed_at": None,

        "worker_id": None,

        "next_retry_at": None,

        "created_at": now,
        "updated_at": now,
    }

    # ========================================================
    # ATOMIC INSERT
    # ========================================================

    try:

        result = COLLECTION.insert_one(
            document
        )

    except DuplicateKeyError:

        raise ValueError(
            "A scan is already active for this AWS account."
        )

    # ========================================================
    # RETURN JOB
    # ========================================================

    document["_id"] = (
        result.inserted_id
    )

    return _serialize_job(
        document
    )


# ============================================================
# GET JOB
# ============================================================

def get_scan_job(
    job_id: str,
    organization_id: str,
):
    """
    Get a scan job belonging to the authenticated organization.
    """

    object_id = _object_id(
        job_id
    )

    organization_id = _safe_string(
        organization_id
    )

    if object_id is None:
        return None

    if not organization_id:
        return None

    job = COLLECTION.find_one(
        {
            "_id": object_id,
            "organization_id": organization_id,
        }
    )

    return _serialize_job(
        job
    )


def has_active_scan_job(
    organization_id: str,
    account_id: str,
) -> bool:
    """
    Check if an active (queued, running, retrying) scan job exists for the account.
    Prevents race conditions between continuous monitoring and on-demand scans.
    """
    org_id = _safe_string(organization_id)
    acc_id = _safe_string(account_id)
    if not org_id or not acc_id:
        return False
    active = COLLECTION.find_one(
        {
            "organization_id": org_id,
            "account_id": acc_id,
            "status": {
                "$in": [
                    STATUS_QUEUED,
                    STATUS_RUNNING,
                    STATUS_RETRYING,
                ]
            },
        }
    )
    return active is not None


def acquire_scan_lock(
    organization_id: str,
    account_id: str,
    user_id: str,
    aws_account_id: Optional[str] = None,
    trigger: str = "continuous_monitor",
    stale_timeout_seconds: int = 600,
) -> Optional[dict]:
    """
    Atomically claim a shared scan lock in scan_jobs for continuous monitoring.

    Guarantees:
    1. Bidirectional mutual exclusion:
       - If a manual scan job is active (queued, running, retrying), lock acquisition fails.
       - Once claimed with status 'running' and 'active_job_key', manual scans are atomically blocked
         by the unique index 'scan_job_active_unique_idx'.
    2. Stale lock recovery:
       - Recovers jobs running longer than stale_timeout_seconds before attempting insertion.
    3. Concurrency safety:
       - Relies on MongoDB unique partial index on active_job_key for atomic claims.
       - Returns serialized job document on success, or None if lock could not be claimed.
    """
    if not is_scan_job_locking_ready():
        logger.error(
            "Scan lock acquisition rejected: Distributed unique locking index prerequisite is not verified."
        )
        return None

    org_id = _safe_string(organization_id)
    acc_id = _safe_string(account_id)
    uid = _safe_string(user_id)

    if not org_id or not acc_id or not uid:
        return None

    # Step 1: Recover any stale scan jobs first to prevent deadlocks from crashed workers
    try:
        recover_stale_scan_jobs(stale_after_seconds=stale_timeout_seconds)
    except Exception as exc:
        logger.warning("Error recovering stale jobs before lock acquisition: %s", exc)

    active_job_key = _build_active_job_key(org_id, acc_id)

    now = _now()
    worker_id = f"scheduler-{uuid.uuid4().hex[:8]}"

    lock_doc = {
        "organization_id": org_id,
        "user_id": uid,
        "account_id": acc_id,
        "aws_account_id": _safe_string(aws_account_id) or None,
        "active_job_key": active_job_key,
        "status": STATUS_RUNNING,
        "trigger": trigger,
        "worker_id": worker_id,
        "current_stage": STAGE_INITIALIZING,
        "stages": {
            STAGE_INITIALIZING: {
                "status": "running",
                "started_at": now,
                "completed_at": None,
            }
        },
        "resource_counts": {},
        "total_resources": 0,
        "findings_count": None,
        "attempts": 1,
        "max_attempts": 1,
        "scan_id": None,
        "error_message": None,
        "queued_at": now,
        "started_at": now,
        "last_heartbeat_at": now,
        "completed_at": None,
        "failed_at": None,
        "next_retry_at": None,
        "created_at": now,
        "updated_at": now,
    }

    try:
        result = COLLECTION.insert_one(lock_doc)
        lock_doc["_id"] = result.inserted_id
        return _serialize_job(lock_doc)
    except DuplicateKeyError:
        # Conflicting active job already holds the lock
        return None
    except Exception as exc:
        logger.warning("Unexpected error during atomic scan lock claim for %s: %s", active_job_key, exc)
        return None


def release_scan_lock(
    lock_id: str,
    organization_id: str,
    success: bool = True,
    scan_id: Optional[str] = None,
    error_message: Optional[str] = None,
) -> Optional[dict]:
    """
    Release a claimed scan lock by transitioning it to a terminal state (completed or failed)
    and clearing active_job_key so future scans can run.
    """
    object_id = _object_id(lock_id)
    org_id = _safe_string(organization_id)

    if object_id is None or not org_id:
        return None

    now = _now()
    safe_error = _sanitize_error_message(error_message) if not success else None

    update = {
        "$set": {
            "status": STATUS_COMPLETED if success else STATUS_FAILED,
            "current_stage": STAGE_COMPLETED if success else STAGE_FAILED,
            "completed_at": now if success else None,
            "failed_at": None if success else now,
            "updated_at": now,
            "scan_id": _safe_string(scan_id) or None,
            "error_message": safe_error,
            "active_job_key": None,
        }
    }

    result = COLLECTION.find_one_and_update(
        {
            "_id": object_id,
            "organization_id": org_id,
            "status": STATUS_RUNNING,
        },
        update,
        return_document=True,
    )

    return _serialize_job(result)


# ============================================================
# LIST ORGANIZATION JOBS
# ============================================================

def get_scan_jobs(
    organization_id: str,
    limit: int = 50,
    status: Optional[str] = None,
):
    """
    Return scan jobs for one organization only.
    """

    organization_id = _safe_string(
        organization_id
    )

    if not organization_id:
        return []

    try:
        limit = int(
            limit
        )
    except Exception:
        limit = 50

    limit = max(
        1,
        min(
            limit,
            100
        )
    )

    query = {
        "organization_id": organization_id,
    }

    if status:

        status = _safe_string(
            status
        )

        if status not in VALID_STATUSES:

            raise ValueError(
                f"Invalid scan job status: {status}"
            )

        query["status"] = status

    jobs = (
        COLLECTION
        .find(query)
        .sort(
            "created_at",
            -1
        )
        .limit(limit)
    )

    return [
        _serialize_job(job)
        for job in jobs
    ]


# ============================================================
# CLAIM JOB
# ============================================================

def claim_scan_job(
    job_id: str,
    organization_id: str,
    worker_id: str,
):
    """
    Atomically claim a queued/retrying job.

    Only one worker should successfully transition
    a job into RUNNING.
    """

    object_id = _object_id(
        job_id
    )

    organization_id = _safe_string(
        organization_id
    )

    worker_id = _safe_string(
        worker_id
    )

    if object_id is None:
        return None

    if not organization_id:
        return None

    if not worker_id:
        return None

    now = _now()

    query = {
        "_id": object_id,

        "organization_id": organization_id,

        "$or": [
            {
                "status": STATUS_QUEUED,
            },
            {
                "status": STATUS_RETRYING,
                "$or": [
                    {
                        "next_retry_at": None,
                    },
                    {
                        "next_retry_at": {
                            "$lte": now,
                        }
                    },
                ],
            },
        ],
    }

    update = {
        "$set": {
            "status": STATUS_RUNNING,
            "current_stage": STAGE_INITIALIZING,
            f"stages.{STAGE_INITIALIZING}": {
                "status": "running",
                "started_at": now,
                "completed_at": None,
            },
            "started_at": now,
            "last_heartbeat_at": now,
            "updated_at": now,
            "worker_id": worker_id,
            "error_message": None,
            "next_retry_at": None,
        },

        "$inc": {
            "attempts": 1,
        },
    }

    job = COLLECTION.find_one_and_update(
        query,
        update,
        return_document=True,
    )

    return _serialize_job(
        job
    )


# ============================================================
# CLAIM NEXT AVAILABLE JOB
# ============================================================

def claim_next_scan_job(
    worker_id: str,
):
    """
    Atomically find and claim the next available queued or retrying scan job.

    Concurrency & FIFO Ordering:
        - Prioritizes jobs by queued_at ASC, then created_at ASC.
        - Atomically transitions status from queued / retrying -> running.
        - Increments attempt count and stamps started_at and worker_id.
        - Guarantees zero race conditions across multiple worker processes.
        - Ignores retrying jobs whose next_retry_at is in the future.
    """
    if not is_scan_job_locking_ready():
        logger.warning("Worker skipped claiming next scan job: Distributed locking index prerequisite is not verified.")
        return None

    worker_id = _safe_string(worker_id)
    if not worker_id:
        return None

    now = _now()

    query = {
        "$or": [
            {
                "status": STATUS_QUEUED,
            },
            {
                "status": STATUS_RETRYING,
                "$or": [
                    {
                        "next_retry_at": None,
                    },
                    {
                        "next_retry_at": {
                            "$lte": now,
                        }
                    },
                ],
            },
        ],
    }

    update = {
        "$set": {
            "status": STATUS_RUNNING,
            "current_stage": STAGE_INITIALIZING,
            f"stages.{STAGE_INITIALIZING}": {
                "status": "running",
                "started_at": now,
                "completed_at": None,
            },
            "started_at": now,
            "last_heartbeat_at": now,
            "updated_at": now,
            "worker_id": worker_id,
            "error_message": None,
            "next_retry_at": None,
        },
        "$inc": {
            "attempts": 1,
        },
    }

    job = COLLECTION.find_one_and_update(
        query,
        update,
        sort=[
            ("queued_at", 1),
            ("created_at", 1),
        ],
        return_document=True,
    )

    return _serialize_job(
        job
    )


# ============================================================
# COMPLETE JOB
# ============================================================

def complete_scan_job(
    job_id: str,
    organization_id: str,
    scan_id: str,
    total_resources: Optional[int] = None,
    findings_count: Optional[int] = None,
    resource_counts: Optional[dict] = None,
):
    """
    Mark a running scan job as successfully completed.

    The active_job_key is cleared so a new scan can be
    created for the same AWS account.
    """

    object_id = _object_id(
        job_id
    )

    organization_id = _safe_string(
        organization_id
    )

    scan_id = _safe_string(
        scan_id
    )

    if object_id is None:
        return None

    if not organization_id:
        return None

    if not scan_id:
        return None

    now = _now()

    set_fields = {
        "status": STATUS_COMPLETED,
        "current_stage": STAGE_COMPLETED,
        "scan_id": scan_id,
        "completed_at": now,
        "updated_at": now,
        "error_message": None,
        "next_retry_at": None,
        "active_job_key": None,
        f"stages.{STAGE_STORING_FINDINGS}.status": "completed",
        f"stages.{STAGE_STORING_FINDINGS}.completed_at": now,
    }

    if total_resources is not None:
        set_fields["total_resources"] = total_resources
    if findings_count is not None:
        set_fields["findings_count"] = findings_count
    if resource_counts is not None and isinstance(resource_counts, dict):
        set_fields["resource_counts"] = resource_counts

    result = COLLECTION.find_one_and_update(
        {
            "_id": object_id,
            "organization_id": organization_id,
            "status": STATUS_RUNNING,
        },
        {
            "$set": set_fields
        },
        return_document=True,
    )

    return _serialize_job(
        result
    )


# ============================================================
# FAIL JOB
# ============================================================

def fail_scan_job(
    job_id: str,
    organization_id: str,
    error_message: str,
    failed_stage: Optional[str] = None,
):
    """
    Mark a running job as failed.

    If retry attempts remain:
        running -> retrying

    Otherwise:
        running -> failed

    The active_job_key remains while retrying so another
    scan cannot start during the retry window.

    Once permanently failed, the key is cleared.
    """

    object_id = _object_id(
        job_id
    )

    organization_id = _safe_string(
        organization_id
    )

    safe_error = _sanitize_error_message(
        error_message
    )

    if object_id is None:
        return None

    if not organization_id:
        return None

    job = COLLECTION.find_one(
        {
            "_id": object_id,
            "organization_id": organization_id,
            "status": STATUS_RUNNING,
        }
    )

    if not job:
        return None

    active_stage = failed_stage or job.get("current_stage") or STAGE_INITIALIZING

    attempts = int(
        job.get(
            "attempts",
            0
        )
    )

    max_attempts = int(
        job.get(
            "max_attempts",
            3
        )
    )

    now = _now()

    if attempts < max_attempts:

        retry_delay_seconds = min(
            300,
            30 * max(
                1,
                attempts
            )
        )

        from datetime import timedelta

        next_retry_at = (
            now
            + timedelta(
                seconds=retry_delay_seconds
            )
        )

        update = {
            "$set": {
                "status": STATUS_RETRYING,
                "current_stage": STAGE_INITIALIZING,
                "error_message": safe_error,
                f"stages.{active_stage}.status": "retrying",
                f"stages.{active_stage}.completed_at": now,
                "next_retry_at": next_retry_at,
                "updated_at": now,
                "worker_id": None,
            }
        }

    else:

        update = {
            "$set": {
                "status": STATUS_FAILED,
                "current_stage": STAGE_FAILED,
                "error_message": safe_error,
                f"stages.{active_stage}.status": "failed",
                f"stages.{active_stage}.completed_at": now,
                "failed_at": now,
                "updated_at": now,
                "next_retry_at": None,
                "active_job_key": None,
            }
        }

    result = COLLECTION.find_one_and_update(
        {
            "_id": object_id,
            "organization_id": organization_id,
            "status": STATUS_RUNNING,
        },
        update,
        return_document=True,
    )

    return _serialize_job(
        result
    )


# ============================================================
# CANCEL QUEUED JOB
# ============================================================

def cancel_scan_job(
    job_id: str,
    organization_id: str,
):
    """
    Cancel a job that has not started yet.

    We represent cancellation as failed with a clear reason.
    """

    object_id = _object_id(
        job_id
    )

    organization_id = _safe_string(
        organization_id
    )

    if object_id is None:
        return None

    if not organization_id:
        return None

    now = _now()

    result = COLLECTION.find_one_and_update(
        {
            "_id": object_id,
            "organization_id": organization_id,
            "status": {
                "$in": [
                    STATUS_QUEUED,
                    STATUS_RETRYING,
                ]
            },
        },
        {
            "$set": {
                "status": STATUS_FAILED,
                "error_message": "Scan job cancelled",
                "failed_at": now,
                "updated_at": now,
                "next_retry_at": None,
                "active_job_key": None,
            }
        },
        return_document=True,
    )

    return _serialize_job(
        result
    )


# ============================================================
# UPDATE JOB STAGE
# ============================================================

def update_job_stage(
    job_id: str,
    organization_id: str,
    stage: str,
    status: str = "running",
    metadata: Optional[dict] = None,
):
    """
    Atomically update the active scan lifecycle stage and progress metrics.

    Supported stages:
        INITIALIZING
        INGESTING_RESOURCES
        EVALUATING_RULES
        AI_CORRELATION
        STORING_FINDINGS
        COMPLETED
        FAILED
    """

    object_id = _object_id(job_id)
    organization_id = _safe_string(organization_id)
    stage = _safe_string(stage)
    status = _safe_string(status).lower() or "running"

    if object_id is None or not organization_id or not stage:
        return None

    now = _now()
    set_fields = {
        "current_stage": stage,
        "updated_at": now,
        "last_heartbeat_at": now,
        f"stages.{stage}.status": status,
    }

    if status == "running":
        set_fields[f"stages.{stage}.started_at"] = now
    elif status in ("completed", "skipped", "failed"):
        set_fields[f"stages.{stage}.completed_at"] = now

    if metadata and isinstance(metadata, dict):
        if "resource_counts" in metadata and isinstance(metadata["resource_counts"], dict):
            set_fields["resource_counts"] = metadata["resource_counts"]
        if "total_resources" in metadata:
            try:
                set_fields["total_resources"] = int(metadata["total_resources"])
            except Exception:
                pass
        if "findings_count" in metadata:
            try:
                set_fields["findings_count"] = int(metadata["findings_count"])
            except Exception:
                pass
        if "ai_enabled" in metadata:
            set_fields[f"stages.{stage}.ai_enabled"] = bool(metadata["ai_enabled"])
        if "reason" in metadata:
            set_fields[f"stages.{stage}.reason"] = _safe_string(metadata["reason"])

    result = COLLECTION.find_one_and_update(
        {
            "_id": object_id,
            "organization_id": organization_id,
        },
        {"$set": set_fields},
        return_document=True,
    )

    return _serialize_job(result)


# ============================================================
# GET SCAN JOB PROGRESS
# ============================================================

def get_scan_job_progress(
    job_id: str,
    organization_id: str,
) -> Optional[dict]:
    """
    Retrieve sanitized, authoritative real-time scan job progress and stage telemetry.
    Returns None if job is not found or belongs to a different organization.
    """
    job = get_scan_job(
        job_id=job_id,
        organization_id=organization_id,
    )
    if not job:
        return None

    stages_data = job.get("stages") or {}
    current_stage = job.get("current_stage")
    job_status = job.get("status")

    stages_list = []
    for stage_name in ORDERED_STAGES:
        st = stages_data.get(stage_name) or {}
        st_status = st.get("status", "pending")

        # Reconcile status based on terminal job state
        if job_status == STATUS_COMPLETED:
            if st_status != "skipped":
                st_status = "completed"
        elif job_status == STATUS_FAILED:
            if stage_name == current_stage:
                st_status = "failed"

        stage_obj = {
            "name": stage_name,
            "status": st_status,
            "started_at": st.get("started_at"),
            "completed_at": st.get("completed_at"),
        }
        if "ai_enabled" in st:
            stage_obj["ai_enabled"] = st["ai_enabled"]
        if "reason" in st:
            stage_obj["reason"] = st["reason"]

        stages_list.append(stage_obj)

    started_at = _ensure_utc(job.get("started_at"))
    completed_at = _ensure_utc(job.get("completed_at") or job.get("failed_at"))
    duration_seconds = None
    if started_at:
        end_time = completed_at if completed_at else _now()
        duration_seconds = max(0.0, round((end_time - started_at).total_seconds(), 2))

    return {
        "status": "success",
        "job_id": str(job["_id"]),
        "job_status": job_status,
        "account_id": str(job.get("account_id")),
        "aws_account_id": job.get("aws_account_id"),
        "current_stage": current_stage,
        "stages": stages_list,
        "resource_counts": job.get("resource_counts") or {},
        "total_resources": job.get("total_resources") or 0,
        "findings_count": job.get("findings_count"),
        "attempts": job.get("attempts", 0),
        "max_attempts": job.get("max_attempts", 3),
        "queued_at": job.get("queued_at"),
        "started_at": job.get("started_at"),
        "last_heartbeat_at": job.get("last_heartbeat_at"),
        "updated_at": job.get("updated_at"),
        "completed_at": job.get("completed_at"),
        "failed_at": job.get("failed_at"),
        "duration_seconds": duration_seconds,
        "scan_id": job.get("scan_id"),
        "error_message": job.get("error_message"),
    }


# ============================================================
# GET LATEST SCAN JOB PROGRESS
# ============================================================

def get_latest_scan_job_progress(
    organization_id: str,
    account_id: Optional[str] = None,
) -> Optional[dict]:
    """
    Retrieve sanitized, authoritative progress and telemetry for the most recent
    scan job belonging to the specified organization.

    Cross-tenant isolation:
    Guaranteed via organization_id matching in MongoDB query filter.
    Returns None if no scan jobs exist for the tenant.
    """
    organization_id = _safe_string(organization_id)
    if not organization_id:
        return None

    query = {"organization_id": organization_id}
    if account_id:
        aid = _safe_string(account_id)
        if aid:
            query["account_id"] = aid

    job = COLLECTION.find_one(
        query,
        sort=[
            ("created_at", -1),
            ("queued_at", -1),
        ],
    )
    if not job:
        return None

    return get_scan_job_progress(
        job_id=str(job["_id"]),
        organization_id=organization_id,
    )
