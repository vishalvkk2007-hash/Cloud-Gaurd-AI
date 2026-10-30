# ============================================================
# CLOUD SECURITY POSTURE MANAGEMENT SYSTEM (CLOUDGAURD)
# Phase 9 Final Production-Safety Locking & Heartbeat Tests
# Offline Test Suite for Stale Recovery & Index Verification
# ============================================================

import os
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, Mock, patch
from bson import ObjectId
from pymongo.errors import DuplicateKeyError
from fastapi import HTTPException
from fastapi.testclient import TestClient

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_NAME", "cloudguardai_test")

from app.main import app
from app.services.scan_job_service import (
    STATUS_QUEUED,
    STATUS_RUNNING,
    STATUS_RETRYING,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STAGE_INITIALIZING,
    STAGE_INGESTING_RESOURCES,
    STAGE_EVALUATING_RULES,
    STAGE_COMPLETED,
    STAGE_FAILED,
    INDEX_SCAN_JOB_ACTIVE_UNIQUE,
    ScanLockPrerequisiteError,
    create_scan_job,
    acquire_scan_lock,
    release_scan_lock,
    claim_scan_job,
    claim_next_scan_job,
    update_scan_job_heartbeat,
    update_job_stage,
    recover_stale_scan_jobs,
    verify_scan_job_indexes,
    is_scan_job_locking_ready,
    set_scan_job_locking_ready,
    initialize_scan_job_indexes,
    get_scan_job_progress,
)
from app.services.monitoring.scheduler import (
    start_scheduler,
    stop_scheduler,
    get_monitoring_status,
    scheduler,
)
from app.services.monitoring.cloud_monitor import run_cloud_monitor
from app.services.scan_worker import process_scan_job
from app.middleware.auth_middleware import verify_token


class TestPhase9LockingSafety(unittest.TestCase):
    """
    Offline verification suite for:
    1. Safe stale-lock recovery (heartbeat-based, active scan protection, atomic recovery).
    2. Fail-safe behavior when the unique index is unavailable (prevent scans, scheduler gating, 503 errors).
    """

    def setUp(self):
        self.org_id = "org-safety-enterprise-1"
        self.user_id = str(ObjectId())
        self.account_id = str(ObjectId())
        self.aws_account_id = "123456789012"
        self.job_id = str(ObjectId())
        # Default readiness to True for normal operations
        set_scan_job_locking_ready(True)

    def tearDown(self):
        set_scan_job_locking_ready(True)

    # ========================================================
    # REQUIREMENT 1: LONG-RUNNING SCAN WITH CURRENT HEARTBEAT
    # ========================================================

    @patch("app.services.scan_job_service.COLLECTION")
    def test_scan_exceeding_10_minutes_with_current_heartbeat_not_recovered_as_stale(self, mock_col):
        """
        A scan running longer than 10 minutes (e.g. 25 minutes) whose heartbeat
        was refreshed recently (e.g. 2 minutes ago) is NOT marked stale.
        Legitimate long-running scans remain protected.
        """
        now = datetime.now(timezone.utc)
        started_at = now - timedelta(minutes=25)
        recent_heartbeat = now - timedelta(minutes=2)

        # In MongoDB, the candidate query filters out jobs whose last_heartbeat_at > stale_before.
        # find_one will return None because the candidate filter matches only jobs with NO recent heartbeat.
        mock_col.find_one.return_value = None

        result = recover_stale_scan_jobs(stale_after_seconds=600)

        self.assertEqual(result["recovered"], 0)
        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["stale_after_seconds"], 600)
        # find_one_and_update must never be called on an active job with a current heartbeat
        mock_col.find_one_and_update.assert_not_called()

        # Verify candidate query structure requires last_heartbeat_at <= stale_before
        call_query = mock_col.find_one.call_args[0][0]
        self.assertEqual(call_query["status"], STATUS_RUNNING)
        self.assertIn("last_heartbeat_at", call_query)
        self.assertIn("updated_at", call_query)
        self.assertIn("$not", call_query["last_heartbeat_at"])
        self.assertIn("$gt", call_query["last_heartbeat_at"]["$not"])

    # ========================================================
    # REQUIREMENT 2: GENUINELY STALE JOB RECOVERED SAFELY
    # ========================================================

    @patch("app.services.scan_job_service.COLLECTION")
    def test_genuinely_stale_job_recovered_safely_retry_and_failed(self, mock_col):
        """
        Genuinely stale jobs (stopped progressing, crashed workers) are recovered.
        If attempts remain: RUNNING -> RETRYING.
        If attempts exhausted: RUNNING -> FAILED with active_job_key cleared.
        """
        now = datetime.now(timezone.utc)
        old_time = now - timedelta(minutes=20)

        # Subcase A: Attempts remain (attempts=1, max_attempts=3) -> retrying
        stale_job_retry = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "account_id": self.account_id,
            "status": STATUS_RUNNING,
            "started_at": old_time,
            "updated_at": old_time,
            "last_heartbeat_at": old_time,
            "attempts": 1,
            "max_attempts": 3,
        }
        mock_col.find_one.side_effect = [stale_job_retry, None]
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "status": STATUS_RETRYING,
        }

        result = recover_stale_scan_jobs(stale_after_seconds=600)
        self.assertEqual(result["recovered"], 1)
        self.assertEqual(result["failed"], 0)

        # Verify atomic update updated to retrying and did not clear active_job_key
        update_args = mock_col.find_one_and_update.call_args[0][1]
        self.assertEqual(update_args["$set"]["status"], STATUS_RETRYING)
        self.assertNotIn("active_job_key", update_args["$set"])

        # Subcase B: Attempts exhausted (attempts=3, max_attempts=3) -> failed
        stale_job_fail = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "account_id": self.account_id,
            "status": STATUS_RUNNING,
            "started_at": old_time,
            "updated_at": old_time,
            "last_heartbeat_at": old_time,
            "attempts": 3,
            "max_attempts": 3,
        }
        mock_col.find_one.side_effect = [stale_job_fail, None]
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "status": STATUS_FAILED,
        }

        result_fail = recover_stale_scan_jobs(stale_after_seconds=600)
        self.assertEqual(result_fail["recovered"], 0)
        self.assertEqual(result_fail["failed"], 1)

        # Verify terminal failure cleared active_job_key
        update_args_fail = mock_col.find_one_and_update.call_args[0][1]
        self.assertEqual(update_args_fail["$set"]["status"], STATUS_FAILED)
        self.assertIsNone(update_args_fail["$set"]["active_job_key"])

    # ========================================================
    # REQUIREMENT 3: CONCURRENT HEARTBEAT PREVENTS OVERWRITING
    # ========================================================

    @patch("app.services.scan_job_service.COLLECTION")
    def test_concurrent_heartbeat_prevents_stale_recovery_claiming_job(self, mock_col):
        """
        If a concurrent worker refreshes the heartbeat between find_one and find_one_and_update,
        the optimistic atomic filter fails to match, find_one_and_update returns None,
        and stale recovery does NOT mark the job stale.
        """
        now = datetime.now(timezone.utc)
        old_time = now - timedelta(minutes=15)

        candidate_stale_job = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "account_id": self.account_id,
            "status": STATUS_RUNNING,
            "started_at": old_time,
            "updated_at": old_time,
            "last_heartbeat_at": old_time,
            "attempts": 1,
            "max_attempts": 3,
        }
        # First call finds candidate, subsequent call returns None
        mock_col.find_one.side_effect = [candidate_stale_job, None]

        # Because concurrent worker refreshed heartbeat, atomic condition fails -> returns None
        mock_col.find_one_and_update.return_value = None

        result = recover_stale_scan_jobs(stale_after_seconds=600)

        # Job was NOT recovered and NOT failed because concurrent heartbeat protected it
        self.assertEqual(result["recovered"], 0)
        self.assertEqual(result["failed"], 0)

        # Verify atomic update filter included freshness checks
        filter_used = mock_col.find_one_and_update.call_args[0][0]
        self.assertEqual(filter_used["_id"], ObjectId(self.job_id))
        self.assertEqual(filter_used["organization_id"], self.org_id)
        self.assertEqual(filter_used["status"], STATUS_RUNNING)
        self.assertIn("last_heartbeat_at", filter_used)
        self.assertIn("updated_at", filter_used)

    # ========================================================
    # REQUIREMENT 4: LOCK OWNERSHIP & TENANT ISOLATION
    # ========================================================

    @patch("app.services.scan_job_service.COLLECTION")
    def test_stale_recovery_preserves_lock_ownership_and_tenant_isolation(self, mock_col):
        """
        Stale recovery must match only the specific job _id and organization_id.
        It must never modify or release another tenant's lock document.
        """
        now = datetime.now(timezone.utc)
        old_time = now - timedelta(minutes=20)
        tenant_a = "org-tenant-alpha"
        job_a_id = ObjectId()

        stale_job_a = {
            "_id": job_a_id,
            "organization_id": tenant_a,
            "account_id": "acc-alpha",
            "active_job_key": f"{tenant_a}:acc-alpha",
            "status": STATUS_RUNNING,
            "started_at": old_time,
            "updated_at": old_time,
            "attempts": 3,
            "max_attempts": 3,
        }

        mock_col.find_one.side_effect = [stale_job_a, None]
        mock_col.find_one_and_update.return_value = {
            "_id": job_a_id,
            "status": STATUS_FAILED,
        }

        result = recover_stale_scan_jobs(stale_after_seconds=600)
        self.assertEqual(result["failed"], 1)

        # Verify update filter was tenant-scoped
        filter_used = mock_col.find_one_and_update.call_args[0][0]
        self.assertEqual(filter_used["_id"], job_a_id)
        self.assertEqual(filter_used["organization_id"], tenant_a)
        self.assertNotEqual(filter_used["organization_id"], "org-tenant-beta")

    # ========================================================
    # REQUIREMENT 5: INDEX FAILURE PREVENTS SCAN EXECUTION
    # ========================================================

    def test_index_initialization_failure_prevents_manual_and_scheduled_scans(self):
        """
        When unique index verification fails:
        1. create_scan_job raises ScanLockPrerequisiteError
        2. acquire_scan_lock returns None
        3. claim_next_scan_job returns None
        4. run_cloud_monitor returns []
        5. POST /scan-jobs returns HTTP 503
        """
        set_scan_job_locking_ready(False)

        # 1. create_scan_job rejects execution
        with self.assertRaises(ScanLockPrerequisiteError) as ctx:
            create_scan_job(
                organization_id=self.org_id,
                user_id=self.user_id,
                account_id=self.account_id,
            )
        self.assertIn("Distributed locking index prerequisite is not verified", str(ctx.exception))

        # 2. acquire_scan_lock rejects lock acquisition
        lock = acquire_scan_lock(
            organization_id=self.org_id,
            account_id=self.account_id,
            user_id=self.user_id,
        )
        self.assertIsNone(lock)

        # 3. claim_next_scan_job rejects worker claim
        claimed = claim_next_scan_job(worker_id="worker-test-1")
        self.assertIsNone(claimed)

        # 4. run_cloud_monitor aborts cycle
        scans = run_cloud_monitor()
        self.assertEqual(scans, [])

        # 5. POST /scan-jobs API returns 503
        from app.services.tenant_context import TenantContext, require_analyst_or_above
        client = TestClient(app)
        mock_user = {
            "_id": self.user_id,
            "organization": self.org_id,
            "role": "admin",
        }
        mock_context = TenantContext(
            organization_id=self.org_id,
            user_id=self.user_id,
            role="admin",
            status="active",
            email="admin@test.local",
            membership={"role": "admin", "status": "active"},
        )
        app.dependency_overrides[verify_token] = lambda: mock_user
        app.dependency_overrides[require_analyst_or_above] = lambda: mock_context

        try:
            with patch("app.api.scan_jobs.get_account") as mock_get_acc:
                mock_get_acc.return_value = {
                    "_id": self.account_id,
                    "organization_id": self.org_id,
                    "status": "connected",
                }
                res = client.post(f"/scan-jobs?account_id={self.account_id}")
                self.assertEqual(res.status_code, 503)
                err_text = res.json().get("message") or res.json().get("detail", "")
                self.assertIn("Distributed locking index prerequisite is not verified", err_text)
        finally:
            app.dependency_overrides.clear()
            set_scan_job_locking_ready(True)

    # ========================================================
    # REQUIREMENT 6: SCHEDULER CANNOT START SCAN BEFORE INDEX READY
    # ========================================================

    def test_scheduler_cannot_start_scan_before_index_readiness(self):
        """
        When the locking index is unverified:
        1. start_scheduler does NOT add the aws_security_monitor job.
        2. get_monitoring_status reports locking_prerequisite_healthy: False and degraded status.
        3. Once verified, aws_security_monitor is added and status becomes healthy.
        """
        # Step 1: Unverified state
        set_scan_job_locking_ready(False)
        stop_scheduler()

        # Start scheduler with unverified locking
        start_scheduler(interval_minutes=30)
        status_unverified = get_monitoring_status()

        self.assertFalse(status_unverified["locking_prerequisite_healthy"])
        self.assertEqual(status_unverified["status"], "degraded_locking_unavailable")
        self.assertIn("locking_message", status_unverified)
        self.assertIsNone(scheduler.get_job("aws_security_monitor"))

        stop_scheduler()

        # Step 2: Verified state
        set_scan_job_locking_ready(True)
        start_scheduler(interval_minutes=30)
        status_verified = get_monitoring_status()

        self.assertTrue(status_verified["locking_prerequisite_healthy"])
        self.assertEqual(status_verified["status"], "healthy")
        self.assertIsNotNone(scheduler.get_job("aws_security_monitor"))

        stop_scheduler()

    # ========================================================
    # REQUIREMENT 7: NORMAL LIFECYCLE & WORKER OPERATIONS
    # ========================================================

    @patch("app.services.scan_job_service.COLLECTION")
    def test_normal_startup_scan_creation_worker_lifecycle(self, mock_col):
        """
        When indexes are verified, normal scan creation, claiming, stage updating,
        heartbeat refreshing, lock acquisition, and lock release work flawlessly.
        """
        set_scan_job_locking_ready(True)
        now = datetime.now(timezone.utc)

        # 1. create_scan_job
        mock_col.find_one.return_value = None
        mock_col.insert_one.return_value = MagicMock(inserted_id=ObjectId(self.job_id))

        job = create_scan_job(
            organization_id=self.org_id,
            user_id=self.user_id,
            account_id=self.account_id,
        )
        self.assertIsNotNone(job)
        self.assertEqual(job["status"], STATUS_QUEUED)
        self.assertEqual(job["active_job_key"], f"{self.org_id}:{self.account_id}")

        # 2. claim_scan_job
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "current_stage": STAGE_INITIALIZING,
            "last_heartbeat_at": now,
            "updated_at": now,
        }
        claimed = claim_scan_job(
            job_id=self.job_id,
            organization_id=self.org_id,
            worker_id="worker-test-normal",
        )
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed["status"], STATUS_RUNNING)

        # 3. update_scan_job_heartbeat
        heartbeat_time = now + timedelta(seconds=30)
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "last_heartbeat_at": heartbeat_time,
            "updated_at": heartbeat_time,
        }
        refreshed = update_scan_job_heartbeat(
            job_id=self.job_id,
            organization_id=self.org_id,
            worker_id="worker-test-normal",
        )
        self.assertIsNotNone(refreshed)
        self.assertEqual(refreshed["last_heartbeat_at"], heartbeat_time)

        # 4. update_job_stage
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "current_stage": STAGE_INGESTING_RESOURCES,
            "last_heartbeat_at": heartbeat_time,
            "updated_at": heartbeat_time,
        }
        staged = update_job_stage(
            job_id=self.job_id,
            organization_id=self.org_id,
            stage=STAGE_INGESTING_RESOURCES,
            status="running",
        )
        self.assertIsNotNone(staged)
        self.assertEqual(staged["current_stage"], STAGE_INGESTING_RESOURCES)

        # 5. acquire_scan_lock and release_scan_lock
        mock_col.insert_one.return_value = MagicMock(inserted_id=ObjectId())
        lock = acquire_scan_lock(
            organization_id=self.org_id,
            account_id=self.account_id,
            user_id=self.user_id,
        )
        self.assertIsNotNone(lock)
        self.assertEqual(lock["status"], STATUS_RUNNING)

        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(lock["_id"]),
            "organization_id": self.org_id,
            "status": STATUS_COMPLETED,
            "active_job_key": None,
        }
        released = release_scan_lock(
            lock_id=lock["_id"],
            organization_id=self.org_id,
            success=True,
            scan_id="scan-xyz-123",
        )
        self.assertIsNotNone(released)
        self.assertEqual(released["status"], STATUS_COMPLETED)
        self.assertIsNone(released["active_job_key"])


if __name__ == "__main__":
    unittest.main()
