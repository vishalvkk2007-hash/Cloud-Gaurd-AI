# ============================================================
# CloudGuardAI - Unit & Integration Tests for Scan Worker Lifecycle
# Production Scan Worker Concurrency, Claims, Retries, and Recovery
# ============================================================

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from bson import ObjectId

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_NAME", "cloudguardai_test")

from app.services.scan_job_service import (
    STATUS_QUEUED,
    STATUS_RUNNING,
    STATUS_RETRYING,
    STATUS_COMPLETED,
    STATUS_FAILED,
    claim_next_scan_job,
    claim_scan_job,
    complete_scan_job,
    fail_scan_job,
    recover_stale_scan_jobs,
)
from app.services.scan_worker import (
    process_scan_job,
    run_background_worker,
)


class TestScanWorkerLifecycle(unittest.TestCase):
    """
    Test suite for background scan worker claiming, execution,
    retry backoff, permanent failure, and stale-job crash recovery.
    """

    def setUp(self):
        self.org_id = "org-test-enterprise"
        self.user_id = str(ObjectId())
        self.account_id = str(ObjectId())
        self.aws_account_id = "123456789012"
        self.job_id = str(ObjectId())
        self.worker_id = "worker-unit-test-1"

    # ========================================================
    # 1. ATOMIC CLAIM_NEXT_SCAN_JOB
    # ========================================================

    @patch("app.services.scan_job_service.COLLECTION")
    def test_claim_next_scan_job_queued_success(self, mock_col):
        """Worker atomically claims an available queued job."""
        now = datetime.now(timezone.utc)
        mock_raw = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "user_id": self.user_id,
            "account_id": self.account_id,
            "aws_account_id": self.aws_account_id,
            "status": STATUS_RUNNING,
            "attempts": 1,
            "max_attempts": 3,
            "worker_id": self.worker_id,
            "queued_at": now - timedelta(seconds=10),
            "started_at": now,
        }
        mock_col.find_one_and_update.return_value = mock_raw

        claimed = claim_next_scan_job(worker_id=self.worker_id)

        self.assertIsNotNone(claimed)
        self.assertEqual(claimed["_id"], self.job_id)
        self.assertEqual(claimed["status"], STATUS_RUNNING)
        self.assertEqual(claimed["worker_id"], self.worker_id)
        self.assertEqual(claimed["attempts"], 1)

        # Verify query and update structure
        mock_col.find_one_and_update.assert_called_once()
        args, kwargs = mock_col.find_one_and_update.call_args
        query = args[0]
        update = args[1]
        self.assertIn("$or", query)
        self.assertEqual(update["$set"]["status"], STATUS_RUNNING)
        self.assertEqual(update["$inc"]["attempts"], 1)
        self.assertEqual(kwargs.get("sort"), [("queued_at", 1), ("created_at", 1)])

    @patch("app.services.scan_job_service.COLLECTION")
    def test_claim_next_scan_job_empty_queue(self, mock_col):
        """Returns None cleanly when no eligible job is available."""
        mock_col.find_one_and_update.return_value = None

        claimed = claim_next_scan_job(worker_id=self.worker_id)
        self.assertIsNone(claimed)

    def test_claim_next_scan_job_invalid_worker_id(self):
        """Returns None when worker_id is blank or invalid."""
        self.assertIsNone(claim_next_scan_job(worker_id=""))
        self.assertIsNone(claim_next_scan_job(worker_id=None))

    # ========================================================
    # 2. RETRY AND PERMANENT FAILURE
    # ========================================================

    @patch("app.services.scan_job_service.COLLECTION")
    def test_fail_scan_job_under_max_attempts_transitions_to_retrying(self, mock_col):
        """Job transitions to retrying with exponential backoff when attempts remain."""
        now = datetime.now(timezone.utc)
        mock_col.find_one.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "attempts": 1,
            "max_attempts": 3,
        }
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RETRYING,
            "attempts": 1,
            "max_attempts": 3,
            "worker_id": None,
            "error_message": "Rate exceeded",
        }

        res = fail_scan_job(
            job_id=self.job_id,
            organization_id=self.org_id,
            error_message="Rate exceeded",
        )

        self.assertIsNotNone(res)
        self.assertEqual(res["status"], STATUS_RETRYING)
        self.assertIsNone(res["worker_id"])

        # Check update arguments
        args, kwargs = mock_col.find_one_and_update.call_args
        update_set = args[1]["$set"]
        self.assertEqual(update_set["status"], STATUS_RETRYING)
        self.assertIn("next_retry_at", update_set)
        self.assertIsNone(update_set["worker_id"])

    @patch("app.services.scan_job_service.COLLECTION")
    def test_fail_scan_job_exhausted_attempts_transitions_to_failed(self, mock_col):
        """Job transitions to failed permanently when attempts equal max_attempts."""
        mock_col.find_one.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "attempts": 3,
            "max_attempts": 3,
        }
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_FAILED,
            "attempts": 3,
            "max_attempts": 3,
            "active_job_key": None,
        }

        res = fail_scan_job(
            job_id=self.job_id,
            organization_id=self.org_id,
            error_message="Permanent permission error",
        )

        self.assertIsNotNone(res)
        self.assertEqual(res["status"], STATUS_FAILED)
        self.assertIsNone(res["active_job_key"])

    # ========================================================
    # 3. STALE JOB CRASH RECOVERY
    # ========================================================

    @patch("app.services.scan_job_service.COLLECTION")
    def test_recover_stale_scan_jobs(self, mock_col):
        """Recovers jobs abandoned in RUNNING status due to worker crash or termination."""
        stale_time = datetime.now(timezone.utc) - timedelta(minutes=15)
        stale_job = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "started_at": stale_time,
            "attempts": 1,
            "max_attempts": 3,
        }
        # First call finds stale job, second call returns None to exit loop
        mock_col.find_one.side_effect = [stale_job, None]
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "status": STATUS_RETRYING,
        }

        result = recover_stale_scan_jobs(stale_after_seconds=600)

        self.assertEqual(result["recovered"], 1)
        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["stale_after_seconds"], 600)

    # ========================================================
    # 4. PROCESS_SCAN_JOB EXECUTION FLOW
    # ========================================================

    @patch("app.services.scan_worker.complete_scan_job")
    @patch("app.services.scan_worker.scan_aws")
    @patch("app.services.scan_worker.claim_scan_job")
    @patch("app.services.scan_worker.get_scan_job")
    def test_process_scan_job_success(
        self,
        mock_get,
        mock_claim,
        mock_scan_aws,
        mock_complete,
    ):
        """End-to-end process_scan_job successfully executes scan and completes job."""
        mock_get.return_value = {
            "_id": self.job_id,
            "organization_id": self.org_id,
            "account_id": self.account_id,
            "user_id": self.user_id,
            "status": STATUS_QUEUED,
        }
        mock_claim.return_value = {
            "_id": self.job_id,
            "organization_id": self.org_id,
            "account_id": self.account_id,
            "user_id": self.user_id,
            "status": STATUS_RUNNING,
            "attempts": 1,
        }
        scan_id = str(ObjectId())
        mock_scan_aws.return_value = {
            "status": "success",
            "scan": {"_id": scan_id, "score": 92},
        }
        mock_complete.return_value = {
            "_id": self.job_id,
            "status": STATUS_COMPLETED,
            "scan_id": scan_id,
        }

        res = process_scan_job(
            job_id=self.job_id,
            organization_id=self.org_id,
        )

        self.assertEqual(res["status"], "completed")
        self.assertIn("duration_sec", res)
        mock_scan_aws.assert_called_once_with(
            account_id=self.account_id,
            current_user={"_id": self.user_id, "organization": self.org_id},
            job_id=self.job_id,
        )
        mock_complete.assert_called_once_with(
            job_id=self.job_id,
            organization_id=self.org_id,
            scan_id=scan_id,
            total_resources=None,
            findings_count=None,
            resource_counts=None,
        )

    @patch("app.services.scan_worker.fail_scan_job")
    @patch("app.services.scan_worker.scan_aws")
    @patch("app.services.scan_worker.claim_scan_job")
    @patch("app.services.scan_worker.get_scan_job")
    def test_process_scan_job_aws_error_fails_gracefully(
        self,
        mock_get,
        mock_claim,
        mock_scan_aws,
        mock_fail,
    ):
        """When scan_aws raises an exception, the error is recorded and job fails/retries."""
        mock_get.return_value = {
            "_id": self.job_id,
            "organization_id": self.org_id,
            "account_id": self.account_id,
            "user_id": self.user_id,
            "status": STATUS_QUEUED,
        }
        mock_claim.return_value = {
            "_id": self.job_id,
            "organization_id": self.org_id,
            "account_id": self.account_id,
            "user_id": self.user_id,
            "status": STATUS_RUNNING,
            "attempts": 1,
        }
        mock_scan_aws.side_effect = RuntimeError("AWS Connection Timeout")
        mock_fail.return_value = {
            "_id": self.job_id,
            "status": STATUS_RETRYING,
            "error_message": "RuntimeError: AWS Connection Timeout",
        }

        res = process_scan_job(
            job_id=self.job_id,
            organization_id=self.org_id,
        )

        self.assertEqual(res["status"], STATUS_RETRYING)
        self.assertIn("error", res)
        self.assertIn("AWS Connection Timeout", res["error"])
        mock_fail.assert_called_once()

    # ========================================================
    # 5. RUN_BACKGROUND_WORKER COOPERATIVE SHUTDOWN
    # ========================================================

    @patch("app.services.scan_worker.recover_stale_scan_jobs")
    @patch("app.services.scan_worker.claim_next_scan_job")
    def test_run_background_worker_stop_event(
        self,
        mock_claim,
        mock_recover,
    ):
        """Worker stops cleanly when stop_event is set."""
        import threading
        stop_event = threading.Event()
        stop_event.set()  # Stop immediately

        # Should exit immediately without claiming
        run_background_worker(
            stop_event=stop_event,
            poll_interval=0.01,
            stale_check_interval=0.01,
        )

        mock_claim.assert_not_called()


if __name__ == "__main__":
    unittest.main()
