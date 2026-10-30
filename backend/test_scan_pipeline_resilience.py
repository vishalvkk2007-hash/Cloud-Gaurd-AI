# ============================================================
# CloudGuardAI - Scan Pipeline Resilience & Regression Tests
# Verification of Datetime Resilience, Safe Retries & Telemetry
# ============================================================

from datetime import datetime, timezone, timedelta
import unittest
from unittest.mock import MagicMock, patch
from bson import ObjectId

from app.services.scan_job_service import (
    _ensure_utc,
    _serialize_job,
    _sanitize_error_message,
    get_scan_job_progress,
    cancel_scan_job,
    STATUS_QUEUED,
    STATUS_RUNNING,
    STATUS_FAILED,
    STATUS_COMPLETED,
    STATUS_RETRYING,
    STAGE_INITIALIZING,
    ORDERED_STAGES,
)


class TestScanPipelineResilience(unittest.TestCase):
    """
    Regression test suite ensuring scan job serialization, datetime arithmetic,
    progress polling, safe cancellation, and finding isolation never regress.
    """

    def test_ensure_utc_normalizes_naive_and_aware_datetimes(self):
        # None returns None
        self.assertIsNone(_ensure_utc(None))

        # Naive datetime is stamped with UTC timezone
        naive_dt = datetime(2026, 10, 24, 10, 5, 14, 500000)
        aware_dt = _ensure_utc(naive_dt)
        self.assertIsNotNone(aware_dt)
        self.assertEqual(aware_dt.tzinfo, timezone.utc)
        self.assertEqual(aware_dt.year, 2026)
        self.assertEqual(aware_dt.month, 10)
        self.assertEqual(aware_dt.day, 24)

        # Aware datetime in non-UTC is converted to UTC
        tz_plus5 = timezone(timedelta(hours=5))
        offset_dt = datetime(2026, 10, 24, 15, 35, 14, tzinfo=tz_plus5)
        converted = _ensure_utc(offset_dt)
        self.assertEqual(converted.tzinfo, timezone.utc)
        self.assertEqual(converted.hour, 10)
        self.assertEqual(converted.minute, 35)

    def test_serialize_job_handles_naive_started_at_without_type_error(self):
        """
        Regression: MongoDB BSON decodes to offset-naive datetimes.
        _serialize_job must never raise:
        TypeError: can't subtract offset-naive and offset-aware datetimes.
        """
        naive_started = datetime.now()
        job = {
            "_id": ObjectId(),
            "status": STATUS_RUNNING,
            "started_at": naive_started,  # naive datetime as loaded from MongoDB
            "completed_at": None,
        }

        serialized = _serialize_job(job)
        self.assertIsNotNone(serialized)
        self.assertIn("duration_seconds", serialized)
        self.assertIsInstance(serialized["duration_seconds"], float)
        self.assertGreaterEqual(serialized["duration_seconds"], 0.0)

    def test_serialize_job_handles_completed_job_duration(self):
        start = datetime(2026, 10, 24, 10, 0, 0)
        end = datetime(2026, 10, 24, 10, 2, 30)
        job = {
            "_id": ObjectId(),
            "status": STATUS_COMPLETED,
            "started_at": start,
            "completed_at": end,
        }

        serialized = _serialize_job(job)
        self.assertEqual(serialized["duration_seconds"], 150.0)

    @patch("app.services.scan_job_service.get_scan_job")
    def test_get_scan_job_progress_handles_running_job_with_naive_datetime(self, mock_get_job):
        naive_started = datetime(2026, 10, 24, 10, 15, 0)
        mock_get_job.return_value = {
            "_id": "6adc82d852f4803bb8642893",
            "organization_id": "org-test-1",
            "account_id": "acc-test-1",
            "aws_account_id": "138218764724",
            "status": STATUS_RUNNING,
            "current_stage": STAGE_INITIALIZING,
            "stages": {
                STAGE_INITIALIZING: {
                    "status": "running",
                    "started_at": naive_started,
                    "completed_at": None,
                }
            },
            "resource_counts": {},
            "total_resources": 0,
            "findings_count": None,
            "attempts": 1,
            "max_attempts": 3,
            "started_at": naive_started,
            "completed_at": None,
            "failed_at": None,
        }

        progress = get_scan_job_progress("6adc82d852f4803bb8642893", "org-test-1")
        self.assertIsNotNone(progress)
        self.assertEqual(progress["status"], "success")
        self.assertEqual(progress["job_status"], STATUS_RUNNING)
        self.assertEqual(progress["current_stage"], STAGE_INITIALIZING)
        self.assertEqual(progress["total_resources"], 0)
        self.assertIsNone(progress["findings_count"])
        self.assertIsInstance(progress["duration_seconds"], float)
        self.assertEqual(len(progress["stages"]), len(ORDERED_STAGES))

    @patch("app.services.scan_job_service.COLLECTION")
    def test_cancel_scan_job_releases_active_key_and_marks_failed(self, mock_coll):
        job_id = str(ObjectId())
        org_id = "org-test-cancel"

        mock_coll.find_one_and_update.return_value = {
            "_id": ObjectId(job_id),
            "organization_id": org_id,
            "status": STATUS_FAILED,
            "error_message": "Scan job cancelled",
            "active_job_key": None,
        }

        res = cancel_scan_job(job_id, org_id)
        self.assertIsNotNone(res)
        self.assertEqual(res["status"], STATUS_FAILED)
        self.assertEqual(res["error_message"], "Scan job cancelled")

        # Verify atomic find_one_and_update query targets queued/retrying only
        mock_coll.find_one_and_update.assert_called_once()
        call_args = mock_coll.find_one_and_update.call_args
        query = call_args[0][0]
        self.assertEqual(query["organization_id"], org_id)
        self.assertEqual(query["status"]["$in"], [STATUS_QUEUED, STATUS_RETRYING])

    def test_sanitize_error_message_strips_sensitive_credentials(self):
        leak = "Access denied when using token=secret_long_bearer_auth_token_value_99999"
        sanitized = _sanitize_error_message(leak)
        self.assertNotIn("secret_long_bearer_auth_token_value_99999", sanitized)
        self.assertIn("[REDACTED]", sanitized)
