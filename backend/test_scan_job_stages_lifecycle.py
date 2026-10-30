# ============================================================
# CloudGuardAI - Scan Job Stages Lifecycle & Progress Tests
# Production Regression & Tenant Isolation Validation
# ============================================================

from datetime import datetime, timezone
import unittest
from unittest.mock import patch, MagicMock
from bson import ObjectId

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.services.scan_job_service import (
    COLLECTION,
    STATUS_QUEUED,
    STATUS_RUNNING,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_RETRYING,
    STAGE_INITIALIZING,
    STAGE_INGESTING_RESOURCES,
    STAGE_EVALUATING_RULES,
    STAGE_AI_CORRELATION,
    STAGE_STORING_FINDINGS,
    STAGE_COMPLETED,
    STAGE_FAILED,
    ORDERED_STAGES,
    create_scan_job,
    claim_scan_job,
    update_job_stage,
    complete_scan_job,
    fail_scan_job,
    get_scan_job_progress,
    get_latest_scan_job_progress,
    _sanitize_error_message,
)
from app.api.scan_jobs import router as scan_jobs_router
from app.services.tenant_context import (
    TenantContext,
    get_tenant_context,
    require_analyst_or_above,
)


class TestScanJobStagesLifecycle(unittest.TestCase):
    """
    Validates genuine backend-driven scan stages, progress tracking,
    tenant isolation, and safe error handling.
    """

    def setUp(self):
        self.org_id = "org_enterprise_tenant_1"
        self.user_id = "user_sec_analyst_1"
        self.job_id = str(ObjectId())
        self.account_id = str(ObjectId())
        self.aws_account_id = "123456789012"

    # ========================================================
    # 1. ERROR SANITIZATION TESTS
    # ========================================================

    def test_sanitize_error_message_redacts_credentials(self):
        raw = "Error assuming role: AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY and Token=AQoDYXdzEJr12345"
        sanitized = _sanitize_error_message(raw)
        self.assertNotIn("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", sanitized)
        self.assertNotIn("AQoDYXdzEJr12345", sanitized)
        self.assertIn("[REDACTED]", sanitized)

    def test_sanitize_error_message_handles_empty_and_none(self):
        self.assertEqual(_sanitize_error_message(None), "Scan failed")
        self.assertEqual(_sanitize_error_message(""), "Scan failed")
        self.assertEqual(_sanitize_error_message("   "), "Scan failed")

    # ========================================================
    # 2. STAGE TRANSITIONS & PROGRESS TELEMETRY
    # ========================================================

    @patch("app.services.scan_job_service.COLLECTION")
    def test_claim_job_transitions_to_initializing_stage(self, mock_col):
        """Claiming a job transitions status to RUNNING and current_stage to INITIALIZING."""
        now = datetime.now(timezone.utc)
        mock_raw = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "current_stage": STAGE_INITIALIZING,
            "stages": {
                STAGE_INITIALIZING: {
                    "status": "running",
                    "started_at": now,
                    "completed_at": None,
                }
            },
            "attempts": 1,
            "started_at": now,
        }
        mock_col.find_one_and_update.return_value = mock_raw

        claimed = claim_scan_job(
            job_id=self.job_id,
            organization_id=self.org_id,
            worker_id="worker-test-1",
        )

        self.assertIsNotNone(claimed)
        self.assertEqual(claimed["status"], STATUS_RUNNING)
        self.assertEqual(claimed["current_stage"], STAGE_INITIALIZING)

        # Verify update payload
        args, kwargs = mock_col.find_one_and_update.call_args
        update_set = args[1]["$set"]
        self.assertEqual(update_set["current_stage"], STAGE_INITIALIZING)
        self.assertEqual(update_set[f"stages.{STAGE_INITIALIZING}"]["status"], "running")

    @patch("app.services.scan_job_service.COLLECTION")
    def test_update_job_stage_ingesting_resources(self, mock_col):
        """Updating stage to INGESTING_RESOURCES records counts without fabricating values."""
        now = datetime.now(timezone.utc)
        resource_counts = {"ec2": 3, "s3": 5, "iam": 10, "rds": 2}
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "current_stage": STAGE_INGESTING_RESOURCES,
            "resource_counts": resource_counts,
            "total_resources": 20,
        }

        updated = update_job_stage(
            job_id=self.job_id,
            organization_id=self.org_id,
            stage=STAGE_INGESTING_RESOURCES,
            status="completed",
            metadata={
                "resource_counts": resource_counts,
                "total_resources": 20,
            },
        )

        self.assertIsNotNone(updated)
        args, _ = mock_col.find_one_and_update.call_args
        set_fields = args[1]["$set"]
        self.assertEqual(set_fields["current_stage"], STAGE_INGESTING_RESOURCES)
        self.assertEqual(set_fields[f"stages.{STAGE_INGESTING_RESOURCES}.status"], "completed")
        self.assertEqual(set_fields["resource_counts"], resource_counts)
        self.assertEqual(set_fields["total_resources"], 20)

    @patch("app.services.scan_job_service.COLLECTION")
    def test_update_job_stage_ai_correlation_skipped(self, mock_col):
        """When AI processing is disabled/unconfigured, stage is accurately marked skipped."""
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "current_stage": STAGE_AI_CORRELATION,
            "stages": {
                STAGE_AI_CORRELATION: {
                    "status": "skipped",
                    "ai_enabled": False,
                    "reason": "AI correlation not configured or skipped",
                }
            },
        }

        updated = update_job_stage(
            job_id=self.job_id,
            organization_id=self.org_id,
            stage=STAGE_AI_CORRELATION,
            status="skipped",
            metadata={
                "ai_enabled": False,
                "reason": "AI correlation not configured or skipped",
            },
        )

        self.assertIsNotNone(updated)
        args, _ = mock_col.find_one_and_update.call_args
        set_fields = args[1]["$set"]
        self.assertEqual(set_fields[f"stages.{STAGE_AI_CORRELATION}.status"], "skipped")
        self.assertFalse(set_fields[f"stages.{STAGE_AI_CORRELATION}.ai_enabled"])
        self.assertIn("skipped", set_fields[f"stages.{STAGE_AI_CORRELATION}.reason"])

    @patch("app.services.scan_job_service.COLLECTION")
    def test_complete_scan_job_marks_terminal_stage(self, mock_col):
        """Completing a job sets current_stage to COMPLETED and records metrics."""
        scan_id = str(ObjectId())
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_COMPLETED,
            "current_stage": STAGE_COMPLETED,
            "scan_id": scan_id,
            "total_resources": 15,
            "findings_count": 4,
        }

        completed = complete_scan_job(
            job_id=self.job_id,
            organization_id=self.org_id,
            scan_id=scan_id,
            total_resources=15,
            findings_count=4,
        )

        self.assertIsNotNone(completed)
        args, _ = mock_col.find_one_and_update.call_args
        set_fields = args[1]["$set"]
        self.assertEqual(set_fields["status"], STATUS_COMPLETED)
        self.assertEqual(set_fields["current_stage"], STAGE_COMPLETED)
        self.assertEqual(set_fields["total_resources"], 15)
        self.assertEqual(set_fields["findings_count"], 4)

    @patch("app.services.scan_job_service.COLLECTION")
    def test_fail_scan_job_records_failed_stage(self, mock_col):
        """Permanent failure stamps failed stage and sanitized error message."""
        mock_col.find_one.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "current_stage": STAGE_INGESTING_RESOURCES,
            "attempts": 3,
            "max_attempts": 3,
        }
        mock_col.find_one_and_update.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
            "status": STATUS_FAILED,
            "current_stage": STAGE_FAILED,
        }

        failed = fail_scan_job(
            job_id=self.job_id,
            organization_id=self.org_id,
            error_message="Access Denied reading S3 buckets",
            failed_stage=STAGE_INGESTING_RESOURCES,
        )

        self.assertIsNotNone(failed)
        args, _ = mock_col.find_one_and_update.call_args
        set_fields = args[1]["$set"]
        self.assertEqual(set_fields["status"], STATUS_FAILED)
        self.assertEqual(set_fields["current_stage"], STAGE_FAILED)
        self.assertEqual(set_fields[f"stages.{STAGE_INGESTING_RESOURCES}.status"], "failed")

    # ========================================================
    # 3. GET SCAN JOB PROGRESS TELEMETRY
    # ========================================================

    @patch("app.services.scan_job_service.get_scan_job")
    def test_get_scan_job_progress_structure(self, mock_get):
        """Progress helper returns all 5 ordered stages with accurate status."""
        now = datetime.now(timezone.utc)
        mock_get.return_value = {
            "_id": self.job_id,
            "organization_id": self.org_id,
            "status": STATUS_RUNNING,
            "current_stage": STAGE_INGESTING_RESOURCES,
            "account_id": self.account_id,
            "aws_account_id": self.aws_account_id,
            "stages": {
                STAGE_INITIALIZING: {
                    "status": "completed",
                    "started_at": now,
                    "completed_at": now,
                },
                STAGE_INGESTING_RESOURCES: {
                    "status": "running",
                    "started_at": now,
                },
            },
            "resource_counts": {"s3": 3},
            "total_resources": 3,
            "findings_count": None,
            "started_at": now,
        }

        progress = get_scan_job_progress(
            job_id=self.job_id,
            organization_id=self.org_id,
        )

        self.assertIsNotNone(progress)
        self.assertEqual(progress["job_status"], STATUS_RUNNING)
        self.assertEqual(progress["current_stage"], STAGE_INGESTING_RESOURCES)
        self.assertEqual(progress["total_resources"], 3)
        self.assertIsNone(progress["findings_count"])

        stage_names = [s["name"] for s in progress["stages"]]
        self.assertEqual(stage_names, ORDERED_STAGES)

        # Stage 1 should be completed
        self.assertEqual(progress["stages"][0]["status"], "completed")
        # Stage 2 should be running
        self.assertEqual(progress["stages"][1]["status"], "running")
        # Subsequent stages should be pending
        self.assertEqual(progress["stages"][2]["status"], "pending")

    # ========================================================
    # 4. REST PROGRESS API & TENANT ISOLATION
    # ========================================================

    @patch("app.api.scan_jobs.get_scan_job_progress")
    def test_progress_api_success(self, mock_progress):
        """GET /scan-jobs/{id}/progress returns telemetry for authenticated tenant."""
        mock_progress.return_value = {
            "status": "success",
            "job_id": self.job_id,
            "job_status": "running",
            "current_stage": STAGE_INGESTING_RESOURCES,
            "stages": [],
            "total_resources": 12,
        }

        app = FastAPI()
        app.include_router(scan_jobs_router)

        # Override auth dependency
        app.dependency_overrides[get_tenant_context] = lambda: TenantContext(
            user_id=self.user_id,
            organization_id=self.org_id,
            role="analyst",
            status="active",
            email="analyst@tenant.com",
            membership={},
        )

        client = TestClient(app)
        resp = client.get(f"/scan-jobs/{self.job_id}/progress")

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["job_id"], self.job_id)
        self.assertEqual(data["current_stage"], STAGE_INGESTING_RESOURCES)
        self.assertEqual(data["total_resources"], 12)

    @patch("app.api.scan_jobs.get_scan_job_progress")
    def test_progress_api_cross_tenant_isolation(self, mock_progress):
        """GET /scan-jobs/{id}/progress returns 404 for another tenant's job."""
        # Returns None because job does not belong to caller's org
        mock_progress.return_value = None

        app = FastAPI()
        app.include_router(scan_jobs_router)

        app.dependency_overrides[get_tenant_context] = lambda: TenantContext(
            user_id=self.user_id,
            organization_id="org_different_tenant",
            role="analyst",
            status="active",
            email="other@tenant.com",
            membership={},
        )

        client = TestClient(app)
        resp = client.get(f"/scan-jobs/{self.job_id}/progress")

        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()["detail"], "Scan job not found.")

    @patch("app.services.scan_job_service.COLLECTION")
    @patch("app.services.scan_job_service.get_scan_job_progress")
    def test_get_latest_scan_job_progress_success(self, mock_get_progress, mock_col):
        """get_latest_scan_job_progress finds most recent job for tenant and returns its progress."""
        mock_col.find_one.return_value = {
            "_id": ObjectId(self.job_id),
            "organization_id": self.org_id,
        }
        mock_get_progress.return_value = {
            "status": "success",
            "job_id": self.job_id,
            "job_status": "running",
            "current_stage": STAGE_INGESTING_RESOURCES,
        }

        result = get_latest_scan_job_progress(organization_id=self.org_id)
        self.assertIsNotNone(result)
        self.assertEqual(result["job_id"], self.job_id)
        mock_get_progress.assert_called_once_with(
            job_id=self.job_id,
            organization_id=self.org_id,
        )

    @patch("app.api.scan_jobs.get_latest_scan_job_progress")
    def test_latest_progress_api_success(self, mock_latest):
        """GET /scan-jobs/latest/progress returns latest progress for authenticated tenant."""
        mock_latest.return_value = {
            "status": "success",
            "job_id": self.job_id,
            "job_status": "completed",
            "current_stage": STAGE_COMPLETED,
            "total_resources": 15,
            "findings_count": 3,
        }

        app = FastAPI()
        app.include_router(scan_jobs_router)

        app.dependency_overrides[get_tenant_context] = lambda: TenantContext(
            user_id=self.user_id,
            organization_id=self.org_id,
            role="analyst",
            status="active",
            email="analyst@tenant.com",
            membership={},
        )

        client = TestClient(app)
        resp = client.get("/scan-jobs/latest/progress")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["job_id"], self.job_id)
        self.assertEqual(data["total_resources"], 15)

    @patch("app.api.scan_jobs.get_latest_scan_job_progress")
    def test_latest_progress_api_empty_when_no_jobs(self, mock_latest):
        """GET /scan-jobs/latest/progress returns status: empty when organization has no scans."""
        mock_latest.return_value = None

        app = FastAPI()
        app.include_router(scan_jobs_router)

        app.dependency_overrides[get_tenant_context] = lambda: TenantContext(
            user_id=self.user_id,
            organization_id=self.org_id,
            role="analyst",
            status="active",
            email="analyst@tenant.com",
            membership={},
        )

        client = TestClient(app)
        resp = client.get("/scan-jobs/latest/progress")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "empty")
        self.assertIsNone(data["progress"])


if __name__ == "__main__":
    unittest.main()

