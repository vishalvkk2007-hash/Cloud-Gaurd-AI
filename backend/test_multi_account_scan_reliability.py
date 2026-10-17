# ============================================================
# CloudGuardAI - Multi-Account Scan Reliability Tests
# Task 4: Multi-Account Isolation, Failure Boundary, & Resolution Guards
# ============================================================

import os
import sys
import unittest
from datetime import datetime, timedelta
from unittest.mock import MagicMock, Mock, patch

from bson import ObjectId

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_NAME", "cloudguardai_test")

from app.models.finding import (
    WORKFLOW_OPEN,
    WORKFLOW_IN_PROGRESS,
    WORKFLOW_RESOLVED,
)
from app.models.remediation import STATUS_COMPLETED
from app.services.scan_job_service import (
    create_scan_job,
    get_scan_job,
    get_scan_jobs,
    claim_scan_job,
    complete_scan_job,
    fail_scan_job,
    STATUS_QUEUED,
    STATUS_RUNNING,
    STATUS_COMPLETED as JOB_COMPLETED,
    STATUS_FAILED as JOB_FAILED,
)
from app.services.scan_remediation_reconciler import reconcile_scan_remediations


class TestMultiAccountScanReliability(unittest.TestCase):
    """
    Validates Task 4 reliability requirements:
    1. Independent account processing without cross-account job blocking.
    2. Account-specific scan-job isolation and queries.
    3. Failure isolation (failures in account A do not cascade to account B).
    4. ExternalId passed correctly for role assumption.
    5. Prevention of finding resolution when service discovery failed.
    6. Prevention of finding resolution when specific resources were uninspected.
    """

    def setUp(self):
        self.org_id = "org-corp-777"
        self.user_id = str(ObjectId())

        self.account_a_id = str(ObjectId())
        self.account_b_id = str(ObjectId())
        self.aws_account_a = "111122223333"
        self.aws_account_b = "444455556666"

        self.base_time = datetime(2026, 10, 17, 10, 0, 0)
        self.scan_started_at = self.base_time + timedelta(minutes=10)
        self.scan_completed_at = self.base_time + timedelta(minutes=15)

    @patch("app.services.scan_job_service.COLLECTION")
    def test_independent_account_scan_jobs_concurrent(self, mock_col):
        """
        Two distinct AWS accounts in the same organization can both have active
        scan jobs simultaneously without blocking each other.
        """
        # Simulate Account A active check -> returns None (no existing job)
        mock_col.find_one.return_value = None
        mock_col.insert_one.return_value = MagicMock(acknowledged=True)

        job_a = create_scan_job(
            organization_id=self.org_id,
            user_id=self.user_id,
            account_id=self.account_a_id,
            aws_account_id=self.aws_account_a,
        )

        self.assertIsNotNone(job_a)
        self.assertEqual(job_a["account_id"], self.account_a_id)
        self.assertEqual(job_a["active_job_key"], f"{self.org_id}:{self.account_a_id}")

        # Account B can also be created concurrently in the same organization
        job_b = create_scan_job(
            organization_id=self.org_id,
            user_id=self.user_id,
            account_id=self.account_b_id,
            aws_account_id=self.aws_account_b,
        )

        self.assertIsNotNone(job_b)
        self.assertEqual(job_b["account_id"], self.account_b_id)
        self.assertEqual(job_b["active_job_key"], f"{self.org_id}:{self.account_b_id}")
        self.assertNotEqual(job_a["active_job_key"], job_b["active_job_key"])

    @patch("app.services.scan_job_service.COLLECTION")
    def test_duplicate_active_scan_blocked_per_account(self, mock_col):
        """
        Attempting to create a second concurrent scan for the SAME account raises ValueError.
        """
        mock_col.find_one.return_value = {
            "_id": ObjectId(),
            "organization_id": self.org_id,
            "account_id": self.account_a_id,
            "status": STATUS_QUEUED,
        }

        with self.assertRaises(ValueError) as ctx:
            create_scan_job(
                organization_id=self.org_id,
                user_id=self.user_id,
                account_id=self.account_a_id,
                aws_account_id=self.aws_account_a,
            )
        self.assertIn("already active", str(ctx.exception))

    @patch("app.services.scan_job_service.COLLECTION")
    def test_multi_account_failure_isolation(self, mock_col):
        """
        When scanning Account A fails, Account A's job records failure,
        while Account B's scan job completes successfully without interference.
        """
        job_a_id = ObjectId()
        job_b_id = ObjectId()

        # Fail Account A
        mock_col.find_one_and_update.return_value = {
            "_id": job_a_id,
            "organization_id": self.org_id,
            "account_id": self.account_a_id,
            "status": JOB_FAILED,
            "error_message": "STS AssumeRole failed: AccessDenied",
        }

        failed_job = fail_scan_job(
            job_id=str(job_a_id),
            organization_id=self.org_id,
            error_message="STS AssumeRole failed: AccessDenied",
        )
        self.assertEqual(failed_job["status"], JOB_FAILED)
        self.assertIn("AccessDenied", failed_job["error_message"])

        # Account B succeeds independently
        mock_col.find_one_and_update.return_value = {
            "_id": job_b_id,
            "organization_id": self.org_id,
            "account_id": self.account_b_id,
            "status": JOB_COMPLETED,
            "scan_id": "scan-acc-b-999",
        }

        completed_job = complete_scan_job(
            job_id=str(job_b_id),
            organization_id=self.org_id,
            scan_id="scan-acc-b-999",
        )
        self.assertEqual(completed_job["status"], JOB_COMPLETED)
        self.assertEqual(completed_job["scan_id"], "scan-acc-b-999")

    @patch("app.services.scan_remediation_reconciler.record_event")
    @patch("app.services.scan_remediation_reconciler.remediations_collection")
    @patch("app.services.scan_remediation_reconciler.findings_collection")
    def test_failed_discovery_service_prevents_finding_resolution(
        self, mock_findings_col, mock_rem_col, mock_record_event
    ):
        """
        If discovery failed for a service (e.g. S3 threw AccessDenied during scan),
        S3 is NOT in evaluated_services. Findings for S3 MUST NOT be resolved.
        """
        finding_id = "CG-S3-OPEN-001"
        finding_doc = {
            "_id": ObjectId(),
            "user_id": self.user_id,
            "organization_id": self.org_id,
            "account_id": self.account_a_id,
            "finding_id": finding_id,
            "service": "S3",
            "resource": "confidential-data-bucket",
            "status": WORKFLOW_OPEN,
        }
        remediation_doc = {
            "_id": ObjectId(),
            "user_id": self.user_id,
            "organization_id": self.org_id,
            "account_id": self.account_a_id,
            "finding_id": finding_id,
            "status": STATUS_COMPLETED,
            "executed_at": self.base_time,
        }

        mock_findings_col.find.return_value = [finding_doc]
        mock_rem_col.find_one.return_value = remediation_doc

        # EC2 and VPC evaluated, but S3 discovery failed/was skipped
        evaluated_services = {"EC2", "VPC", "IAM"}

        result = reconcile_scan_remediations(
            account_id=self.account_a_id,
            user_id=self.user_id,
            organization_id=self.org_id,
            scan_id="scan-partial-001",
            scan_started_at=self.scan_started_at,
            scan_completed_at=self.scan_completed_at,
            detected_finding_ids=set(),  # Finding was not detected because S3 was never scanned!
            evaluated_services=evaluated_services,
        )

        # Resolution must NOT happen because S3 was never evaluated
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["resolved_findings"], [])
        mock_findings_col.update_one.assert_not_called()
        mock_record_event.assert_not_called()

    @patch("app.services.scan_remediation_reconciler.record_event")
    @patch("app.services.scan_remediation_reconciler.remediations_collection")
    @patch("app.services.scan_remediation_reconciler.findings_collection")
    def test_uninspected_resource_prevents_finding_resolution(
        self, mock_findings_col, mock_rem_col, mock_record_event
    ):
        """
        If a specific resource failed inspection (e.g. bucket 403 or throttling),
        it is marked in uninspected_resources. Even if the service was evaluated,
        findings for that uninspected resource MUST NOT be resolved.
        """
        finding_id = "CG-S3-PARTIAL-002"
        finding_doc = {
            "_id": ObjectId(),
            "user_id": self.user_id,
            "organization_id": self.org_id,
            "account_id": self.account_a_id,
            "finding_id": finding_id,
            "service": "S3",
            "resource": "uninspected-bucket-finance",
            "status": WORKFLOW_OPEN,
        }
        remediation_doc = {
            "_id": ObjectId(),
            "user_id": self.user_id,
            "organization_id": self.org_id,
            "account_id": self.account_a_id,
            "finding_id": finding_id,
            "status": STATUS_COMPLETED,
            "executed_at": self.base_time,
        }

        mock_findings_col.find.return_value = [finding_doc]
        mock_rem_col.find_one.return_value = remediation_doc

        evaluated_services = {"S3", "EC2"}
        uninspected_resources = {"uninspected-bucket-finance"}

        result = reconcile_scan_remediations(
            account_id=self.account_a_id,
            user_id=self.user_id,
            organization_id=self.org_id,
            scan_id="scan-partial-002",
            scan_started_at=self.scan_started_at,
            scan_completed_at=self.scan_completed_at,
            detected_finding_ids=set(),
            evaluated_services=evaluated_services,
            uninspected_resources=uninspected_resources,
        )

        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["resolved_findings"], [])
        mock_findings_col.update_one.assert_not_called()
        mock_record_event.assert_not_called()

    @patch("app.services.aws_connection.boto3.client")
    def test_assume_aws_role_enforces_external_id(self, mock_boto_client):
        """
        Verifies that assume_aws_role correctly passes ExternalId into sts.assume_role
        to protect against confused deputy vulnerabilities.
        """
        from app.services.aws_connection import assume_aws_role

        mock_sts = MagicMock()
        mock_boto_client.return_value = mock_sts
        mock_sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "ASIA_MOCK_KEY",
                "SecretAccessKey": "MOCK_SECRET",
                "SessionToken": "MOCK_TOKEN",
            }
        }

        role_arn = "arn:aws:iam::111122223333:role/CloudGuardAIRole"
        ext_id = "tenant-external-id-secret-999"

        session = assume_aws_role(
            role_arn=role_arn,
            region="us-east-1",
            external_id=ext_id,
        )

        self.assertIsNotNone(session)
        mock_sts.assume_role.assert_called_once_with(
            RoleArn=role_arn,
            RoleSessionName="CloudGuardAI-Scanner",
            DurationSeconds=3600,
            ExternalId=ext_id,
        )


if __name__ == "__main__":
    unittest.main()
