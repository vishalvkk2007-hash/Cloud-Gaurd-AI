# ============================================================
# CLOUDGUARDAI - PHASE 7E AUTOMATED VALIDATION SUITE
# Clean, Simple, Real-Data Dashboard Metrics and Data Integrity
# ============================================================

import unittest
from unittest.mock import patch
from bson import ObjectId

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.dashboard import router as dashboard_router
from app.middleware.auth_middleware import verify_token


class TestPhase7EDashboardMetrics(unittest.TestCase):
    """
    Validates Phase 7E dashboard real-data metrics, multi-account aggregation,
    historical scan isolation, severity coverage, coverage status, and empty/unauthenticated states.
    """

    def setUp(self):
        self.app = FastAPI()

        self.user_id = str(ObjectId())
        self.org_id = str(ObjectId())
        self.account_id_1 = str(ObjectId())
        self.account_id_2 = str(ObjectId())
        self.aws_account_num_1 = "111122223333"
        self.aws_account_num_2 = "444455556666"

        def mock_verify_token():
            return {
                "_id": self.user_id,
                "id": self.user_id,
                "email": "lead-secops@example.com",
                "role": "admin",
                "organization_id": self.org_id,
                "organization": self.org_id,
            }

        self.app.dependency_overrides[verify_token] = mock_verify_token
        self.app.include_router(dashboard_router, prefix="/dashboard")
        self.client = TestClient(self.app)

    def tearDown(self):
        self.app.dependency_overrides.clear()

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_empty_state(self, mock_get_all_scans):
        """When no scans exist, returns empty metrics with zero counts, None latest_scan."""
        mock_get_all_scans.return_value = []

        response = self.client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertEqual(data["total_scans"], 0)
        self.assertEqual(data["total_findings"], 0)
        self.assertEqual(data["total_resources"], 0)
        self.assertEqual(data["critical_findings"], 0)
        self.assertEqual(data["aws_accounts"], 0)
        self.assertIsNone(data["latest_scan"])
        self.assertEqual(data["recent_scans"], [])
        self.assertEqual(data["severity_distribution"]["CRITICAL"], 0)
        self.assertEqual(data["severity_distribution"]["HIGH"], 0)

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_single_account_latest_scan_only(self, mock_get_all_scans):
        """
        Historical scans for the same account must not duplicate resources or findings.
        Only the latest scan for the account counts toward total_resources and total_findings.
        """
        scan_id_new = str(ObjectId())
        scan_id_old = str(ObjectId())

        mock_get_all_scans.return_value = [
            # Latest scan (newest first)
            {
                "_id": scan_id_new,
                "account_id": self.account_id_1,
                "aws_account_id": self.aws_account_num_1,
                "account_name": "Prod-Account",
                "risk_score": 45.0,
                "security_level": "Medium",
                "resources": {
                    "ec2": 4,
                    "s3": 3,
                    "iam": 2,
                    "rds": 1,
                    "vpc": 2,
                    "cloudtrail": 1,
                },
                "findings": [
                    {"id": "F1", "severity": "CRITICAL", "issue": "S3 Public Bucket"},
                    {"id": "F2", "severity": "HIGH", "issue": "SSH Open to World"},
                    {"id": "F3", "severity": "MEDIUM", "issue": "MFA Not Enforced"},
                    {"id": "F4", "severity": "LOW", "issue": "Default VPC In Use"},
                    {"id": "F5", "severity": "INFO", "issue": "CloudTrail Enabled"},
                ],
                "scan_time": "2026-10-16T10:00:00Z",
                "coverage": "COMPLETE",
                "failed_regions": [],
                "status": "completed",
            },
            # Older historical scan for the same account
            {
                "_id": scan_id_old,
                "account_id": self.account_id_1,
                "aws_account_id": self.aws_account_num_1,
                "account_name": "Prod-Account",
                "risk_score": 75.0,
                "security_level": "High",
                "resources": {
                    "ec2": 10,
                    "s3": 10,
                    "iam": 10,
                    "rds": 10,
                    "vpc": 10,
                    "cloudtrail": 10,
                },
                "findings": [
                    {"id": "OLD_F1", "severity": "CRITICAL", "issue": "Old Issue"}
                ],
                "scan_time": "2026-10-15T10:00:00Z",
                "coverage": "COMPLETE",
                "failed_regions": [],
                "status": "completed",
            },
        ]

        response = self.client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        # Total scans includes both
        self.assertEqual(data["total_scans"], 2)
        # Unique accounts is 1
        self.assertEqual(data["aws_accounts"], 1)

        # Total resources must reflect ONLY latest scan (4+3+2+1+2+1 = 13), NOT 13 + 60 = 73
        self.assertEqual(data["total_resources"], 13)

        # Total findings must reflect ONLY latest scan (1+1+1+1+1 = 5)
        self.assertEqual(data["total_findings"], 5)
        self.assertEqual(data["critical_findings"], 2)  # CRITICAL (1) + HIGH (1)
        self.assertEqual(data["severity_distribution"]["CRITICAL"], 1)
        self.assertEqual(data["severity_distribution"]["HIGH"], 1)
        self.assertEqual(data["severity_distribution"]["MEDIUM"], 1)
        self.assertEqual(data["severity_distribution"]["LOW"], 1)
        self.assertEqual(data["severity_distribution"]["INFO"], 1)

        # Latest scan info
        self.assertIsNotNone(data["latest_scan"])
        self.assertEqual(data["latest_scan"]["coverage"], "COMPLETE")
        self.assertEqual(data["latest_scan"]["failed_regions"], [])

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_multi_account_aggregation(self, mock_get_all_scans):
        """
        Resources and findings from distinct AWS accounts are properly aggregated without cross-account clobbering.
        """
        mock_get_all_scans.return_value = [
            # Account 1 latest scan
            {
                "_id": str(ObjectId()),
                "account_id": self.account_id_1,
                "aws_account_id": self.aws_account_num_1,
                "account_name": "Prod-Account",
                "risk_score": 30.0,
                "resources": {"ec2": 2, "s3": 2, "iam": 1, "rds": 0, "vpc": 1, "cloudtrail": 0},
                "findings": [
                    {"id": "F1", "severity": "HIGH", "issue": "SSH Open"},
                ],
                "scan_time": "2026-10-16T11:00:00Z",
                "coverage": "COMPLETE",
            },
            # Account 2 latest scan
            {
                "_id": str(ObjectId()),
                "account_id": self.account_id_2,
                "aws_account_id": self.aws_account_num_2,
                "account_name": "Dev-Account",
                "risk_score": 50.0,
                "resources": {"ec2": 5, "s3": 1, "iam": 2, "rds": 1, "vpc": 1, "cloudtrail": 1},
                "findings": [
                    {"id": "F2", "severity": "CRITICAL", "issue": "S3 Public"},
                    {"id": "F3", "severity": "MEDIUM", "issue": "IAM User Without MFA"},
                ],
                "scan_time": "2026-10-16T10:30:00Z",
                "coverage": "PARTIAL",
                "failed_regions": ["ap-south-1"],
            },
        ]

        response = self.client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertEqual(data["aws_accounts"], 2)
        # Resources: (2+2+1+0+1+0) + (5+1+2+1+1+1) = 6 + 11 = 17
        self.assertEqual(data["total_resources"], 17)
        # Findings: 1 + 2 = 3
        self.assertEqual(data["total_findings"], 3)
        self.assertEqual(data["critical_findings"], 2)  # CRITICAL(1) + HIGH(1)

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_collapses_multiple_records_with_same_aws_account_id(self, mock_get_all_scans):
        """
        When multiple MongoDB records have different internal account_ids but represent the same
        real AWS account (same aws_account_id), they must collapse to 1 AWS account and not double-count
        resources or findings. Only the latest scan for that AWS account is counted.
        """
        scan_newer = {
            "_id": str(ObjectId()),
            "account_id": self.account_id_1,  # e.g., 'Friend AWS Account' record
            "aws_account_id": "138218764724",
            "account_name": "Friend AWS Account",
            "risk_score": 40.0,
            "resources": {"ec2": 2, "s3": 3, "iam": 1, "rds": 0, "vpc": 1, "cloudtrail": 0},
            "findings": [
                {"id": "F1", "severity": "HIGH", "issue": "SSH Open"},
            ],
            "scan_time": "2026-10-16T12:00:00Z",
            "coverage": "COMPLETE",
        }
        scan_older_alias = {
            "_id": str(ObjectId()),
            "account_id": self.account_id_2,  # e.g., 'VISHAL' record with different internal ObjectId
            "aws_account_id": "138218764724",  # SAME AWS account ID
            "account_name": "VISHAL",
            "risk_score": 60.0,
            "resources": {"ec2": 10, "s3": 10, "iam": 10, "rds": 10, "vpc": 10, "cloudtrail": 10},
            "findings": [
                {"id": "F_OLD", "severity": "CRITICAL", "issue": "Old Finding"},
            ],
            "scan_time": "2026-10-16T10:00:00Z",
            "coverage": "COMPLETE",
        }

        mock_get_all_scans.return_value = [scan_newer, scan_older_alias]

        response = self.client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        # Must report exactly 1 unique AWS account
        self.assertEqual(data["aws_accounts"], 1)
        # Total scans is 2
        self.assertEqual(data["total_scans"], 2)
        # Resources must count only latest scan (2+3+1+0+1+0 = 7), NOT 7 + 60 = 67
        self.assertEqual(data["total_resources"], 7)
        # Findings must count only latest scan (1), NOT 1 + 1 = 2
        self.assertEqual(data["total_findings"], 1)
        self.assertEqual(data["critical_findings"], 1)  # 1 HIGH
        self.assertEqual(data["severity_distribution"]["CRITICAL"], 0)
        self.assertEqual(data["severity_distribution"]["HIGH"], 1)

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_partial_coverage_preservation(self, mock_get_all_scans):
        """
        Partial scan coverage and failed regions are faithfully exposed in latest_scan and recent_scans.
        """
        mock_get_all_scans.return_value = [
            {
                "_id": str(ObjectId()),
                "account_id": self.account_id_1,
                "aws_account_id": self.aws_account_num_1,
                "risk_score": 60.0,
                "security_level": "Medium",
                "resources": {"ec2": 3},
                "findings": [],
                "scan_time": "2026-10-16T11:30:00Z",
                "coverage": "PARTIAL",
                "failed_regions": ["us-west-1", "eu-central-1"],
                "regional_failures": {
                    "us-west-1": "AccessDeniedException",
                    "eu-central-1": "RequestTimeout",
                },
                "status": "completed",
            }
        ]

        response = self.client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        latest_scan = data["latest_scan"]
        self.assertEqual(latest_scan["coverage"], "PARTIAL")
        self.assertEqual(latest_scan["failed_regions"], ["us-west-1", "eu-central-1"])
        self.assertIn("us-west-1", latest_scan["regional_failures"])
        self.assertEqual(data["recent_scans"][0]["coverage"], "PARTIAL")

    def test_dashboard_unauthenticated_returns_clean_default(self):
        """When verify_token returns empty dict/no user_id, a safe clean default response is returned."""
        app = FastAPI()
        app.dependency_overrides[verify_token] = lambda: {}
        app.include_router(dashboard_router, prefix="/dashboard")
        client = TestClient(app)

        response = client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertEqual(data["total_scans"], 0)
        self.assertEqual(data["total_findings"], 0)
        self.assertEqual(data["total_resources"], 0)
        self.assertEqual(data["aws_accounts"], 0)
        self.assertIsNone(data["latest_scan"])

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_zero_findings_mixed_severities(self, mock_get_all_scans):
        """Validates that a scan with zero critical findings correctly reports 0 and non-zero counts."""
        mock_get_all_scans.return_value = [
            {
                "_id": str(ObjectId()),
                "account_id": self.account_id_1,
                "aws_account_id": self.aws_account_num_1,
                "account_name": "Test-Account",
                "risk_score": 90.0,
                "security_level": "Good",
                "resources": {"ec2": 3, "s3": 2},
                "findings": [
                    {"id": "M1", "severity": "MEDIUM", "issue": "TLS 1.0 Enabled"},
                    {"id": "L1", "severity": "LOW", "issue": "Bucket Missing Tag"},
                ],
                "scan_time": "2026-10-19T10:00:00Z",
                "coverage": "COMPLETE",
                "status": "completed",
            }
        ]

        response = self.client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertEqual(data["total_findings"], 2)
        self.assertEqual(data["critical_findings"], 0)  # 0 Critical + 0 High
        self.assertEqual(data["severity_distribution"]["CRITICAL"], 0)
        self.assertEqual(data["severity_distribution"]["HIGH"], 0)
        self.assertEqual(data["severity_distribution"]["MEDIUM"], 1)
        self.assertEqual(data["severity_distribution"]["LOW"], 1)

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_security_level_prioritizes_analyzer_posture(self, mock_get_all_scans):
        """Verified security_level from aws_analyzer on the latest scan is preserved as authoritative."""
        mock_get_all_scans.return_value = [
            {
                "_id": str(ObjectId()),
                "account_id": self.account_id_1,
                "aws_account_id": self.aws_account_num_1,
                "risk_score": 85.0,
                "security_level": "Good",
                "resources": {"ec2": 2},
                "findings": [],
                "scan_time": "2026-10-19T10:30:00Z",
                "coverage": "COMPLETE",
                "status": "completed",
            }
        ]

        response = self.client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertEqual(data["security_level"], "Good")
        self.assertEqual(data["latest_scan"]["security_level"], "Good")
        self.assertEqual(data["latest_risk_score"], 85.0)

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_missing_service_counts_preserves_zeros(self, mock_get_all_scans):
        """Omitted or zero service counts in scan resources are safely preserved as valid integer zeros."""
        mock_get_all_scans.return_value = [
            {
                "_id": str(ObjectId()),
                "account_id": self.account_id_1,
                "aws_account_id": self.aws_account_num_1,
                "risk_score": 95.0,
                "security_level": "Excellent",
                "resources": {"ec2": 4, "s3": 0},  # iam, rds, vpc, cloudtrail omitted
                "findings": [],
                "scan_time": "2026-10-19T11:00:00Z",
                "coverage": "COMPLETE",
                "status": "completed",
            }
        ]

        response = self.client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        dist = data["resource_distribution"]
        self.assertEqual(dist["ec2"], 4)
        self.assertEqual(dist["s3"], 0)
        self.assertEqual(dist["iam"], 0)
        self.assertEqual(dist["rds"], 0)
        self.assertEqual(dist["vpc"], 0)
        self.assertEqual(dist["cloudtrail"], 0)
        self.assertEqual(data["total_resources"], 4)


if __name__ == "__main__":
    unittest.main()

