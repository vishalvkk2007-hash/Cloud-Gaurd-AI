# ============================================================
# CloudGuardAI - Scan Coverage Accuracy & Honesty Test Suite
# ============================================================

import unittest
from unittest.mock import MagicMock, patch
from bson import ObjectId

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.cloud import router as cloud_router
from app.api.dashboard import router as dashboard_router
from app.middleware.auth_middleware import verify_token
from app.services.scan_coverage_service import (
    CheckStatus,
    CoverageStatus,
    ScanCoverageTracker,
)
from app.services.scan_remediation_reconciler import reconcile_scan_remediations


class TestScanCoverageAccuracy(unittest.TestCase):
    """
    Offline validation of check-level execution honesty, coverage status
    transitions, not-applicable reasons, reconciler protection, dashboard
    display, and tenant isolation.
    """

    def setUp(self):
        self.app = FastAPI()
        self.user_id = str(ObjectId())
        self.org_id = str(ObjectId())
        self.account_id = str(ObjectId())
        self.aws_account_num = "123456789012"

        def mock_verify_token():
            return {
                "_id": self.user_id,
                "id": self.user_id,
                "email": "lead@cloudguard.ai",
                "role": "admin",
                "organization": self.org_id,
                "organization_id": self.org_id,
            }

        self.app.dependency_overrides[verify_token] = mock_verify_token
        self.app.include_router(cloud_router)
        self.app.include_router(dashboard_router, prefix="/dashboard")
        self.client = TestClient(self.app)

    def tearDown(self):
        self.app.dependency_overrides.clear()

    # ========================================================
    # 1. UNIT TESTS: SCAN COVERAGE TRACKER CORE SEMANTICS
    # ========================================================

    def test_all_required_checks_succeeding_yields_complete_coverage(self):
        """When all required checks in scope succeed, overall coverage is COMPLETE."""
        tracker = ScanCoverageTracker(scoped_services=["ec2", "s3", "vpc", "rds", "cloudtrail"])

        # EC2
        tracker.record_success("ec2", "describe_instances", records_count=5)
        tracker.record_success("ec2", "describe_security_groups", records_count=10)

        # VPC (all 7 authorized checks)
        tracker.record_success("vpc", "describe_vpcs", records_count=2)
        tracker.record_success("vpc", "describe_subnets", records_count=4)
        tracker.record_success("vpc", "describe_security_groups", records_count=10)
        tracker.record_success("vpc", "describe_route_tables", records_count=2)
        tracker.record_success("vpc", "describe_internet_gateways", records_count=1)
        tracker.record_success("vpc", "describe_nat_gateways", records_count=0)
        tracker.record_success("vpc", "describe_vpc_endpoints", records_count=0)

        # S3 (list + 5 config checks)
        tracker.record_success("s3", "list_buckets", records_count=2)
        tracker.record_success("s3", "get_public_access_block", records_count=2)
        tracker.record_success("s3", "get_bucket_policy", records_count=2)
        tracker.record_success("s3", "get_bucket_encryption", records_count=2)
        tracker.record_success("s3", "get_bucket_acl", records_count=2)
        tracker.record_success("s3", "get_bucket_logging", records_count=2)

        # RDS (instances + clusters)
        tracker.record_success("rds", "describe_db_instances", records_count=1)
        tracker.record_success("rds", "describe_db_clusters", records_count=0)

        # CloudTrail
        tracker.record_success("cloudtrail", "describe_trails", records_count=1)
        tracker.record_success("cloudtrail", "get_trail_status", records_count=1)

        report = tracker.build_coverage_report()
        self.assertEqual(report["status"], CoverageStatus.COMPLETE)
        self.assertTrue(report["is_complete"])
        self.assertEqual(report["summary"]["failed_checks"], 0)
        self.assertEqual(report["summary"]["skipped_checks"], 0)
        self.assertEqual(report["summary"]["unverified_checks"], 0)
        self.assertEqual(
            report["evaluated_services"],
            ["CLOUDTRAIL", "EC2", "RDS", "S3", "VPC"],
        )

    def test_skipped_or_unverified_check_yields_partial_coverage(self):
        """Any skipped or unverified required check prevents a COMPLETE status."""
        tracker = ScanCoverageTracker(scoped_services=["vpc", "rds"])

        # VPC: describe_route_tables is left unverified/skipped
        tracker.record_success("vpc", "describe_vpcs", records_count=2)
        tracker.record_success("vpc", "describe_subnets", records_count=4)
        tracker.record_success("vpc", "describe_security_groups", records_count=10)
        tracker.record_skipped("vpc", "describe_route_tables", reason="Route table query bypassed")
        tracker.record_success("vpc", "describe_internet_gateways", records_count=1)
        tracker.record_success("vpc", "describe_nat_gateways", records_count=0)
        tracker.record_success("vpc", "describe_vpc_endpoints", records_count=0)

        # RDS: fully complete
        tracker.record_success("rds", "describe_db_instances", records_count=0)
        tracker.record_success("rds", "describe_db_clusters", records_count=0)

        report = tracker.build_coverage_report()
        self.assertEqual(report["status"], CoverageStatus.PARTIAL)
        self.assertFalse(report["is_complete"])
        self.assertEqual(report["services"]["vpc"]["status"], CoverageStatus.PARTIAL)
        self.assertEqual(report["services"]["rds"]["status"], CoverageStatus.COMPLETE)
        # Crucial: VPC is excluded from evaluated_services because it was not COMPLETE
        self.assertNotIn("VPC", report["evaluated_services"])
        self.assertIn("RDS", report["evaluated_services"])

    def test_access_denied_check_yields_failed_or_partial_with_explicit_evidence(self):
        """AccessDenied or transient failure is recorded explicitly and never treated as clean or 0 inventory."""
        tracker = ScanCoverageTracker(scoped_services=["rds"])

        tracker.record_success("rds", "describe_db_instances", records_count=0)
        tracker.record_failed(
            "rds",
            "describe_db_clusters",
            error="AccessDenied: User is not authorized to perform rds:DescribeDBClusters",
            error_code="AWS_ACCESS_DENIED",
        )

        report = tracker.build_coverage_report()
        self.assertEqual(report["status"], CoverageStatus.PARTIAL)
        self.assertFalse(report["is_complete"])
        chk = report["services"]["rds"]["checks"]["describe_db_clusters"]
        self.assertEqual(chk["status"], CheckStatus.FAILED)
        self.assertEqual(chk["error_code"], "AWS_ACCESS_DENIED")
        self.assertIn("AccessDenied", chk["error"])
        # Reconciler eligibility must be empty
        self.assertEqual(report["evaluated_services"], [])

    def test_not_applicable_check_records_explicit_reason_and_allows_complete(self):
        """Checks genuinely not applicable (e.g. 0 CloudTrail trails or 0 S3 buckets) record explicit reasons."""
        tracker = ScanCoverageTracker(scoped_services=["cloudtrail", "s3"])

        # CloudTrail has 0 trails -> get_trail_status cannot be queried
        tracker.record_success("cloudtrail", "describe_trails", records_count=0)
        tracker.record_not_applicable(
            "cloudtrail",
            "get_trail_status",
            reason="No CloudTrail trails configured in account",
        )

        # S3 has 0 buckets -> config checks cannot be queried
        tracker.record_success("s3", "list_buckets", records_count=0)
        for chk in ["get_public_access_block", "get_bucket_policy", "get_bucket_encryption", "get_bucket_acl", "get_bucket_logging"]:
            tracker.record_not_applicable("s3", chk, reason="No S3 buckets discovered in account")

        report = tracker.build_coverage_report()
        self.assertEqual(report["status"], CoverageStatus.COMPLETE)
        self.assertTrue(report["is_complete"])
        self.assertEqual(report["summary"]["not_applicable_checks"], 6)

        ct_status_chk = report["services"]["cloudtrail"]["checks"]["get_trail_status"]
        self.assertEqual(ct_status_chk["status"], CheckStatus.NOT_APPLICABLE)
        self.assertEqual(ct_status_chk["reason"], "No CloudTrail trails configured in account")

        self.assertIn("CLOUDTRAIL", report["evaluated_services"])
        self.assertIn("S3", report["evaluated_services"])

    # ========================================================
    # 2. RECONCILER SAFETY: INCOMPLETE SERVICES PRESERVE FINDINGS
    # ========================================================

    @patch("app.models.finding.findings_collection")
    @patch("app.models.remediation.remediations_collection")
    def test_failed_or_skipped_checks_do_not_resolve_existing_findings(
        self, mock_remediations, mock_findings
    ):
        """
        When a service had partial or skipped coverage, its existing findings
        are NEVER resolved by the reconciler.
        """
        from datetime import datetime, timezone

        finding_id = "f-rds-unencrypted-1"
        mock_findings.find.return_value = [
            {
                "finding_id": finding_id,
                "service": "RDS",
                "resource": "rds-1",
                "status": "OPEN",
                "user_id": self.user_id,
                "account_id": self.account_id,
                "organization_id": self.org_id,
            }
        ]

        # Scan was executed, but RDS had an incomplete check, so evaluated_services does NOT include RDS
        now = datetime.now(timezone.utc)
        result = reconcile_scan_remediations(
            account_id=self.account_id,
            user_id=self.user_id,
            organization_id=self.org_id,
            aws_account_id=self.aws_account_num,
            scan_id="scan-test-1",
            scan_started_at=now,
            scan_completed_at=now,
            detected_finding_ids=set(),
            evaluated_services={"EC2", "S3"},  # RDS is missing due to partial coverage!
        )

        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["resolved_findings"], [])
        mock_findings.update_one.assert_not_called()

    # ========================================================
    # 3. END-TO-END SCAN ACCURACY & HONEST STATUS VIA API
    # ========================================================

    @patch("app.api.cloud.get_account")
    @patch("app.api.cloud.reserve_quota")
    @patch("app.api.cloud.assume_aws_role")
    @patch("app.api.cloud.get_aws_clients")
    @patch("app.api.cloud.save_scan")
    @patch("app.services.scan_remediation_reconciler.reconcile_scan_remediations")
    def test_scan_api_reports_partial_when_route_tables_fail(
        self,
        mock_reconcile,
        mock_save_scan,
        mock_get_clients,
        mock_assume_role,
        mock_reserve_quota,
        mock_get_account,
    ):
        """When ec2:DescribeRouteTables fails with AccessDenied, the scan is marked PARTIAL."""
        from botocore.exceptions import ClientError

        mock_get_account.return_value = {
            "_id": self.account_id,
            "aws_account_id": self.aws_account_num,
            "role_arn": f"arn:aws:iam::{self.aws_account_num}:role/ScannerRole",
            "external_id": "ext-id",
            "region": "ap-south-1",
            "status": "connected",
            "organization_id": self.org_id,
        }
        mock_reserve_quota.return_value = True
        mock_save_scan.return_value = "scan-partial-rt"
        mock_reconcile.return_value = {"resolved_count": 0}

        mock_sts = MagicMock()
        mock_sts.get_caller_identity.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {"Reservations": []}
        mock_ec2.describe_security_groups.return_value = {"SecurityGroups": []}
        mock_ec2.describe_vpcs.return_value = {"Vpcs": [{"VpcId": "vpc-1"}]}
        mock_ec2.describe_subnets.return_value = {"Subnets": []}
        # Simulate AccessDenied on Route Tables
        mock_ec2.describe_route_tables.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "User cannot describe route tables"}},
            "DescribeRouteTables",
        )
        mock_ec2.describe_internet_gateways.return_value = {"InternetGateways": []}
        mock_ec2.describe_nat_gateways.return_value = {"NatGateways": []}
        mock_ec2.describe_vpc_endpoints.return_value = {"VpcEndpoints": []}

        mock_s3 = MagicMock()
        mock_s3.list_buckets.return_value = {"Buckets": []}

        mock_rds = MagicMock()
        mock_rds.describe_db_instances.return_value = {"DBInstances": []}
        mock_rds.describe_db_clusters.return_value = {"DBClusters": []}

        mock_cloudtrail = MagicMock()
        mock_cloudtrail.describe_trails.return_value = {"trailList": []}

        mock_get_clients.return_value = {
            "sts": mock_sts,
            "ec2": mock_ec2,
            "s3": mock_s3,
            "iam": MagicMock(),
            "cloudtrail": mock_cloudtrail,
            "rds": mock_rds,
            "lambda": MagicMock(),
            "kms": MagicMock(),
        }

        resp = self.client.get(
            f"/aws/scan/{self.account_id}?region=ap-south-1&services=ec2,s3,vpc,rds,cloudtrail"
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()

        # Overall coverage MUST be PARTIAL because route tables failed
        self.assertEqual(data.get("coverage"), "PARTIAL")

        service_cov = data.get("service_coverage", {})
        self.assertEqual(service_cov.get("status"), "PARTIAL")
        vpc_cov = service_cov.get("services", {}).get("vpc", {})
        self.assertEqual(vpc_cov.get("status"), "PARTIAL")

        rt_chk = vpc_cov.get("checks", {}).get("describe_route_tables", {})
        self.assertEqual(rt_chk.get("status"), "FAILED")
        self.assertEqual(rt_chk.get("error_code"), "AccessDenied")

        # Reconciler kwargs must NOT include VPC
        reconcile_kwargs = mock_reconcile.call_args[1]
        evaluated = reconcile_kwargs.get("evaluated_services")
        self.assertNotIn("VPC", evaluated)

    # ========================================================
    # 4. DASHBOARD PERSISTED COVERAGE HONESTY & TENANT ISOLATION
    # ========================================================

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_displays_persisted_coverage_honestly(self, mock_get_all_scans):
        """Dashboard API reflects the persisted coverage status honestly without overriding."""
        mock_get_all_scans.return_value = [
            {
                "_id": str(ObjectId()),
                "account_id": self.account_id,
                "aws_account_id": self.aws_account_num,
                "risk_score": 45.0,
                "security_level": "Medium",
                "resources": {"ec2": 2, "vpc": 1},
                "findings": [],
                "scan_time": "2026-10-18T10:00:00Z",
                "coverage": "PARTIAL",
                "service_coverage": {
                    "status": "PARTIAL",
                    "summary": {"total_checks": 14, "failed_checks": 1},
                },
                "failed_regions": ["ap-south-1"],
            }
        ]

        resp = self.client.get("/dashboard")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()

        latest = data.get("latest_scan")
        self.assertIsNotNone(latest)
        self.assertEqual(latest.get("coverage"), "PARTIAL")
        self.assertIsNotNone(latest.get("service_coverage"))
        self.assertEqual(latest["service_coverage"]["status"], "PARTIAL")
        self.assertEqual(latest.get("failed_regions"), ["ap-south-1"])

    @patch("app.api.cloud.get_account")
    def test_cross_tenant_scan_prevented(self, mock_get_account):
        """A user cannot scan an AWS account belonging to another organization."""
        other_org_id = str(ObjectId())
        # Account belongs to other_org_id
        mock_get_account.return_value = None  # get_account scopes by organization_id

        resp = self.client.get(f"/aws/scan/{self.account_id}")
        self.assertEqual(resp.status_code, 404)
        self.assertIn("not found", resp.json()["detail"].lower())


if __name__ == "__main__":
    unittest.main()
