# ============================================================
# CLOUDGUARDAI - PHASE 7D AUTOMATED VALIDATION SUITE
# Real AWS Security Scanning + Clean UI/UX Backend Integrity
# ============================================================

import unittest
from unittest.mock import MagicMock, patch
from bson import ObjectId

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.cloud import router as cloud_router
from app.api.dashboard import router as dashboard_router
from app.middleware.auth_middleware import verify_token
from app.services.rds_checker import check_rds
from app.services.vpc_checker import check_vpc


class TestPhase7DScanAccuracy(unittest.TestCase):
    """
    Validates Phase 7D real AWS scanning accuracy, evidence generation,
    coverage tracking, reconciler safeguards, and dashboard non-accumulation.
    """

    def setUp(self):
        self.app = FastAPI()

        self.user_id = str(ObjectId())
        self.org_id = str(ObjectId())
        self.account_id = str(ObjectId())
        self.aws_account_num = "123456789012"

        # Mock current user dependency
        def mock_verify_token():
            return {
                "_id": self.user_id,
                "id": self.user_id,
                "email": "security-lead@example.com",
                "role": "admin",
                "organization": self.org_id,
                "organization_id": self.org_id,
            }

        self.app.dependency_overrides[verify_token] = mock_verify_token
        self.app.include_router(cloud_router)
        self.app.include_router(dashboard_router, prefix="/dashboard")
        self.client = TestClient(self.app)

        # Mock external Gemini AI call to prevent 30s network timeouts and ensure unit test isolation
        self._ask_gemini_patcher = patch(
            "app.api.cloud.ask_gemini",
            return_value="Mocked AI security analysis for unit test",
        )
        self.mock_ask_gemini = self._ask_gemini_patcher.start()

    def tearDown(self):
        self._ask_gemini_patcher.stop()
        self.app.dependency_overrides.clear()

    # ========================================================
    # 1. DISCONNECTED ACCOUNT FAST-FAIL
    # ========================================================

    @patch("app.api.cloud.get_account")
    def test_disconnected_account_fast_fails_400(self, mock_get_account):
        """A disconnected AWS account cannot be scanned and returns 400 Bad Request."""
        mock_get_account.return_value = {
            "_id": self.account_id,
            "aws_account_id": self.aws_account_num,
            "role_arn": f"arn:aws:iam::{self.aws_account_num}:role/CloudGuardRole",
            "external_id": "ext-test-123",
            "organization_id": self.org_id,
            "status": "disconnected",
        }

        resp = self.client.get(f"/aws/scan/{self.account_id}")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("disconnected", resp.json()["detail"].lower())

    # ========================================================
    # 2. EVIDENCE GENERATION IN SECURITY RULES
    # ========================================================

    def test_rds_findings_contain_structured_evidence(self):
        """RDS security checks generate explicit, structured evidence."""
        mock_rds = MagicMock()
        mock_rds.describe_db_instances.return_value = {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "prod-db-public",
                    "PubliclyAccessible": True,
                    "StorageEncrypted": False,
                    "DeletionProtection": False,
                    "BackupRetentionPeriod": 0,
                    "Engine": "postgres",
                    "DBInstanceClass": "db.t3.medium",
                }
            ]
        }

        findings = check_rds(mock_rds)
        self.assertGreater(len(findings), 0)

        for finding in findings:
            self.assertIn("evidence", finding)
            self.assertIsInstance(finding["evidence"], dict)
            self.assertEqual(finding["evidence"]["db_instance_identifier"], "prod-db-public")

        # Public accessibility finding evidence
        public_findings = [f for f in findings if "public" in f["issue"].lower()]
        self.assertTrue(len(public_findings) > 0)
        self.assertTrue(public_findings[0]["evidence"]["publicly_accessible"])

        # Storage encryption finding evidence
        encryption_findings = [f for f in findings if "encrypt" in f["issue"].lower()]
        self.assertTrue(len(encryption_findings) > 0)
        self.assertFalse(encryption_findings[0]["evidence"]["storage_encrypted"])

    def test_vpc_findings_contain_structured_evidence(self):
        """VPC security group checks generate explicit, structured evidence."""
        mock_ec2 = MagicMock()
        mock_ec2.describe_security_groups.return_value = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-open-ssh",
                    "GroupName": "wide-open-ssh",
                    "VpcId": "vpc-test-123",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                }
            ]
        }

        findings = check_vpc(mock_ec2)
        self.assertGreater(len(findings), 0)

        ssh_finding = findings[0]
        self.assertIn("evidence", ssh_finding)
        evidence = ssh_finding["evidence"]
        self.assertEqual(evidence["security_group_id"], "sg-open-ssh")
        self.assertEqual(evidence["port"], "22")
        self.assertEqual(evidence["source"], "0.0.0.0/0")
        self.assertEqual(evidence["protocol"], "tcp")

    # ========================================================
    # 3. REAL AWS SCANNING & COVERAGE TRACKING
    # ========================================================

    @patch("app.api.cloud.get_account")
    @patch("app.api.cloud.reserve_quota")
    @patch("app.api.cloud.assume_aws_role")
    @patch("app.api.cloud.get_aws_clients")
    @patch("app.api.cloud.save_scan")
    @patch("app.services.scan_remediation_reconciler.reconcile_scan_remediations")
    def test_scan_aggregates_real_resources_and_coverage(
        self,
        mock_reconcile,
        mock_save_scan,
        mock_get_clients,
        mock_assume_role,
        mock_reserve_quota,
        mock_get_account,
    ):
        """Validates real resource tallying (RDS, VPC, EC2, S3, IAM) without hardcoded zeroes and records COMPLETE coverage."""
        mock_get_account.return_value = {
            "_id": self.account_id,
            "aws_account_id": self.aws_account_num,
            "role_arn": f"arn:aws:iam::{self.aws_account_num}:role/CloudGuardRole",
            "external_id": "ext-test-123",
            "organization_id": self.org_id,
            "region": "us-east-1",
            "status": "connected",
        }
        mock_reserve_quota.return_value = True
        mock_save_scan.return_value = str(ObjectId())
        mock_reconcile.return_value = {"resolved_count": 0}

        # Mock boto3 clients
        mock_sts = MagicMock()
        mock_sts.get_caller_identity.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": "i-111", "State": {"Name": "running"}}]}
            ]
        }
        mock_ec2.describe_security_groups.return_value = {
            "SecurityGroups": [{"GroupId": "sg-111", "IpPermissions": []}]
        }
        mock_ec2.describe_vpcs.return_value = {
            "Vpcs": [{"VpcId": "vpc-111"}]
        }

        mock_s3 = MagicMock()
        mock_s3.list_buckets.return_value = {"Buckets": [{"Name": "prod-data"}]}
        mock_s3.get_bucket_location.return_value = {"LocationConstraint": "us-east-1"}
        mock_s3.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }
        mock_s3.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": False}}
        mock_s3.get_bucket_acl.return_value = {"Grants": []}
        mock_s3.get_bucket_encryption.return_value = {
            "ServerSideEncryptionConfiguration": {
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            }
        }

        mock_iam = MagicMock()
        mock_iam.list_users.return_value = {"Users": [{"UserName": "admin-user"}]}
        mock_iam.list_mfa_devices.return_value = {"MFADevices": [{"SerialNumber": "mfa-1"}]}
        mock_iam.list_access_keys.return_value = {"AccessKeyMetadata": []}

        mock_rds = MagicMock()
        mock_rds.describe_db_instances.return_value = {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "rds-1",
                    "PubliclyAccessible": False,
                    "StorageEncrypted": True,
                    "DeletionProtection": True,
                    "BackupRetentionPeriod": 7,
                }
            ]
        }

        mock_cloudtrail = MagicMock()
        mock_cloudtrail.describe_trails.return_value = {"trailList": [{"Name": "main-trail"}]}

        mock_get_clients.return_value = {
            "sts": mock_sts,
            "ec2": mock_ec2,
            "s3": mock_s3,
            "iam": mock_iam,
            "rds": mock_rds,
            "cloudtrail": mock_cloudtrail,
            "lambda": MagicMock(),
            "kms": MagicMock(),
        }

        resp = self.client.get(f"/aws/scan/{self.account_id}")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()

        # Coverage must be COMPLETE when all services succeed
        self.assertEqual(data.get("coverage"), "COMPLETE")
        self.assertEqual(data.get("failed_regions"), [])

        # Resources dictionary must contain real non-zero counts
        res = data.get("resources", {})
        self.assertEqual(res.get("ec2"), 1)
        self.assertEqual(res.get("s3"), 1)
        self.assertEqual(res.get("iam"), 1)
        self.assertEqual(res.get("rds"), 1)
        self.assertEqual(res.get("vpc"), 1)
        self.assertEqual(res.get("cloudtrail"), 1)

        # Reconciler must be called with evaluated_services that completed
        self.assertTrue(mock_reconcile.called)
        reconcile_kwargs = mock_reconcile.call_args[1]
        evaluated = reconcile_kwargs.get("evaluated_services")
        self.assertIn("S3", evaluated)
        self.assertIn("EC2", evaluated)
        self.assertIn("RDS", evaluated)
        self.assertIn("VPC", evaluated)
        self.assertIn("IAM", evaluated)
        self.assertIn("CLOUDTRAIL", evaluated)

    # ========================================================
    # 4. PARTIAL SCAN FAILURE TRACKING
    # ========================================================

    @patch("app.api.cloud.get_account")
    @patch("app.api.cloud.reserve_quota")
    @patch("app.api.cloud.assume_aws_role")
    @patch("app.api.cloud.get_aws_clients")
    @patch("app.api.cloud.save_scan")
    @patch("app.services.scan_remediation_reconciler.reconcile_scan_remediations")
    def test_scan_service_failure_marks_partial_and_protects_reconciler(
        self,
        mock_reconcile,
        mock_save_scan,
        mock_get_clients,
        mock_assume_role,
        mock_reserve_quota,
        mock_get_account,
    ):
        """When an individual service fails (e.g. RDS access denied), coverage is marked PARTIAL and the reconciler excludes RDS."""
        mock_get_account.return_value = {
            "_id": self.account_id,
            "aws_account_id": self.aws_account_num,
            "role_arn": f"arn:aws:iam::{self.aws_account_num}:role/CloudGuardRole",
            "external_id": "ext-test-123",
            "organization_id": self.org_id,
            "region": "us-east-1",
            "status": "connected",
        }
        mock_reserve_quota.return_value = True
        mock_save_scan.return_value = str(ObjectId())
        mock_reconcile.return_value = {"resolved_count": 0}

        mock_sts = MagicMock()
        mock_sts.get_caller_identity.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {"Reservations": []}
        mock_ec2.describe_security_groups.return_value = {"SecurityGroups": []}

        mock_s3 = MagicMock()
        mock_s3.list_buckets.return_value = {"Buckets": []}

        mock_iam = MagicMock()
        mock_iam.list_users.return_value = {"Users": []}

        # RDS throws AccessDeniedException
        mock_rds = MagicMock()
        mock_rds.describe_db_instances.side_effect = Exception("AccessDenied: User is not authorized to describe DB instances")

        mock_cloudtrail = MagicMock()
        mock_cloudtrail.describe_trails.return_value = {"trailList": []}

        mock_get_clients.return_value = {
            "sts": mock_sts,
            "ec2": mock_ec2,
            "s3": mock_s3,
            "iam": mock_iam,
            "rds": mock_rds,
            "cloudtrail": mock_cloudtrail,
            "lambda": MagicMock(),
            "kms": MagicMock(),
        }

        resp = self.client.get(f"/aws/scan/{self.account_id}")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()

        # Coverage must be PARTIAL because RDS failed
        self.assertEqual(data.get("coverage"), "PARTIAL")

        # Regional failures must document the RDS failure
        regional_failures = data.get("regional_failures", [])
        self.assertTrue(
            any(
                f.get("service") == "RDS" and f.get("region") == "us-east-1"
                for f in regional_failures
            )
        )

        # Crucial safeguard: reconciler must NOT include RDS in evaluated_services
        reconcile_kwargs = mock_reconcile.call_args[1]
        evaluated = reconcile_kwargs.get("evaluated_services")
        self.assertNotIn("RDS", evaluated)
        self.assertIn("EC2", evaluated)
        self.assertIn("S3", evaluated)

    # ========================================================
    # 5. DASHBOARD ACCUMULATION PREVENTION
    # ========================================================

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_does_not_accumulate_historical_resources_across_scans(
        self, mock_get_all_scans
    ):
        """
        Dashboard must only tally resources and findings from the latest scan
        for each unique account, preventing false multi-scan accumulation.
        """
        # Simulate 3 historical scans of the SAME account
        account_a = str(ObjectId())
        mock_get_all_scans.return_value = [
            # Scan 3 (most recent)
            {
                "_id": str(ObjectId()),
                "account_id": account_a,
                "aws_account_id": "111122223333",
                "risk_score": 25.0,
                "security_level": "Good",
                "resources": {
                    "ec2": 2,
                    "s3": 3,
                    "iam": 1,
                    "rds": 1,
                    "vpc": 2,
                    "cloudtrail": 1,
                },
                "findings": [
                    {"severity": "HIGH", "issue": "Open Security Group"}
                ],
                "scan_time": "2026-10-16T10:00:00Z",
                "coverage": "COMPLETE",
            },
            # Scan 2 (older)
            {
                "_id": str(ObjectId()),
                "account_id": account_a,
                "aws_account_id": "111122223333",
                "risk_score": 40.0,
                "security_level": "Medium",
                "resources": {
                    "ec2": 2,
                    "s3": 3,
                    "iam": 1,
                    "rds": 1,
                    "vpc": 2,
                    "cloudtrail": 1,
                },
                "findings": [
                    {"severity": "HIGH", "issue": "Open Security Group"},
                    {"severity": "MEDIUM", "issue": "Old Access Key"},
                ],
                "scan_time": "2026-10-15T10:00:00Z",
                "coverage": "COMPLETE",
            },
            # Scan 1 (oldest)
            {
                "_id": str(ObjectId()),
                "account_id": account_a,
                "aws_account_id": "111122223333",
                "risk_score": 60.0,
                "security_level": "High",
                "resources": {
                    "ec2": 2,
                    "s3": 3,
                    "iam": 1,
                    "rds": 1,
                    "vpc": 2,
                    "cloudtrail": 1,
                },
                "findings": [
                    {"severity": "CRITICAL", "issue": "Public Bucket"},
                ],
                "scan_time": "2026-10-14T10:00:00Z",
                "coverage": "COMPLETE",
            },
        ]

        resp = self.client.get("/dashboard")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()

        # Total scans is 3
        self.assertEqual(data["total_scans"], 3)
        self.assertEqual(data["aws_accounts"], 1)

        # Resource distribution must NOT be 3x! It must reflect the latest scan (2+3+1+1+2+1 = 10)
        dist = data["resource_distribution"]
        self.assertEqual(dist["ec2"], 2)
        self.assertEqual(dist["s3"], 3)
        self.assertEqual(dist["iam"], 1)
        self.assertEqual(dist["rds"], 1)
        self.assertEqual(dist["vpc"], 2)
        self.assertEqual(dist["cloudtrail"], 1)
        self.assertEqual(data["total_resources"], 10)

        # Severity distribution must only count the latest scan (1 HIGH)
        # It must NOT count the older scans' MEDIUM or CRITICAL
        sev = data["severity_distribution"]
        self.assertEqual(sev["HIGH"], 1)
        self.assertEqual(sev["MEDIUM"], 0)
        self.assertEqual(sev["CRITICAL"], 0)

        # Latest scan info is provided
        self.assertIsNotNone(data["latest_scan"])
        self.assertEqual(data["latest_scan"]["coverage"], "COMPLETE")
        self.assertEqual(data["latest_scan"]["risk_score"], 25.0)

    @patch("app.api.cloud.save_scan")
    @patch("app.api.cloud._record_scan_audit")
    @patch("app.api.cloud.reserve_quota")
    @patch("app.api.cloud.get_aws_clients")
    @patch("app.api.cloud.assume_aws_role")
    @patch("app.api.cloud.get_account")
    def test_scoped_scan_services_bypasses_iam_and_mutation_apis(
        self,
        mock_get_account,
        mock_assume_role,
        mock_get_clients,
        mock_reserve_quota,
        mock_record_audit,
        mock_save_scan,
    ):
        """
        When 'services' is specified (e.g. 'ec2,s3,rds,cloudtrail,vpc'),
        IAM, Lambda, and KMS APIs are strictly NOT invoked.
        """
        mock_get_account.return_value = {
            "_id": self.account_id,
            "aws_account_id": self.aws_account_num,
            "role_arn": f"arn:aws:iam::{self.aws_account_num}:role/ScannerRole",
            "external_id": "cg_test_ext_id_123",
            "region": "ap-south-1",
            "status": "connected",
            "organization_id": self.org_id,
        }

        mock_session = MagicMock()
        mock_assume_role.return_value = mock_session

        mock_sts = MagicMock()
        mock_sts.get_caller_identity.return_value = {"Account": self.aws_account_num, "Arn": "arn:aws:sts::..."}
        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {"Reservations": []}
        mock_ec2.describe_security_groups.return_value = {"SecurityGroups": []}
        mock_ec2.describe_vpcs.return_value = {"Vpcs": []}
        mock_ec2.describe_subnets.return_value = {"Subnets": []}
        mock_ec2.describe_internet_gateways.return_value = {"InternetGateways": []}
        mock_s3 = MagicMock()
        mock_s3.list_buckets.return_value = {"Buckets": []}
        mock_iam = MagicMock()
        mock_cloudtrail = MagicMock()
        mock_cloudtrail.describe_trails.return_value = {"trailList": []}
        mock_rds = MagicMock()
        mock_rds.describe_db_instances.return_value = {"DBInstances": []}
        mock_lambda = MagicMock()
        mock_kms = MagicMock()

        mock_get_clients.return_value = {
            "sts": mock_sts,
            "ec2": mock_ec2,
            "s3": mock_s3,
            "iam": mock_iam,
            "cloudtrail": mock_cloudtrail,
            "rds": mock_rds,
            "lambda": mock_lambda,
            "kms": mock_kms,
        }

        mock_save_scan.return_value = "scan-scoped-123"

        resp = self.client.get(
            f"/aws/scan/{self.account_id}?region=ap-south-1&services=ec2,s3,rds,cloudtrail,vpc"
        )
        self.assertEqual(resp.status_code, 200)

        # Confirm IAM APIs were NEVER called
        mock_iam.list_users.assert_not_called()
        mock_iam.get_account_summary.assert_not_called()
        mock_iam.get_account_password_policy.assert_not_called()
        mock_iam.get_instance_profile.assert_not_called()
        mock_iam.list_attached_role_policies.assert_not_called()
        mock_iam.list_attached_user_policies.assert_not_called()

        # Confirm Lambda and KMS APIs were NEVER called
        mock_lambda.list_functions.assert_not_called()
        mock_kms.list_keys.assert_not_called()

        # Confirm ExternalId was passed to assume_aws_role
        mock_assume_role.assert_called_once_with(
            f"arn:aws:iam::{self.aws_account_num}:role/ScannerRole",
            "ap-south-1",
            external_id="cg_test_ext_id_123",
        )

        # Confirm saved scan contains services_scanned
        saved_scan = mock_save_scan.call_args[0][0]
        self.assertEqual(
            saved_scan["services_scanned"],
            ["cloudtrail", "ec2", "rds", "s3", "vpc"]
        )


if __name__ == "__main__":
    unittest.main()
