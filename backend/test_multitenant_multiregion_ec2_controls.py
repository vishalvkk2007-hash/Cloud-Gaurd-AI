# ============================================================
# CloudGuardAI - Multi-Tenant, Multi-Region EC2 Controls Test Suite
# Tests:
# - Two tenants with different AWS accounts
# - Cross-tenant access denial
# - Account ID and assumed-role STS mismatch
# - Start/Stop across multiple AWS regions
# - IAM permission denial and expired credentials
# - Governance disabled and unauthorized roles
# - Explicit confirmation and termination blocking
# - Region discovery and standard fallback
# ============================================================

import unittest
from unittest.mock import MagicMock, patch
from bson import ObjectId
from botocore.exceptions import ClientError
from fastapi import HTTPException

from app.api.cloud import (
    control_ec2_instance,
    list_ec2_regions,
    list_ec2_instances,
    EC2ActionRequest,
)
from app.services.ec2_control_service import (
    execute_ec2_instance_action,
    EC2ControlExecutionError,
)
from app.services.ec2_inventory_service import (
    discover_account_ec2_regions,
    STANDARD_AWS_REGIONS,
)


class TestMultiTenantMultiRegionEC2Controls(unittest.TestCase):
    """
    Validates end-to-end multi-tenant isolation, multi-region support,
    and governance guardrails for EC2 Start, Stop, and Reboot controls.
    """

    def setUp(self):
        # Tenant A
        self.org_a_id = str(ObjectId())
        self.user_a_id = str(ObjectId())
        self.account_a_oid = ObjectId()
        self.account_a_id = str(self.account_a_oid)
        self.aws_account_a = "111111111111"
        self.role_arn_a = f"arn:aws:iam::{self.aws_account_a}:role/CloudGuardAI-TenantA-Role"

        # Tenant B
        self.org_b_id = str(ObjectId())
        self.user_b_id = str(ObjectId())
        self.account_b_oid = ObjectId()
        self.account_b_id = str(self.account_b_oid)
        self.aws_account_b = "222222222222"
        self.role_arn_b = f"arn:aws:iam::{self.aws_account_b}:role/CloudGuardAI-TenantB-Role"

        # Common test resources
        self.instance_id = "i-0123456789abcdef0"
        self.instance_id_2 = "i-0987654321fedcba0"

        # User objects
        self.admin_tenant_a = {
            "_id": self.user_a_id,
            "organization": self.org_a_id,
            "organization_id": self.org_a_id,
            "role": "admin",
            "email": "admin@tenant-a.com",
        }
        self.viewer_tenant_a = {
            "_id": str(ObjectId()),
            "organization": self.org_a_id,
            "organization_id": self.org_a_id,
            "role": "viewer",
            "email": "viewer@tenant-a.com",
        }
        self.admin_tenant_b = {
            "_id": self.user_b_id,
            "organization": self.org_b_id,
            "organization_id": self.org_b_id,
            "role": "admin",
            "email": "admin@tenant-b.com",
        }

        # Mock account records in DB
        self.mock_account_a = {
            "_id": self.account_a_oid,
            "user_id": self.user_a_id,
            "organization_id": self.org_a_id,
            "account_name": "Tenant-A-Prod",
            "aws_account_id": self.aws_account_a,
            "account": self.aws_account_a,
            "role_arn": self.role_arn_a,
            "region": "us-east-1",
            "status": "connected",
            "external_id": "ext-id-tenant-a",
        }
        self.mock_account_b = {
            "_id": self.account_b_oid,
            "user_id": self.user_b_id,
            "organization_id": self.org_b_id,
            "account_name": "Tenant-B-Prod",
            "aws_account_id": self.aws_account_b,
            "account": self.aws_account_b,
            "role_arn": self.role_arn_b,
            "region": "eu-west-1",
            "status": "connected",
            "external_id": "ext-id-tenant-b",
        }

    # ------------------------------------------------------------
    # 1. TWO TENANTS WITH DIFFERENT AWS ACCOUNTS
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.get_aws_clients")
    def test_two_tenants_control_their_own_accounts(
        self,
        mock_get_clients,
        mock_verify_account,
        mock_assume_role,
        mock_remed_enabled,
        mock_get_account,
    ):
        """Tenant A can start an instance in Account A, and Tenant B can stop an instance in Account B."""
        # Tenant A execution
        mock_get_account.side_effect = lambda acc_id, organization_id=None: (
            self.mock_account_a if str(acc_id) == self.account_a_id and organization_id == self.org_a_id else None
        )
        mock_ec2_a = MagicMock()
        mock_ec2_a.describe_instances.return_value = {
            "Reservations": [{"Instances": [{"InstanceId": self.instance_id, "State": {"Name": "stopped"}}]}]
        }
        mock_ec2_a.start_instances.return_value = {
            "StartingInstances": [{"InstanceId": self.instance_id, "CurrentState": {"Name": "pending"}}]
        }
        mock_get_clients.return_value = {"ec2": mock_ec2_a}

        res_a = execute_ec2_instance_action(
            account_id=self.account_a_id,
            instance_id=self.instance_id,
            action="start",
            region="us-east-1",
            confirmed=True,
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
        )
        self.assertEqual(res_a["status"], "success")
        self.assertEqual(res_a["action"], "start")
        mock_assume_role.assert_called_with(self.role_arn_a, region="us-east-1", external_id="ext-id-tenant-a")
        mock_verify_account.assert_called_with(mock_assume_role.return_value, self.aws_account_a)

        # Tenant B execution
        mock_get_account.side_effect = lambda acc_id, organization_id=None: (
            self.mock_account_b if str(acc_id) == self.account_b_id and organization_id == self.org_b_id else None
        )
        mock_ec2_b = MagicMock()
        mock_ec2_b.describe_instances.return_value = {
            "Reservations": [{"Instances": [{"InstanceId": self.instance_id_2, "State": {"Name": "running"}}]}]
        }
        mock_ec2_b.stop_instances.return_value = {
            "StoppingInstances": [{"InstanceId": self.instance_id_2, "CurrentState": {"Name": "stopping"}}]
        }
        mock_get_clients.return_value = {"ec2": mock_ec2_b}

        res_b = execute_ec2_instance_action(
            account_id=self.account_b_id,
            instance_id=self.instance_id_2,
            action="stop",
            region="eu-west-1",
            confirmed=True,
            user_id=self.user_b_id,
            organization_id=self.org_b_id,
            role="admin",
        )
        self.assertEqual(res_b["status"], "success")
        self.assertEqual(res_b["action"], "stop")
        mock_assume_role.assert_called_with(self.role_arn_b, region="eu-west-1", external_id="ext-id-tenant-b")
        mock_verify_account.assert_called_with(mock_assume_role.return_value, self.aws_account_b)

    # ------------------------------------------------------------
    # 2. CROSS-TENANT ACCESS DENIAL
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account", return_value=None)
    def test_cross_tenant_control_denied(self, mock_get_account):
        """Tenant A cannot control Tenant B's account (returns 404 ACCOUNT_NOT_FOUND)."""
        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_b_id,
                instance_id=self.instance_id_2,
                action="start",
                region="eu-west-1",
                confirmed=True,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 404)
        self.assertEqual(ctx.exception.code, "ACCOUNT_NOT_FOUND")

    @patch("app.api.cloud.get_account", return_value=None)
    def test_cross_tenant_regions_denied(self, mock_get_account):
        """Tenant A cannot list regions for Tenant B's account (returns 404)."""
        with self.assertRaises(HTTPException) as ctx:
            list_ec2_regions(
                account_id=self.account_b_id,
                current_user=self.admin_tenant_a,
            )
        self.assertEqual(ctx.exception.status_code, 404)

    # ------------------------------------------------------------
    # 3. STS ACCOUNT ID AND ASSUMED-ROLE MISMATCH
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account")
    def test_sts_caller_identity_mismatch_rejected_403(
        self,
        mock_verify_account,
        mock_assume_role,
        mock_remed_enabled,
        mock_get_account,
    ):
        """If the assumed role does not belong to the stored AWS account ID, abort with 403."""
        mock_get_account.return_value = self.mock_account_a
        mock_verify_account.side_effect = PermissionError("Assumed role account ID '999999999999' does not match expected account ID '111111111111'.")

        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_a_id,
                instance_id=self.instance_id,
                action="start",
                region="us-east-1",
                confirmed=True,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "ACCOUNT_IDENTITY_MISMATCH")

    # ------------------------------------------------------------
    # 4. MULTI-REGION EC2 START/STOP/REBOOT
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.get_aws_clients")
    def test_lifecycle_across_different_regions(
        self,
        mock_get_clients,
        mock_verify_account,
        mock_assume_role,
        mock_remed_enabled,
        mock_get_account,
    ):
        """Operations in ap-south-1, us-west-2, and eu-central-1 correctly configure regional clients."""
        mock_get_account.return_value = self.mock_account_a

        test_regions = ["ap-south-1", "us-west-2", "eu-central-1"]
        for target_region in test_regions:
            mock_ec2 = MagicMock()
            mock_ec2.describe_instances.return_value = {
                "Reservations": [{"Instances": [{"InstanceId": self.instance_id, "State": {"Name": "stopped"}}]}]
            }
            mock_ec2.start_instances.return_value = {
                "StartingInstances": [{"InstanceId": self.instance_id, "CurrentState": {"Name": "pending"}}]
            }
            mock_get_clients.return_value = {"ec2": mock_ec2}

            res = execute_ec2_instance_action(
                account_id=self.account_a_id,
                instance_id=self.instance_id,
                action="start",
                region=target_region,
                confirmed=True,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["region"], target_region)
            mock_assume_role.assert_called_with(
                self.role_arn_a,
                region=target_region,
                external_id=self.mock_account_a["external_id"],
            )

    # ------------------------------------------------------------
    # 5. IAM PERMISSION DENIAL AND EXPIRED CREDENTIALS
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    def test_sts_expired_token_returns_403(
        self,
        mock_assume_role,
        mock_remed_enabled,
        mock_get_account,
    ):
        """ExpiredToken from STS returns 403 EXPIRED_TOKEN with clear error."""
        mock_get_account.return_value = self.mock_account_a
        err_resp = {"Error": {"Code": "ExpiredToken", "Message": "The security token included in the request is expired"}}
        mock_assume_role.side_effect = ClientError(err_resp, "AssumeRole")

        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_a_id,
                instance_id=self.instance_id,
                action="start",
                region="us-east-1",
                confirmed=True,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "EXPIRED_TOKEN")

    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.get_aws_clients")
    def test_iam_access_denied_during_mutation_returns_403(
        self,
        mock_get_clients,
        mock_verify_account,
        mock_assume_role,
        mock_remed_enabled,
        mock_get_account,
    ):
        """Missing ec2:StartInstances permission returns 403 AWS_ACCESS_DENIED."""
        mock_get_account.return_value = self.mock_account_a
        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [{"Instances": [{"InstanceId": self.instance_id, "State": {"Name": "stopped"}}]}]
        }
        err_resp = {"Error": {"Code": "UnauthorizedOperation", "Message": "You are not authorized to perform this operation."}}
        mock_ec2.start_instances.side_effect = ClientError(err_resp, "StartInstances")
        mock_get_clients.return_value = {"ec2": mock_ec2}

        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_a_id,
                instance_id=self.instance_id,
                action="start",
                region="ap-south-1",
                confirmed=True,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "AWS_ACCESS_DENIED")
        self.assertIn("ec2:StartInstances", ctx.exception.public_message)

    # ------------------------------------------------------------
    # 6. GOVERNANCE DISABLED AND UNAUTHORIZED ROLES
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=False)
    def test_remediation_disabled_blocks_mutation_403(
        self,
        mock_remed_enabled,
        mock_get_account,
    ):
        """EC2 remediation setting disabled blocks mutation with 403 REMEDIATION_SETTING_DISABLED."""
        mock_get_account.return_value = self.mock_account_a

        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_a_id,
                instance_id=self.instance_id,
                action="start",
                region="us-east-1",
                confirmed=True,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "REMEDIATION_SETTING_DISABLED")

    def test_viewer_role_blocked_403(self):
        """Viewer role attempting mutation is immediately rejected with 403 ROLE_NOT_ALLOWED."""
        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_a_id,
                instance_id=self.instance_id,
                action="start",
                region="us-east-1",
                confirmed=True,
                user_id=self.viewer_tenant_a["_id"],
                organization_id=self.org_a_id,
                role="viewer",
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "ROLE_NOT_ALLOWED")

    # ------------------------------------------------------------
    # 7. CONFIRMATION AND TERMINATION BLOCKED
    # ------------------------------------------------------------
    def test_unconfirmed_request_rejected_400(self):
        """Unconfirmed request returns 400 CONFIRMATION_REQUIRED."""
        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_a_id,
                instance_id=self.instance_id,
                action="start",
                region="us-east-1",
                confirmed=False,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.code, "CONFIRMATION_REQUIRED")

    def test_terminate_action_strictly_blocked_400(self):
        """Action 'terminate' is rejected as disallowed."""
        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_a_id,
                instance_id=self.instance_id,
                action="terminate",
                region="us-east-1",
                confirmed=True,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.code, "INVALID_ACTION")
        self.assertIn("terminate", ctx.exception.public_message)

    # ------------------------------------------------------------
    # 8. REGION DISCOVERY AND GRACEFUL FALLBACK
    # ------------------------------------------------------------
    def test_region_discovery_dynamic_success(self):
        """Successful ec2:DescribeRegions returns active regions with is_fallback: False."""
        mock_session = MagicMock()
        mock_ec2 = MagicMock()
        mock_ec2.describe_regions.return_value = {
            "Regions": [
                {"RegionName": "ap-south-1", "OptInStatus": "opt-in-not-required"},
                {"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"},
                {"RegionName": "eu-central-1", "OptInStatus": "opt-in-not-required"},
            ]
        }
        mock_session.client.return_value = mock_ec2

        res = discover_account_ec2_regions(session=mock_session)
        self.assertFalse(res["is_fallback"])
        self.assertEqual(res["count"], 3)
        self.assertIn("ap-south-1", res["region_ids"])
        self.assertIn("us-east-1", res["region_ids"])

    def test_region_discovery_fallback_on_describe_error(self):
        """If ec2:DescribeRegions is not permitted or fails, fall back to STANDARD_AWS_REGIONS."""
        mock_session = MagicMock()
        mock_ec2 = MagicMock()
        err_resp = {"Error": {"Code": "UnauthorizedOperation", "Message": "Access denied"}}
        mock_ec2.describe_regions.side_effect = ClientError(err_resp, "DescribeRegions")
        mock_session.client.return_value = mock_ec2

        res = discover_account_ec2_regions(session=mock_session)
        self.assertTrue(res["is_fallback"])
        self.assertEqual(res["region_ids"], STANDARD_AWS_REGIONS)
        self.assertGreater(res["count"], 5)

    # ------------------------------------------------------------
    # 9. API ENDPOINT /aws/ec2/{account_id}/regions
    # ------------------------------------------------------------
    @patch("app.api.cloud.get_account")
    @patch("app.api.cloud.assume_aws_role")
    @patch("app.api.cloud.verify_aws_account")
    @patch("app.api.cloud.discover_account_ec2_regions")
    def test_list_ec2_regions_endpoint_success(
        self,
        mock_discover,
        mock_verify,
        mock_assume,
        mock_get_account,
    ):
        """GET /aws/ec2/{account_id}/regions verifies account and returns regions."""
        mock_get_account.return_value = self.mock_account_a
        mock_discover.return_value = {
            "regions": [{"id": "us-east-1", "name": "US East (N. Virginia) - us-east-1", "opt_in_status": "opt-in-not-required"}],
            "region_ids": ["us-east-1"],
            "is_fallback": False,
            "count": 1,
        }

        res = list_ec2_regions(
            account_id=self.account_a_id,
            current_user=self.admin_tenant_a,
        )
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["account_id"], self.account_a_id)
        self.assertEqual(res["aws_account_id"], self.aws_account_a)
        self.assertEqual(res["count"], 1)
        mock_verify.assert_called_once()


if __name__ == "__main__":
    unittest.main()
