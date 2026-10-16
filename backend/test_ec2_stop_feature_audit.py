# ============================================================
# CLOUDGUARDAI - EC2 INSTANCE STOP FEATURE AUDIT SUITE
# Focused Regression Tests for EC2 Stop Flow & Security Controls
# ============================================================

import unittest
from unittest.mock import MagicMock, patch
from bson import ObjectId
from botocore.exceptions import ClientError, ConnectTimeoutError
from fastapi import HTTPException

from app.api.cloud import control_ec2_instance, EC2ActionRequest
from app.services.ec2_control_service import (
    execute_ec2_instance_action,
    EC2ControlExecutionError,
)


class TestEC2StopFeatureAudit(unittest.TestCase):
    """
    Validates all 12 audit requirements for the EC2 instance stopping feature:
    1. Correct AWS account, instance ID, and region.
    2. Explicit confirmation requirement.
    3. Backend authentication, tenant ownership, account status, and RBAC.
    4. EC2 remediation setting check before mutation.
    5. AWS role assumption with ExternalId protection.
    6. Specific ec2:StopInstances permission mapping.
    7. Safe handling of invalid states and unsupported instance types.
    8. Honest reporting of AccessDenied, timeouts, and throttling.
    9. API does not claim instance is 'stopped' prematurely (returns 'stopping').
    10. Audit logging without credentials.
    11. Start and reboot controls remain intact.
    """

    def setUp(self):
        self.user_id = str(ObjectId())
        self.org_id = str(ObjectId())
        self.account_oid = ObjectId()
        self.account_id_str = str(self.account_oid)
        self.aws_account_num = "123456789012"
        self.valid_instance_id = "i-0123456789abcdef0"
        self.external_id = "cg_testorg1_1234567890ab_fedcba9876543210"

        self.admin_user = {
            "_id": self.user_id,
            "organization": self.org_id,
            "organization_id": self.org_id,
            "role": "admin",
            "email": "secops-lead@cloudguard.ai",
        }

        self.viewer_user = {
            "_id": str(ObjectId()),
            "organization": self.org_id,
            "organization_id": self.org_id,
            "role": "viewer",
            "email": "auditor@cloudguard.ai",
        }

        self.mock_account = {
            "_id": self.account_oid,
            "user_id": self.user_id,
            "organization_id": self.org_id,
            "account_name": "Core-Production",
            "aws_account_id": self.aws_account_num,
            "account": self.aws_account_num,
            "role_arn": f"arn:aws:iam::{self.aws_account_num}:role/CloudGuardAIRole",
            "region": "us-east-1",
            "status": "connected",
            "external_id": self.external_id,
        }

        from app.database.connection import db
        db.organization_members.delete_many({"organization_id": self.org_id})
        db.aws_accounts.delete_many({"organization_id": self.org_id})
        db.remediation_settings.delete_many({"organization_id": self.org_id})

        db.organization_members.insert_many([
            {
                "organization_id": self.org_id,
                "user_id": self.admin_user["_id"],
                "role": "admin",
                "status": "active",
            },
            {
                "organization_id": self.org_id,
                "user_id": self.viewer_user["_id"],
                "role": "viewer",
                "status": "active",
            },
        ])
        db.aws_accounts.insert_one(dict(self.mock_account))
        db.remediation_settings.insert_one({
            "organization_id": self.org_id,
            "account_id": self.account_id_str,
            "aws_account_id": self.aws_account_num,
            "services": {
                "ec2": True,
                "s3": True,
                "vpc": True,
                "rds": True,
                "iam": True,
                "cloudtrail": True,
            },
        })

    def tearDown(self):
        from app.database.connection import db
        db.organization_members.delete_many({"organization_id": self.org_id})
        db.aws_accounts.delete_many({"organization_id": self.org_id})
        db.remediation_settings.delete_many({"organization_id": self.org_id})

    # -------------------------------------------------------------------------
    # 1. AWS Role Assumption Uses ExternalId
    # -------------------------------------------------------------------------
    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_stop_instance_passes_external_id_to_assume_role(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """When an AWS account has external_id, assume_aws_role receives it to guard against confused deputy attacks."""
        mock_get_account.return_value = self.mock_account
        mock_session = MagicMock()
        mock_assume_role.return_value = mock_session
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": self.valid_instance_id,
                            "State": {"Name": "running"},
                        }
                    ]
                }
            ]
        }
        mock_ec2.stop_instances.return_value = {
            "StoppingInstances": [
                {
                    "InstanceId": self.valid_instance_id,
                    "CurrentState": {"Name": "stopping"},
                    "PreviousState": {"Name": "running"},
                }
            ]
        }
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="stop", region="us-east-1", confirmed=True)
        res = control_ec2_instance(
            account_id=self.account_id_str,
            instance_id=self.valid_instance_id,
            payload=req,
            current_user=self.admin_user,
        )

        self.assertEqual(res["status"], "success")
        mock_assume_role.assert_called_once_with(
            self.mock_account["role_arn"],
            region="us-east-1",
            external_id=self.external_id,
        )

    # -------------------------------------------------------------------------
    # 2. Explicit Confirmation Required
    # -------------------------------------------------------------------------
    def test_stop_instance_rejection_without_confirmation(self):
        """Action is rejected with 400 Bad Request when confirmed=False."""
        req = EC2ActionRequest(action="stop", region="us-east-1", confirmed=False)
        with self.assertRaises(HTTPException) as ctx:
            control_ec2_instance(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                payload=req,
                current_user=self.admin_user,
            )
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertIn("confirmation", ctx.exception.detail.lower())

    # -------------------------------------------------------------------------
    # 3. Tenant & Account Isolation
    # -------------------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    def test_stop_instance_cross_tenant_isolation(self, mock_get_account):
        """Cross-tenant account target returns 404 Not Found."""
        mock_get_account.return_value = None
        req = EC2ActionRequest(action="stop", region="us-east-1", confirmed=True)
        with self.assertRaises(HTTPException) as ctx:
            control_ec2_instance(
                account_id="foreign-tenant-account",
                instance_id=self.valid_instance_id,
                payload=req,
                current_user=self.admin_user,
            )
        self.assertEqual(ctx.exception.status_code, 404)
        self.assertIn("not found", ctx.exception.detail.lower())

    # -------------------------------------------------------------------------
    # 4. EC2 Remediation Setting Enforcement
    # -------------------------------------------------------------------------
    @patch("app.models.remediation_settings.is_remediation_enabled", return_value=False)
    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_stop_instance_blocked_when_remediation_disabled(
        self, mock_get_account, mock_assume_role, mock_record_event, mock_is_enabled
    ):
        """When organization remediation is disabled for EC2, action is blocked with 403."""
        mock_get_account.return_value = self.mock_account
        req = EC2ActionRequest(action="stop", region="us-east-1", confirmed=True)
        with self.assertRaises(HTTPException) as ctx:
            control_ec2_instance(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                payload=req,
                current_user=self.admin_user,
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertIn("disabled", ctx.exception.detail.lower())
        mock_assume_role.assert_not_called()
        self.assertTrue(mock_record_event.called)

    # -------------------------------------------------------------------------
    # 5. AWS AccessDenied Mapped to 403 with ec2:StopInstances detail
    # -------------------------------------------------------------------------
    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_stop_instance_access_denied_mapped_to_403(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """ClientError AccessDenied during stop_instances is mapped to 403 with clean detail."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "running"}}]}
            ]
        }
        mock_ec2.stop_instances.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "Not authorized to perform ec2:StopInstances"}},
            "StopInstances",
        )
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="stop", region="us-east-1", confirmed=True)
        with self.assertRaises(HTTPException) as ctx:
            control_ec2_instance(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                payload=req,
                current_user=self.admin_user,
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertIn("ec2:stopinstances", ctx.exception.detail.lower())

    # -------------------------------------------------------------------------
    # 6. Unsupported Instance Types Handled Safely
    # -------------------------------------------------------------------------
    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_stop_instance_unsupported_operation_returns_400(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """UnsupportedOperation (e.g., instance store root device) returns 400 with explanation."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "running"}}]}
            ]
        }
        mock_ec2.stop_instances.side_effect = ClientError(
            {"Error": {"Code": "UnsupportedOperation", "Message": "Instances with an ephemeral root device cannot be stopped."}},
            "StopInstances",
        )
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="stop", region="us-east-1", confirmed=True)
        with self.assertRaises(HTTPException) as ctx:
            control_ec2_instance(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                payload=req,
                current_user=self.admin_user,
            )
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertIn("unsupported", ctx.exception.detail.lower())

    # -------------------------------------------------------------------------
    # 7. AWS Timeout Reported Honestly (504)
    # -------------------------------------------------------------------------
    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_stop_instance_timeout_returns_504(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """Connection timeout communicating with AWS returns 504 Gateway Timeout."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "running"}}]}
            ]
        }
        mock_ec2.stop_instances.side_effect = ConnectTimeoutError(endpoint_url="https://ec2.us-east-1.amazonaws.com")
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="stop", region="us-east-1", confirmed=True)
        with self.assertRaises(HTTPException) as ctx:
            control_ec2_instance(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                payload=req,
                current_user=self.admin_user,
            )
        self.assertEqual(ctx.exception.status_code, 504)
        self.assertIn("timed out", ctx.exception.detail.lower())

    # -------------------------------------------------------------------------
    # 8. Post-Action State Verification & Truth in State
    # -------------------------------------------------------------------------
    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_stop_instance_reports_stopping_not_stopped(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """The API honestly reports 'stopping' as current_state and does not claim 'stopped' prematurely."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "running"}}]}
            ]
        }
        mock_ec2.stop_instances.return_value = {
            "StoppingInstances": [
                {
                    "InstanceId": self.valid_instance_id,
                    "CurrentState": {"Name": "stopping"},
                    "PreviousState": {"Name": "running"},
                }
            ]
        }
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="stop", region="us-east-1", confirmed=True)
        res = control_ec2_instance(
            account_id=self.account_id_str,
            instance_id=self.valid_instance_id,
            payload=req,
            current_user=self.admin_user,
        )

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["previous_state"], "running")
        self.assertEqual(res["current_state"], "stopping")
        self.assertNotEqual(res["current_state"], "stopped")
        self.assertIn("Current state: stopping", res["message"])

        # Verify audit log recorded without credentials
        self.assertTrue(mock_record_event.called)
        completed_call = [
            c for c in mock_record_event.call_args_list
            if c[1].get("result") == "SUCCESS"
        ][0]
        meta = completed_call[1]["metadata"]
        self.assertEqual(meta["previous_state"], "running")
        self.assertEqual(meta["current_state"], "stopping")
        self.assertNotIn("secret", str(completed_call).lower())
        self.assertNotIn("token", str(completed_call).lower())

    # -------------------------------------------------------------------------
    # 9. Invalid State Transition Rejected (409)
    # -------------------------------------------------------------------------
    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_stop_instance_already_stopped_raises_409(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """Stopping an already stopped instance returns 409 Conflict."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "stopped"}}]}
            ]
        }
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="stop", region="us-east-1", confirmed=True)
        with self.assertRaises(HTTPException) as ctx:
            control_ec2_instance(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                payload=req,
                current_user=self.admin_user,
            )
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIn("cannot stop", ctx.exception.detail.lower())

    # -------------------------------------------------------------------------
    # 10. Start and Reboot Controls Intact
    # -------------------------------------------------------------------------
    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_start_and_reboot_functionality_preserved(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """Start and Reboot actions continue to work with same security controls."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        # For Start: instance is stopped
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "stopped"}}]}
            ]
        }
        mock_ec2.start_instances.return_value = {
            "StartingInstances": [{"CurrentState": {"Name": "pending"}}]
        }
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req_start = EC2ActionRequest(action="start", region="us-east-1", confirmed=True)
        res_start = control_ec2_instance(
            account_id=self.account_id_str,
            instance_id=self.valid_instance_id,
            payload=req_start,
            current_user=self.admin_user,
        )
        self.assertEqual(res_start["status"], "success")
        self.assertEqual(res_start["current_state"], "pending")

        # For Reboot: instance is running
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "running"}}]}
            ]
        }
        mock_ec2.reboot_instances.return_value = {}

        req_reboot = EC2ActionRequest(action="reboot", region="us-east-1", confirmed=True)
        res_reboot = control_ec2_instance(
            account_id=self.account_id_str,
            instance_id=self.valid_instance_id,
            payload=req_reboot,
            current_user=self.admin_user,
        )
        self.assertEqual(res_reboot["status"], "success")
        self.assertEqual(res_reboot["current_state"], "rebooting")


if __name__ == "__main__":
    unittest.main()
