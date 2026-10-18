# ============================================================
# CloudGuardAI - Production EC2 Controls Comprehensive Test Suite
# Tests: Authorization, Tenant Isolation, Confirmation, AWS Failures,
# State Transitions, Idempotency, and Audit Outcomes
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


class TestEC2ProductionControls(unittest.TestCase):
    """
    Validates end-to-end production readiness of EC2 Start, Stop, and Reboot controls:
    1. Validation: action, account ID, instance ID, region, and confirmation.
    2. RBAC & Governance: admin/owner enforcement, tenant scoping, remediation settings.
    3. AWS Error Handling: ExpiredToken, AccessDenied, AuthFailure, Throttling, Timeout.
    4. State Transitions: start (stopped->pending), stop (running->stopping), reboot (running->rebooting).
    5. Invariant: Terminate operation strictly disallowed.
    6. Audit Security: Zero credentials, tokens, or secrets leaked into audit logs.
    """

    def setUp(self):
        self.user_id = str(ObjectId())
        self.org_id = str(ObjectId())
        self.account_oid = ObjectId()
        self.account_id_str = str(self.account_oid)
        self.aws_account_num = "123456789012"
        self.valid_instance_id = "i-0123456789abcdef0"
        self.external_id = "cg_testorg_ext_secret_99"

        self.admin_user = {
            "_id": self.user_id,
            "organization": self.org_id,
            "organization_id": self.org_id,
            "role": "admin",
            "email": "secops-admin@cloudguard.ai",
        }

        self.viewer_user = {
            "_id": str(ObjectId()),
            "organization": self.org_id,
            "organization_id": self.org_id,
            "role": "viewer",
            "email": "auditor-viewer@cloudguard.ai",
        }

        self.mock_account = {
            "_id": self.account_oid,
            "user_id": self.user_id,
            "organization_id": self.org_id,
            "account_name": "Production-Workloads",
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
            },
        })

    def tearDown(self):
        from app.database.connection import db
        db.organization_members.delete_many({"organization_id": self.org_id})
        db.aws_accounts.delete_many({"organization_id": self.org_id})
        db.remediation_settings.delete_many({"organization_id": self.org_id})

    # =========================================================================
    # 1. PARAMETER VALIDATION & CONFIRMATION TESTS
    # =========================================================================

    def test_empty_account_id_rejected_400(self):
        """Missing or empty account_id raises 400 INVALID_ACCOUNT_ID."""
        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id="",
                instance_id=self.valid_instance_id,
                action="start",
                confirmed=True,
                user_id=self.user_id,
                organization_id=self.org_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.code, "INVALID_ACCOUNT_ID")

    def test_disallowed_terminate_action_rejected_400(self):
        """Terminate action is strictly prohibited and returns 400 INVALID_ACTION."""
        for disallowed in ["terminate", "destroy", "delete", "modify"]:
            with self.assertRaises(EC2ControlExecutionError) as ctx:
                execute_ec2_instance_action(
                    account_id=self.account_id_str,
                    instance_id=self.valid_instance_id,
                    action=disallowed,
                    confirmed=True,
                    user_id=self.user_id,
                    organization_id=self.org_id,
                    role="admin",
                )
            self.assertEqual(ctx.exception.status_code, 400)
            self.assertEqual(ctx.exception.code, "INVALID_ACTION")
            self.assertIn("disallowed action", ctx.exception.public_message.lower())

    def test_unconfirmed_action_rejected_400(self):
        """Mutating action without explicit confirmation raises 400 CONFIRMATION_REQUIRED."""
        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                action="stop",
                confirmed=False,
                user_id=self.user_id,
                organization_id=self.org_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.code, "CONFIRMATION_REQUIRED")

    def test_invalid_instance_id_format_rejected_400(self):
        """Malformed or non-EC2 instance IDs return 400 INVALID_INSTANCE_ID."""
        for invalid_id in ["vol-12345678", "i-short", "i-0123456789abcdefg", "subnet-123"]:
            with self.assertRaises(EC2ControlExecutionError) as ctx:
                execute_ec2_instance_action(
                    account_id=self.account_id_str,
                    instance_id=invalid_id,
                    action="stop",
                    confirmed=True,
                    user_id=self.user_id,
                    organization_id=self.org_id,
                    role="admin",
                )
            self.assertEqual(ctx.exception.status_code, 400)
            self.assertEqual(ctx.exception.code, "INVALID_INSTANCE_ID")

    def test_invalid_region_rejected_400(self):
        """Invalid AWS region format raises 400 INVALID_REGION."""
        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                action="start",
                region="not-a-region-name",
                confirmed=True,
                user_id=self.user_id,
                organization_id=self.org_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.code, "INVALID_REGION")

    # =========================================================================
    # 2. RBAC, TENANT ISOLATION & GOVERNANCE TESTS
    # =========================================================================

    @patch("app.services.ec2_control_service.record_event")
    def test_viewer_role_rejected_403_and_audited(self, mock_record_event):
        """Users with viewer role are rejected with 403 and an audit denial is recorded."""
        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                action="stop",
                confirmed=True,
                user_id=self.viewer_user["_id"],
                organization_id=self.org_id,
                role="viewer",
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "ROLE_NOT_ALLOWED")
        self.assertTrue(mock_record_event.called)
        denied_call = [
            c for c in mock_record_event.call_args_list
            if c[1].get("result") == "DENIED"
        ][0]
        self.assertEqual(denied_call[1]["action"], "EC2_STOP_INSTANCE")

    @patch("app.services.ec2_control_service.get_account")
    def test_cross_tenant_isolation_404(self, mock_get_account):
        """Account belonging to another organization raises 404 ACCOUNT_NOT_FOUND."""
        mock_get_account.return_value = None  # get_account scopes by org_id
        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                action="start",
                confirmed=True,
                user_id=self.user_id,
                organization_id=self.org_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 404)
        self.assertEqual(ctx.exception.code, "ACCOUNT_NOT_FOUND")

    @patch("app.services.ec2_control_service.get_account")
    def test_disconnected_account_rejected_400(self, mock_get_account):
        """Account with status other than 'connected' raises 400 ACCOUNT_NOT_CONNECTED."""
        mock_get_account.return_value = {
            **self.mock_account,
            "status": "pending_verification",
        }
        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                action="start",
                confirmed=True,
                user_id=self.user_id,
                organization_id=self.org_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.code, "ACCOUNT_NOT_CONNECTED")

    @patch("app.models.remediation_settings.is_remediation_enabled")
    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_account")
    def test_remediation_disabled_rejected_403(
        self, mock_get_account, mock_record_event, mock_is_rem_enabled
    ):
        """When EC2 governance setting is disabled, mutation returns 403 REMEDIATION_SETTING_DISABLED."""
        mock_get_account.return_value = self.mock_account
        mock_is_rem_enabled.return_value = False

        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                action="stop",
                confirmed=True,
                user_id=self.user_id,
                organization_id=self.org_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "REMEDIATION_SETTING_DISABLED")
        self.assertTrue(mock_record_event.called)

    # =========================================================================
    # 3. AWS AUTHENTICATION & ERROR HANDLING TESTS
    # =========================================================================

    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_sts_expired_token_handled_403(self, mock_get_account, mock_assume_role):
        """STS assume_role failing with ExpiredToken returns 403 EXPIRED_TOKEN with clear guidance."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.side_effect = ClientError(
            {"Error": {"Code": "ExpiredToken", "Message": "The security token included in the request is expired"}},
            "AssumeRole",
        )

        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                action="start",
                confirmed=True,
                user_id=self.user_id,
                organization_id=self.org_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "EXPIRED_TOKEN")
        self.assertIn("session credentials expired", ctx.exception.public_message)

    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_sts_identity_mismatch_403(
        self, mock_get_account, mock_assume_role, mock_verify_account
    ):
        """STS caller identity account differing from stored account returns 403 ACCOUNT_IDENTITY_MISMATCH."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.side_effect = PermissionError("Caller identity mismatch")

        with self.assertRaises(EC2ControlExecutionError) as ctx:
            execute_ec2_instance_action(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                action="stop",
                confirmed=True,
                user_id=self.user_id,
                organization_id=self.org_id,
                role="admin",
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "ACCOUNT_IDENTITY_MISMATCH")

    # =========================================================================
    # 4. STATE TRANSITIONS & EXECUTION INTEGRATION TESTS
    # =========================================================================

    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_start_instance_success_returns_pending_state(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """Starting a stopped instance returns current_state 'pending' and records success audit."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "stopped"}}]}
            ]
        }
        mock_ec2.start_instances.return_value = {
            "StartingInstances": [{"CurrentState": {"Name": "pending"}}]
        }
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="start", region="us-east-1", confirmed=True)
        res = control_ec2_instance(
            account_id=self.account_id_str,
            instance_id=self.valid_instance_id,
            payload=req,
            current_user=self.admin_user,
        )

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["action"], "start")
        self.assertEqual(res["previous_state"], "stopped")
        self.assertEqual(res["current_state"], "pending")
        self.assertIn("Current state: pending", res["message"])
        mock_ec2.start_instances.assert_called_once_with(InstanceIds=[self.valid_instance_id])

    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_start_instance_already_running_raises_409(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """Starting an already running instance returns 409 Conflict."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "running"}}]}
            ]
        }
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="start", region="us-east-1", confirmed=True)
        with self.assertRaises(HTTPException) as ctx:
            control_ec2_instance(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                payload=req,
                current_user=self.admin_user,
            )
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIn("cannot start", ctx.exception.detail.lower())

    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_reboot_instance_success_returns_rebooting_state(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """Rebooting a running instance calls reboot_instances and returns current_state 'rebooting'."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "running"}}]}
            ]
        }
        mock_ec2.reboot_instances.return_value = {}
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="reboot", region="us-east-1", confirmed=True)
        res = control_ec2_instance(
            account_id=self.account_id_str,
            instance_id=self.valid_instance_id,
            payload=req,
            current_user=self.admin_user,
        )

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["action"], "reboot")
        self.assertEqual(res["previous_state"], "running")
        self.assertEqual(res["current_state"], "rebooting")
        mock_ec2.reboot_instances.assert_called_once_with(InstanceIds=[self.valid_instance_id])

    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_reboot_instance_when_stopped_raises_409(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """Rebooting an instance in stopped state returns 409 Conflict."""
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

        req = EC2ActionRequest(action="reboot", region="us-east-1", confirmed=True)
        with self.assertRaises(HTTPException) as ctx:
            control_ec2_instance(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                payload=req,
                current_user=self.admin_user,
            )
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIn("cannot reboot", ctx.exception.detail.lower())

    # =========================================================================
    # 5. AWS MUTATION PERMISSION & THROTTLING FAILURES
    # =========================================================================

    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_mutation_access_denied_returns_403(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """UnauthorizedOperation on start_instances returns 403 with specific permission message."""
        mock_get_account.return_value = self.mock_account
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.return_value = {"Account": self.aws_account_num}

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [{"InstanceId": self.valid_instance_id, "State": {"Name": "stopped"}}]}
            ]
        }
        mock_ec2.start_instances.side_effect = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "You are not authorized to perform this operation."}},
            "StartInstances",
        )
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="start", region="us-east-1", confirmed=True)
        with self.assertRaises(HTTPException) as ctx:
            control_ec2_instance(
                account_id=self.account_id_str,
                instance_id=self.valid_instance_id,
                payload=req,
                current_user=self.admin_user,
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertIn("lacks ec2:StartInstances permission", ctx.exception.detail)

    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_mutation_throttling_returns_429(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """AWS RequestLimitExceeded returns 429 RATE_LIMIT_EXCEEDED."""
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
            {"Error": {"Code": "RequestLimitExceeded", "Message": "Request limit exceeded."}},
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
        self.assertEqual(ctx.exception.status_code, 429)
        self.assertIn("rate limit exceeded", ctx.exception.detail.lower())

    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_mutation_auth_failure_returns_403(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """AWS AuthFailure returns 403 with clear authentication failed message."""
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
            {"Error": {"Code": "AuthFailure", "Message": "AWS was not able to validate the provided access credentials."}},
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
        self.assertIn("authentication failed", ctx.exception.detail.lower())

    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_network_timeout_returns_504(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """Network timeout during mutation returns 504 AWS_TIMEOUT."""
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

    # =========================================================================
    # 6. AUDIT LOGGING NEVER LEAKS SECRETS
    # =========================================================================

    @patch("app.services.ec2_control_service.record_event")
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.verify_aws_account")
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.get_account")
    def test_audit_logs_contain_no_credentials_or_secrets(
        self,
        mock_get_account,
        mock_assume_role,
        mock_verify_account,
        mock_get_clients,
        mock_record_event,
    ):
        """Verifies that all recorded audit events contain strictly zero secrets or external IDs."""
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
            "StoppingInstances": [{"CurrentState": {"Name": "stopping"}}]
        }
        mock_get_clients.return_value = {"ec2": mock_ec2}

        req = EC2ActionRequest(action="stop", region="us-east-1", confirmed=True)
        control_ec2_instance(
            account_id=self.account_id_str,
            instance_id=self.valid_instance_id,
            payload=req,
            current_user=self.admin_user,
        )

        for call in mock_record_event.call_args_list:
            call_repr = str(call).lower()
            self.assertNotIn("secret", call_repr)
            self.assertNotIn("token", call_repr)
            self.assertNotIn("cg_testorg_ext_secret_99", call_repr)


if __name__ == "__main__":
    unittest.main()
