# ============================================================
# CloudGuardAI - EC2 Bulk Controls Offline Test Suite
# Tests:
# 1. Tenant isolation & cross-tenant access rejection (404)
# 2. STS caller identity verification mismatch (403)
# 3. RBAC permissions (Owner/Admin allowed, Viewer rejected 403)
# 4. Governance disabled (is_remediation_enabled gate 403)
# 5. Region selection (single-region vs multi-region with secondary confirmation)
# 6. Never silently expand single-region to all regions
# 7. Empty inventories (0 targets, 0 mutations)
# 8. Mixed instance states (eligible target vs skipped already running/stopped/transitional)
# 9. Batch limit enforcement (clamping at 100)
# 10. Partial failures, error isolation & no blind retries
# 11. Duplicate in-flight bulk requests prevention (concurrency lock 409)
# 12. Audit records emission (started & completed events)
# 13. Termination exclusion (terminate rejected with 400)
# ============================================================

import unittest
from unittest.mock import MagicMock, patch, call
from bson import ObjectId
from botocore.exceptions import ClientError
from fastapi import HTTPException

from app.api.cloud import (
    preview_ec2_bulk_action,
    execute_ec2_bulk_action_route,
    EC2BulkActionPreviewRequest,
    EC2BulkActionExecuteRequest,
)
from app.services.tenant_context import TenantContext
from app.services.ec2_control_service import (
    preview_bulk_ec2_action,
    execute_bulk_ec2_action,
    EC2ControlExecutionError,
    _acquire_bulk_lock,
    _release_bulk_lock,
    _BULK_LOCKS,
    MAX_BULK_INSTANCES,
)


class TestEC2BulkControls(unittest.TestCase):
    """
    Offline test suite validating bulk EC2 lifecycle controls
    under multi-tenant isolation, RBAC, governance, and safety boundaries.
    """

    def setUp(self):
        # Clear any residual concurrency locks
        _BULK_LOCKS.clear()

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

        # Mock Verified Tenant Contexts
        self.admin_tenant_a = TenantContext(
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
            status="active",
            email="admin@tenant-a.com",
            membership={"status": "active", "role": "admin"},
        )
        self.owner_tenant_a = TenantContext(
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="owner",
            status="active",
            email="owner@tenant-a.com",
            membership={"status": "active", "role": "owner"},
        )
        self.viewer_tenant_a = TenantContext(
            user_id=str(ObjectId()),
            organization_id=self.org_a_id,
            role="viewer",
            status="active",
            email="viewer@tenant-a.com",
            membership={"status": "active", "role": "viewer"},
        )
        self.admin_tenant_b = TenantContext(
            user_id=self.user_b_id,
            organization_id=self.org_b_id,
            role="admin",
            status="active",
            email="admin@tenant-b.com",
            membership={"status": "active", "role": "admin"},
        )

        # Mock Account Records in DB
        self.mock_account_a = {
            "_id": self.account_a_oid,
            "user_id": self.user_a_id,
            "organization_id": self.org_a_id,
            "account_name": "Tenant-A-Prod",
            "aws_account_id": self.aws_account_a,
            "account": self.aws_account_a,
            "role_arn": self.role_arn_a,
            "region": "ap-south-1",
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
            "region": "us-east-1",
            "status": "connected",
            "external_id": "ext-id-tenant-b",
        }

    def tearDown(self):
        _BULK_LOCKS.clear()

    # ------------------------------------------------------------
    # 1. TENANT ISOLATION & CROSS-TENANT ACCESS DENIAL
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    def test_cross_tenant_access_denied_preview(self, mock_get_account):
        mock_get_account.return_value = None  # DB query includes organization_id=org_a_id

        payload = EC2BulkActionPreviewRequest(action="start", region="ap-south-1")
        with self.assertRaises(HTTPException) as cm:
            preview_ec2_bulk_action(
                account_id=self.account_b_id,
                payload=payload,
                current_user=self.admin_tenant_a,
            )
        self.assertEqual(cm.exception.status_code, 404)
        mock_get_account.assert_called_once_with(self.account_b_id, organization_id=self.org_a_id)

    @patch("app.services.ec2_control_service.get_account")
    def test_cross_tenant_access_denied_execute(self, mock_get_account):
        mock_get_account.return_value = None

        payload = EC2BulkActionExecuteRequest(
            action="start",
            region="ap-south-1",
            confirmed=True,
        )
        with self.assertRaises(HTTPException) as cm:
            execute_ec2_bulk_action_route(
                account_id=self.account_b_id,
                payload=payload,
                current_user=self.admin_tenant_a,
            )
        self.assertEqual(cm.exception.status_code, 404)
        mock_get_account.assert_called_once_with(self.account_b_id, organization_id=self.org_a_id)

    # ------------------------------------------------------------
    # 2. STS CALLER IDENTITY VERIFICATION MISMATCH
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account")
    def test_sts_account_identity_mismatch_aborts_execution(
        self,
        mock_verify_account,
        mock_assume_role,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a
        mock_assume_role.return_value = MagicMock()
        mock_verify_account.side_effect = PermissionError("Caller account identity mismatch: expected 111111111111, got 999999999999")

        payload = EC2BulkActionExecuteRequest(
            action="start",
            region="ap-south-1",
            confirmed=True,
        )
        with self.assertRaises(HTTPException) as cm:
            execute_ec2_bulk_action_route(
                account_id=self.account_a_id,
                payload=payload,
                current_user=self.admin_tenant_a,
            )
        self.assertEqual(cm.exception.status_code, 403)
        self.assertIn("Caller account identity mismatch", str(cm.exception.detail))

    # ------------------------------------------------------------
    # 3. RBAC PERMISSIONS (ADMIN/OWNER ALLOWED, VIEWER REJECTED)
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    def test_viewer_role_rejected_preview(self, mock_get_account):
        mock_get_account.return_value = self.mock_account_a

        payload = EC2BulkActionPreviewRequest(action="start", region="ap-south-1")
        with self.assertRaises(HTTPException) as cm:
            preview_ec2_bulk_action(
                account_id=self.account_a_id,
                payload=payload,
                current_user=self.viewer_tenant_a,
            )
        self.assertEqual(cm.exception.status_code, 403)
        self.assertIn("Admin or Owner", str(cm.exception.detail))

    @patch("app.services.ec2_control_service.get_account")
    def test_viewer_role_rejected_execute(self, mock_get_account):
        mock_get_account.return_value = self.mock_account_a

        payload = EC2BulkActionExecuteRequest(
            action="start",
            region="ap-south-1",
            confirmed=True,
        )
        with self.assertRaises(HTTPException) as cm:
            execute_ec2_bulk_action_route(
                account_id=self.account_a_id,
                payload=payload,
                current_user=self.viewer_tenant_a,
            )
        self.assertEqual(cm.exception.status_code, 403)
        self.assertIn("Admin or Owner", str(cm.exception.detail))

    # ------------------------------------------------------------
    # 4. GOVERNANCE DISABLED (REMEDIATION GATE)
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=False)
    def test_remediation_disabled_blocks_preview(
        self,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a

        payload = EC2BulkActionPreviewRequest(action="start", region="ap-south-1")
        with self.assertRaises(HTTPException) as cm:
            preview_ec2_bulk_action(
                account_id=self.account_a_id,
                payload=payload,
                current_user=self.admin_tenant_a,
            )
        self.assertEqual(cm.exception.status_code, 403)
        self.assertIn("Remediation is disabled", str(cm.exception.detail))

    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=False)
    def test_remediation_disabled_blocks_execute(
        self,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a

        payload = EC2BulkActionExecuteRequest(
            action="start",
            region="ap-south-1",
            confirmed=True,
        )
        with self.assertRaises(HTTPException) as cm:
            execute_ec2_bulk_action_route(
                account_id=self.account_a_id,
                payload=payload,
                current_user=self.admin_tenant_a,
            )
        self.assertEqual(cm.exception.status_code, 403)
        self.assertIn("Remediation is disabled", str(cm.exception.detail))

    # ------------------------------------------------------------
    # 5. REGION SELECTION & NEVER SILENTLY EXPAND
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account", return_value=True)
    @patch("app.services.ec2_control_service.get_aws_clients")
    def test_single_region_does_not_expand_to_other_regions(
        self,
        mock_get_aws_clients,
        mock_verify_account,
        mock_assume_role,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a
        mock_session = MagicMock()
        mock_assume_role.return_value = mock_session

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-ap-south-1-single",
                            "State": {"Name": "stopped"},
                            "Tags": [{"Key": "Name", "Value": "SingleRegionInstance"}],
                        }
                    ]
                }
            ]
        }
        mock_get_aws_clients.return_value = {"ec2": mock_ec2}

        # Calling with region="ap-south-1" and all_regions=False
        result = preview_bulk_ec2_action(
            account_id=self.account_a_id,
            action="start",
            region="ap-south-1",
            all_regions=False,
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
        )

        self.assertFalse(result["all_regions"])
        self.assertEqual(result["regions"], ["ap-south-1"])
        self.assertEqual(result["target_count"], 1)
        self.assertEqual(result["targets"][0]["instance_id"], "i-ap-south-1-single")
        mock_get_aws_clients.assert_called_once_with(mock_session)

    # ------------------------------------------------------------
    # 6. ALL-REGIONS MODE & SECONDARY CONFIRMATION REQUIREMENT
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account", return_value=True)
    @patch("app.services.ec2_control_service.discover_multi_region_ec2_inventory")
    def test_all_regions_preview_and_confirmation_enforcement(
        self,
        mock_discover_inventory,
        mock_verify_account,
        mock_assume_role,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a
        mock_session = MagicMock()
        mock_assume_role.return_value = mock_session

        mock_discover_inventory.return_value = {
            "regions_queried": ["us-east-1", "eu-west-1"],
            "instances": [
                {"instance_id": "i-us-1", "name": "App-US", "region": "us-east-1", "state": "stopped"},
                {"instance_id": "i-eu-1", "name": "App-EU", "region": "eu-west-1", "state": "stopped"},
            ],
            "regional_failures": [],
        }

        # 1. Preview discovers across us-east-1 and eu-west-1
        preview = preview_bulk_ec2_action(
            account_id=self.account_a_id,
            action="start",
            region="all",
            all_regions=True,
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
        )
        self.assertTrue(preview["all_regions"])
        self.assertEqual(preview["target_count"], 2)

        # 2. Execution without all_regions_confirmed MUST fail with 400
        with self.assertRaises(EC2ControlExecutionError) as cm:
            execute_bulk_ec2_action(
                account_id=self.account_a_id,
                action="start",
                region="all",
                all_regions=True,
                confirmed=True,
                all_regions_confirmed=False,  # NOT confirmed
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(cm.exception.status_code, 400)
        self.assertEqual(cm.exception.code, "ALL_REGIONS_CONFIRMATION_REQUIRED")

    # ------------------------------------------------------------
    # 7. EMPTY INVENTORIES (0 TARGETS, 0 MUTATIONS)
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account", return_value=True)
    @patch("app.services.ec2_control_service.get_aws_clients")
    def test_empty_inventory_handling(
        self,
        mock_get_aws_clients,
        mock_verify_account,
        mock_assume_role,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a
        mock_session = MagicMock()
        mock_assume_role.return_value = mock_session

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {"Reservations": []}
        mock_get_aws_clients.return_value = {"ec2": mock_ec2}
        mock_session.client.return_value = mock_ec2

        # Preview
        preview = preview_bulk_ec2_action(
            account_id=self.account_a_id,
            action="start",
            region="ap-south-1",
            all_regions=False,
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
        )
        self.assertEqual(preview["target_count"], 0)
        self.assertEqual(preview["skipped_count"], 0)
        self.assertEqual(preview["targets"], [])

        # Execute on 0 targets -> completes gracefully without calling start_instances
        exec_res = execute_bulk_ec2_action(
            account_id=self.account_a_id,
            action="start",
            region="ap-south-1",
            all_regions=False,
            confirmed=True,
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
        )
        self.assertEqual(exec_res["status"], "success")
        self.assertEqual(exec_res["target_count"], 0)
        self.assertEqual(exec_res["success_count"], 0)
        mock_ec2.start_instances.assert_not_called()

    # ------------------------------------------------------------
    # 8. MIXED INSTANCE STATES & SKIP REASONS
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account", return_value=True)
    @patch("app.services.ec2_control_service.get_aws_clients")
    def test_mixed_instance_states_start(
        self,
        mock_get_aws_clients,
        mock_verify_account,
        mock_assume_role,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a
        mock_session = MagicMock()
        mock_assume_role.return_value = mock_session

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {
                    "Instances": [
                        {"InstanceId": "i-stopped", "State": {"Name": "stopped"}},
                        {"InstanceId": "i-running", "State": {"Name": "running"}},
                        {"InstanceId": "i-pending", "State": {"Name": "pending"}},
                        {"InstanceId": "i-terminated", "State": {"Name": "terminated"}},
                    ]
                }
            ]
        }
        mock_get_aws_clients.return_value = {"ec2": mock_ec2}

        preview = preview_bulk_ec2_action(
            account_id=self.account_a_id,
            action="start",
            region="ap-south-1",
            all_regions=False,
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
        )
        self.assertEqual(preview["target_count"], 1)
        self.assertEqual(preview["targets"][0]["instance_id"], "i-stopped")
        self.assertEqual(preview["skipped_count"], 3)

        skipped_map = {s["instance_id"]: s["reason"] for s in preview["skipped"]}
        self.assertIn("Already running", skipped_map["i-running"])
        self.assertIn("pending", skipped_map["i-pending"])
        self.assertIn("terminated", skipped_map["i-terminated"])

    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account", return_value=True)
    @patch("app.services.ec2_control_service.get_aws_clients")
    def test_mixed_instance_states_stop(
        self,
        mock_get_aws_clients,
        mock_verify_account,
        mock_assume_role,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a
        mock_session = MagicMock()
        mock_assume_role.return_value = mock_session

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {
                    "Instances": [
                        {"InstanceId": "i-stopped", "State": {"Name": "stopped"}},
                        {"InstanceId": "i-running", "State": {"Name": "running"}},
                        {"InstanceId": "i-stopping", "State": {"Name": "stopping"}},
                    ]
                }
            ]
        }
        mock_get_aws_clients.return_value = {"ec2": mock_ec2}

        preview = preview_bulk_ec2_action(
            account_id=self.account_a_id,
            action="stop",
            region="ap-south-1",
            all_regions=False,
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
        )
        self.assertEqual(preview["target_count"], 1)
        self.assertEqual(preview["targets"][0]["instance_id"], "i-running")
        self.assertEqual(preview["skipped_count"], 2)

        skipped_map = {s["instance_id"]: s["reason"] for s in preview["skipped"]}
        self.assertIn("Already stopped", skipped_map["i-stopped"])
        self.assertIn("stopping", skipped_map["i-stopping"])

    # ------------------------------------------------------------
    # 9. BATCH LIMIT ENFORCEMENT (CLAMPING AT 100)
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account", return_value=True)
    @patch("app.services.ec2_control_service.get_aws_clients")
    def test_batch_limit_clamping(
        self,
        mock_get_aws_clients,
        mock_verify_account,
        mock_assume_role,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a
        mock_session = MagicMock()
        mock_assume_role.return_value = mock_session

        # Generate 120 stopped instances
        instances = [{"InstanceId": f"i-batch-{i:03d}", "State": {"Name": "stopped"}} for i in range(120)]
        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {"Reservations": [{"Instances": instances}]}
        mock_get_aws_clients.return_value = {"ec2": mock_ec2}

        preview = preview_bulk_ec2_action(
            account_id=self.account_a_id,
            action="start",
            region="ap-south-1",
            all_regions=False,
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
        )

        self.assertEqual(preview["target_count"], MAX_BULK_INSTANCES)
        self.assertTrue(preview["batch_limit_exceeded"])
        self.assertEqual(preview["batch_limit"], 100)
        self.assertEqual(preview["skipped_count"], 20)
        self.assertIn("Batch limit of 100", preview["skipped"][0]["reason"])

    # ------------------------------------------------------------
    # 10. PARTIAL FAILURES, ERROR ISOLATION & NO BLIND RETRIES
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account", return_value=True)
    @patch("app.services.ec2_control_service.get_aws_clients")
    def test_partial_failure_reports_status_and_does_not_retry_mutations(
        self,
        mock_get_aws_clients,
        mock_verify_account,
        mock_assume_role,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a
        mock_session = MagicMock()
        mock_assume_role.return_value = mock_session

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.side_effect = [
            # Initial discovery
            {
                "Reservations": [
                    {
                        "Instances": [
                            {"InstanceId": "i-fail-target", "State": {"Name": "stopped"}},
                        ]
                    }
                ]
            },
        ]

        # Simulate start_instances raising ClientError
        mock_ec2.start_instances.side_effect = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "You are not authorized"}},
            "StartInstances",
        )
        mock_get_aws_clients.return_value = {"ec2": mock_ec2}
        mock_session.client.return_value = mock_ec2

        exec_res = execute_bulk_ec2_action(
            account_id=self.account_a_id,
            action="start",
            region="ap-south-1",
            all_regions=False,
            confirmed=True,
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
        )

        self.assertEqual(exec_res["status"], "failed")
        self.assertEqual(exec_res["target_count"], 1)
        self.assertEqual(exec_res["failure_count"], 1)
        self.assertEqual(exec_res["results"][0]["status"], "failed")
        self.assertIn("AccessDenied", exec_res["results"][0]["error"])
        # Verify exactly 1 attempt on start_instances (no blind retry)
        self.assertEqual(mock_ec2.start_instances.call_count, 1)

    # ------------------------------------------------------------
    # 11. DUPLICATE REQUESTS & CONCURRENCY LOCKING
    # ------------------------------------------------------------
    def test_duplicate_request_concurrency_lock_409(self):
        lock_key = f"{self.org_a_id}:{self.account_a_id}:start"
        # Acquire lock
        acquired = _acquire_bulk_lock(lock_key)
        self.assertTrue(acquired)

        # Second attempt must fail
        duplicate = _acquire_bulk_lock(lock_key)
        self.assertFalse(duplicate)

        # Releasing lock allows subsequent acquisition
        _release_bulk_lock(lock_key)
        acquired_again = _acquire_bulk_lock(lock_key)
        self.assertTrue(acquired_again)
        _release_bulk_lock(lock_key)

    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    def test_duplicate_execute_raises_conflict_409(
        self,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a
        lock_key = f"{self.org_a_id}:{self.account_a_id}:start"
        # Lock is held
        _acquire_bulk_lock(lock_key)

        with self.assertRaises(EC2ControlExecutionError) as cm:
            execute_bulk_ec2_action(
                account_id=self.account_a_id,
                action="start",
                region="ap-south-1",
                all_regions=False,
                confirmed=True,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(cm.exception.status_code, 409)
        self.assertEqual(cm.exception.code, "DUPLICATE_BULK_REQUEST")

    # ------------------------------------------------------------
    # 12. AUDIT RECORDS EMISSION
    # ------------------------------------------------------------
    @patch("app.services.ec2_control_service.get_account")
    @patch("app.services.ec2_control_service.remediation_settings.is_remediation_enabled", return_value=True)
    @patch("app.services.ec2_control_service.assume_aws_role")
    @patch("app.services.ec2_control_service.verify_aws_account", return_value=True)
    @patch("app.services.ec2_control_service.get_aws_clients")
    @patch("app.services.ec2_control_service.record_event")
    def test_audit_records_logged_on_execution(
        self,
        mock_record_event,
        mock_get_aws_clients,
        mock_verify_account,
        mock_assume_role,
        mock_is_remediation_enabled,
        mock_get_account,
    ):
        mock_get_account.return_value = self.mock_account_a
        mock_session = MagicMock()
        mock_assume_role.return_value = mock_session

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {
                    "Instances": [
                        {"InstanceId": "i-audit-test", "State": {"Name": "stopped"}},
                    ]
                }
            ]
        }
        mock_ec2.start_instances.return_value = {
            "StartingInstances": [{"InstanceId": "i-audit-test", "CurrentState": {"Name": "pending"}}]
        }
        mock_get_aws_clients.return_value = {"ec2": mock_ec2}
        mock_session.client.return_value = mock_ec2

        execute_bulk_ec2_action(
            account_id=self.account_a_id,
            action="start",
            region="ap-south-1",
            all_regions=False,
            confirmed=True,
            user_id=self.user_a_id,
            organization_id=self.org_a_id,
            role="admin",
        )

        # Audit events must be called at least twice (execution started and completed)
        self.assertGreaterEqual(mock_record_event.call_count, 2)
        event_types = [call_args[1].get("event_type") for call_args in mock_record_event.call_args_list]
        self.assertIn("RESOURCE_CONTROL_EXECUTION_STARTED", event_types)
        self.assertIn("RESOURCE_CONTROL_COMPLETED", event_types)

    # ------------------------------------------------------------
    # 13. TERMINATION EXCLUSION
    # ------------------------------------------------------------
    def test_terminate_action_permanently_rejected_preview(self):
        with self.assertRaises(EC2ControlExecutionError) as cm:
            preview_bulk_ec2_action(
                account_id=self.account_a_id,
                action="terminate",  # PROHIBITED
                region="ap-south-1",
                all_regions=False,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(cm.exception.status_code, 400)
        self.assertEqual(cm.exception.code, "INVALID_ACTION")
        self.assertIn("terminate", cm.exception.public_message)

    def test_terminate_action_permanently_rejected_execute(self):
        with self.assertRaises(EC2ControlExecutionError) as cm:
            execute_bulk_ec2_action(
                account_id=self.account_a_id,
                action="terminate",  # PROHIBITED
                region="ap-south-1",
                all_regions=False,
                confirmed=True,
                user_id=self.user_a_id,
                organization_id=self.org_a_id,
                role="admin",
            )
        self.assertEqual(cm.exception.status_code, 400)
        self.assertEqual(cm.exception.code, "INVALID_ACTION")
        self.assertIn("terminate", cm.exception.public_message)


if __name__ == "__main__":
    unittest.main()
