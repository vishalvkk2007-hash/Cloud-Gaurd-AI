# ============================================================
# CloudGuardAI - Phase 3 Test Suite
# Safe Remediation and Reliable Rollback
# ============================================================

import pytest
from unittest.mock import MagicMock, patch
from bson import ObjectId
from datetime import datetime, timezone

from app.models.remediation import (
    STATUS_PROPOSED,
    STATUS_APPROVED,
    STATUS_EXECUTING,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_ROLLING_BACK,
    STATUS_ROLLED_BACK,
    STATUS_ROLLBACK_FAILED,
    ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
    ACTION_EC2_STOP_INSTANCE,
    ACTION_IAM_DISABLE_ACCESS_KEY,
    ACTION_VPC_REMOVE_INSECURE_INGRESS,
    transition_to_rolling_back,
    transition_to_rolled_back,
    transition_to_rollback_failed,
    update_remediation_status,
)
from app.models.audit_log import (
    EVENT_REMEDIATION_ROLLBACK_STARTED,
    EVENT_REMEDIATION_ROLLED_BACK,
    EVENT_REMEDIATION_ROLLBACK_FAILED,
    ALLOWED_EVENT_TYPES,
)
from app.services.remediation.rollback_service import (
    execute_rollback,
    get_action_reversibility,
    is_action_reversible,
    RollbackError,
    RollbackUnsupportedError,
    RollbackPreStateMissingError,
    RollbackConflictError,
    RollbackVerificationError,
)


class TestReversibilityRegistry:
    """Verify action reversibility classification and metadata."""

    def test_s3_block_public_access_is_reversible(self):
        info = get_action_reversibility(ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS)
        assert info["reversible"] is True
        assert is_action_reversible(ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS) is True
        assert info["classification"] == "REVERSIBLE"

    def test_ec2_stop_instance_is_reversible(self):
        info = get_action_reversibility(ACTION_EC2_STOP_INSTANCE)
        assert info["reversible"] is True
        assert is_action_reversible(ACTION_EC2_STOP_INSTANCE) is True

    def test_iam_disable_access_key_is_reversible(self):
        info = get_action_reversibility(ACTION_IAM_DISABLE_ACCESS_KEY)
        assert info["reversible"] is True
        assert is_action_reversible(ACTION_IAM_DISABLE_ACCESS_KEY) is True

    def test_vpc_remove_ingress_is_reversible(self):
        info = get_action_reversibility(ACTION_VPC_REMOVE_INSECURE_INGRESS)
        assert info["reversible"] is True
        assert is_action_reversible(ACTION_VPC_REMOVE_INSECURE_INGRESS) is True

    def test_irreversible_action_is_marked_false(self):
        info = get_action_reversibility("DELETE_RESOURCE")
        assert info["reversible"] is False
        assert is_action_reversible("DELETE_RESOURCE") is False
        assert info["classification"] == "IRREVERSIBLE"

    def test_unknown_action_is_not_reversible(self):
        info = get_action_reversibility("UNKNOWN_CUSTOM_ACTION")
        assert info["reversible"] is False
        assert is_action_reversible("UNKNOWN_CUSTOM_ACTION") is False


class TestAuditEvents:
    """Verify rollback audit event types are registered."""

    def test_rollback_events_in_allowed_event_types(self):
        assert EVENT_REMEDIATION_ROLLBACK_STARTED in ALLOWED_EVENT_TYPES
        assert EVENT_REMEDIATION_ROLLED_BACK in ALLOWED_EVENT_TYPES
        assert EVENT_REMEDIATION_ROLLBACK_FAILED in ALLOWED_EVENT_TYPES


class TestAtomicTransitions:
    """Verify atomic state transitions for rollback."""

    @patch("app.models.remediation.remediations_collection")
    def test_transition_to_rolling_back_from_completed(self, mock_col):
        mock_col.update_one.return_value = MagicMock(modified_count=1)
        rem_id = str(ObjectId())

        res = transition_to_rolling_back(
            remediation_id=rem_id,
            organization_id="org-123",
            rolled_back_by="user-admin",
        )
        assert res is True
        call_args = mock_col.update_one.call_args[0]
        query = call_args[0]
        update = call_args[1]
        assert query["_id"] == ObjectId(rem_id)
        assert query["organization_id"] == "org-123"
        assert query["status"] == {"$in": [STATUS_COMPLETED, STATUS_FAILED]}
        assert update["$set"]["status"] == STATUS_ROLLING_BACK
        assert update["$set"]["rolled_back_by"] == "user-admin"

    @patch("app.models.remediation.remediations_collection")
    def test_transition_to_rolling_back_fails_if_wrong_state(self, mock_col):
        mock_col.update_one.return_value = MagicMock(modified_count=0)
        rem_id = str(ObjectId())

        res = transition_to_rolling_back(
            remediation_id=rem_id,
            organization_id="org-123",
        )
        assert res is False

    @patch("app.models.remediation.remediations_collection")
    def test_transition_to_rolled_back_success(self, mock_col):
        mock_col.update_one.return_value = MagicMock(modified_count=1)
        rem_id = str(ObjectId())

        rollback_state = {"success": True, "restored": "ok"}
        verification = {"verified": True}

        res = transition_to_rolled_back(
            remediation_id=rem_id,
            organization_id="org-123",
            rollback_state=rollback_state,
            rollback_verification=verification,
        )
        assert res is True
        call_args = mock_col.update_one.call_args[0]
        query = call_args[0]
        update = call_args[1]
        assert query["status"] == STATUS_ROLLING_BACK
        assert update["$set"]["status"] == STATUS_ROLLED_BACK
        assert update["$set"]["rollback_state"] == rollback_state
        assert update["$set"]["rollback_verification"] == verification

    @patch("app.models.remediation.remediations_collection")
    def test_transition_to_rollback_failed(self, mock_col):
        mock_col.update_one.return_value = MagicMock(modified_count=1)
        rem_id = str(ObjectId())

        res = transition_to_rollback_failed(
            remediation_id=rem_id,
            organization_id="org-123",
            rollback_error="Connection timeout during rollback",
        )
        assert res is True
        call_args = mock_col.update_one.call_args[0]
        query = call_args[0]
        update = call_args[1]
        assert query["status"] == STATUS_ROLLING_BACK
        assert update["$set"]["status"] == STATUS_ROLLBACK_FAILED
        assert update["$set"]["rollback_error"] == "Connection timeout during rollback"


class TestRollbackExecutionWorkflow:
    """Verify execute_rollback workflow, preconditions, refusals, and success."""

    @patch("app.services.remediation.rollback_service.get_remediation")
    def test_rollback_refuses_not_found(self, mock_get):
        mock_get.return_value = None
        with pytest.raises(RollbackError) as exc_info:
            execute_rollback("nonexistent-id", organization_id="org-1")
        assert exc_info.value.code == "REMEDIATION_NOT_FOUND"
        assert exc_info.value.status_code == 404

    @patch("app.services.remediation.rollback_service.get_remediation")
    def test_rollback_refuses_invalid_status_proposed(self, mock_get):
        mock_get.return_value = {
            "_id": "rem-1",
            "action_type": ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
            "status": STATUS_PROPOSED,
        }
        with pytest.raises(RollbackConflictError) as exc_info:
            execute_rollback("rem-1", organization_id="org-1")
        assert exc_info.value.code == "INVALID_STATUS_FOR_ROLLBACK"

    @patch("app.services.remediation.rollback_service.get_remediation")
    def test_rollback_refuses_already_rolled_back(self, mock_get):
        mock_get.return_value = {
            "_id": "rem-1",
            "action_type": ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
            "status": STATUS_ROLLED_BACK,
        }
        with pytest.raises(RollbackConflictError) as exc_info:
            execute_rollback("rem-1", organization_id="org-1")
        assert exc_info.value.code == "ALREADY_ROLLED_BACK"

    @patch("app.services.remediation.rollback_service.get_remediation")
    def test_rollback_refuses_irreversible_action(self, mock_get):
        mock_get.return_value = {
            "_id": "rem-1",
            "action_type": "DELETE_RESOURCE",
            "status": STATUS_COMPLETED,
            "before_state": {"resource_id": "res-1"},
        }
        with pytest.raises(RollbackUnsupportedError) as exc_info:
            execute_rollback("rem-1", organization_id="org-1")
        assert exc_info.value.code == "UNSUPPORTED_ROLLBACK_ACTION"
        assert "cannot be reversed" in str(exc_info.value)

    @patch("app.services.remediation.rollback_service.get_remediation")
    def test_rollback_refuses_missing_before_state(self, mock_get):
        mock_get.return_value = {
            "_id": "rem-1",
            "action_type": ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
            "status": STATUS_COMPLETED,
            "before_state": None,
        }
        with pytest.raises(RollbackPreStateMissingError) as exc_info:
            execute_rollback("rem-1", organization_id="org-1")
        assert exc_info.value.code == "PRE_REMEDIATION_STATE_MISSING"

    @patch("app.services.remediation.rollback_service.get_remediation")
    @patch("app.services.remediation.rollback_service.transition_to_rolling_back")
    def test_rollback_refuses_concurrent_execution(self, mock_trans, mock_get):
        mock_get.return_value = {
            "_id": "rem-1",
            "action_type": ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
            "status": STATUS_COMPLETED,
            "before_state": {"resource_id": "bucket-1", "public_access_block": {}},
        }
        mock_trans.return_value = False  # Lock failed
        with pytest.raises(RollbackConflictError) as exc_info:
            execute_rollback("rem-1", organization_id="org-1")
        assert exc_info.value.code == "ROLLBACK_LOCK_FAILED"

    @patch("app.services.remediation.rollback_service.get_remediation")
    @patch("app.services.remediation.rollback_service.transition_to_rolling_back")
    @patch("app.services.remediation.rollback_service._get_aws_session_for_remediation")
    @patch("app.services.remediation.rollback_service.transition_to_rolled_back")
    @patch("app.services.remediation.rollback_service._record_audit_event")
    def test_successful_s3_rollback(
        self, mock_audit, mock_trans_done, mock_get_session, mock_trans_start, mock_get
    ):
        rem_id = "rem-s3-100"
        mock_get.return_value = {
            "_id": rem_id,
            "action_type": ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
            "status": STATUS_COMPLETED,
            "account_id": "acc-1",
            "resource": "my-test-bucket",
            "before_state": {
                "resource_id": "my-test-bucket",
                "public_access_block": {
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                },
            },
        }
        mock_trans_start.return_value = True
        mock_trans_done.return_value = True

        mock_s3 = MagicMock()
        mock_s3.get_bucket_location.return_value = {"LocationConstraint": "ap-south-1"}
        mock_s3.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            }
        }
        mock_session = MagicMock()
        mock_session.client.return_value = mock_s3
        mock_get_session.return_value = (mock_session, "123456789012", "ap-south-1")

        result = execute_rollback(rem_id, organization_id="org-1")

        assert result["success"] is True
        assert result["status"] == STATUS_ROLLED_BACK
        assert result["action_type"] == ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS
        assert result["rollback_verification"]["verified"] is True
        # Verify put_public_access_block was called with restored config
        mock_s3.put_public_access_block.assert_called_once()
        call_kwargs = mock_s3.put_public_access_block.call_args[1]
        assert call_kwargs["Bucket"] == "my-test-bucket"
        assert call_kwargs["PublicAccessBlockConfiguration"]["BlockPublicAcls"] is False

    @patch("app.services.remediation.rollback_service.get_remediation")
    @patch("app.services.remediation.rollback_service.transition_to_rolling_back")
    @patch("app.services.remediation.rollback_service._get_aws_session_for_remediation")
    @patch("app.services.remediation.rollback_service.transition_to_rolled_back")
    @patch("app.services.remediation.rollback_service._record_audit_event")
    def test_successful_ec2_rollback(
        self, mock_audit, mock_trans_done, mock_get_session, mock_trans_start, mock_get
    ):
        rem_id = "rem-ec2-200"
        mock_get.return_value = {
            "_id": rem_id,
            "action_type": ACTION_EC2_STOP_INSTANCE,
            "status": STATUS_COMPLETED,
            "account_id": "acc-1",
            "resource": "i-0123456789abcdef0",
            "before_state": {
                "resource_id": "i-0123456789abcdef0",
                "state": "running",
            },
        }
        mock_trans_start.return_value = True
        mock_trans_done.return_value = True

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-0123456789abcdef0",
                            "State": {"Name": "running"},
                        }
                    ]
                }
            ]
        }
        mock_session = MagicMock()
        mock_session.client.return_value = mock_ec2
        mock_get_session.return_value = (mock_session, "123456789012", "us-east-1")

        result = execute_rollback(rem_id, organization_id="org-1")

        assert result["success"] is True
        assert result["status"] == STATUS_ROLLED_BACK
        mock_ec2.start_instances.assert_called_once_with(InstanceIds=["i-0123456789abcdef0"])

    @patch("app.services.remediation.rollback_service.get_remediation")
    @patch("app.services.remediation.rollback_service.transition_to_rolling_back")
    @patch("app.services.remediation.rollback_service._get_aws_session_for_remediation")
    @patch("app.services.remediation.rollback_service.transition_to_rolled_back")
    @patch("app.services.remediation.rollback_service._record_audit_event")
    def test_successful_iam_access_key_rollback(
        self, mock_audit, mock_trans_done, mock_get_session, mock_trans_start, mock_get
    ):
        rem_id = "rem-iam-300"
        mock_get.return_value = {
            "_id": rem_id,
            "action_type": ACTION_IAM_DISABLE_ACCESS_KEY,
            "status": STATUS_COMPLETED,
            "account_id": "acc-1",
            "before_state": {
                "resource_id": "AKIA***TEST",
                "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "username": "deploy-user",
                "status": "Active",
            },
        }
        mock_trans_start.return_value = True
        mock_trans_done.return_value = True

        mock_iam = MagicMock()
        mock_iam.list_access_keys.return_value = {
            "AccessKeyMetadata": [
                {
                    "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
                    "UserName": "deploy-user",
                    "Status": "Active",
                }
            ]
        }
        mock_session = MagicMock()
        mock_session.client.return_value = mock_iam
        mock_get_session.return_value = (mock_session, "123456789012", "us-east-1")

        result = execute_rollback(rem_id, organization_id="org-1")

        assert result["success"] is True
        assert result["status"] == STATUS_ROLLED_BACK
        mock_iam.update_access_key.assert_called_once_with(
            UserName="deploy-user",
            AccessKeyId="AKIAIOSFODNN7EXAMPLE",
            Status="Active",
        )

    @patch("app.services.remediation.rollback_service.get_remediation")
    @patch("app.services.remediation.rollback_service.transition_to_rolling_back")
    @patch("app.services.remediation.rollback_service._get_aws_session_for_remediation")
    @patch("app.services.remediation.rollback_service.transition_to_rollback_failed")
    @patch("app.services.remediation.rollback_service._record_audit_event")
    def test_aws_error_causes_rollback_failed_transition(
        self, mock_audit, mock_trans_failed, mock_get_session, mock_trans_start, mock_get
    ):
        rem_id = "rem-s3-fail"
        mock_get.return_value = {
            "_id": rem_id,
            "action_type": ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
            "status": STATUS_COMPLETED,
            "account_id": "acc-1",
            "before_state": {
                "resource_id": "my-bucket",
                "public_access_block": {},
            },
        }
        mock_trans_start.return_value = True
        mock_get_session.side_effect = RuntimeError("AWS STS AssumeRole AccessDenied")

        with pytest.raises(RollbackError):
            execute_rollback(rem_id, organization_id="org-1")

        # Confirm rollback failed transition called
        mock_trans_failed.assert_called_once()
        assert "AWS STS AssumeRole AccessDenied" in mock_trans_failed.call_args[1]["rollback_error"]
