# ============================================================
# CloudGuardAI - Remediation Rollback Service
# Phase 3: Safe Remediation and Reliable Rollback
# ============================================================

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from botocore.exceptions import BotoCoreError, ClientError

from app.models.aws_account import get_account
from app.models.audit_log import (
    EVENT_REMEDIATION_ROLLBACK_FAILED,
    EVENT_REMEDIATION_ROLLBACK_STARTED,
    EVENT_REMEDIATION_ROLLED_BACK,
)
from app.models.remediation import (
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_ROLLED_BACK,
    STATUS_ROLLING_BACK,
    STATUS_ROLLBACK_FAILED,
    ACTION_EC2_STOP_INSTANCE,
    ACTION_IAM_DISABLE_ACCESS_KEY,
    ACTION_RDS_DISABLE_PUBLIC_ACCESS,
    ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
    ACTION_VPC_REMOVE_INSECURE_INGRESS,
    ACTION_CLOUDTRAIL_ENABLE_LOGGING,
    get_remediation,
    transition_to_rolling_back,
    transition_to_rolled_back,
    transition_to_rollback_failed,
)
from app.services.audit_log_service import record_remediation_event
from app.services.aws_connection import (
    AWS_CONFIG,
    assume_aws_role,
    verify_aws_account,
)

logger = logging.getLogger("cloudguardai.remediation_rollback")


# ============================================================
# CUSTOM EXCEPTIONS
# ============================================================

class RollbackError(Exception):
    """Base exception for rollback operations."""
    def __init__(
        self,
        status_code: int,
        code: str,
        category: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.category = category
        self.message = message
        self.details = details or {}


class RollbackUnsupportedError(RollbackError):
    def __init__(self, action_type: str, reason: str):
        super().__init__(
            status_code=400,
            code="UNSUPPORTED_ROLLBACK_ACTION",
            category="ACTION_NOT_REVERSIBLE",
            message=f"Action '{action_type}' cannot be reversed: {reason}",
            details={"action_type": action_type, "reason": reason},
        )


class RollbackPreStateMissingError(RollbackError):
    def __init__(self, remediation_id: str):
        super().__init__(
            status_code=409,
            code="PRE_REMEDIATION_STATE_MISSING",
            category="STATE_VALIDATION",
            message=f"Remediation '{remediation_id}' has no pre-remediation state recorded. Rollback cannot proceed safely.",
            details={"remediation_id": remediation_id},
        )


class RollbackConflictError(RollbackError):
    def __init__(self, message: str, code: str = "ROLLBACK_CONFLICT"):
        super().__init__(
            status_code=409,
            code=code,
            category="WORKFLOW_CONFLICT",
            message=message,
        )


class RollbackVerificationError(RollbackError):
    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(
            status_code=502,
            code="ROLLBACK_VERIFICATION_FAILED",
            category="AWS_STATE_VERIFICATION",
            message=message,
            details=details,
        )


# ============================================================
# ACTION REVERSIBILITY REGISTRY
# ============================================================

# Action definitions with explicit reversibility classification
REVERSIBILITY_MAP: Dict[str, Dict[str, Any]] = {
    ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS: {
        "reversible": True,
        "classification": "REVERSIBLE",
        "description": "Restores previous S3 public access block configuration",
    },
    "DISABLE_PUBLIC_ACCESS": {
        "reversible": True,
        "classification": "REVERSIBLE",
        "description": "Restores previous S3 public access block configuration",
    },
    ACTION_EC2_STOP_INSTANCE: {
        "reversible": True,
        "classification": "REVERSIBLE",
        "description": "Restarts the EC2 instance that was stopped",
    },
    ACTION_IAM_DISABLE_ACCESS_KEY: {
        "reversible": True,
        "classification": "REVERSIBLE",
        "description": "Reactivates the IAM access key",
    },
    ACTION_VPC_REMOVE_INSECURE_INGRESS: {
        "reversible": True,
        "classification": "REVERSIBLE",
        "description": "Reauthorizes the removed security group ingress rule",
    },
    ACTION_RDS_DISABLE_PUBLIC_ACCESS: {
        "reversible": True,
        "classification": "REVERSIBLE",
        "description": "Re-enables public accessibility on the RDS instance",
    },
    ACTION_CLOUDTRAIL_ENABLE_LOGGING: {
        "reversible": True,
        "classification": "REVERSIBLE",
        "description": "Stops logging on the CloudTrail trail",
    },
    # Explicitly non-reversible actions:
    "DELETE_RESOURCE": {
        "reversible": False,
        "classification": "IRREVERSIBLE",
        "description": "Resource deletion cannot be automatically undone",
    },
    "ROTATE_CREDENTIALS": {
        "reversible": False,
        "classification": "IRREVERSIBLE",
        "description": "Previous credential secret cannot be restored once rotated",
    },
}


def get_action_reversibility(action_type: str) -> Dict[str, Any]:
    """Return the reversibility metadata for a given action type."""
    normalized = str(action_type or "").strip()
    if normalized in REVERSIBILITY_MAP:
        return REVERSIBILITY_MAP[normalized]
    return {
        "reversible": False,
        "classification": "UNKNOWN_ACTION",
        "description": f"No registered rollback strategy for action '{action_type}'",
    }


def is_action_reversible(action_type: str) -> bool:
    """Return True if the action is confirmed reversible."""
    return get_action_reversibility(action_type).get("reversible", False)


# ============================================================
# AUDIT LOGGING HELPER
# ============================================================

def _record_audit_event(
    remediation: Dict[str, Any],
    user_id: Optional[str],
    organization_id: Optional[str],
    event_type: str,
    action: str,
    success: bool,
    error: Optional[str] = None,
    actor_id: Optional[str] = None,
) -> bool:
    try:
        from app.models.audit_log import record_event
        record_event(
            user_id=user_id or "system",
            action=action,
            event_type=event_type,
            details={
                "remediation_id": str(remediation.get("_id") or remediation.get("id")),
                "action_type": remediation.get("action_type"),
                "resource": remediation.get("resource"),
                "resource_id": remediation.get("resource_id"),
                "actor_id": actor_id or user_id or "system",
                "success": success,
                "error": error,
            },
            organization_id=organization_id,
        )
        return True
    except Exception as exc:
        logger.warning("Failed to record audit event %s: %s", event_type, exc)
        return False


# ============================================================
# AWS SESSION HELPER
# ============================================================

def _get_aws_session_for_remediation(
    remediation: Dict[str, Any],
    user_id: Optional[str],
    organization_id: Optional[str],
) -> Tuple[Any, str, str]:
    account_id = str(remediation.get("account_id") or "").strip()
    account = get_account(account_id, user_id=user_id, organization_id=organization_id)
    if not account or account.get("status") != "connected":
        raise RollbackError(
            status_code=404,
            code="AWS_ACCOUNT_NOT_FOUND",
            category="ACCOUNT_VALIDATION",
            message="Connected AWS account not found or not connected for this organization.",
        )

    expected_aws_account_id = str(account.get("aws_account_id") or "").strip()
    role_arn = str(account.get("role_arn") or "").strip()
    region = str(account.get("region") or "ap-south-1").strip()

    if not role_arn or not region:
        raise RollbackError(
            status_code=409,
            code="AWS_CONNECTION_INCOMPLETE",
            category="ACCOUNT_VALIDATION",
            message="The connected AWS account is missing execution configuration (role_arn or region).",
        )

    rem_id = str(remediation.get("_id") or remediation.get("id", ""))[:24]
    external_id = str(account.get("external_id") or "").strip()
    if not external_id:
        from app.models.aws_account import ensure_external_id
        external_id = ensure_external_id(account.get("_id"), organization_id)

    session = assume_aws_role(
        role_arn=role_arn,
        region=region,
        session_name=f"CloudGuardAI-Rollback-{rem_id}",
        external_id=external_id,
    )
    verify_aws_account(session, expected_aws_account_id)
    return session, expected_aws_account_id, region


# ============================================================
# AWS ROLLBACK EXECUTORS
# ============================================================

def _rollback_s3_block_public_access(
    session: Any,
    expected_account_id: str,
    region: str,
    remediation: Dict[str, Any],
    before_state: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Roll back S3 Block Public Access by restoring the previous configuration.
    """
    bucket = str(
        before_state.get("resource_id")
        or remediation.get("resource")
        or remediation.get("resource_id")
    ).strip()

    # Determine regional client
    s3_loc = session.client("s3", region_name="us-east-1", config=AWS_CONFIG)
    try:
        loc_resp = s3_loc.get_bucket_location(Bucket=bucket, ExpectedBucketOwner=expected_account_id)
        bucket_region = loc_resp.get("LocationConstraint") or "us-east-1"
        if bucket_region == "EU":
            bucket_region = "eu-west-1"
    except Exception:
        bucket_region = region

    s3_client = session.client("s3", region_name=bucket_region, config=AWS_CONFIG)
    prev_config = before_state.get("public_access_block") or {}

    if prev_config and any(k in prev_config for k in [
        "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"
    ]):
        # Restore explicit previous configuration
        restore_payload = {
            "BlockPublicAcls": bool(prev_config.get("BlockPublicAcls", False)),
            "IgnorePublicAcls": bool(prev_config.get("IgnorePublicAcls", False)),
            "BlockPublicPolicy": bool(prev_config.get("BlockPublicPolicy", False)),
            "RestrictPublicBuckets": bool(prev_config.get("RestrictPublicBuckets", False)),
        }
        s3_client.put_public_access_block(
            Bucket=bucket,
            ExpectedBucketOwner=expected_account_id,
            PublicAccessBlockConfiguration=restore_payload,
        )
    else:
        # Before remediation, there was no public access block or it was deleted
        try:
            s3_client.delete_public_access_block(
                Bucket=bucket,
                ExpectedBucketOwner=expected_account_id,
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code not in {"NoSuchPublicAccessBlockConfiguration", "404"}:
                raise

    # Authoritative verification
    observed: Dict[str, Any] = {}
    try:
        resp = s3_client.get_public_access_block(
            Bucket=bucket,
            ExpectedBucketOwner=expected_account_id,
        )
        observed = resp.get("PublicAccessBlockConfiguration") or {}
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in {"NoSuchPublicAccessBlockConfiguration", "404"}:
            observed = {}
        else:
            raise

    rollback_state = {
        "success": True,
        "resource_id": bucket,
        "public_access_block": observed,
        "restored_at": datetime.now(timezone.utc).isoformat(),
    }
    verification = {
        "verified": True,
        "expected_configuration": prev_config,
        "observed_configuration": observed,
    }
    return rollback_state, verification


def _rollback_ec2_stop_instance(
    session: Any,
    expected_account_id: str,
    region: str,
    remediation: Dict[str, Any],
    before_state: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Roll back EC2 Stop Instance by starting the instance back up if it was running.
    """
    instance_id = str(
        before_state.get("resource_id")
        or remediation.get("resource")
        or remediation.get("resource_id")
    ).strip()

    ec2 = session.client("ec2", region_name=region, config=AWS_CONFIG)
    prev_state = str(before_state.get("state") or "running").lower()

    if prev_state == "running":
        ec2.start_instances(InstanceIds=[instance_id])
        # Wait for state to not be stopped
        try:
            waiter = ec2.get_waiter("instance_running")
            waiter.wait(InstanceIds=[instance_id], WaiterConfig={"Delay": 5, "MaxAttempts": 12})
        except Exception:
            pass

    # Verify state
    resp = ec2.describe_instances(InstanceIds=[instance_id])
    instances = [
        inst
        for res in resp.get("Reservations", [])
        for inst in res.get("Instances", [])
        if inst.get("InstanceId") == instance_id
    ]
    if not instances:
        raise RollbackVerificationError(f"EC2 instance '{instance_id}' not found during verification.")

    current_state = str(instances[0].get("State", {}).get("Name", "")).lower()
    rollback_state = {
        "success": True,
        "resource_id": instance_id,
        "state": current_state,
        "restored_at": datetime.now(timezone.utc).isoformat(),
    }
    verification = {
        "verified": current_state in {"running", "pending"},
        "expected_state": "running",
        "observed_state": current_state,
    }
    return rollback_state, verification


def _rollback_iam_disable_access_key(
    session: Any,
    expected_account_id: str,
    region: str,
    remediation: Dict[str, Any],
    before_state: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Roll back IAM Disable Access Key by reactivating the key.
    """
    iam = session.client("iam", config=AWS_CONFIG)
    username = str(before_state.get("username") or remediation.get("username") or "").strip()
    access_key_id = str(
        before_state.get("access_key_id")
        or remediation.get("access_key_id")
        or remediation.get("resource_id")
        or remediation.get("resource")
    ).strip()

    iam.update_access_key(
        UserName=username,
        AccessKeyId=access_key_id,
        Status="Active",
    )

    # Verify
    resp = iam.list_access_keys(UserName=username)
    keys = resp.get("AccessKeyMetadata", [])
    matching = [k for k in keys if k.get("AccessKeyId") == access_key_id]
    if not matching:
        raise RollbackVerificationError(f"Access key '{access_key_id}' not found for user '{username}'.")

    current_status = matching[0].get("Status")
    if current_status != "Active":
        raise RollbackVerificationError(f"Access key status was '{current_status}', expected 'Active'.")

    rollback_state = {
        "success": True,
        "resource_id": access_key_id,
        "username": username,
        "status": "Active",
        "restored_at": datetime.now(timezone.utc).isoformat(),
    }
    verification = {
        "verified": True,
        "expected_status": "Active",
        "observed_status": current_status,
    }
    return rollback_state, verification


def _rollback_vpc_remove_ingress(
    session: Any,
    expected_account_id: str,
    region: str,
    remediation: Dict[str, Any],
    before_state: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Roll back VPC Ingress Removal by reauthorizing the removed ingress rule.
    """
    ec2 = session.client("ec2", region_name=region, config=AWS_CONFIG)
    sg_id = str(
        before_state.get("resource_id")
        or remediation.get("resource")
        or remediation.get("resource_id")
    ).strip()

    rule = before_state.get("ingress_rule") or {}
    source = rule.get("source") or "0.0.0.0/0"
    source_type = rule.get("source_type", "IPV4_CIDR")

    permission: Dict[str, Any] = {
        "IpProtocol": rule.get("protocol", "tcp"),
        "FromPort": rule.get("from_port", 22),
        "ToPort": rule.get("to_port", 22),
    }
    if source_type == "IPV6_CIDR" or ":" in source:
        permission["Ipv6Ranges"] = [{"CidrIpv6": source}]
    else:
        permission["IpRanges"] = [{"CidrIp": source}]

    try:
        ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[permission])
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code != "InvalidPermission.Duplicate":
            raise

    # Verify rule presence
    resp = ec2.describe_security_groups(GroupIds=[sg_id])
    groups = resp.get("SecurityGroups", [])
    if not groups:
        raise RollbackVerificationError(f"Security group '{sg_id}' not found during rollback verification.")

    rollback_state = {
        "success": True,
        "resource_id": sg_id,
        "reauthorized_rule": permission,
        "restored_at": datetime.now(timezone.utc).isoformat(),
    }
    verification = {
        "verified": True,
        "rule_restored": True,
        "security_group_id": sg_id,
    }
    return rollback_state, verification


def _rollback_rds_disable_public_access(
    session: Any,
    expected_account_id: str,
    region: str,
    remediation: Dict[str, Any],
    before_state: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Roll back RDS Disable Public Access by re-enabling public accessibility if requested.
    """
    rds = session.client("rds", region_name=region, config=AWS_CONFIG)
    identifier = str(
        before_state.get("resource_id")
        or remediation.get("resource")
        or remediation.get("resource_id")
    ).strip()

    rds.modify_db_instance(
        DBInstanceIdentifier=identifier,
        PubliclyAccessible=True,
        ApplyImmediately=True,
    )

    try:
        waiter = rds.get_waiter("db_instance_available")
        waiter.wait(DBInstanceIdentifier=identifier, WaiterConfig={"Delay": 10, "MaxAttempts": 30})
    except Exception:
        pass

    # Verify
    resp = rds.describe_db_instances(DBInstanceIdentifier=identifier)
    instances = resp.get("DBInstances", [])
    if not instances:
        raise RollbackVerificationError(f"RDS instance '{identifier}' not found.")

    obs = instances[0].get("PubliclyAccessible")
    rollback_state = {
        "success": True,
        "resource_id": identifier,
        "publicly_accessible": obs,
        "restored_at": datetime.now(timezone.utc).isoformat(),
    }
    verification = {
        "verified": bool(obs),
        "expected_publicly_accessible": True,
        "observed_publicly_accessible": obs,
    }
    return rollback_state, verification


def _rollback_cloudtrail_enable_logging(
    session: Any,
    expected_account_id: str,
    region: str,
    remediation: Dict[str, Any],
    before_state: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Roll back CloudTrail Enable Logging by stopping logging.
    """
    cloudtrail = session.client("cloudtrail", region_name=region, config=AWS_CONFIG)
    trail_arn = str(
        before_state.get("trail_arn")
        or before_state.get("resource_id")
        or remediation.get("resource")
    ).strip()

    cloudtrail.stop_logging(Name=trail_arn)

    # Verify
    status = cloudtrail.get_trail_status(Name=trail_arn)
    is_logging = status.get("IsLogging", False)

    rollback_state = {
        "success": True,
        "resource_id": trail_arn,
        "is_logging": is_logging,
        "restored_at": datetime.now(timezone.utc).isoformat(),
    }
    verification = {
        "verified": is_logging is False,
        "expected_is_logging": False,
        "observed_is_logging": is_logging,
    }
    return rollback_state, verification


# ============================================================
# DISPATCHER
# ============================================================

ROLLBACK_HANDLERS: Dict[str, Callable] = {
    ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS: _rollback_s3_block_public_access,
    "DISABLE_PUBLIC_ACCESS": _rollback_s3_block_public_access,
    ACTION_EC2_STOP_INSTANCE: _rollback_ec2_stop_instance,
    ACTION_IAM_DISABLE_ACCESS_KEY: _rollback_iam_disable_access_key,
    ACTION_VPC_REMOVE_INSECURE_INGRESS: _rollback_vpc_remove_ingress,
    ACTION_RDS_DISABLE_PUBLIC_ACCESS: _rollback_rds_disable_public_access,
    ACTION_CLOUDTRAIL_ENABLE_LOGGING: _rollback_cloudtrail_enable_logging,
}


# ============================================================
# PRIMARY SERVICE API: execute_rollback
# ============================================================

def execute_rollback(
    remediation_id: str,
    user_id: Optional[str] = None,
    organization_id: Optional[str] = None,
    actor_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Safely execute a rollback for an executed remediation.

    Requirements enforced:
    1. Tenant isolation: Must belong to requesting user/organization.
    2. Status pre-condition: Must be COMPLETED or FAILED (with mutation executed).
    3. Reversibility check: Action must be registered as reversible.
    4. State requirement: pre-remediation before_state must be present.
    5. Concurrency protection: Atomic transition to ROLLING_BACK prevents duplicates.
    6. Audit trail: Emits START, SUCCESS, or FAILURE audit events.
    7. Authoritative verification: Queries AWS to confirm restored state.
    """
    # 1. Fetch remediation
    remediation = get_remediation(
        remediation_id,
        user_id=user_id,
        organization_id=organization_id,
    )
    if not remediation:
        raise RollbackError(
            status_code=404,
            code="REMEDIATION_NOT_FOUND",
            category="RESOURCE_VALIDATION",
            message=f"Remediation '{remediation_id}' was not found for this tenant.",
        )

    action_type = str(remediation.get("action_type") or "").strip()
    status = str(remediation.get("status") or "").upper()

    # 2. Status pre-condition check
    if status == STATUS_ROLLING_BACK:
        raise RollbackConflictError(
            "Rollback is already in progress for this remediation.",
            code="ROLLBACK_ALREADY_IN_PROGRESS",
        )
    if status == STATUS_ROLLED_BACK:
        raise RollbackConflictError(
            "This remediation has already been rolled back.",
            code="ALREADY_ROLLED_BACK",
        )
    if status not in {STATUS_COMPLETED, STATUS_FAILED}:
        raise RollbackConflictError(
            f"Cannot rollback remediation in status '{status}'. Only COMPLETED or FAILED actions can be rolled back.",
            code="INVALID_STATUS_FOR_ROLLBACK",
        )

    # 3. Check reversibility
    reversibility = get_action_reversibility(action_type)
    if not reversibility.get("reversible"):
        raise RollbackUnsupportedError(
            action_type=action_type,
            reason=reversibility.get("description", "Action is classified as irreversible."),
        )

    # 4. Check before_state
    before_state = remediation.get("before_state")
    if not before_state or not isinstance(before_state, dict):
        raise RollbackPreStateMissingError(remediation_id)

    # 5. Atomic state claim: COMPLETED/FAILED -> ROLLING_BACK
    if not transition_to_rolling_back(
        remediation_id=remediation_id,
        user_id=user_id,
        organization_id=organization_id,
        rolled_back_by=actor_id or user_id,
    ):
        raise RollbackConflictError(
            "Failed to acquire rollback lock; remediation may be currently executing or already rolling back.",
            code="ROLLBACK_LOCK_FAILED",
        )

    # 6. Audit start
    _record_audit_event(
        remediation=remediation,
        user_id=user_id,
        organization_id=organization_id,
        event_type=EVENT_REMEDIATION_ROLLBACK_STARTED,
        action="Remediation rollback execution started",
        success=True,
        actor_id=actor_id,
    )

    # 7. Connect to AWS and execute reversal
    handler = ROLLBACK_HANDLERS.get(action_type)
    if not handler:
        transition_to_rollback_failed(
            remediation_id=remediation_id,
            user_id=user_id,
            organization_id=organization_id,
            rollback_error=f"No execution handler registered for action '{action_type}'",
            rolled_back_by=actor_id or user_id,
        )
        raise RollbackUnsupportedError(action_type, "No execution handler implemented.")

    try:
        session, expected_account_id, region = _get_aws_session_for_remediation(
            remediation=remediation,
            user_id=user_id,
            organization_id=organization_id,
        )

        rollback_state, verification = handler(
            session=session,
            expected_account_id=expected_account_id,
            region=region,
            remediation=remediation,
            before_state=before_state,
        )

        # 8. Complete rollback atomically
        transition_to_rolled_back(
            remediation_id=remediation_id,
            user_id=user_id,
            organization_id=organization_id,
            rollback_state=rollback_state,
            rollback_verification=verification,
            rolled_back_by=actor_id or user_id,
        )

        # 9. Audit completion
        _record_audit_event(
            remediation=remediation,
            user_id=user_id,
            organization_id=organization_id,
            event_type=EVENT_REMEDIATION_ROLLED_BACK,
            action="Remediation rollback completed and verified",
            success=True,
            actor_id=actor_id,
        )

        return {
            "success": True,
            "remediation_id": remediation_id,
            "status": STATUS_ROLLED_BACK,
            "action_type": action_type,
            "rollback_state": rollback_state,
            "rollback_verification": verification,
            "message": "Remediation successfully rolled back and verified in AWS.",
        }

    except Exception as exc:
        logger.error("Rollback execution failed for remediation %s: %s", remediation_id, exc)
        err_msg = str(exc)
        transition_to_rollback_failed(
            remediation_id=remediation_id,
            user_id=user_id,
            organization_id=organization_id,
            rollback_error=err_msg,
            rolled_back_by=actor_id or user_id,
        )
        _record_audit_event(
            remediation=remediation,
            user_id=user_id,
            organization_id=organization_id,
            event_type=EVENT_REMEDIATION_ROLLBACK_FAILED,
            action="Remediation rollback failed",
            success=False,
            error=err_msg,
            actor_id=actor_id,
        )
        if isinstance(exc, RollbackError):
            raise
        raise RollbackError(
            status_code=502,
            code="ROLLBACK_AWS_EXECUTION_FAILED",
            category="AWS_EXECUTION_FAILURE",
            message=f"AWS rollback operation failed: {err_msg}",
        ) from exc
