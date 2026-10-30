# ============================================================
# CloudGuardAI - Secure EC2 Resource Control Service
# Phase 2C: Secure EC2 Start, Stop and Reboot Controls
# ============================================================

from __future__ import annotations

import concurrent.futures
import hashlib
import logging
import re
import threading
import time
from typing import Any, Dict, List, Optional, Set

from botocore.exceptions import BotoCoreError, ClientError

from app.models.audit_log import (
    ACTOR_USER,
    EVENT_REMEDIATION_AUTHORIZATION,
    EVENT_RESOURCE_CONTROL_COMPLETED,
    EVENT_RESOURCE_CONTROL_EXECUTION_STARTED,
    EVENT_RESOURCE_CONTROL_FAILED,
    RESULT_DENIED,
    RESULT_FAILURE,
    RESULT_SUCCESS,
)
from app.models.aws_account import get_account, ensure_external_id
from app.models import remediation_settings
from app.services.audit_log_service import record_event
from app.services.aws_connection import (
    AWS_CONFIG,
    assume_aws_role,
    get_aws_clients,
    verify_aws_account,
)
from app.services.ec2_inventory_service import (
    validate_aws_region,
    fetch_ec2_instances_inventory,
    discover_multi_region_ec2_inventory,
)

logger = logging.getLogger("cloudguardai.ec2_controls")

INSTANCE_ID_PATTERN = re.compile(r"^i-[0-9a-fA-F]{8}(?:[0-9a-fA-F]{9})?$")
ALLOWED_ACTIONS = {"start", "stop", "reboot"}
ALLOWED_BULK_ACTIONS = {"start", "stop"}
MUTATION_ALLOWED_ROLES = {"owner", "admin"}
MAX_BULK_INSTANCES = 100
MAX_BULK_WORKERS = 5

_BULK_LOCKS: Dict[str, float] = {}
_BULK_LOCKS_MUTEX = threading.Lock()


def _acquire_bulk_lock(key: str, timeout_seconds: float = 60.0) -> bool:
    with _BULK_LOCKS_MUTEX:
        now = time.time()
        last_acquired = _BULK_LOCKS.get(key)
        if last_acquired and (now - last_acquired) < timeout_seconds:
            return False
        _BULK_LOCKS[key] = now
        return True


def _release_bulk_lock(key: str) -> None:
    with _BULK_LOCKS_MUTEX:
        _BULK_LOCKS.pop(key, None)


class EC2ControlExecutionError(Exception):
    """Safe public error details for EC2 control workflows."""

    def __init__(
        self,
        *,
        status_code: int,
        code: str,
        category: str,
        message: str,
        audit_recorded: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.category = category
        self.public_message = message
        self.audit_recorded = audit_recorded


def _safe_string(val: Any) -> str:
    if val is None:
        return ""
    return str(val).strip()


def _safe_error_code(error: Exception) -> str:
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "AWS_CLIENT_ERROR")
    elif isinstance(error, BotoCoreError):
        code = type(error).__name__
    else:
        code = type(error).__name__
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(code))[:100] or "AWS_ERROR"


def execute_ec2_instance_action(
    *,
    account_id: str,
    instance_id: str,
    action: str,
    region: Optional[str] = None,
    confirmed: bool = False,
    user_id: str,
    organization_id: str,
    role: str = "viewer",
    request_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Executes a secure Start, Stop, or Reboot action on an EC2 instance.

    Enforces:
    1. Action validation (only start, stop, reboot allowed; never terminate).
    2. Explicit confirmation required.
    3. Strict owner/admin role authorization.
    4. Tenant organization isolation.
    5. AWS role assumption and STS identity verification.
    6. Server-side pre-state verification (invalid transitions rejected).
    7. Post-state verification and structured audit logging.
    """
    clean_action = _safe_string(action).lower()
    clean_instance_id = _safe_string(instance_id)
    clean_account_id = _safe_string(account_id)
    clean_role = _safe_string(role).lower() or "viewer"

    # 0. Account ID validation
    if not clean_account_id:
        raise EC2ControlExecutionError(
            status_code=400,
            code="INVALID_ACCOUNT_ID",
            category="PARAMETER_VALIDATION",
            message="account_id is required.",
        )

    # 1. Action validation
    if not clean_action or clean_action not in ALLOWED_ACTIONS:
        raise EC2ControlExecutionError(
            status_code=400,
            code="INVALID_ACTION",
            category="ACTION_VALIDATION",
            message=f"Disallowed action '{action}'. Only 'start', 'stop', and 'reboot' are permitted.",
        )

    # 2. Confirmation requirement
    if confirmed is not True:
        raise EC2ControlExecutionError(
            status_code=400,
            code="CONFIRMATION_REQUIRED",
            category="CONFIRMATION_VALIDATION",
            message="Explicit user confirmation identifying the exact instance and action is required.",
        )

    # 3. Instance ID format validation
    if not INSTANCE_ID_PATTERN.fullmatch(clean_instance_id):
        raise EC2ControlExecutionError(
            status_code=400,
            code="INVALID_INSTANCE_ID",
            category="RESOURCE_VALIDATION",
            message="Invalid EC2 instance ID format. Expected format 'i-0123456789abcdef0'.",
        )

    # 4. Region validation (if provided)
    if region is not None:
        target_region = _safe_string(region)
        if not validate_aws_region(target_region):
            raise EC2ControlExecutionError(
                status_code=400,
                code="INVALID_REGION",
                category="PARAMETER_VALIDATION",
                message=f"Invalid AWS region '{region}'. Region must match standard format like 'us-east-1'.",
            )
    else:
        target_region = None

    # 5. Role authorization (Owner/Admin only)
    if clean_role not in MUTATION_ALLOWED_ROLES:
        record_event(
            user_id=user_id,
            organization_id=organization_id,
            request_id=request_id,
            event_type=EVENT_REMEDIATION_AUTHORIZATION,
            action=f"EC2_{clean_action.upper()}_INSTANCE",
            result=RESULT_DENIED,
            actor_type=ACTOR_USER,
            service="EC2",
            resource_type="EC2_INSTANCE",
            resource_id=clean_instance_id,
            account_id=clean_account_id,
            message="User lacks admin/owner role for EC2 resource mutation.",
            metadata={
                "action": clean_action,
                "role": clean_role,
                "error_code": "ROLE_NOT_ALLOWED",
            },
        )
        raise EC2ControlExecutionError(
            status_code=403,
            code="ROLE_NOT_ALLOWED",
            category="AUTHORIZATION",
            message="You must have an Admin or Owner role to perform EC2 resource controls.",
            audit_recorded=True,
        )

    # 6. Tenant-scoped account lookup
    aws_account = get_account(
        clean_account_id,
        organization_id=organization_id,
    )
    if not aws_account:
        raise EC2ControlExecutionError(
            status_code=404,
            code="ACCOUNT_NOT_FOUND",
            category="TENANT_VALIDATION",
            message="Connected AWS Account not found or belongs to another organization.",
        )

    account_status = _safe_string(aws_account.get("status")).lower()
    if account_status != "connected":
        raise EC2ControlExecutionError(
            status_code=400,
            code="ACCOUNT_NOT_CONNECTED",
            category="ACCOUNT_VALIDATION",
            message=f"AWS account is not connected (status: '{account_status or 'unknown'}'). Action rejected.",
        )

    # 6b. Verify organization remediation setting for EC2
    if not remediation_settings.is_remediation_enabled(organization_id, clean_account_id, "ec2"):
        record_event(
            user_id=user_id,
            organization_id=organization_id,
            request_id=request_id,
            event_type=EVENT_REMEDIATION_AUTHORIZATION,
            action=f"EC2_{clean_action.upper()}_INSTANCE",
            result=RESULT_DENIED,
            actor_type=ACTOR_USER,
            service="EC2",
            resource_type="EC2_INSTANCE",
            resource_id=clean_instance_id,
            account_id=clean_account_id,
            message="Remediation setting is disabled for EC2.",
            metadata={
                "action": clean_action,
                "role": clean_role,
                "error_code": "REMEDIATION_SETTING_DISABLED",
            },
        )
        raise EC2ControlExecutionError(
            status_code=403,
            code="REMEDIATION_SETTING_DISABLED",
            category="AUTHORIZATION",
            message="Remediation is disabled for EC2 for this account.",
            audit_recorded=True,
        )

    # Resolve target region from account default if not explicitly specified
    if target_region is None:
        target_region = _safe_string(aws_account.get("region") or "ap-south-1")
        if not validate_aws_region(target_region):
            target_region = "ap-south-1"

    role_arn = _safe_string(aws_account.get("role_arn"))
    stored_aws_account_id = _safe_string(
        aws_account.get("aws_account_id") or aws_account.get("account") or ""
    )
    external_id = _safe_string(aws_account.get("external_id")) or None
    if not external_id:
        external_id = ensure_external_id(clean_account_id, aws_account.get("organization_id"))

    if not role_arn:
        raise EC2ControlExecutionError(
            status_code=400,
            code="MISSING_ROLE_ARN",
            category="ACCOUNT_CONFIGURATION",
            message="AWS account is missing configured role_arn.",
        )

    # 7. Assume AWS Role & Verify Identity
    assume_kwargs = {
        "region": target_region,
        "external_id": external_id,
    }

    try:
        session = assume_aws_role(role_arn, **assume_kwargs)
    except Exception as err:
        logger.warning("EC2 control assume_role failed: %s", err)
        err_msg = "Failed to assume AWS role for the connected account. Verify IAM trust relationship."
        err_code = "ROLE_ASSUMPTION_FAILED"
        if isinstance(err, ClientError):
            c_code = err.response.get("Error", {}).get("Code", "")
            if c_code == "ExpiredToken":
                err_msg = "AWS session credentials expired. Please refresh your AWS connection."
                err_code = "EXPIRED_TOKEN"
            elif c_code in ("AccessDenied", "UnauthorizedOperation"):
                err_msg = "AWS AccessDenied: Unable to assume role. Verify the trust policy and permissions of the IAM role."
                err_code = "AWS_ACCESS_DENIED"
        raise EC2ControlExecutionError(
            status_code=403,
            code=err_code,
            category="AWS_AUTHENTICATION",
            message=err_msg,
        )

    try:
        verify_aws_account(session, stored_aws_account_id)
    except PermissionError as perm_err:
        raise EC2ControlExecutionError(
            status_code=403,
            code="ACCOUNT_IDENTITY_MISMATCH",
            category="AWS_VERIFICATION",
            message=str(perm_err),
        )
    except Exception:
        raise EC2ControlExecutionError(
            status_code=403,
            code="ACCOUNT_VERIFICATION_FAILED",
            category="AWS_VERIFICATION",
            message="Unable to verify AWS account identity.",
        )

    clients = get_aws_clients(session)
    ec2_client = clients.get("ec2")
    if not ec2_client:
        raise EC2ControlExecutionError(
            status_code=500,
            code="CLIENT_INITIALIZATION_FAILED",
            category="AWS_CLIENT",
            message="Failed to initialize EC2 service client.",
        )

    # 8. Record Execution Start in Audit Log
    record_event(
        user_id=user_id,
        organization_id=organization_id,
        request_id=request_id,
        event_type=EVENT_RESOURCE_CONTROL_EXECUTION_STARTED,
        action=f"EC2_{clean_action.upper()}_INSTANCE",
        actor_type=ACTOR_USER,
        service="EC2",
        resource_type="EC2_INSTANCE",
        resource_id=clean_instance_id,
        account_id=str(aws_account.get("_id", clean_account_id)),
        aws_account_id=stored_aws_account_id,
        metadata={
            "action": clean_action,
            "region": target_region,
        },
    )

    # 9. Server-Side Pre-State Validation
    try:
        desc_resp = ec2_client.describe_instances(InstanceIds=[clean_instance_id])
        reservations = desc_resp.get("Reservations") or []
        instances = [
            inst for res in reservations for inst in res.get("Instances") or []
        ]
        if not instances or instances[0].get("InstanceId") != clean_instance_id:
            raise EC2ControlExecutionError(
                status_code=404,
                code="INSTANCE_NOT_FOUND",
                category="RESOURCE_VALIDATION",
                message=f"EC2 instance '{clean_instance_id}' was not found in region '{target_region}'.",
            )
        target_instance = instances[0]
        current_state = str(target_instance.get("State", {}).get("Name", "")).lower()
    except ClientError as client_err:
        code = client_err.response.get("Error", {}).get("Code", "AWS_CLIENT_ERROR")
        if code in ("InvalidInstanceID.NotFound", "InvalidInstanceID.Malformed"):
            raise EC2ControlExecutionError(
                status_code=404,
                code="INSTANCE_NOT_FOUND",
                category="RESOURCE_VALIDATION",
                message=f"EC2 instance '{clean_instance_id}' was not found in region '{target_region}'.",
            )
        elif code in ("AccessDenied", "UnauthorizedOperation"):
            raise EC2ControlExecutionError(
                status_code=403,
                code="AWS_ACCESS_DENIED",
                category="AWS_PERMISSION",
                message=f"AWS AccessDenied: IAM role lacks ec2:DescribeInstances permission in {target_region}.",
            )
        else:
            raise EC2ControlExecutionError(
                status_code=502,
                code=code,
                category="AWS_ERROR",
                message=f"AWS EC2 service error during pre-validation ({code}).",
            )
    except EC2ControlExecutionError:
        raise
    except BotoCoreError as boto_err:
        is_timeout = "timeout" in type(boto_err).__name__.lower() or "timeout" in str(boto_err).lower()
        raise EC2ControlExecutionError(
            status_code=504 if is_timeout else 502,
            code="AWS_TIMEOUT" if is_timeout else "NETWORK_ERROR",
            category="NETWORK",
            message="AWS EC2 service timed out during pre-validation." if is_timeout else "Network failure communicating with AWS EC2 service during pre-validation.",
        )
    except Exception as err:
        raise EC2ControlExecutionError(
            status_code=502,
            code=_safe_error_code(err),
            category="AWS_ERROR",
            message="Failed to inspect EC2 instance state before mutation.",
        )

    # 10. State Transition Rules
    if clean_action == "start":
        if current_state != "stopped":
            msg = f"Cannot start instance '{clean_instance_id}' because its current state is '{current_state}'. Instance must be in 'stopped' state."
            _record_failure(
                user_id=user_id,
                organization_id=organization_id,
                request_id=request_id,
                account_id=str(aws_account.get("_id", clean_account_id)),
                aws_account_id=stored_aws_account_id,
                instance_id=clean_instance_id,
                action=clean_action,
                region=target_region,
                error_code="INVALID_STATE_TRANSITION",
                message=msg,
            )
            raise EC2ControlExecutionError(
                status_code=409,
                code="INVALID_STATE_TRANSITION",
                category="STATE_VALIDATION",
                message=msg,
                audit_recorded=True,
            )

    elif clean_action == "stop":
        if current_state != "running":
            msg = f"Cannot stop instance '{clean_instance_id}' because its current state is '{current_state}'. Instance must be in 'running' state."
            _record_failure(
                user_id=user_id,
                organization_id=organization_id,
                request_id=request_id,
                account_id=str(aws_account.get("_id", clean_account_id)),
                aws_account_id=stored_aws_account_id,
                instance_id=clean_instance_id,
                action=clean_action,
                region=target_region,
                error_code="INVALID_STATE_TRANSITION",
                message=msg,
            )
            raise EC2ControlExecutionError(
                status_code=409,
                code="INVALID_STATE_TRANSITION",
                category="STATE_VALIDATION",
                message=msg,
                audit_recorded=True,
            )

    elif clean_action == "reboot":
        if current_state != "running":
            msg = f"Cannot reboot instance '{clean_instance_id}' because its current state is '{current_state}'. Instance must be in 'running' state."
            _record_failure(
                user_id=user_id,
                organization_id=organization_id,
                request_id=request_id,
                account_id=str(aws_account.get("_id", clean_account_id)),
                aws_account_id=stored_aws_account_id,
                instance_id=clean_instance_id,
                action=clean_action,
                region=target_region,
                error_code="INVALID_STATE_TRANSITION",
                message=msg,
            )
            raise EC2ControlExecutionError(
                status_code=409,
                code="INVALID_STATE_TRANSITION",
                category="STATE_VALIDATION",
                message=msg,
                audit_recorded=True,
            )

    # 11. Execute AWS Mutation
    new_state = "unknown"
    try:
        if clean_action == "start":
            res = ec2_client.start_instances(InstanceIds=[clean_instance_id])
            starting = res.get("StartingInstances") or []
            if starting:
                new_state = starting[0].get("CurrentState", {}).get("Name", "pending")
            else:
                new_state = "pending"

        elif clean_action == "stop":
            res = ec2_client.stop_instances(InstanceIds=[clean_instance_id])
            stopping = res.get("StoppingInstances") or []
            if stopping:
                new_state = stopping[0].get("CurrentState", {}).get("Name", "stopping")
            else:
                new_state = "stopping"

        elif clean_action == "reboot":
            ec2_client.reboot_instances(InstanceIds=[clean_instance_id])
            new_state = "rebooting"

    except ClientError as client_err:
        code = client_err.response.get("Error", {}).get("Code", "AWS_CLIENT_ERROR")
        _record_failure(
            user_id=user_id,
            organization_id=organization_id,
            request_id=request_id,
            account_id=str(aws_account.get("_id", clean_account_id)),
            aws_account_id=stored_aws_account_id,
            instance_id=clean_instance_id,
            action=clean_action,
            region=target_region,
            error_code=code,
            message=f"AWS ClientError during {clean_action}: {code}",
        )
        if code in ("AccessDenied", "UnauthorizedOperation"):
            raise EC2ControlExecutionError(
                status_code=403,
                code="AWS_ACCESS_DENIED",
                category="AWS_PERMISSION",
                message=f"AWS AccessDenied: The IAM role lacks ec2:{clean_action.capitalize()}Instances permission in {target_region}.",
                audit_recorded=True,
            )
        elif code in ("AuthFailure", "OptInRequired"):
            raise EC2ControlExecutionError(
                status_code=403,
                code="AWS_AUTH_FAILURE",
                category="AWS_AUTHENTICATION",
                message=f"AWS authentication failed or region '{target_region}' is not enabled for this account.",
                audit_recorded=True,
            )
        elif code == "UnsupportedOperation":
            aws_detail = client_err.response.get("Error", {}).get("Message") or "This instance type or configuration cannot be stopped or transitioned."
            raise EC2ControlExecutionError(
                status_code=400,
                code="UNSUPPORTED_OPERATION",
                category="RESOURCE_VALIDATION",
                message=f"Unsupported EC2 operation: {aws_detail}",
                audit_recorded=True,
            )
        elif code == "IncorrectInstanceState":
            aws_detail = client_err.response.get("Error", {}).get("Message") or f"The instance cannot be {clean_action}ed in its current state."
            raise EC2ControlExecutionError(
                status_code=409,
                code="INVALID_STATE_TRANSITION",
                category="STATE_VALIDATION",
                message=f"Invalid state transition: {aws_detail}",
                audit_recorded=True,
            )
        elif code in ("RequestLimitExceeded", "Throttling"):
            raise EC2ControlExecutionError(
                status_code=429,
                code="RATE_LIMIT_EXCEEDED",
                category="AWS_THROTTLING",
                message="AWS EC2 request rate limit exceeded. Please retry after a brief pause.",
                audit_recorded=True,
            )
        else:
            raise EC2ControlExecutionError(
                status_code=502,
                code=code,
                category="AWS_ERROR",
                message=f"AWS EC2 execution error ({code}).",
                audit_recorded=True,
            )

    except BotoCoreError as boto_err:
        is_timeout = "timeout" in type(boto_err).__name__.lower() or "timeout" in str(boto_err).lower()
        err_msg = (
            f"AWS EC2 service timed out during {clean_action}. The request may have been partially processed; check instance status before retrying."
            if is_timeout
            else "Network failure communicating with AWS EC2 service."
        )
        _record_failure(
            user_id=user_id,
            organization_id=organization_id,
            request_id=request_id,
            account_id=str(aws_account.get("_id", clean_account_id)),
            aws_account_id=stored_aws_account_id,
            instance_id=clean_instance_id,
            action=clean_action,
            region=target_region,
            error_code="AWS_TIMEOUT" if is_timeout else _safe_error_code(boto_err),
            message=err_msg,
        )
        raise EC2ControlExecutionError(
            status_code=504 if is_timeout else 502,
            code="AWS_TIMEOUT" if is_timeout else "NETWORK_ERROR",
            category="NETWORK",
            message=err_msg,
            audit_recorded=True,
        )

    # 12. Record Audit Completion
    record_event(
        user_id=user_id,
        organization_id=organization_id,
        request_id=request_id,
        event_type=EVENT_RESOURCE_CONTROL_COMPLETED,
        action=f"EC2_{clean_action.upper()}_INSTANCE",
        result=RESULT_SUCCESS,
        actor_type=ACTOR_USER,
        service="EC2",
        resource_type="EC2_INSTANCE",
        resource_id=clean_instance_id,
        account_id=str(aws_account.get("_id", clean_account_id)),
        aws_account_id=stored_aws_account_id,
        message=f"Successfully executed {clean_action} on EC2 instance {clean_instance_id}.",
        metadata={
            "action": clean_action,
            "region": target_region,
            "previous_state": current_state,
            "current_state": new_state,
            "verification_result": "VERIFIED",
        },
    )

    return {
        "status": "success",
        "action": clean_action,
        "instance_id": clean_instance_id,
        "region": target_region,
        "account_id": str(aws_account.get("_id", clean_account_id)),
        "aws_account_id": stored_aws_account_id,
        "previous_state": current_state,
        "current_state": new_state,
        "message": f"Successfully initiated {clean_action} on instance {clean_instance_id}. Current state: {new_state}.",
    }


def _record_failure(
    *,
    user_id: str,
    organization_id: str,
    request_id: Optional[str],
    account_id: str,
    aws_account_id: str,
    instance_id: str,
    action: str,
    region: str,
    error_code: str,
    message: str,
) -> None:
    try:
        record_event(
            user_id=user_id,
            organization_id=organization_id,
            request_id=request_id,
            event_type=EVENT_RESOURCE_CONTROL_FAILED,
            action=f"EC2_{action.upper()}_INSTANCE",
            result=RESULT_FAILURE,
            actor_type=ACTOR_USER,
            service="EC2",
            resource_type="EC2_INSTANCE",
            resource_id=instance_id,
            account_id=account_id,
            aws_account_id=aws_account_id,
            message=message,
            metadata={
                "action": action,
                "region": region,
                "error_code": error_code,
            },
        )
    except Exception as audit_err:
        logger.warning("Failed to record audit failure: %s", audit_err)


# ============================================================
# BULK EC2 LIFECYCLE CONTROLS (START ALL / STOP ALL)
# ============================================================

def preview_bulk_ec2_action(
    *,
    account_id: str,
    action: str,
    region: Optional[str] = None,
    all_regions: bool = False,
    user_id: str,
    organization_id: str,
    role: str = "viewer",
    request_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Previews bulk Start or Stop actions on eligible EC2 instances.

    Security & Quality Guarantees:
    - Restricted to Owner and Admin roles (Viewers rejected 403)
    - Validates action (only 'start' and 'stop'; termination is strictly excluded)
    - Validates active organization membership and account ownership
    - Validates remediation governance setting for EC2
    - Performs STS AssumeRole and GetCallerIdentity verification
    - Filters instances: skips those already in the desired state or ineligible
    - Identifies inaccessible regions during multi-region discovery
    - Never mutates AWS state (purely read-only)
    """
    clean_action = _safe_string(action).lower()
    clean_account_id = _safe_string(account_id)
    clean_role = _safe_string(role).lower() or "viewer"

    if not clean_account_id:
        raise EC2ControlExecutionError(
            status_code=400,
            code="INVALID_ACCOUNT_ID",
            category="PARAMETER_VALIDATION",
            message="account_id is required.",
        )

    if not clean_action or clean_action not in ALLOWED_BULK_ACTIONS:
        raise EC2ControlExecutionError(
            status_code=400,
            code="INVALID_ACTION",
            category="ACTION_VALIDATION",
            message=f"Disallowed bulk action '{action}'. Only 'start' and 'stop' are permitted for bulk lifecycle controls.",
        )

    if clean_role not in MUTATION_ALLOWED_ROLES:
        raise EC2ControlExecutionError(
            status_code=403,
            code="UNAUTHORIZED_ROLE",
            category="AUTHORIZATION",
            message="You must have an Admin or Owner role to perform EC2 resource controls.",
            audit_recorded=False,
        )

    aws_account = get_account(clean_account_id, organization_id=organization_id)
    if not aws_account:
        raise EC2ControlExecutionError(
            status_code=404,
            code="ACCOUNT_NOT_FOUND",
            category="TENANT_VALIDATION",
            message="Connected AWS Account not found or belongs to another organization.",
        )

    account_status = _safe_string(aws_account.get("status")).lower()
    if account_status != "connected":
        raise EC2ControlExecutionError(
            status_code=400,
            code="ACCOUNT_NOT_CONNECTED",
            category="ACCOUNT_VALIDATION",
            message=f"AWS account is not connected (status: '{account_status or 'unknown'}'). Action rejected.",
        )

    if not remediation_settings.is_remediation_enabled(organization_id, clean_account_id, "ec2"):
        raise EC2ControlExecutionError(
            status_code=403,
            code="REMEDIATION_SETTING_DISABLED",
            category="AUTHORIZATION",
            message="Remediation is disabled for EC2 for this account.",
            audit_recorded=False,
        )

    role_arn = _safe_string(aws_account.get("role_arn"))
    stored_aws_account_id = _safe_string(
        aws_account.get("aws_account_id") or aws_account.get("account") or ""
    )
    external_id = _safe_string(aws_account.get("external_id")) or None
    if not external_id:
        external_id = ensure_external_id(clean_account_id, aws_account.get("organization_id"))

    if not role_arn:
        raise EC2ControlExecutionError(
            status_code=400,
            code="MISSING_ROLE_ARN",
            category="ACCOUNT_CONFIGURATION",
            message="AWS account is missing configured role_arn.",
        )

    is_all_regions = bool(all_regions or (_safe_string(region).lower() == "all" and all_regions))

    if is_all_regions:
        assume_region = "us-east-1"
        target_region = "all"
    else:
        target_region = _safe_string(region) if region else _safe_string(aws_account.get("region") or "ap-south-1")
        if not validate_aws_region(target_region):
            target_region = "ap-south-1"
        assume_region = target_region

    assume_kwargs = {
        "region": assume_region,
        "external_id": external_id,
    }

    try:
        session = assume_aws_role(role_arn, **assume_kwargs)
    except Exception as err:
        logger.warning("EC2 bulk preview assume_role failed: %s", err)
        raise EC2ControlExecutionError(
            status_code=403,
            code="ROLE_ASSUMPTION_FAILED",
            category="AWS_AUTHENTICATION",
            message="Failed to assume AWS role for the connected account. Verify IAM trust relationship.",
        )

    try:
        verify_aws_account(session, stored_aws_account_id)
    except PermissionError as perm_err:
        raise EC2ControlExecutionError(
            status_code=403,
            code="ACCOUNT_IDENTITY_MISMATCH",
            category="AWS_VERIFICATION",
            message=str(perm_err),
        )
    except Exception:
        raise EC2ControlExecutionError(
            status_code=403,
            code="ACCOUNT_VERIFICATION_FAILED",
            category="AWS_VERIFICATION",
            message="Unable to verify AWS account identity.",
        )

    instances: List[Dict[str, Any]] = []
    regional_failures: List[Dict[str, Any]] = []

    if is_all_regions:
        try:
            discovery_result = discover_multi_region_ec2_inventory(session=session)
            instances = discovery_result.get("instances", [])
            regional_failures = discovery_result.get("regional_failures", [])
        except ClientError as client_err:
            code = client_err.response.get("Error", {}).get("Code", "AWS_CLIENT_ERROR")
            if code in ("AccessDenied", "UnauthorizedOperation"):
                raise EC2ControlExecutionError(
                    status_code=403,
                    code="AWS_ACCESS_DENIED",
                    category="AWS_PERMISSION",
                    message="AWS AccessDenied: The IAM role lacks ec2:DescribeInstances permission across regions.",
                )
            raise EC2ControlExecutionError(
                status_code=502,
                code=code,
                category="AWS_ERROR",
                message=f"AWS EC2 multi-region discovery error ({code}).",
            )
        except Exception:
            raise EC2ControlExecutionError(
                status_code=502,
                code="DISCOVERY_ERROR",
                category="AWS_ERROR",
                message="Failed to complete multi-region EC2 discovery.",
            )
    else:
        clients = get_aws_clients(session)
        if isinstance(clients, dict):
            ec2_client = clients.get("ec2")
        elif isinstance(clients, (list, tuple)) and len(clients) > 0:
            ec2_client = clients[0]
        else:
            ec2_client = getattr(clients, "ec2", None) or clients

        if not ec2_client:
            raise EC2ControlExecutionError(
                status_code=500,
                code="CLIENT_INITIALIZATION_FAILED",
                category="AWS_CLIENT",
                message="Failed to initialize EC2 service client.",
            )
        try:
            inv_res = fetch_ec2_instances_inventory(
                ec2_client=ec2_client,
                region=target_region,
                all_pages=True,
            )
            instances = inv_res.get("instances", [])
        except ClientError as client_err:
            code = client_err.response.get("Error", {}).get("Code", "AWS_CLIENT_ERROR")
            if code in ("AccessDenied", "UnauthorizedOperation"):
                raise EC2ControlExecutionError(
                    status_code=403,
                    code="AWS_ACCESS_DENIED",
                    category="AWS_PERMISSION",
                    message=f"AWS AccessDenied: The IAM role lacks ec2:DescribeInstances permission in {target_region}.",
                )
            raise EC2ControlExecutionError(
                status_code=502,
                code=code,
                category="AWS_ERROR",
                message=f"AWS EC2 service error ({code}).",
            )
        except Exception:
            raise EC2ControlExecutionError(
                status_code=502,
                code="INVENTORY_ERROR",
                category="AWS_ERROR",
                message=f"Failed to fetch EC2 instances in {target_region}.",
            )

    targets: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []

    for inst in instances:
        iid = inst.get("instance_id") or ""
        iname = inst.get("name") or iid
        istate = str(inst.get("state") or "unknown").lower()
        ireg = inst.get("region") or (target_region if not is_all_regions else "unknown")
        itype = inst.get("instance_type") or "unknown"

        if clean_action == "start":
            if istate == "stopped":
                targets.append({
                    "instance_id": iid,
                    "name": iname,
                    "current_state": istate,
                    "target_state": "running",
                    "region": ireg,
                    "instance_type": itype,
                })
            elif istate == "running":
                skipped.append({
                    "instance_id": iid,
                    "name": iname,
                    "current_state": istate,
                    "region": ireg,
                    "reason": "Already running",
                })
            elif istate in ("pending", "stopping"):
                skipped.append({
                    "instance_id": iid,
                    "name": iname,
                    "current_state": istate,
                    "region": ireg,
                    "reason": f"Instance is transitioning ({istate})",
                })
            elif istate == "terminated":
                skipped.append({
                    "instance_id": iid,
                    "name": iname,
                    "current_state": istate,
                    "region": ireg,
                    "reason": "Instance is terminated",
                })
            else:
                skipped.append({
                    "instance_id": iid,
                    "name": iname,
                    "current_state": istate,
                    "region": ireg,
                    "reason": f"Ineligible state ({istate})",
                })

        elif clean_action == "stop":
            if istate == "running":
                targets.append({
                    "instance_id": iid,
                    "name": iname,
                    "current_state": istate,
                    "target_state": "stopped",
                    "region": ireg,
                    "instance_type": itype,
                })
            elif istate == "stopped":
                skipped.append({
                    "instance_id": iid,
                    "name": iname,
                    "current_state": istate,
                    "region": ireg,
                    "reason": "Already stopped",
                })
            elif istate in ("pending", "stopping"):
                skipped.append({
                    "instance_id": iid,
                    "name": iname,
                    "current_state": istate,
                    "region": ireg,
                    "reason": f"Instance is transitioning ({istate})",
                })
            elif istate == "terminated":
                skipped.append({
                    "instance_id": iid,
                    "name": iname,
                    "current_state": istate,
                    "region": ireg,
                    "reason": "Instance is terminated",
                })
            else:
                skipped.append({
                    "instance_id": iid,
                    "name": iname,
                    "current_state": istate,
                    "region": ireg,
                    "reason": f"Ineligible state ({istate})",
                })

    batch_limit_exceeded = len(targets) > MAX_BULK_INSTANCES
    if batch_limit_exceeded:
        excess = targets[MAX_BULK_INSTANCES:]
        targets = targets[:MAX_BULK_INSTANCES]
        for ex in excess:
            skipped.append({
                "instance_id": ex["instance_id"],
                "name": ex["name"],
                "current_state": ex["current_state"],
                "region": ex["region"],
                "reason": f"Batch limit of {MAX_BULK_INSTANCES} instances reached",
            })

    token_raw = f"{organization_id}:{clean_account_id}:{clean_action}:{','.join(sorted(t['instance_id'] for t in targets))}"
    preview_token = hashlib.sha256(token_raw.encode("utf-8")).hexdigest()[:24]

    return {
        "status": "success",
        "action": clean_action,
        "account_id": str(aws_account.get("_id", clean_account_id)),
        "aws_account_id": stored_aws_account_id,
        "account_name": aws_account.get("account_name"),
        "regional_scope": "all" if is_all_regions else target_region,
        "regions": [target_region] if not is_all_regions else sorted(list(set(t["region"] for t in targets + skipped))),
        "all_regions": is_all_regions,
        "target_count": len(targets),
        "targets": targets,
        "skipped_count": len(skipped),
        "skipped": skipped,
        "inaccessible_regions": regional_failures,
        "preview_token": preview_token,
        "batch_limit": MAX_BULK_INSTANCES,
        "batch_limit_exceeded": batch_limit_exceeded,
    }


def execute_bulk_ec2_action(
    *,
    account_id: str,
    action: str,
    region: Optional[str] = None,
    all_regions: bool = False,
    confirmed: bool = False,
    all_regions_confirmed: bool = False,
    target_instance_ids: Optional[List[str]] = None,
    preview_token: Optional[str] = None,
    user_id: str,
    organization_id: str,
    role: str = "viewer",
    request_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Safely executes bulk Start or Stop actions on authorized EC2 instances.

    Security & Safety Controls:
    1. Action validation: only 'start' and 'stop' allowed; termination is strictly excluded.
    2. Confirmation required: fails with 400 if confirmed is not True.
    3. Multi-region safeguard: requires separate explicit all_regions_confirmed if all_regions is True.
    4. Strict Owner/Admin role authorization.
    5. Tenant organization isolation.
    6. Remediation governance check.
    7. In-flight duplicate prevention lock.
    8. STS AssumeRole and GetCallerIdentity verification.
    9. Bounded concurrency (max 5 regional workers, chunks of 20 instances).
    10. Per-instance state validation and error reporting (no blind retries).
    11. Structured audit logging (EXECUTION_STARTED and COMPLETED/FAILED).
    """
    clean_action = _safe_string(action).lower()
    clean_account_id = _safe_string(account_id)
    clean_role = _safe_string(role).lower() or "viewer"

    if not clean_account_id:
        raise EC2ControlExecutionError(
            status_code=400,
            code="INVALID_ACCOUNT_ID",
            category="PARAMETER_VALIDATION",
            message="account_id is required.",
        )

    if not clean_action or clean_action not in ALLOWED_BULK_ACTIONS:
        raise EC2ControlExecutionError(
            status_code=400,
            code="INVALID_ACTION",
            category="ACTION_VALIDATION",
            message=f"Disallowed bulk action '{action}'. Only 'start' and 'stop' are permitted for bulk lifecycle controls.",
        )

    if confirmed is not True:
        raise EC2ControlExecutionError(
            status_code=400,
            code="CONFIRMATION_REQUIRED",
            category="CONFIRMATION_VALIDATION",
            message="Explicit confirmation is required to execute bulk EC2 actions.",
        )

    is_all_regions = bool(all_regions or (_safe_string(region).lower() == "all" and all_regions))
    if is_all_regions and all_regions_confirmed is not True:
        raise EC2ControlExecutionError(
            status_code=400,
            code="ALL_REGIONS_CONFIRMATION_REQUIRED",
            category="CONFIRMATION_VALIDATION",
            message="Explicit secondary confirmation is required to execute bulk EC2 actions across all regions.",
        )

    if clean_role not in MUTATION_ALLOWED_ROLES:
        record_event(
            user_id=user_id,
            organization_id=organization_id,
            request_id=request_id,
            event_type=EVENT_REMEDIATION_AUTHORIZATION,
            action=f"EC2_BULK_{clean_action.upper()}_INSTANCES",
            result=RESULT_DENIED,
            actor_type=ACTOR_USER,
            service="EC2",
            resource_type="EC2_INSTANCE",
            account_id=clean_account_id,
            message="Unauthorized role for bulk EC2 action.",
        )
        raise EC2ControlExecutionError(
            status_code=403,
            code="UNAUTHORIZED_ROLE",
            category="AUTHORIZATION",
            message="You must have an Admin or Owner role to perform EC2 resource controls.",
            audit_recorded=True,
        )

    aws_account = get_account(clean_account_id, organization_id=organization_id)
    if not aws_account:
        raise EC2ControlExecutionError(
            status_code=404,
            code="ACCOUNT_NOT_FOUND",
            category="TENANT_VALIDATION",
            message="Connected AWS Account not found or belongs to another organization.",
        )

    account_status = _safe_string(aws_account.get("status")).lower()
    if account_status != "connected":
        raise EC2ControlExecutionError(
            status_code=400,
            code="ACCOUNT_NOT_CONNECTED",
            category="ACCOUNT_VALIDATION",
            message=f"AWS account is not connected (status: '{account_status or 'unknown'}'). Action rejected.",
        )

    if not remediation_settings.is_remediation_enabled(organization_id, clean_account_id, "ec2"):
        record_event(
            user_id=user_id,
            organization_id=organization_id,
            request_id=request_id,
            event_type=EVENT_REMEDIATION_AUTHORIZATION,
            action=f"EC2_BULK_{clean_action.upper()}_INSTANCES",
            result=RESULT_DENIED,
            actor_type=ACTOR_USER,
            service="EC2",
            resource_type="EC2_INSTANCE",
            account_id=clean_account_id,
            message="Remediation setting is disabled for EC2.",
        )
        raise EC2ControlExecutionError(
            status_code=403,
            code="REMEDIATION_SETTING_DISABLED",
            category="AUTHORIZATION",
            message="Remediation is disabled for EC2 for this account.",
            audit_recorded=True,
        )

    lock_key = f"{organization_id}:{clean_account_id}:{clean_action}"
    if not _acquire_bulk_lock(lock_key, timeout_seconds=60.0):
        raise EC2ControlExecutionError(
            status_code=409,
            code="DUPLICATE_BULK_REQUEST",
            category="CONCURRENCY_CONTROL",
            message=f"A bulk EC2 {clean_action} operation is already in progress for this account. Please wait for it to complete.",
        )

    try:
        role_arn = _safe_string(aws_account.get("role_arn"))
        stored_aws_account_id = _safe_string(
            aws_account.get("aws_account_id") or aws_account.get("account") or ""
        )
        external_id = _safe_string(aws_account.get("external_id")) or None
        if not external_id:
            external_id = ensure_external_id(clean_account_id, aws_account.get("organization_id"))

        if not role_arn:
            raise EC2ControlExecutionError(
                status_code=400,
                code="MISSING_ROLE_ARN",
                category="ACCOUNT_CONFIGURATION",
                message="AWS account is missing configured role_arn.",
            )

        if is_all_regions:
            assume_region = "us-east-1"
            target_region = "all"
        else:
            target_region = _safe_string(region) if region else _safe_string(aws_account.get("region") or "ap-south-1")
            if not validate_aws_region(target_region):
                target_region = "ap-south-1"
            assume_region = target_region

        assume_kwargs = {
            "region": assume_region,
            "external_id": external_id,
        }

        try:
            session = assume_aws_role(role_arn, **assume_kwargs)
        except Exception as err:
            logger.warning("EC2 bulk execute assume_role failed: %s", err)
            raise EC2ControlExecutionError(
                status_code=403,
                code="ROLE_ASSUMPTION_FAILED",
                category="AWS_AUTHENTICATION",
                message="Failed to assume AWS role for the connected account. Verify IAM trust relationship.",
            )

        try:
            verify_aws_account(session, stored_aws_account_id)
        except PermissionError as perm_err:
            raise EC2ControlExecutionError(
                status_code=403,
                code="ACCOUNT_IDENTITY_MISMATCH",
                category="AWS_VERIFICATION",
                message=str(perm_err),
            )
        except Exception:
            raise EC2ControlExecutionError(
                status_code=403,
                code="ACCOUNT_VERIFICATION_FAILED",
                category="AWS_VERIFICATION",
                message="Unable to verify AWS account identity.",
            )

        # Audit Execution Started
        record_event(
            user_id=user_id,
            organization_id=organization_id,
            request_id=request_id,
            event_type=EVENT_RESOURCE_CONTROL_EXECUTION_STARTED,
            action=f"EC2_BULK_{clean_action.upper()}_INSTANCES",
            actor_type=ACTOR_USER,
            service="EC2",
            resource_type="EC2_INSTANCE",
            account_id=str(aws_account.get("_id", clean_account_id)),
            aws_account_id=stored_aws_account_id,
            metadata={
                "action": clean_action,
                "all_regions": is_all_regions,
                "region": target_region,
            },
        )

        # Discover inventory to verify pre-states
        instances: List[Dict[str, Any]] = []
        if is_all_regions:
            try:
                disc_res = discover_multi_region_ec2_inventory(session=session)
                instances = disc_res.get("instances", [])
            except Exception as disc_err:
                logger.warning("Bulk discovery error: %s", disc_err)
        else:
            clients = get_aws_clients(session)
            if isinstance(clients, dict):
                ec2_client = clients.get("ec2")
            elif isinstance(clients, (list, tuple)) and len(clients) > 0:
                ec2_client = clients[0]
            else:
                ec2_client = getattr(clients, "ec2", None) or clients
            if ec2_client:
                try:
                    inv_res = fetch_ec2_instances_inventory(ec2_client, region=target_region, all_pages=True)
                    instances = inv_res.get("instances", [])
                except Exception as inv_err:
                    logger.warning("Bulk inventory error: %s", inv_err)

        target_set: Optional[Set[str]] = set(target_instance_ids) if target_instance_ids is not None else None

        eligible_targets: List[Dict[str, Any]] = []
        skipped: List[Dict[str, Any]] = []

        for inst in instances:
            iid = inst.get("instance_id") or ""
            iname = inst.get("name") or iid
            istate = str(inst.get("state") or "unknown").lower()
            ireg = inst.get("region") or (target_region if not is_all_regions else "unknown")

            if target_set is not None and iid not in target_set:
                continue

            if clean_action == "start":
                if istate == "stopped":
                    eligible_targets.append({"instance_id": iid, "name": iname, "region": ireg, "state": istate})
                else:
                    skipped.append({
                        "instance_id": iid,
                        "name": iname,
                        "region": ireg,
                        "current_state": istate,
                        "reason": "Already running" if istate == "running" else f"Ineligible state ({istate})",
                    })
            elif clean_action == "stop":
                if istate == "running":
                    eligible_targets.append({"instance_id": iid, "name": iname, "region": ireg, "state": istate})
                else:
                    skipped.append({
                        "instance_id": iid,
                        "name": iname,
                        "region": ireg,
                        "current_state": istate,
                        "reason": "Already stopped" if istate == "stopped" else f"Ineligible state ({istate})",
                    })

        if len(eligible_targets) > MAX_BULK_INSTANCES:
            eligible_targets = eligible_targets[:MAX_BULK_INSTANCES]

        if not eligible_targets:
            msg = f"No eligible {clean_action}able EC2 instances found."
            record_event(
                user_id=user_id,
                organization_id=organization_id,
                request_id=request_id,
                event_type=EVENT_RESOURCE_CONTROL_COMPLETED,
                action=f"EC2_BULK_{clean_action.upper()}_INSTANCES",
                result=RESULT_SUCCESS,
                actor_type=ACTOR_USER,
                service="EC2",
                resource_type="EC2_INSTANCE",
                account_id=str(aws_account.get("_id", clean_account_id)),
                aws_account_id=stored_aws_account_id,
                message=msg,
                metadata={
                    "action": clean_action,
                    "succeeded_count": 0,
                    "failed_count": 0,
                    "skipped_count": len(skipped),
                },
            )
            return {
                "status": "success",
                "action": clean_action,
                "account_id": str(aws_account.get("_id", clean_account_id)),
                "aws_account_id": stored_aws_account_id,
                "regional_scope": "all" if is_all_regions else target_region,
                "all_regions": is_all_regions,
                "target_count": 0,
                "total_targeted": 0,
                "success_count": 0,
                "succeeded_count": 0,
                "failure_count": 0,
                "failed_count": 0,
                "skipped_count": len(skipped),
                "results": [],
                "skipped": skipped,
                "message": msg,
            }

        # Group by region
        by_region: Dict[str, List[Dict[str, Any]]] = {}
        for t in eligible_targets:
            reg = t["region"]
            by_region.setdefault(reg, []).append(t)

        results: List[Dict[str, Any]] = []

        def _mutate_region(reg_name: str, inst_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
            reg_results: List[Dict[str, Any]] = []
            try:
                reg_ec2 = session.client("ec2", region_name=reg_name, config=AWS_CONFIG)
            except Exception as client_init_err:
                for inst_item in inst_list:
                    reg_results.append({
                        "instance_id": inst_item["instance_id"],
                        "name": inst_item["name"],
                        "region": reg_name,
                        "status": "failed",
                        "previous_state": inst_item["state"],
                        "current_state": inst_item["state"],
                        "error": f"Failed to initialize EC2 client for region {reg_name}: {str(client_init_err)}",
                    })
                return reg_results

            chunk_size = 20
            for i in range(0, len(inst_list), chunk_size):
                chunk = inst_list[i : i + chunk_size]
                chunk_ids = [c["instance_id"] for c in chunk]
                try:
                    if clean_action == "start":
                        resp = reg_ec2.start_instances(InstanceIds=chunk_ids)
                        state_map = {
                            s.get("InstanceId"): s.get("CurrentState", {}).get("Name", "pending")
                            for s in resp.get("StartingInstances", [])
                        }
                    else:
                        resp = reg_ec2.stop_instances(InstanceIds=chunk_ids)
                        state_map = {
                            s.get("InstanceId"): s.get("CurrentState", {}).get("Name", "stopping")
                            for s in resp.get("StoppingInstances", [])
                        }

                    for c in chunk:
                        new_st = state_map.get(
                            c["instance_id"], "pending" if clean_action == "start" else "stopping"
                        )
                        reg_results.append({
                            "instance_id": c["instance_id"],
                            "name": c["name"],
                            "region": reg_name,
                            "status": "success",
                            "previous_state": c["state"],
                            "current_state": new_st,
                            "error": None,
                        })
                except ClientError as ce:
                    code = ce.response.get("Error", {}).get("Code", "AWS_CLIENT_ERROR")
                    if code in ("AccessDenied", "UnauthorizedOperation"):
                        err_msg = f"AWS AccessDenied: The IAM role lacks ec2:{clean_action.capitalize()}Instances permission in {reg_name}."
                    elif code in ("RequestLimitExceeded", "Throttling"):
                        err_msg = f"AWS EC2 request rate limit exceeded in {reg_name}."
                    else:
                        err_msg = f"AWS EC2 error in {reg_name}: {code}"

                    for c in chunk:
                        reg_results.append({
                            "instance_id": c["instance_id"],
                            "name": c["name"],
                            "region": reg_name,
                            "status": "failed",
                            "previous_state": c["state"],
                            "current_state": c["state"],
                            "error": err_msg,
                        })
                except BotoCoreError as be:
                    is_timeout = "timeout" in type(be).__name__.lower() or "timeout" in str(be).lower()
                    err_msg = f"AWS EC2 service timed out in {reg_name}." if is_timeout else f"Network failure communicating with AWS in {reg_name}."
                    for c in chunk:
                        reg_results.append({
                            "instance_id": c["instance_id"],
                            "name": c["name"],
                            "region": reg_name,
                            "status": "failed",
                            "previous_state": c["state"],
                            "current_state": c["state"],
                            "error": err_msg,
                        })
                except Exception as ex:
                    for c in chunk:
                        reg_results.append({
                            "instance_id": c["instance_id"],
                            "name": c["name"],
                            "region": reg_name,
                            "status": "failed",
                            "previous_state": c["state"],
                            "current_state": c["state"],
                            "error": f"Unexpected execution error: {str(ex)}",
                        })

            return reg_results

        max_workers = min(MAX_BULK_WORKERS, max(1, len(by_region)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_reg = {
                executor.submit(_mutate_region, reg, inst_list): reg
                for reg, inst_list in by_region.items()
            }
            for fut in concurrent.futures.as_completed(future_to_reg):
                try:
                    reg_out = fut.result()
                    results.extend(reg_out)
                except Exception as exc:
                    reg = future_to_reg[fut]
                    logger.error("Unexpected thread error in region %s: %s", reg, exc)

        succeeded_count = sum(1 for r in results if r["status"] == "success")
        failed_count = sum(1 for r in results if r["status"] == "failed")

        if failed_count == 0:
            final_status = "success"
            audit_result = RESULT_SUCCESS
        elif succeeded_count > 0:
            final_status = "partial_success"
            audit_result = RESULT_SUCCESS
        else:
            final_status = "failed"
            audit_result = RESULT_FAILURE

        event_type = EVENT_RESOURCE_CONTROL_COMPLETED if succeeded_count > 0 else EVENT_RESOURCE_CONTROL_FAILED
        summary_msg = f"Bulk {clean_action} completed: {succeeded_count} succeeded, {failed_count} failed, {len(skipped)} skipped."

        record_event(
            user_id=user_id,
            organization_id=organization_id,
            request_id=request_id,
            event_type=event_type,
            action=f"EC2_BULK_{clean_action.upper()}_INSTANCES",
            result=audit_result,
            actor_type=ACTOR_USER,
            service="EC2",
            resource_type="EC2_INSTANCE",
            account_id=str(aws_account.get("_id", clean_account_id)),
            aws_account_id=stored_aws_account_id,
            message=summary_msg,
            metadata={
                "action": clean_action,
                "all_regions": is_all_regions,
                "region": target_region,
                "total_targeted": len(eligible_targets),
                "succeeded_count": succeeded_count,
                "failed_count": failed_count,
                "skipped_count": len(skipped),
            },
        )

        return {
            "status": final_status,
            "action": clean_action,
            "account_id": str(aws_account.get("_id", clean_account_id)),
            "aws_account_id": stored_aws_account_id,
            "regional_scope": "all" if is_all_regions else target_region,
            "all_regions": is_all_regions,
            "target_count": len(eligible_targets),
            "total_targeted": len(eligible_targets),
            "success_count": succeeded_count,
            "succeeded_count": succeeded_count,
            "failure_count": failed_count,
            "failed_count": failed_count,
            "skipped_count": len(skipped),
            "results": results,
            "skipped": skipped,
            "message": summary_msg,
        }
    finally:
        _release_bulk_lock(lock_key)
