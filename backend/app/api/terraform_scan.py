# ============================================================
# CloudGuardAI2 - Terraform Plan Security Scan API Router
# Phase 7: Infrastructure-as-Code Security Scanning
# Production / Commercial SaaS
# ============================================================

from __future__ import annotations

import logging
from typing import Any, Dict, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.models.audit_log import (
    ACTOR_USER,
    EVENT_TERRAFORM_PLAN_SCANNED,
    RESULT_FAILURE,
    RESULT_SUCCESS,
)
from app.services.audit_log_service import record_event
from app.services.tenant_context import TenantContext, get_tenant_context
from app.services.terraform_scanner_service import (
    MAX_PLAN_SIZE_BYTES,
    scan_terraform_plan,
)

logger = logging.getLogger("cloudguardai.api.terraform_scan")

router = APIRouter(
    prefix="/terraform",
    tags=["Terraform Security Scan"],
)


class TerraformScanPayload(BaseModel):
    """Payload model for Terraform plan scanning requests."""
    plan: Optional[Union[Dict[str, Any], str]] = Field(
        default=None,
        description="Terraform plan JSON dictionary or JSON string from 'terraform show -json'.",
    )
    account_id: Optional[str] = Field(
        default=None,
        description="Optional target AWS account ID associated with this infrastructure plan.",
    )


@router.post(
    "/scan",
    status_code=status.HTTP_200_OK,
    summary="Scan Terraform Plan JSON for Security Misconfigurations",
)
async def scan_terraform(
    request: Request,
    payload: Optional[TerraformScanPayload] = None,
    context: TenantContext = Depends(get_tenant_context),
):
    """
    Offline static security scan for Terraform plan JSON.

    Accepts the JSON output of `terraform show -json <planfile>` and evaluates
    14 deterministic security rules across S3, Security Groups, IAM, RDS, and EC2.

    Strict security guarantees:
      - 100% offline analysis: Never invokes Terraform binaries or external AWS services.
      - Tenant isolation: Authenticated request context strictly enforced via organization membership.
      - Audit trail: Records scan metadata and summary metrics in immutable audit log.
      - Zero secret exposure: Plan contents, raw credentials, and policy documents are never logged.
    """
    # 1. Enforce payload size limit
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_PLAN_SIZE_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"Plan payload exceeds maximum supported limit of {MAX_PLAN_SIZE_BYTES // (1024 * 1024)} MB",
                )
        except ValueError:
            pass

    # 2. Extract plan data
    plan_input: Any = None
    account_id: Optional[str] = None

    if payload and payload.plan is not None:
        plan_input = payload.plan
        account_id = payload.account_id
    else:
        # Fallback: check if the raw JSON body itself is the plan document
        try:
            body_json = await request.json()
            if isinstance(body_json, dict):
                if "plan" in body_json:
                    plan_input = body_json["plan"]
                    account_id = body_json.get("account_id")
                elif "resource_changes" in body_json or "format_version" in body_json:
                    plan_input = body_json
                    account_id = body_json.get("account_id")
                else:
                    plan_input = body_json
            else:
                plan_input = body_json
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid JSON request body: {exc}",
            )

    if not plan_input:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No Terraform plan data provided. Please provide 'plan' in the request body.",
        )

    # 3. Perform deterministic scan
    scan_result = scan_terraform_plan(plan_input, account_id=account_id)

    if scan_result.get("status") == "error":
        # Audit failure
        try:
            record_event(
                user_id=context.user_id,
                organization_id=context.organization_id,
                account_id=account_id or "",
                event_type=EVENT_TERRAFORM_PLAN_SCANNED,
                action="TERRAFORM_PLAN_SCANNED",
                result=RESULT_FAILURE,
                actor_type=ACTOR_USER,
                message="Terraform plan scan failed due to input validation error",
                details={
                    "error": scan_result.get("error", "Unknown validation error"),
                    "account_id": account_id or "",
                },
            )
        except Exception as audit_err:
            logger.warning("Failed to record audit log for failed scan: %s", audit_err)

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=scan_result.get("error", "Failed to parse Terraform plan JSON."),
        )

    # 4. Record successful audit event (never log raw plan or secrets!)
    try:
        record_event(
            user_id=context.user_id,
            organization_id=context.organization_id,
            account_id=account_id or "",
            event_type=EVENT_TERRAFORM_PLAN_SCANNED,
            action="TERRAFORM_PLAN_SCANNED",
            result=RESULT_SUCCESS,
            actor_type=ACTOR_USER,
            message=f"Terraform plan scanned: {scan_result['findings_count']} findings across {scan_result['total_resources_evaluated']} resources.",
            details={
                "account_id": account_id or "",
                "total_resources_evaluated": scan_result.get("total_resources_evaluated", 0),
                "findings_count": scan_result.get("findings_count", 0),
                "severity_counts": scan_result.get("severity_counts", {}),
                "scan_status": scan_result.get("scan_status", "UNKNOWN"),
                "format_version": scan_result.get("format_version", "unknown"),
            },
        )
    except Exception as audit_err:
        logger.warning("Failed to record audit log for successful scan: %s", audit_err)

    return {
        "status": "success",
        "scan": scan_result,
    }
