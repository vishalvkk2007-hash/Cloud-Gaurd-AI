# ============================================================
# CloudGuardAI - Configuration Drift API Endpoints
# Phase 2
# ============================================================

from fastapi import APIRouter, Depends, HTTPException, Query

from app.middleware.auth_middleware import verify_token
from app.services.drift_service import (
    SUPPORTED_RESOURCE_TYPES,
    VALID_DRIFT_EVENTS,
    get_drift_events,
    get_resource_drift_history,
    get_snapshots_for_scan,
)

router = APIRouter()


# ============================================================
# HELPER: resolve tenant context
# ============================================================

def _tenant_context(current_user: dict):
    """Extract tenant_id and organization_id from the authenticated user."""
    user_id = str(
        current_user.get("_id")
        or current_user.get("id")
        or current_user.get("user_id")
        or ""
    )
    organization_id = (
        current_user.get("organization")
        or current_user.get("organization_id")
        or ""
    )
    if organization_id:
        organization_id = str(organization_id).strip()
    tenant_id = organization_id or user_id
    return tenant_id, organization_id or None, user_id


# ============================================================
# GET /cloud/drift  — list drift events for the tenant
# ============================================================

@router.get("/drift")
def list_drift_events(
    aws_account_id: str = Query(default=None, description="Filter by AWS account ID"),
    resource_type: str = Query(default=None, description="Filter by resource type"),
    event_type: str = Query(default=None, description="ADDED | REMOVED | MODIFIED"),
    limit: int = Query(default=50, ge=1, le=200, description="Max events to return"),
    skip: int = Query(default=0, ge=0, description="Pagination offset"),
    current_user=Depends(verify_token),
):
    """
    Return configuration drift events for the authenticated tenant.

    Events are ordered newest-first.
    Supports filtering by AWS account, resource type, and event type.
    """
    tenant_id, organization_id, user_id = _tenant_context(current_user)

    if not tenant_id:
        raise HTTPException(status_code=401, detail="Authentication required")

    if resource_type and resource_type not in SUPPORTED_RESOURCE_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported resource_type. Supported: {sorted(SUPPORTED_RESOURCE_TYPES)}",
        )

    if event_type and event_type.upper() not in VALID_DRIFT_EVENTS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported event_type. Supported: {sorted(VALID_DRIFT_EVENTS)}",
        )

    events, total = get_drift_events(
        tenant_id=tenant_id,
        organization_id=organization_id,
        aws_account_id=aws_account_id or None,
        resource_type=resource_type or None,
        event_type=event_type.upper() if event_type else None,
        limit=limit,
        skip=skip,
    )

    return {
        "total": total,
        "limit": limit,
        "skip": skip,
        "events": events,
    }


# ============================================================
# GET /cloud/drift/resource/{resource_type}/{resource_id}
# — full drift history for one resource
# ============================================================

@router.get("/drift/resource/{resource_type}/{resource_id}")
def resource_drift_history(
    resource_type: str,
    resource_id: str,
    limit: int = Query(default=20, ge=1, le=100),
    current_user=Depends(verify_token),
):
    """Return drift history for a specific AWS resource."""
    tenant_id, organization_id, user_id = _tenant_context(current_user)

    if not tenant_id:
        raise HTTPException(status_code=401, detail="Authentication required")

    if resource_type not in SUPPORTED_RESOURCE_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported resource_type. Supported: {sorted(SUPPORTED_RESOURCE_TYPES)}",
        )

    if not resource_id.strip():
        raise HTTPException(status_code=400, detail="resource_id is required")

    history = get_resource_drift_history(
        tenant_id=tenant_id,
        resource_type=resource_type,
        resource_id=resource_id.strip(),
        limit=limit,
    )

    return {
        "resource_type": resource_type,
        "resource_id": resource_id.strip(),
        "history": history,
        "total": len(history),
    }


# ============================================================
# GET /cloud/drift/snapshots/{scan_id}
# — snapshots captured during a specific scan
# (Also supports backward-compatible alias: /cloud/drift/scan/{scan_id}/snapshots)
# ============================================================

@router.get("/drift/snapshots/{scan_id}")
@router.get("/drift/scan/{scan_id}/snapshots")
def scan_snapshots(
    scan_id: str,
    current_user=Depends(verify_token),
):
    """Return resource configuration snapshots captured during a specific scan."""
    tenant_id, organization_id, user_id = _tenant_context(current_user)

    if not tenant_id:
        raise HTTPException(status_code=401, detail="Authentication required")

    if not scan_id.strip():
        raise HTTPException(status_code=400, detail="scan_id is required")

    snapshots = get_snapshots_for_scan(
        tenant_id=tenant_id,
        scan_id=scan_id.strip(),
        organization_id=organization_id,
    )

    return {
        "scan_id": scan_id.strip(),
        "snapshots": snapshots,
        "total": len(snapshots),
    }


# ============================================================
# GET /cloud/drift/supported-types
# — introspection endpoint
# ============================================================

@router.get("/drift/supported-types")
def list_supported_types(current_user=Depends(verify_token)):
    """Return the resource types and event types supported by drift detection."""
    return {
        "resource_types": sorted(SUPPORTED_RESOURCE_TYPES),
        "event_types": sorted(VALID_DRIFT_EVENTS),
    }
