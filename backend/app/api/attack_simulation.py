# ============================================================
# CloudGuardAI - Attack Simulation & Safe Remediation API
# Phase 10: Attack Simulation & Safe Remediation Planning
# Production / Commercial SaaS
# ============================================================

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.middleware.auth_middleware import verify_token
from app.models.aws_account import get_account
from app.services.attack_simulation_service import (
    get_attack_simulation,
    list_attack_simulations,
    simulate_attack_paths,
)
from app.services.remediation_plan_service import (
    generate_remediation_plan,
    get_remediation_plan,
    list_remediation_plans,
)

router = APIRouter(
    prefix="/attack-simulation",
    tags=["Attack Simulation & Remediation Planning"],
)


# ============================================================
# Request / Response Schemas
# ============================================================

class SimulationRequest(BaseModel):
    account_id: Optional[str] = Field(default=None, description="Internal AWS account ID")
    entry_point_id: Optional[str] = Field(default=None, description="Optional entry point node ID to simulate from")
    scenario: Optional[str] = Field(default="BREACH_SIMULATION", description="Scenario type")


class GeneratePlanRequest(BaseModel):
    account_id: Optional[str] = Field(default=None, description="Internal AWS account ID")
    simulation_id: Optional[str] = Field(default=None, description="Associated simulation ID")
    selected_choke_point_ids: Optional[List[str]] = Field(default=None, description="List of choke point IDs to include")
    plan_name: Optional[str] = Field(default=None, description="Optional custom plan name")


# ============================================================
# Helpers
# ============================================================

def _get_user_id(current_user: Optional[Dict[str, Any]]) -> str:
    if not current_user or not current_user.get("_id"):
        raise HTTPException(
            status_code=401,
            detail="Authenticated user not found",
        )
    return str(current_user["_id"])


def _verify_account_ownership(account_id: Optional[str], user_id: str):
    if not account_id:
        return None
    account = get_account(str(account_id).strip(), user_id)
    if not account:
        raise HTTPException(
            status_code=404,
            detail="AWS account not found or access denied",
        )
    return account


# ============================================================
# Routes
# ============================================================

@router.post("/simulate", status_code=status.HTTP_200_OK)
def run_simulation(
    request: SimulationRequest,
    current_user=Depends(verify_token),
):
    """
    Execute a read-only in-memory attack simulation.
    Discovers attack vectors from ingress points to privileged identities,
    calculates blast radius, and detects critical choke points.
    """
    user_id = _get_user_id(current_user)
    org_id = current_user.get("organization") or current_user.get("organization_id")

    if request.account_id:
        _verify_account_ownership(request.account_id, user_id)

    result = simulate_attack_paths(
        user_id=user_id,
        account_id=request.account_id,
        organization_id=org_id,
        entry_point_id=request.entry_point_id,
        scenario=request.scenario,
    )

    return {
        "status": "success",
        "data": result,
    }


@router.get("/simulations", status_code=status.HTTP_200_OK)
def list_simulations(
    account_id: Optional[str] = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    current_user=Depends(verify_token),
):
    """List recent attack simulations for the authenticated tenant."""
    user_id = _get_user_id(current_user)

    if account_id:
        _verify_account_ownership(account_id, user_id)

    simulations = list_attack_simulations(
        user_id=user_id,
        account_id=account_id,
        limit=limit,
    )

    return {
        "status": "success",
        "count": len(simulations),
        "data": simulations,
    }


@router.get("/simulations/{simulation_id}", status_code=status.HTTP_200_OK)
def get_simulation_details(
    simulation_id: str,
    current_user=Depends(verify_token),
):
    """Retrieve details of an attack simulation by ID."""
    user_id = _get_user_id(current_user)

    sim = get_attack_simulation(simulation_id, user_id)
    if not sim:
        raise HTTPException(
            status_code=404,
            detail="Attack simulation not found",
        )

    return {
        "status": "success",
        "data": sim,
    }


@router.post("/plans/generate", status_code=status.HTTP_201_CREATED)
def create_remediation_plan(
    request: GeneratePlanRequest,
    current_user=Depends(verify_token),
):
    """
    Generate an advisory, non-destructive Remediation Plan based on attack simulation choke points.
    Plans are created in STATUS: DRAFT_PLAN and require explicit human review and approval.
    """
    user_id = _get_user_id(current_user)
    org_id = current_user.get("organization") or current_user.get("organization_id")

    if request.account_id:
        _verify_account_ownership(request.account_id, user_id)

    plan = generate_remediation_plan(
        user_id=user_id,
        account_id=request.account_id or "",
        organization_id=org_id,
        simulation_id=request.simulation_id,
        selected_choke_point_ids=request.selected_choke_point_ids,
        plan_name=request.plan_name,
    )

    return {
        "status": "success",
        "data": plan,
    }


@router.get("/plans", status_code=status.HTTP_200_OK)
def list_plans(
    account_id: Optional[str] = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    current_user=Depends(verify_token),
):
    """List recent remediation plans for the authenticated tenant."""
    user_id = _get_user_id(current_user)

    if account_id:
        _verify_account_ownership(account_id, user_id)

    plans = list_remediation_plans(
        user_id=user_id,
        account_id=account_id,
        limit=limit,
    )

    return {
        "status": "success",
        "count": len(plans),
        "data": plans,
    }


@router.get("/plans/{plan_id}", status_code=status.HTTP_200_OK)
def get_plan_details(
    plan_id: str,
    current_user=Depends(verify_token),
):
    """Retrieve details of a remediation plan by ID."""
    user_id = _get_user_id(current_user)

    plan = get_remediation_plan(plan_id, user_id)
    if not plan:
        raise HTTPException(
            status_code=404,
            detail="Remediation plan not found",
        )

    return {
        "status": "success",
        "data": plan,
    }
