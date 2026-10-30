# ============================================================
# CloudGuardAI - Safe Remediation Plan Generator
# Phase 10: Attack Simulation & Safe Remediation Planning
# Production / Commercial SaaS
# ============================================================
#
# Principles:
#   1. Strictly non-destructive plan generation.
#   2. Zero automated cloud mutations.
#   3. Explicit human approval gates (STATUS: DRAFT_PLAN).
#   4. Actionable prerequisites and rollback strategies per action.
#   5. Tamper-evident audit logging with SHA-256 hash chaining.
#   6. Strict tenant and account isolation.
# ============================================================

from datetime import datetime, timezone
import logging
import uuid
from typing import Any, Dict, List, Optional, Set

from bson import ObjectId
from app.database.connection import db
from app.models.audit_log import (
    EVENT_REMEDIATION_PLAN_GENERATED,
    RESULT_SUCCESS,
    ACTOR_USER,
)
from app.services.audit_log_service import record_event
from app.services.attack_simulation_service import (
    get_attack_simulation,
    simulate_attack_paths,
)
from app.models.remediation import (
    ACTION_EC2_STOP_INSTANCE,
    ACTION_CLOUDTRAIL_ENABLE_LOGGING,
    ACTION_IAM_DISABLE_ACCESS_KEY,
    ACTION_RDS_DISABLE_PUBLIC_ACCESS,
    ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
    ACTION_VPC_REMOVE_INSECURE_INGRESS,
)

_logger = logging.getLogger("cloudguardai.remediation_plan")

PLAN_STATUS_DRAFT = "DRAFT_PLAN"
PLAN_STATUS_AWAITING_APPROVAL = "AWAITING_HUMAN_APPROVAL"

COLLECTION_PLANS = db["remediation_plans"]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _safe_str(val: Any) -> str:
    return str(val).strip() if val is not None else ""


def _serialize(obj: Any) -> Any:
    if isinstance(obj, ObjectId):
        return str(obj)
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _serialize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_serialize(item) for item in obj]
    return obj


def _enrich_action_metadata(action_id: str, resource_id: str) -> Dict[str, str]:
    """
    Produce standard operational prerequisites, verification steps,
    and rollback strategies for each supported remediation action.
    """
    aid = _safe_str(action_id).upper()
    rid = _safe_str(resource_id)

    if aid == ACTION_VPC_REMOVE_INSECURE_INGRESS:
        return {
            "title": f"Revoke Insecure Ingress Rules on Security Group '{rid}'",
            "prerequisites": "1. Verify alternative management connectivity (AWS SSM Session Manager or VPN).\n2. Audit active connections on port 22/3389 over the past 24 hours.",
            "verification_steps": "1. Verify security group inbound rules in AWS Console or CLI.\n2. Trigger CloudGuardAI scan job to confirm finding resolution.",
            "rollback_strategy": f"If management access is lost, re-add authorized restricted CIDR rule via emergency bastion or AWS Console for Security Group {rid}.",
        }

    if aid == ACTION_IAM_DISABLE_ACCESS_KEY:
        return {
            "title": f"Deactivate Stale/Excessive IAM Access Key on '{rid}'",
            "prerequisites": "1. Check IAM Access Advisor for last-used API timestamps.\n2. Ensure services relying on this key have transitioned to IAM Roles or rotated credentials.",
            "verification_steps": "1. Verify IAM access key status is Inactive via AWS IAM Console.\n2. Verify application operational logs for authorization failures.",
            "rollback_strategy": f"If an active workload is interrupted, re-activate access key via emergency CLI: `aws iam update-access-key --access-key-id {rid} --status Active`.",
        }

    if aid == ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS:
        return {
            "title": f"Enable S3 Block Public Access on Bucket '{rid}'",
            "prerequisites": "1. Confirm bucket does not host public website assets or public static assets.\n2. Review S3 bucket policy and ACLs.",
            "verification_steps": "1. Confirm PublicAccessBlockConfiguration is enabled for all 4 settings.\n2. Query bucket with unauthenticated client to verify HTTP 403 Forbidden.",
            "rollback_strategy": f"If public downloads are legitimately required, disable specific PublicAccessBlock flag via AWS CLI: `aws s3api put-public-access-block --bucket {rid} ...`.",
        }

    if aid == ACTION_RDS_DISABLE_PUBLIC_ACCESS:
        return {
            "title": f"Disable Public Accessibility on RDS Database '{rid}'",
            "prerequisites": "1. Ensure application servers access the database via private VPC subnets.\n2. Verify DB subnet group and routing tables are internal.",
            "verification_steps": "1. Check DBInstance.PubliclyAccessible is False.\n2. Verify database connection from application instances succeeds inside the VPC.",
            "rollback_strategy": f"In emergency, modify instance to publicly accessible with maintenance window override: `aws rds modify-db-instance --db-instance-identifier {rid} --publicly-accessible`.",
        }

    if aid == ACTION_EC2_STOP_INSTANCE:
        return {
            "title": f"Stop Compromised EC2 Compute Instance '{rid}'",
            "prerequisites": "1. Create an EBS snapshot for forensic analysis prior to stopping.\n2. Ensure load balancer deregisters instance cleanly.",
            "verification_steps": "1. Check EC2 instance state is 'stopped'.\n2. Verify traffic drains to remaining healthy instances in auto-scaling group.",
            "rollback_strategy": f"Start instance if required for operational recovery: `aws ec2 start-instances --instance-ids {rid}`.",
        }

    if aid == ACTION_CLOUDTRAIL_ENABLE_LOGGING:
        return {
            "title": f"Enable Multi-Region Logging on CloudTrail '{rid}'",
            "prerequisites": "1. Verify target S3 log archive bucket exists and has correct KMS key policy.\n2. Confirm CloudWatch log group is configured.",
            "verification_steps": "1. Run `aws cloudtrail get-trail-status --name {rid}` and confirm IsLogging is True.\n2. Confirm new audit events are delivered to S3 bucket.",
            "rollback_strategy": "CloudTrail logging is non-disruptive and does not degrade production workloads. Rollback not required.",
        }

    return {
        "title": f"Execute Remediation Action {aid} on '{rid}'",
        "prerequisites": "Verify operational readiness and obtain change-window approval.",
        "verification_steps": "Verify target resource state via AWS Console and trigger verification scan.",
        "rollback_strategy": "Consult cloud engineering runbook before modifying production resources.",
    }


def generate_remediation_plan(
    user_id: str,
    account_id: str,
    organization_id: Optional[str] = None,
    simulation_id: Optional[str] = None,
    selected_choke_point_ids: Optional[List[str]] = None,
    plan_name: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Generate a non-destructive, advisory Remediation Plan based on attack simulation choke points.

    Guarantees:
        - Purely advisory draft plan in STATUS: DRAFT_PLAN.
        - Zero AWS resource modifications.
        - Requires explicit human review and approval.
        - Sequenced actions with prerequisites and rollback guidance.
        - Emits tamper-evident audit event.
    """
    user_id = _safe_str(user_id)
    account_id = _safe_str(account_id)
    organization_id = _safe_str(organization_id) if organization_id else None

    # Load or generate simulation
    simulation: Optional[Dict[str, Any]] = None
    if simulation_id:
        simulation = get_attack_simulation(simulation_id, user_id)

    if not simulation:
        simulation = simulate_attack_paths(
            user_id=user_id,
            account_id=account_id,
            organization_id=organization_id,
        )

    all_choke_points = simulation.get("choke_points") or []
    selected_cps = []

    if selected_choke_point_ids:
        selected_set = set(selected_choke_point_ids)
        selected_cps = [cp for cp in all_choke_points if cp.get("choke_point_id") in selected_set]

    # If no specific selection, pick up to the top 5 highest-leverage choke points
    if not selected_cps:
        selected_cps = all_choke_points[:5]

    plan_actions = []
    neutralized_paths_set: Set[str] = set()
    projected_risk_reduction = 0.0

    for idx, cp in enumerate(selected_cps):
        action_id = cp.get("recommended_action_id") or ACTION_VPC_REMOVE_INSECURE_INGRESS
        target_res = cp.get("target_resource_id") or cp.get("target")
        meta = _enrich_action_metadata(action_id, target_res)

        associated_paths = cp.get("associated_path_ids", [])
        for p in associated_paths:
            neutralized_paths_set.add(p)

        # Estimate risk reduction: 25 pts per primary choke point plus neutralized paths weight
        reduction_pts = round(min(50.0, 20.0 + (len(associated_paths) * 10.0)), 1)
        projected_risk_reduction += reduction_pts

        plan_actions.append({
            "step_order": idx + 1,
            "choke_point_id": cp.get("choke_point_id"),
            "action_id": action_id,
            "target_resource_id": target_res,
            "title": meta["title"],
            "rationale": cp.get("rationale") or f"Neutralizes attack paths by severing {cp.get('source')} -> {cp.get('target')}.",
            "paths_neutralized": associated_paths,
            "operational_impact": cp.get("operational_impact", "LOW"),
            "prerequisites": meta["prerequisites"],
            "verification_steps": meta["verification_steps"],
            "rollback_strategy": meta["rollback_strategy"],
            "approval_state": PLAN_STATUS_AWAITING_APPROVAL,
        })

    plan_id = f"PLAN-{uuid.uuid4().hex[:12]}"
    now = _utc_now()
    default_name = f"Remediation Campaign - {simulation.get('simulation_id', 'Direct')}"

    plan_document = {
        "plan_id": plan_id,
        "plan_name": plan_name or default_name,
        "status": PLAN_STATUS_DRAFT,
        "requires_human_approval": True,
        "user_id": user_id,
        "organization_id": organization_id,
        "account_id": account_id,
        "simulation_id": simulation.get("simulation_id"),
        "total_actions_count": len(plan_actions),
        "total_paths_neutralized_count": len(neutralized_paths_set),
        "projected_risk_reduction_points": min(100.0, round(projected_risk_reduction, 1)),
        "actions": plan_actions,
        "disclaimer": (
            "This remediation plan is strictly advisory and non-destructive. "
            "No cloud resources have been modified. Each proposed action requires "
            "explicit human approval through the Phase 3 remediation gate prior to any future execution."
        ),
        "created_at": now,
        "updated_at": now,
    }

    # Persist plan
    try:
        COLLECTION_PLANS.insert_one(dict(plan_document))
    except Exception as exc:
        _logger.warning("Could not persist remediation plan: %s", exc)

    # Record tamper-evident audit event
    try:
        record_event(
            user_id=user_id,
            organization_id=organization_id,
            account_id=account_id,
            event_type=EVENT_REMEDIATION_PLAN_GENERATED,
            action="REMEDIATION_PLAN_GENERATED",
            result=RESULT_SUCCESS,
            actor_type=ACTOR_USER,
            message=f"Draft remediation plan '{plan_id}' generated with {len(plan_actions)} actions. Awaiting human approval.",
            metadata={
                "plan_id": plan_id,
                "simulation_id": simulation.get("simulation_id"),
                "total_actions": len(plan_actions),
                "paths_neutralized": len(neutralized_paths_set),
                "projected_risk_reduction": plan_document["projected_risk_reduction_points"],
            },
        )
    except Exception as exc:
        _logger.warning("Could not log audit event for remediation plan: %s", exc)

    return _serialize(plan_document)


def get_remediation_plan(
    plan_id: str,
    user_id: str,
) -> Optional[Dict[str, Any]]:
    """Retrieve an existing remediation plan bounded by user tenant."""
    pid = _safe_str(plan_id)
    uid = _safe_str(user_id)
    if not pid or not uid:
        return None

    record = COLLECTION_PLANS.find_one({
        "plan_id": pid,
        "user_id": uid,
    })
    return _serialize(record)


def list_remediation_plans(
    user_id: str,
    account_id: Optional[str] = None,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    """List recent remediation plans for an account/tenant."""
    uid = _safe_str(user_id)
    if not uid:
        return []

    query: Dict[str, Any] = {"user_id": uid}
    if account_id:
        query["account_id"] = _safe_str(account_id)

    records = (
        COLLECTION_PLANS.find(query)
        .sort("created_at", -1)
        .limit(max(1, min(limit, 100)))
    )
    return [_serialize(r) for r in records]
