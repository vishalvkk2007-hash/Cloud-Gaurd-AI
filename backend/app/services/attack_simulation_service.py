# ============================================================
# CloudGuardAI - Attack Simulation & Blast Radius Engine
# Phase 10: Attack Simulation & Safe Remediation Planning
# Production / Commercial SaaS
# ============================================================
#
# Principles:
#   1. Purely in-memory, read-only graph simulation.
#   2. Zero AWS API mutations.
#   3. Strict evidence grounding: only verified edges participate.
#   4. Deterministic choke-point calculation.
#   5. Tamper-evident audit logging with SHA-256 integrity hash.
#   6. Tenant and account scoped.
# ============================================================

from collections import defaultdict, deque
from datetime import datetime, timezone
import logging
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from bson import ObjectId
from app.database.connection import db
from app.models.audit_log import (
    EVENT_ATTACK_SIMULATION_EXECUTED,
    RESULT_SUCCESS,
    ACTOR_USER,
)
from app.services.audit_log_service import record_event
from app.services.security_graph_service import (
    ATTACK_PATH_RELATIONSHIPS,
    HIGH_VALUE_IDENTITY_TYPES,
    build_security_graph,
    _is_verified_attack_edge,
    _path_score,
)
from app.models.remediation import (
    ACTION_EC2_STOP_INSTANCE,
    ACTION_CLOUDTRAIL_ENABLE_LOGGING,
    ACTION_IAM_DISABLE_ACCESS_KEY,
    ACTION_RDS_DISABLE_PUBLIC_ACCESS,
    ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
    ACTION_VPC_REMOVE_INSECURE_INGRESS,
)

_logger = logging.getLogger("cloudguardai.attack_simulation")

SIMULATION_ENGINE_VERSION = "1.0"
MAX_SIMULATED_PATHS = 50
MAX_TRAVERSAL_DEPTH = 8

COLLECTION_SIMULATIONS = db["attack_simulations"]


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


def _map_edge_to_remediation_action(
    source_node: Dict[str, Any],
    target_node: Dict[str, Any],
    relationship_type: str,
) -> Optional[Dict[str, str]]:
    """
    Map a graph edge or participating resource to an approved, non-destructive
    remediation action from the allowlist.
    """
    rel = _safe_str(relationship_type).upper()
    target_type = _safe_str(target_node.get("type")).upper()
    source_type = _safe_str(source_node.get("type")).upper()

    # Public ingress on Security Group
    if rel == "EXPOSES" and target_type in ("SECURITY_GROUP", "EC2_SECURITY_GROUP"):
        return {
            "action_id": ACTION_VPC_REMOVE_INSECURE_INGRESS,
            "target_resource": target_node.get("resource_id") or target_node.get("id"),
            "rationale": f"Remove unauthenticated public ingress (0.0.0.0/0) on Security Group '{target_node.get('name') or target_node.get('id')}'.",
        }

    # Public ingress directly to EC2 compute
    if rel == "EXPOSES" and target_type in ("EC2", "EC2_INSTANCE"):
        return {
            "action_id": ACTION_VPC_REMOVE_INSECURE_INGRESS,
            "target_resource": target_node.get("resource_id") or target_node.get("id"),
            "rationale": f"Restrict network access to exposed compute instance '{target_node.get('name') or target_node.get('id')}'.",
        }

    # Overprivileged IAM Role or User
    if rel in ("ASSUMES_ROLE", "GRANTS", "TRUSTS") and target_type in HIGH_VALUE_IDENTITY_TYPES:
        return {
            "action_id": ACTION_IAM_DISABLE_ACCESS_KEY,
            "target_resource": target_node.get("resource_id") or target_node.get("id"),
            "rationale": f"Revoke elevated access or unneeded credentials on IAM principal '{target_node.get('name') or target_node.get('id')}'.",
        }

    # S3 Bucket exposure
    if target_type in ("S3", "S3_BUCKET"):
        return {
            "action_id": ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
            "target_resource": target_node.get("resource_id") or target_node.get("id"),
            "rationale": f"Enable S3 Block Public Access on bucket '{target_node.get('name') or target_node.get('id')}'.",
        }

    # RDS instance exposure
    if target_type in ("RDS", "RDS_INSTANCE", "RDS_DATABASE"):
        return {
            "action_id": ACTION_RDS_DISABLE_PUBLIC_ACCESS,
            "target_resource": target_node.get("resource_id") or target_node.get("id"),
            "rationale": f"Disable public accessibility on database instance '{target_node.get('name') or target_node.get('id')}'.",
        }

    # Fallback to source node if target has no direct mapping
    if source_type in ("SECURITY_GROUP", "EC2_SECURITY_GROUP"):
        return {
            "action_id": ACTION_VPC_REMOVE_INSECURE_INGRESS,
            "target_resource": source_node.get("resource_id") or source_node.get("id"),
            "rationale": f"Restrict ingress rules on Security Group '{source_node.get('name') or source_node.get('id')}'.",
        }

    return None


def _calculate_blast_radius(
    path_nodes: List[Dict[str, Any]],
    all_nodes_map: Dict[str, Dict[str, Any]],
    adjacency: Dict[str, List[Tuple[str, Dict[str, Any]]]],
) -> Dict[str, Any]:
    """
    Compute reachable blast radius starting from any compromised node in the path.
    """
    visited: Set[str] = set()
    queue = deque([n["id"] for n in path_nodes if n.get("id")])

    for nid in queue:
        visited.add(nid)

    reachable_compute: List[Dict[str, str]] = []
    reachable_databases: List[Dict[str, str]] = []
    reachable_buckets: List[Dict[str, str]] = []
    privileged_identities: List[Dict[str, str]] = []
    other_resources: List[Dict[str, str]] = []

    # Bounded breadth-first search for reachable assets up to 3 hops from path
    hop_depth = {nid: 0 for nid in queue}

    while queue:
        curr = queue.popleft()
        depth = hop_depth.get(curr, 0)
        curr_node = all_nodes_map.get(curr, {})
        ntype = _safe_str(curr_node.get("type")).upper()
        res_info = {
            "id": curr_node.get("id") or curr,
            "name": curr_node.get("name") or curr_node.get("resource_name") or curr,
            "type": ntype,
            "service": curr_node.get("service") or "",
        }

        if ntype in ("EC2", "EC2_INSTANCE"):
            if res_info not in reachable_compute:
                reachable_compute.append(res_info)
        elif ntype in ("RDS", "RDS_INSTANCE", "RDS_DATABASE"):
            if res_info not in reachable_databases:
                reachable_databases.append(res_info)
        elif ntype in ("S3", "S3_BUCKET"):
            if res_info not in reachable_buckets:
                reachable_buckets.append(res_info)
        elif ntype in HIGH_VALUE_IDENTITY_TYPES:
            if res_info not in privileged_identities:
                privileged_identities.append(res_info)
        elif ntype not in ("INTERNET", "PUBLIC_INTERNET", "SECURITY_GROUP"):
            if res_info not in other_resources:
                other_resources.append(res_info)

        if depth < 3:
            for neighbor, _edge in adjacency.get(curr, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    hop_depth[neighbor] = depth + 1
                    queue.append(neighbor)

    total_compromised = (
        len(reachable_compute)
        + len(reachable_databases)
        + len(reachable_buckets)
        + len(privileged_identities)
        + len(other_resources)
    )

    return {
        "total_compromised_count": max(total_compromised, len(path_nodes) - 1),
        "reachable_compute": reachable_compute,
        "reachable_databases": reachable_databases,
        "reachable_buckets": reachable_buckets,
        "privileged_identities": privileged_identities,
        "other_resources": other_resources,
    }


def _identify_choke_points(
    simulated_paths: List[Dict[str, Any]],
    all_nodes_map: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Identify critical choke points (graph cut-edges) across all simulated attack paths.
    A choke point is an edge or resource that, if remediated, severs one or more attack paths.
    """
    if not simulated_paths:
        return []

    edge_frequency: Dict[str, int] = defaultdict(int)
    edge_details: Dict[str, Dict[str, Any]] = {}
    path_associations: Dict[str, List[str]] = defaultdict(list)

    for path in simulated_paths:
        path_id = path.get("path_id", "")
        edges = path.get("edges", [])
        nodes = path.get("nodes", [])

        for i, edge in enumerate(edges):
            src_id = edge.get("source")
            tgt_id = edge.get("target")
            rel = edge.get("relationship_type", "EXPOSES")
            edge_key = f"{src_id}::{tgt_id}"

            edge_frequency[edge_key] += 1
            path_associations[edge_key].append(path_id)

            if edge_key not in edge_details:
                src_node = all_nodes_map.get(src_id, {"id": src_id, "type": "RESOURCE"})
                tgt_node = all_nodes_map.get(tgt_id, {"id": tgt_id, "type": "RESOURCE"})
                action_info = _map_edge_to_remediation_action(src_node, tgt_node, rel)

                edge_details[edge_key] = {
                    "source_id": src_id,
                    "target_id": tgt_id,
                    "source_name": src_node.get("name") or src_id,
                    "target_name": tgt_node.get("name") or tgt_id,
                    "relationship_type": rel,
                    "action_info": action_info,
                    "evidence": edge.get("evidence", {}),
                }

    choke_points = []
    total_paths = len(simulated_paths)

    for edge_key, freq in sorted(edge_frequency.items(), key=lambda x: x[1], reverse=True):
        detail = edge_details[edge_key]
        action_info = detail.get("action_info")
        pct_neutralized = round((freq / total_paths) * 100.0, 1) if total_paths > 0 else 0.0

        cp_id = f"CP-{len(choke_points) + 1:03d}"
        choke_points.append({
            "choke_point_id": cp_id,
            "edge_key": edge_key,
            "source": detail["source_name"],
            "target": detail["target_name"],
            "target_resource_id": action_info.get("target_resource") if action_info else detail["target_id"],
            "relationship_type": detail["relationship_type"],
            "paths_neutralized_count": freq,
            "neutralization_percentage": pct_neutralized,
            "associated_path_ids": path_associations[edge_key],
            "recommended_action_id": action_info.get("action_id") if action_info else ACTION_VPC_REMOVE_INSECURE_INGRESS,
            "rationale": action_info.get("rationale") if action_info else f"Sever connection between {detail['source_name']} and {detail['target_name']}.",
            "operational_impact": "LOW" if detail["relationship_type"] == "EXPOSES" else "MEDIUM",
        })

    return choke_points


def _generate_evidence_explanation(
    path_nodes: List[Dict[str, Any]],
    path_edges: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Generate evidence-backed step-by-step explanation for an attack path.
    """
    steps = []
    for idx, edge in enumerate(path_edges):
        src_id = edge.get("source")
        tgt_id = edge.get("target")
        rel = edge.get("relationship_type", "EXPOSES")
        evidence = edge.get("evidence") or {}

        evidence_desc = (
            evidence.get("source_desc")
            or evidence.get("description")
            or f"Verified {rel} connection discovered via AWS configuration telemetry."
        )

        steps.append({
            "step_number": idx + 1,
            "from_resource": src_id,
            "to_resource": tgt_id,
            "relationship": rel,
            "evidence_details": evidence_desc,
            "verified": bool(evidence.get("verified", False)),
        })

    entry_node = path_nodes[0] if path_nodes else {}
    target_node = path_nodes[-1] if path_nodes else {}

    summary = (
        f"Hypothetical breach vector originating from '{entry_node.get('name') or entry_node.get('id')}' "
        f"traverses {len(path_edges)} verified relationship(s) reaching elevated target "
        f"'{target_node.get('name') or target_node.get('id')}'. "
        f"This path represents proven resource reachability, requiring explicit mitigation."
    )

    return {
        "summary": summary,
        "entry_point": entry_node.get("id") or "INTERNET",
        "entry_point_type": entry_node.get("type") or "INTERNET",
        "compromised_target": target_node.get("id"),
        "target_type": target_node.get("type"),
        "step_by_step_evidence": steps,
        "confidence": "HIGH" if all(s["verified"] for s in steps) else "MEDIUM",
    }


def simulate_attack_paths(
    user_id: str,
    account_id: Optional[str] = None,
    organization_id: Optional[str] = None,
    entry_point_id: Optional[str] = None,
    scenario: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Execute a purely in-memory, read-only attack simulation using verified AWS graph topology.

    Args:
        user_id: Authenticated tenant ID.
        account_id: Target AWS account internal ID.
        organization_id: Tenant organization ID.
        entry_point_id: Optional specific ingress entry point node to simulate.
        scenario: Optional scenario name (e.g. 'BREACH_SIMULATION', 'PRIVILEGE_ESCALATION').

    Returns:
        Structured simulation response with paths, blast radius, choke points, and audit fingerprint.
    """
    user_id = _safe_str(user_id)
    account_id = _safe_str(account_id) if account_id else None
    organization_id = _safe_str(organization_id) if organization_id else None

    # Load authoritative security graph
    graph_result = build_security_graph(user_id=user_id, account_id=account_id)
    graph_data = (
        graph_result.get("graph")
        if isinstance(graph_result.get("graph"), dict)
        else graph_result
    )
    raw_nodes = graph_data.get("nodes") or graph_result.get("nodes") or []
    raw_edges = graph_data.get("edges") or graph_result.get("edges") or []

    all_nodes_map: Dict[str, Dict[str, Any]] = {
        n.get("id"): n for n in raw_nodes if n.get("id")
    }

    # Filter to verified attack edges only
    verified_edges = [e for e in raw_edges if _is_verified_attack_edge(e)]

    # Build adjacency table
    adjacency: Dict[str, List[Tuple[str, Dict[str, Any]]]] = defaultdict(list)
    for edge in verified_edges:
        src = edge.get("source")
        tgt = edge.get("target")
        if src and tgt:
            adjacency[src].append((tgt, edge))

    # Identify candidate starting ingress nodes
    if entry_point_id and entry_point_id in all_nodes_map:
        ingress_nodes = [entry_point_id]
    else:
        ingress_nodes = [
            n["id"] for n in raw_nodes
            if _safe_str(n.get("type")).upper() in ("INTERNET", "PUBLIC_INTERNET")
            or _safe_str(n.get("id")).upper() in ("INTERNET", "PUBLIC_INTERNET")
        ]

    # Target identity nodes
    target_nodes: Set[str] = {
        n["id"] for n in raw_nodes
        if n.get("privilege_escalation") or _safe_str(n.get("type")).upper() in HIGH_VALUE_IDENTITY_TYPES
    }

    simulated_paths: List[Dict[str, Any]] = []
    seen_path_signatures: Set[str] = set()

    for start_node in ingress_nodes[:25]:
        queue = deque([(start_node, [start_node], [])])

        while queue and len(simulated_paths) < MAX_SIMULATED_PATHS:
            current, path, path_edges = queue.popleft()

            if len(path) > MAX_TRAVERSAL_DEPTH:
                continue

            for neighbor, edge in adjacency.get(current, []):
                if neighbor in path:
                    continue  # Cycle prevention

                next_path = path + [neighbor]
                next_edges = path_edges + [edge]

                # Check if termination criteria reached
                if neighbor in target_nodes and len(next_path) >= 3:
                    sig = "->".join(next_path)
                    if sig not in seen_path_signatures:
                        seen_path_signatures.add(sig)

                        path_node_objs = [
                            all_nodes_map.get(nid, {"id": nid, "name": nid, "type": "RESOURCE"})
                            for nid in next_path
                        ]
                        score = _path_score(path_node_objs, next_edges)
                        blast_radius = _calculate_blast_radius(path_node_objs, all_nodes_map, adjacency)
                        explanation = _generate_evidence_explanation(path_node_objs, next_edges)

                        simulated_paths.append({
                            "path_id": f"AP-{len(simulated_paths) + 1:04d}",
                            "score": score,
                            "severity": "CRITICAL" if score >= 85 else "HIGH" if score >= 65 else "MEDIUM",
                            "entry_point": start_node,
                            "target": neighbor,
                            "nodes": next_path,
                            "edges": next_edges,
                            "node_types": [n.get("type") for n in path_node_objs],
                            "blast_radius": blast_radius,
                            "explanation": explanation,
                        })

                if len(next_path) < MAX_TRAVERSAL_DEPTH:
                    queue.append((neighbor, next_path, next_edges))

    # Sort simulated paths by score descending
    simulated_paths.sort(key=lambda p: (p["score"], -len(p["nodes"])), reverse=True)

    # Choke point analysis
    choke_points = _identify_choke_points(simulated_paths, all_nodes_map)

    # Compute overall exploitability score
    if simulated_paths:
        overall_exploitability = round(
            sum(p["score"] for p in simulated_paths) / len(simulated_paths), 1
        )
    else:
        overall_exploitability = 0.0

    simulation_id = f"SIM-{uuid.uuid4().hex[:12]}"
    now = _utc_now()

    # Zero path diagnostics if empty
    zero_diagnostics = None
    if not simulated_paths:
        from app.api.security_graph import _build_graph_analysis
        zero_diagnostics = _build_graph_analysis(graph_result)

    simulation_record = {
        "simulation_id": simulation_id,
        "engine_version": SIMULATION_ENGINE_VERSION,
        "user_id": user_id,
        "organization_id": organization_id,
        "account_id": account_id,
        "scenario": scenario or "BREACH_SIMULATION",
        "total_nodes_evaluated": len(raw_nodes),
        "total_edges_evaluated": len(raw_edges),
        "total_verified_edges": len(verified_edges),
        "paths_count": len(simulated_paths),
        "overall_exploitability_score": overall_exploitability,
        "simulated_paths": simulated_paths,
        "choke_points": choke_points,
        "zero_path_diagnostics": zero_diagnostics,
        "created_at": now,
    }

    # Persist simulation record
    try:
        COLLECTION_SIMULATIONS.insert_one(dict(simulation_record))
    except Exception as exc:
        _logger.warning("Could not persist simulation record: %s", exc)

    # Audit log recording with deterministic SHA-256 integrity hash
    try:
        record_event(
            user_id=user_id,
            organization_id=organization_id,
            account_id=account_id,
            event_type=EVENT_ATTACK_SIMULATION_EXECUTED,
            action="ATTACK_SIMULATION_EXECUTED",
            result=RESULT_SUCCESS,
            actor_type=ACTOR_USER,
            message=f"Attack simulation executed: {len(simulated_paths)} verified paths, {len(choke_points)} choke points identified.",
            metadata={
                "simulation_id": simulation_id,
                "paths_count": len(simulated_paths),
                "choke_points_count": len(choke_points),
                "exploitability_score": overall_exploitability,
            },
        )
    except Exception as exc:
        _logger.warning("Could not log audit event for attack simulation: %s", exc)

    return _serialize(simulation_record)


def get_attack_simulation(
    simulation_id: str,
    user_id: str,
) -> Optional[Dict[str, Any]]:
    """Retrieve an existing simulation record bounded by user tenant."""
    sim_id = _safe_str(simulation_id)
    uid = _safe_str(user_id)
    if not sim_id or not uid:
        return None

    record = COLLECTION_SIMULATIONS.find_one({
        "simulation_id": sim_id,
        "user_id": uid,
    })
    return _serialize(record)


def list_attack_simulations(
    user_id: str,
    account_id: Optional[str] = None,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    """List recent attack simulations for an account/tenant."""
    uid = _safe_str(user_id)
    if not uid:
        return []

    query: Dict[str, Any] = {"user_id": uid}
    if account_id:
        query["account_id"] = _safe_str(account_id)

    records = (
        COLLECTION_SIMULATIONS.find(query)
        .sort("created_at", -1)
        .limit(max(1, min(limit, 100)))
    )
    return [_serialize(r) for r in records]
