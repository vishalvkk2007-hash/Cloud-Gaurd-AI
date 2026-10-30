# ============================================================
# CloudGuardAI2 - Attack-Path-Aware Priority Scoring Service
# Phase 6
# Production / Commercial SaaS
# ============================================================

from typing import Any, Dict, List, Optional, Set

# ------------------------------------------------------------
# Scoring Constants
# ------------------------------------------------------------

# Base score derived from finding severity when security graph is present
SEVERITY_BASE_SCORES: Dict[str, float] = {
    "CRITICAL": 50.0,
    "HIGH": 35.0,
    "MEDIUM": 20.0,
    "LOW": 10.0,
    "INFORMATIONAL": 5.0,
    "UNKNOWN": 5.0,
}

# Severity-only fallback scores used when graph data is missing or empty
SEVERITY_FALLBACK_SCORES: Dict[str, float] = {
    "CRITICAL": 70.0,
    "HIGH": 50.0,
    "MEDIUM": 30.0,
    "LOW": 15.0,
    "INFORMATIONAL": 5.0,
    "UNKNOWN": 5.0,
}

# Modifiers
INTERNET_EXPOSURE_POINTS: float = 20.0
PRIVILEGE_ESCALATION_POINTS: float = 15.0

# Closeness/Length Modifiers: shorter attack paths represent more urgent risk
ATTACK_PATH_IMMEDIATE_POINTS: float = 15.0  # 1 - 2 hops
ATTACK_PATH_SHORT_POINTS: float = 10.0      # 3 - 4 hops
ATTACK_PATH_EXTENDED_POINTS: float = 5.0    # 5+ hops


# ------------------------------------------------------------
# Helper: Cycle-Safe Path Length
# ------------------------------------------------------------

def extract_attack_path_hops(attack_path_data: Any) -> int:
    """
    Safely extract the effective hop count from attack path data.
    
    Handles:
      - None, non-list, or corrupt data safely (returns 0).
      - List of node ID strings or dictionaries.
      - Cycles: terminates traversal at the first repeated node.
      - Empty lists (returns 0).
    
    Returns:
      Integer hop count >= 0.
    """
    if not isinstance(attack_path_data, list) or not attack_path_data:
        return 0

    seen_nodes: Set[str] = set()
    simple_path: List[str] = []

    for item in attack_path_data[:50]:  # bounded traversal
        if isinstance(item, dict):
            node_id = str(item.get("id") or item.get("resource_id") or "").strip()
        elif isinstance(item, str):
            node_id = item.strip()
        else:
            continue

        if not node_id:
            continue

        # Cycle detection: stop at repeated node to prevent artificial path inflation
        if node_id in seen_nodes:
            break

        seen_nodes.add(node_id)
        simple_path.append(node_id)

    if len(simple_path) >= 2:
        return len(simple_path) - 1
    elif len(simple_path) == 1:
        return 1
    return 0


# ------------------------------------------------------------
# Core Priority Score Calculation
# ------------------------------------------------------------

def calculate_priority_score(
    finding: Optional[Dict[str, Any]],
    graph_context: Optional[Dict[str, Any]] = None,
) -> float:
    """
    Calculate an independent priority_score (0.0 - 100.0) for a security finding.
    
    Combines:
      1. Finding severity (base score)
      2. Internet exposure (+20 pts)
      3. Privilege-escalation indicator (+15 pts)
      4. Attack-path length (+5 to +15 pts based on proximity)
      
    When graph data is missing or empty, safely falls back to severity-only scoring.
    All scores are deterministically normalized and clamped to [0.0, 100.0].
    
    Does NOT modify the existing posture_score, risk_points, finding severity,
    or remediation behavior.
    """
    if not isinstance(finding, dict):
        return 0.0

    # 1. Normalize severity
    raw_severity = str(finding.get("severity", "LOW")).strip().upper()
    severity = raw_severity if raw_severity in SEVERITY_BASE_SCORES else "UNKNOWN"

    # 2. Extract security graph metadata
    # Check finding-level security_graph first, then passed graph_context
    sec_graph = finding.get("security_graph")
    if not isinstance(sec_graph, dict):
        sec_graph = graph_context if isinstance(graph_context, dict) else None

    # 3. Fallback check: if graph data is missing, None, or empty dict
    if not sec_graph:
        fallback_score = SEVERITY_FALLBACK_SCORES.get(severity, 5.0)
        return round(max(0.0, min(100.0, fallback_score)), 2)

    # 4. Check for graph presence: if graph is an empty dict, fall back
    has_graph_signals = bool(
        sec_graph.get("internet_exposed") is not None
        or sec_graph.get("privilege_escalation") is not None
        or sec_graph.get("attack_path")
        or sec_graph.get("attack_paths")
        or sec_graph.get("relationships")
    )
    if not has_graph_signals and len(sec_graph) == 0:
        fallback_score = SEVERITY_FALLBACK_SCORES.get(severity, 5.0)
        return round(max(0.0, min(100.0, fallback_score)), 2)

    # 5. Base score with graph present
    score = SEVERITY_BASE_SCORES.get(severity, 5.0)

    # 6. Internet Exposure Modifier
    is_internet_exposed = bool(sec_graph.get("internet_exposed", False))
    if is_internet_exposed:
        score += INTERNET_EXPOSURE_POINTS

    # 7. Privilege Escalation Modifier
    has_priv_esc = bool(sec_graph.get("privilege_escalation", False))
    # Also check finding context keywords for privileged IAM roles/policies
    issue_text = str(finding.get("issue", "")).upper()
    if not has_priv_esc and ("ADMINISTRATORACCESS" in issue_text or "PRIVILEGE ESCALATION" in issue_text):
        has_priv_esc = True

    if has_priv_esc:
        score += PRIVILEGE_ESCALATION_POINTS

    # 8. Attack Path Length Modifier
    raw_path = sec_graph.get("attack_path")
    if not raw_path and isinstance(sec_graph.get("attack_paths"), list) and sec_graph["attack_paths"]:
        # If attack_paths list is supplied, pick the shortest path (highest threat proximity)
        paths = sec_graph["attack_paths"]
        valid_paths = [p.get("nodes") or p.get("path") or p for p in paths if isinstance(p, (dict, list))]
        if valid_paths:
            raw_path = min(valid_paths, key=lambda p: len(p) if isinstance(p, list) else 999)

    hops = extract_attack_path_hops(raw_path)

    if 1 <= hops <= 2:
        score += ATTACK_PATH_IMMEDIATE_POINTS
    elif 3 <= hops <= 4:
        score += ATTACK_PATH_SHORT_POINTS
    elif hops >= 5:
        score += ATTACK_PATH_EXTENDED_POINTS

    # 9. Clamp to [0.0, 100.0]
    return round(max(0.0, min(100.0, score)), 2)
