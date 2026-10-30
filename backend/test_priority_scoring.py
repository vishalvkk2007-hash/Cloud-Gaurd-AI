# ============================================================
# CloudGuardAI2 - Test Suite: Attack-Path-Aware Priority Scoring
# Phase 6
# Production / Commercial SaaS
# ============================================================

import pytest
from app.services.priority_scoring_service import (
    calculate_priority_score,
    extract_attack_path_hops,
    SEVERITY_BASE_SCORES,
    SEVERITY_FALLBACK_SCORES,
    INTERNET_EXPOSURE_POINTS,
    PRIVILEGE_ESCALATION_POINTS,
    ATTACK_PATH_IMMEDIATE_POINTS,
    ATTACK_PATH_SHORT_POINTS,
    ATTACK_PATH_EXTENDED_POINTS,
)
from app.models.finding import _serialize_finding


# ============================================================
# 1. Fallback Severity-Only Scoring (Graph Missing / Empty)
# ============================================================

class TestPriorityScoreFallback:
    """Tests deterministic fallback behavior when graph data is absent or empty."""

    def test_fallback_critical(self):
        finding = {"severity": "CRITICAL"}
        score = calculate_priority_score(finding)
        assert score == 70.0

    def test_fallback_high(self):
        finding = {"severity": "HIGH"}
        score = calculate_priority_score(finding)
        assert score == 50.0

    def test_fallback_medium(self):
        finding = {"severity": "MEDIUM"}
        score = calculate_priority_score(finding)
        assert score == 30.0

    def test_fallback_low(self):
        finding = {"severity": "LOW"}
        score = calculate_priority_score(finding)
        assert score == 15.0

    def test_fallback_informational_or_unknown(self):
        finding = {"severity": "INFORMATIONAL"}
        assert calculate_priority_score(finding) == 5.0

        finding_unknown = {"severity": "UNKNOWN_CUSTOM_SEV"}
        assert calculate_priority_score(finding_unknown) == 5.0

    def test_fallback_when_security_graph_is_none(self):
        finding = {"severity": "HIGH", "security_graph": None}
        assert calculate_priority_score(finding) == 50.0

    def test_fallback_when_security_graph_is_empty_dict(self):
        finding = {"severity": "HIGH", "security_graph": {}}
        assert calculate_priority_score(finding) == 50.0

    def test_fallback_when_finding_is_none_or_malformed(self):
        assert calculate_priority_score(None) == 0.0
        assert calculate_priority_score("not-a-dict") == 0.0
        assert calculate_priority_score([]) == 0.0


# ============================================================
# 2. Base Severity Scores with Graph Context
# ============================================================

class TestBaseSeverityWithGraph:
    """Tests base scores when graph is present but no risk modifiers apply."""

    def test_base_critical_with_graph(self):
        finding = {
            "severity": "CRITICAL",
            "security_graph": {"internet_exposed": False, "privilege_escalation": False},
        }
        assert calculate_priority_score(finding) == 50.0

    def test_base_high_with_graph(self):
        finding = {
            "severity": "HIGH",
            "security_graph": {"internet_exposed": False, "privilege_escalation": False},
        }
        assert calculate_priority_score(finding) == 35.0

    def test_base_medium_with_graph(self):
        finding = {
            "severity": "MEDIUM",
            "security_graph": {"internet_exposed": False, "privilege_escalation": False},
        }
        assert calculate_priority_score(finding) == 20.0

    def test_base_low_with_graph(self):
        finding = {
            "severity": "LOW",
            "security_graph": {"internet_exposed": False, "privilege_escalation": False},
        }
        assert calculate_priority_score(finding) == 10.0


# ============================================================
# 3. Modifiers (Internet Exposure & Privilege Escalation)
# ============================================================

class TestRiskModifiers:
    """Tests internet exposure and privilege escalation modifiers."""

    def test_internet_exposure_modifier(self):
        # HIGH (35) + Internet (+20) = 55.0
        finding = {
            "severity": "HIGH",
            "security_graph": {
                "internet_exposed": True,
                "privilege_escalation": False,
            },
        }
        assert calculate_priority_score(finding) == 55.0

    def test_privilege_escalation_modifier(self):
        # HIGH (35) + PrivEsc (+15) = 50.0
        finding = {
            "severity": "HIGH",
            "security_graph": {
                "internet_exposed": False,
                "privilege_escalation": True,
            },
        }
        assert calculate_priority_score(finding) == 50.0

    def test_privilege_escalation_inferred_from_administrator_access(self):
        # HIGH (35) + AdministratorAccess keyword in issue (+15) = 50.0
        finding = {
            "severity": "HIGH",
            "issue": "IAM User has AdministratorAccess policy attached",
            "security_graph": {
                "internet_exposed": False,
                "privilege_escalation": False,
            },
        }
        assert calculate_priority_score(finding) == 50.0

    def test_both_internet_and_privilege_escalation(self):
        # MEDIUM (20) + Internet (+20) + PrivEsc (+15) = 55.0
        finding = {
            "severity": "MEDIUM",
            "security_graph": {
                "internet_exposed": True,
                "privilege_escalation": True,
            },
        }
        assert calculate_priority_score(finding) == 55.0


# ============================================================
# 4. Attack Path Length and Proximity Modifiers
# ============================================================

class TestAttackPathProximity:
    """Tests hop count calculations and path distance modifiers."""

    def test_immediate_threat_path_1_to_2_hops(self):
        # CRITICAL (50) + Immediate path (+15) = 65.0
        finding = {
            "severity": "CRITICAL",
            "security_graph": {
                "internet_exposed": False,
                "attack_path": ["internet", "sg-123", "i-abc1234"],  # 2 hops
            },
        }
        assert calculate_priority_score(finding) == 65.0

    def test_short_chain_path_3_to_4_hops(self):
        # HIGH (35) + Short chain (+10) = 45.0
        finding = {
            "severity": "HIGH",
            "security_graph": {
                "internet_exposed": False,
                "attack_path": ["internet", "igw-1", "subnet-1", "i-abc1234"],  # 3 hops
            },
        }
        assert calculate_priority_score(finding) == 45.0

    def test_extended_chain_path_5_plus_hops(self):
        # HIGH (35) + Extended chain (+5) = 40.0
        finding = {
            "severity": "HIGH",
            "security_graph": {
                "internet_exposed": False,
                "attack_path": ["n1", "n2", "n3", "n4", "n5", "n6"],  # 5 hops
            },
        }
        assert calculate_priority_score(finding) == 40.0

    def test_multiple_attack_paths_chooses_shortest(self):
        # Shortest path has 2 hops (+15), longer path has 5 hops (+5)
        # CRITICAL (50) + Immediate (+15) = 65.0
        finding = {
            "severity": "CRITICAL",
            "security_graph": {
                "internet_exposed": False,
                "attack_paths": [
                    {"path": ["n1", "n2", "n3", "n4", "n5", "n6"]},
                    {"path": ["internet", "i-target"]},  # 1 hop
                ],
            },
        }
        assert calculate_priority_score(finding) == 65.0


# ============================================================
# 5. Clamping, Boundaries, and Maximum Combination
# ============================================================

class TestClampingAndBoundaries:
    """Tests boundary limits [0.0, 100.0]."""

    def test_maximum_score_combination_clamps_to_100(self):
        # CRITICAL (50) + Internet (20) + PrivEsc (15) + Immediate Path (15) = 100.0
        finding = {
            "severity": "CRITICAL",
            "security_graph": {
                "internet_exposed": True,
                "privilege_escalation": True,
                "attack_path": ["internet", "i-target"],
            },
        }
        assert calculate_priority_score(finding) == 100.0

    def test_clamps_upper_bound_deterministically(self):
        # Test extreme boundary
        finding = {
            "severity": "CRITICAL",
            "priority_score": 150.0,
        }
        # Model serialization clamps to 100
        serialized = _serialize_finding(finding)
        assert serialized["priority_score"] <= 100.0

    def test_minimum_boundary_non_negative(self):
        finding = {
            "severity": "UNKNOWN",
            "security_graph": {"relationships": []},
        }
        assert calculate_priority_score(finding) >= 0.0


# ============================================================
# 6. Cycle Detection & Malformed Graph Safety
# ============================================================

class TestGraphRobustnessAndCycleSafety:
    """Tests cycle termination and malformed data handling."""

    def test_cycle_detection_stops_at_repeated_node(self):
        # Cycle: A -> B -> C -> A -> D -> E
        # Effective path without cycle: [A, B, C] = 2 hops
        path_with_cycle = ["A", "B", "C", "A", "D", "E"]
        hops = extract_attack_path_hops(path_with_cycle)
        assert hops == 2

    def test_self_loop_node(self):
        # Node pointing to itself
        hops = extract_attack_path_hops(["A", "A", "B"])
        assert hops == 1

    def test_dict_nodes_in_attack_path(self):
        # Node dictionaries with 'id' or 'resource_id'
        dict_path = [
            {"id": "node-1"},
            {"resource_id": "node-2"},
            {"id": "node-3"},
        ]
        hops = extract_attack_path_hops(dict_path)
        assert hops == 2

    def test_malformed_attack_path_safely_returns_zero(self):
        assert extract_attack_path_hops(None) == 0
        assert extract_attack_path_hops([]) == 0
        assert extract_attack_path_hops("string-not-list") == 0
        assert extract_attack_path_hops(12345) == 0
        assert extract_attack_path_hops([None, None]) == 0


# ============================================================
# 7. Model Serialization & Backward Compatibility
# ============================================================

class TestFindingSerializationBackwardCompatibility:
    """Tests _serialize_finding ensures priority_score is always exposed safely."""

    def test_serialization_populates_priority_score_when_missing(self):
        raw_finding = {
            "_id": "507f1f77bcf86cd799439011",
            "severity": "CRITICAL",
            "issue": "S3 bucket public",
        }
        serialized = _serialize_finding(raw_finding)
        assert "priority_score" in serialized
        # Fallback for CRITICAL is 70.0
        assert serialized["priority_score"] == 70.0

    def test_serialization_preserves_existing_valid_priority_score(self):
        raw_finding = {
            "_id": "507f1f77bcf86cd799439011",
            "severity": "HIGH",
            "priority_score": 85.5,
        }
        serialized = _serialize_finding(raw_finding)
        assert serialized["priority_score"] == 85.5

    def test_serialization_handles_corrupt_priority_score_gracefully(self):
        raw_finding = {
            "_id": "507f1f77bcf86cd799439011",
            "severity": "HIGH",
            "priority_score": "not-a-number",
        }
        serialized = _serialize_finding(raw_finding)
        assert isinstance(serialized["priority_score"], float)
        assert serialized["priority_score"] == 50.0  # Fallback for HIGH
