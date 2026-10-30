# ============================================================
# CloudGuardAI - Phase 5 Test Suite
# Attack Path Analysis & Security Graph Intelligence
# ============================================================

import pytest
from unittest.mock import MagicMock, patch

from app.services.security_graph_service import (
    analyze_attack_paths,
    build_security_graph,
    _path_score,
    _is_verified_attack_edge,
    _path_has_valid_attack_edges,
    _path_has_required_stages,
    _path_explanation,
    _normalize_resource_id,
    _node_id,
    MAX_ATTACK_PATHS,
    MAX_NODES,
    MAX_EDGES,
    ATTACK_PATH_RELATIONSHIPS,
)
from app.api.security_graph import _build_graph_analysis
from app.services.security_correlation_service import (
    _resource_candidates,
    _finding_matches_resource,
    correlate_resource,
)


class TestAttackEdgeEvidenceQuality:
    """Verify that only evidence-backed verified edges participate in attack paths."""

    def test_unverified_edge_is_rejected(self):
        edge = {
            "id": "e-1",
            "relationship_type": "EXPOSES",
            "evidence": {"verified": False, "source": "heuristic"},
        }
        assert _is_verified_attack_edge(edge) is False

    def test_missing_evidence_is_rejected(self):
        edge = {
            "id": "e-2",
            "relationship_type": "EXPOSES",
        }
        assert _is_verified_attack_edge(edge) is False

    def test_unapproved_relationship_type_is_rejected(self):
        edge = {
            "id": "e-3",
            "relationship_type": "TARGETS",  # Finding target edge
            "evidence": {"verified": True},
        }
        assert _is_verified_attack_edge(edge) is False

    def test_verified_attack_edge_is_accepted(self):
        for rel in ATTACK_PATH_RELATIONSHIPS:
            edge = {
                "id": f"e-{rel}",
                "relationship_type": rel,
                "evidence": {"verified": True, "source": "aws_boto3"},
            }
            assert _is_verified_attack_edge(edge) is True


class TestCycleHandlingAndBoundedSearch:
    """Verify graph traversal handles cycles without infinite loops and adheres to limits."""

    def test_cycle_does_not_loop_infinitely(self):
        # A cyclic graph: Internet -> NodeA -> NodeB -> NodeA -> Privileged
        nodes = [
            {"id": "internet", "type": "INTERNET"},
            {"id": "node_a", "type": "EC2"},
            {"id": "node_b", "type": "SECURITY_GROUP"},
            {"id": "priv_role", "type": "IAM_ROLE", "privilege_escalation": True},
        ]
        edges = [
            {"id": "e1", "source": "internet", "target": "node_a", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
            {"id": "e2", "source": "node_a", "target": "node_b", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
            {"id": "e3", "source": "node_b", "target": "node_a", "relationship_type": "EXPOSES", "evidence": {"verified": True}},  # Cycle!
            {"id": "e4", "source": "node_b", "target": "priv_role", "relationship_type": "ASSUMES_ROLE", "evidence": {"verified": True}},
        ]

        paths = analyze_attack_paths(nodes, edges)
        # Traversal should finish promptly without hanging
        assert isinstance(paths, list)
        for p in paths:
            # No path should contain duplicate nodes
            assert len(p["nodes"]) == len(set(p["nodes"]))

    def test_disconnected_graph_produces_no_paths(self):
        nodes = [
            {"id": "internet", "type": "INTERNET"},
            {"id": "isolated_ec2", "type": "EC2"},
            {"id": "priv_role", "type": "IAM_ROLE", "privilege_escalation": True},
        ]
        edges = [
            # No edges connecting internet to priv_role
            {"id": "e1", "source": "isolated_ec2", "target": "priv_role", "relationship_type": "ASSUMES_ROLE", "evidence": {"verified": True}},
        ]
        paths = analyze_attack_paths(nodes, edges)
        assert len(paths) == 0


class TestMultiHopPathDiscovery:
    """Verify multi-hop valid paths are discovered and scored accurately."""

    def test_multi_hop_internet_to_iam_role_path(self):
        nodes = [
            {"id": "internet", "type": "INTERNET"},
            {"id": "sg-public", "type": "SECURITY_GROUP"},
            {"id": "i-compute", "type": "EC2"},
            {"id": "role-admin", "type": "IAM_ROLE", "privilege_escalation": True},
        ]
        edges = [
            {"id": "e1", "source": "internet", "target": "sg-public", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
            {"id": "e2", "source": "sg-public", "target": "i-compute", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
            {"id": "e3", "source": "i-compute", "target": "role-admin", "relationship_type": "ASSUMES_ROLE", "evidence": {"verified": True}},
        ]

        paths = analyze_attack_paths(nodes, edges)
        assert len(paths) == 1
        path_data = paths[0]
        assert path_data["nodes"] == ["internet", "sg-public", "i-compute", "role-admin"]
        assert path_data["score"] > 0
        assert path_data["category"] == "INTERNET_TO_PRIVILEGED_IDENTITY"
        assert "risk correlation, not proof of exploitation" in path_data["explanation"]

    def test_path_must_start_with_internet_exposure(self):
        edges = [
            {"relationship_type": "ASSUMES_ROLE", "evidence": {"verified": True}},
            {"relationship_type": "GRANTS", "evidence": {"verified": True}},
        ]
        assert _path_has_valid_attack_edges(edges) is False

    def test_path_scoring_bounds(self):
        nodes = [
            {"type": "INTERNET", "internet_exposed": True},
            {"type": "EC2", "severity": "CRITICAL", "privilege_escalation": True},
            {"type": "IAM_ROLE", "severity": "CRITICAL"},
        ]
        edges = [
            {"relationship_type": "EXPOSES"},
            {"relationship_type": "ASSUMES_ROLE"},
        ]
        score = _path_score(nodes, edges)
        assert 0.0 <= score <= 100.0


class TestTenantAndAccountIsolation:
    """Verify security graph queries enforce strict tenant/account boundaries."""

    @patch("app.services.security_graph_service.get_graph_findings")
    def test_security_graph_respects_account_boundary(self, mock_findings):
        mock_findings.return_value = [
            {
                "finding_id": "f-1",
                "account_id": "acc-tenant-1",
                "service": "S3",
                "severity": "HIGH",
                "issue": "Public Bucket",
                "resource": "bucket-tenant-1",
            }
        ]

        graph = build_security_graph(
            user_id="user-1",
            account_id="acc-tenant-1",
        )

        assert "graph" in graph
        assert "nodes" in graph["graph"]
        assert "edges" in graph["graph"]
        assert "attack_paths" in graph
        # All nodes belong to acc-tenant-1
        for node in graph["graph"]["nodes"]:
            if node.get("account_id"):
                assert node["account_id"] == "acc-tenant-1"


class TestResourceNormalizationAndARNHandling:
    """Verify consistent normalization of ARNs and resource identifiers across services."""

    def test_normalize_instance_arn(self):
        arn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abcdef1234567890"
        normalized = _normalize_resource_id(arn)
        assert normalized == "i-0abcdef1234567890"

    def test_normalize_security_group_arn(self):
        arn = "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0f0dadfc970b13a3d"
        normalized = _normalize_resource_id(arn)
        assert normalized == "sg-0f0dadfc970b13a3d"

    def test_normalize_vpc_and_subnet_arn(self):
        vpc_arn = "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-01234567"
        subnet_arn = "arn:aws:ec2:us-east-1:123456789012:subnet/subnet-01234567"
        assert _normalize_resource_id(vpc_arn) == "vpc-01234567"
        assert _normalize_resource_id(subnet_arn) == "subnet-01234567"

    def test_preserve_iam_policy_arn(self):
        policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
        assert _normalize_resource_id(policy_arn) == "arn:aws:iam::aws:policy/AdministratorAccess"

    def test_preserve_raw_identifier_without_arn(self):
        raw_id = "sg-0f0dadfc970b13a3d"
        assert _normalize_resource_id(raw_id) == "sg-0f0dadfc970b13a3d"

    def test_node_id_canonicalization(self):
        # With ARN and without ARN, both resolve to the same canonical node_id
        node_id_arn = _node_id("SECURITY_GROUP", "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0f0dadfc970b13a3d", "123456789012")
        node_id_raw = _node_id("SECURITY_GROUP", "sg-0f0dadfc970b13a3d", "123456789012")
        assert node_id_arn == node_id_raw
        assert node_id_arn == "SECURITY_GROUP:123456789012:sg-0f0dadfc970b13a3d"

    def test_resource_candidates_case_insensitivity_and_suffix(self):
        candidates = _resource_candidates("SECURITY_GROUP:123456789012:sg-0f0dadfc970b13a3d")
        assert "sg-0f0dadfc970b13a3d" in candidates
        assert "SG-0F0DADFC970B13A3D" in candidates
        assert "SECURITY_GROUP:123456789012:sg-0f0dadfc970b13a3d" in candidates


class TestFindingCorrelationPrecision:
    """Verify findings attach strictly to affected resources, not unrelated nodes or PUBLIC_INTERNET."""

    def test_finding_matches_exact_affected_resource_only(self):
        finding = {
            "finding_id": "f-sg-open",
            "security_group_id": "sg-0f0dadfc970b13a3d",
            "service": "EC2",
            "issue": "Security Group Open to 0.0.0.0/0",
        }
        # Matches the actual SG
        assert _finding_matches_resource(finding, "sg-0f0dadfc970b13a3d") is True
        # Does NOT match an unrelated compute instance
        assert _finding_matches_resource(finding, "i-08a8e100f930e4e7e") is False
        # Does NOT match an unrelated SG
        assert _finding_matches_resource(finding, "sg-99999999999999999") is False
        # Does NOT match PUBLIC_INTERNET
        assert _finding_matches_resource(finding, "PUBLIC_INTERNET") is False

    @patch("app.services.security_correlation_service.findings_collection")
    @patch("app.services.security_correlation_service._load_graph_snapshot")
    def test_public_internet_correlation_has_zero_direct_findings_and_surfaces_exposed_resources(
        self, mock_snapshot, mock_findings_coll
    ):
        mock_cursor = MagicMock()
        mock_cursor.sort.return_value = [
            {
                "finding_id": "f-sg-1",
                "security_group_id": "sg-0f0dadfc970b13a3d",
                "severity": "HIGH",
                "issue": "SSH open to world",
                "service": "EC2",
            }
        ]
        mock_findings_coll.find.return_value = mock_cursor

        mock_snapshot.return_value = {
            "graph": {},
            "nodes": [
                {"id": "PUBLIC_INTERNET", "type": "PUBLIC_INTERNET"},
                {"id": "SECURITY_GROUP:123456789012:sg-0f0dadfc970b13a3d", "name": "sg-0f0dadfc970b13a3d", "type": "SECURITY_GROUP"},
            ],
            "edges": [
                {
                    "source": "PUBLIC_INTERNET",
                    "target": "SECURITY_GROUP:123456789012:sg-0f0dadfc970b13a3d",
                    "relationship_type": "EXPOSES",
                    "evidence": {"verified": True, "source": "aws_boto3"},
                }
            ],
            "attack_paths": [],
            "summary": {},
        }

        result = correlate_resource(
            user_id="user-1",
            account_id="acc-1",
            resource_id="PUBLIC_INTERNET",
        )

        # Direct finding count MUST be 0
        assert result["findings"]["total"] == 0
        assert result["findings"]["items"] == []
        assert result["is_entry_point"] is True
        assert result["entry_point_type"] == "PUBLIC_INTERNET"
        # Exposed downstream resources must be surfaced
        assert len(result["exposed_resources"]) == 1
        assert result["exposed_resources"][0]["resource_name"] == "sg-0f0dadfc970b13a3d"
        assert result["exposed_resources"][0]["finding_count"] == 1
        assert result["downstream_findings_count"] == 1
        assert "ingress entry point" in result["explanation"]


class TestInternetToSGToEC2RelationshipsAndZeroPathDiagnostics:
    """Verify Internet -> SG -> EC2 relationships, deterministic attack-path analysis, and zero-path explanations."""

    def test_internet_sg_ec2_without_iam_role_yields_zero_attack_paths(self):
        nodes = [
            {"id": "PUBLIC_INTERNET", "type": "PUBLIC_INTERNET", "internet_exposed": True},
            {"id": "sg-01", "type": "SECURITY_GROUP", "internet_exposed": True},
            {"id": "i-01", "type": "EC2", "internet_exposed": True},
            {"id": "user-admin", "type": "IAM_USER", "privilege_escalation": True},  # Human user, not assumed role
        ]
        edges = [
            {"id": "e1", "source": "PUBLIC_INTERNET", "target": "sg-01", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
            {"id": "e2", "source": "sg-01", "target": "i-01", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
        ]

        paths = analyze_attack_paths(nodes, edges)
        # Bounded deterministic search: An exposed SG alone must NOT become a confirmed attack path
        assert len(paths) == 0

        # Diagnostics must explain the topology break-point
        graph_data = {
            "graph": {"nodes": nodes, "edges": edges},
            "attack_paths": paths,
        }
        analysis = _build_graph_analysis(graph_data)
        assert analysis["attack_path_count"] == 0
        assert analysis["zero_path_category"] == "INCOMPLETE_TOPOLOGY"
        assert analysis["zero_path_reason"] == "COMPUTE_HAS_NO_IAM_ROLE"
        assert "none of the exposed EC2 instances have an IAM Instance Profile" in analysis["zero_path_explanation"]
        assert analysis["topology_break_point"]["stage"] == "IDENTITY_ASSUMPTION"
        assert analysis["evidence_stages"]["internet_entry_present"] is True
        assert analysis["evidence_stages"]["exposed_security_group_count"] == 1
        assert analysis["evidence_stages"]["exposed_compute_instance_count"] == 1
        assert analysis["evidence_stages"]["compute_with_role_count"] == 0
        assert analysis["evidence_stages"]["privileged_identity_count"] == 1

    def test_complete_five_stage_chain_yields_verified_attack_path(self):
        nodes = [
            {"id": "PUBLIC_INTERNET", "type": "PUBLIC_INTERNET", "internet_exposed": True},
            {"id": "sg-01", "type": "SECURITY_GROUP", "internet_exposed": True},
            {"id": "i-01", "type": "EC2", "internet_exposed": True},
            {"id": "role-admin", "type": "IAM_ROLE", "privilege_escalation": True},
            {"id": "policy-admin", "type": "IAM_POLICY", "privilege_escalation": True},
        ]
        edges = [
            {"id": "e1", "source": "PUBLIC_INTERNET", "target": "sg-01", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
            {"id": "e2", "source": "sg-01", "target": "i-01", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
            {"id": "e3", "source": "i-01", "target": "role-admin", "relationship_type": "ASSUMES_ROLE", "evidence": {"verified": True}},
            {"id": "e4", "source": "role-admin", "target": "policy-admin", "relationship_type": "GRANTS", "evidence": {"verified": True}},
        ]

        paths = analyze_attack_paths(nodes, edges)
        assert len(paths) >= 1
        # Check that the path reaches role-admin
        assert any("role-admin" in p["nodes"] for p in paths)
        first_path = paths[0]
        assert first_path["category"] == "INTERNET_TO_PRIVILEGED_IDENTITY"
        assert first_path["score"] > 80.0

        graph_data = {
            "graph": {"nodes": nodes, "edges": edges},
            "attack_paths": paths,
        }
        analysis = _build_graph_analysis(graph_data)
        assert analysis["attack_path_count"] >= 1
        assert analysis["zero_path_category"] == "NONE"

    def test_zero_path_category_genuinely_absent(self):
        # No public ingress edges in the graph
        nodes = [
            {"id": "sg-internal", "type": "SECURITY_GROUP"},
            {"id": "i-internal", "type": "EC2"},
        ]
        edges = [
            {"id": "e1", "source": "sg-internal", "target": "i-internal", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
        ]
        graph_data = {
            "graph": {"nodes": nodes, "edges": edges},
            "attack_paths": [],
        }
        analysis = _build_graph_analysis(graph_data)
        assert analysis["zero_path_category"] == "GENUINELY_ABSENT"
        assert analysis["zero_path_reason"] == "NO_PUBLIC_INGRESS"
        assert "not publicly reachable" in analysis["zero_path_explanation"]

    def test_zero_path_category_standalone_security_groups(self):
        # Ingress exposes SG, but SG is not attached to any compute instance
        nodes = [
            {"id": "PUBLIC_INTERNET", "type": "PUBLIC_INTERNET"},
            {"id": "sg-orphan", "type": "SECURITY_GROUP"},
        ]
        edges = [
            {"id": "e1", "source": "PUBLIC_INTERNET", "target": "sg-orphan", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
        ]
        graph_data = {
            "graph": {"nodes": nodes, "edges": edges},
            "attack_paths": [],
        }
        analysis = _build_graph_analysis(graph_data)
        assert analysis["zero_path_category"] == "INCOMPLETE_TOPOLOGY"
        assert analysis["zero_path_reason"] == "STANDALONE_SECURITY_GROUPS_NOT_ATTACHED"
        assert analysis["topology_break_point"]["stage"] == "WORKLOAD_ATTACHMENT"


class TestCrossAccountIsolation:
    """Verify that multi-account topologies maintain strict boundary isolation."""

    def test_attack_path_never_bridges_different_accounts(self):
        nodes = [
            {"id": "PUBLIC_INTERNET", "type": "PUBLIC_INTERNET"},
            {"id": "sg-acc1", "type": "SECURITY_GROUP", "account_id": "111111111111"},
            {"id": "i-acc1", "type": "EC2", "account_id": "111111111111"},
            {"id": "role-acc2", "type": "IAM_ROLE", "account_id": "222222222222", "privilege_escalation": True},
        ]
        # e3 connects EC2 in account 1 to role in account 2 without cross-account trust
        edges = [
            {"id": "e1", "source": "PUBLIC_INTERNET", "target": "sg-acc1", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
            {"id": "e2", "source": "sg-acc1", "target": "i-acc1", "relationship_type": "EXPOSES", "evidence": {"verified": True}},
            {"id": "e3", "source": "i-acc1", "target": "role-acc2", "relationship_type": "ASSUMES_ROLE", "evidence": {"verified": True}},
        ]

        # Scope analysis to account 111111111111
        account_1_nodes = [n for n in nodes if n.get("account_id") in ("111111111111", None)]
        account_1_node_ids = {n["id"] for n in account_1_nodes}
        account_1_edges = [e for e in edges if e["source"] in account_1_node_ids and e["target"] in account_1_node_ids]

        paths = analyze_attack_paths(account_1_nodes, account_1_edges)
        # Should be 0 because role-acc2 is excluded from account 1 graph
        assert len(paths) == 0
