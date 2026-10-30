# ============================================================
# CloudGuardAI - Phase 10 Offline Test Suite
# Attack Simulation & Safe Remediation Planning Tests
# ============================================================

import os
import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch
from bson import ObjectId

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_NAME", "cloudguardai_test")

from fastapi.testclient import TestClient

from app.main import app
from app.middleware.auth_middleware import verify_token
from app.models.audit_log import (
    EVENT_ATTACK_SIMULATION_EXECUTED,
    EVENT_REMEDIATION_PLAN_GENERATED,
    audit_logs_collection,
)
from app.models.remediation import (
    ACTION_VPC_REMOVE_INSECURE_INGRESS,
    ACTION_IAM_DISABLE_ACCESS_KEY,
    ACTION_S3_ENABLE_BLOCK_PUBLIC_ACCESS,
)
from app.services.attack_simulation_service import (
    simulate_attack_paths,
    get_attack_simulation,
    list_attack_simulations,
    COLLECTION_SIMULATIONS,
)
from app.services.remediation_plan_service import (
    generate_remediation_plan,
    get_remediation_plan,
    list_remediation_plans,
    PLAN_STATUS_DRAFT,
    PLAN_STATUS_AWAITING_APPROVAL,
    COLLECTION_PLANS,
)


class TestPhase10AttackSimulation(unittest.TestCase):
    def setUp(self):
        self.user_a = str(ObjectId())
        self.org_a = "org-enterprise-alpha"
        self.user_b = str(ObjectId())
        self.org_b = "org-enterprise-beta"

        self.account_id = str(ObjectId())
        self.aws_account_id = "123456789012"

        # Clear test collections
        COLLECTION_SIMULATIONS.delete_many({})
        COLLECTION_PLANS.delete_many({})
        audit_logs_collection.delete_many({})

    def _build_mock_graph_with_verified_path(self):
        """Construct a verified 4-node attack path: INTERNET -> SG -> EC2 -> IAM_ROLE."""
        nodes = [
            {"id": "internet-node", "name": "Public Internet", "type": "PUBLIC_INTERNET"},
            {"id": "sg-open-ssh", "name": "launch-wizard-1", "type": "SECURITY_GROUP", "resource_id": "sg-012345"},
            {"id": "i-web-prod", "name": "prod-web-server", "type": "EC2", "resource_id": "i-0987654321"},
            {"id": "role-secops", "name": "SecOpsAdminRole", "type": "IAM_ROLE", "resource_id": "arn:aws:iam::123:role/SecOpsAdmin", "privilege_escalation": True},
        ]
        edges = [
            {
                "id": "e1",
                "source": "internet-node",
                "target": "sg-open-ssh",
                "relationship_type": "EXPOSES",
                "evidence": {"verified": True, "source": "aws_boto3", "description": "Port 22 open to 0.0.0.0/0"},
            },
            {
                "id": "e2",
                "source": "sg-open-ssh",
                "target": "i-web-prod",
                "relationship_type": "EXPOSES",
                "evidence": {"verified": True, "source": "aws_boto3", "description": "Security group attached to instance"},
            },
            {
                "id": "e3",
                "source": "i-web-prod",
                "target": "role-secops",
                "relationship_type": "ASSUMES_ROLE",
                "evidence": {"verified": True, "source": "aws_boto3", "description": "Instance profile assumes SecOpsAdmin"},
            },
        ]
        return {"nodes": nodes, "edges": edges, "account_id": self.account_id}

    @patch("app.services.attack_simulation_service.build_security_graph")
    def test_simulation_discovers_verified_path_and_blast_radius(self, mock_build_graph):
        """Verify that simulation discovers verified attack paths and computes blast radius."""
        mock_build_graph.return_value = self._build_mock_graph_with_verified_path()

        result = simulate_attack_paths(
            user_id=self.user_a,
            account_id=self.account_id,
            organization_id=self.org_a,
        )

        self.assertIsNotNone(result)
        self.assertEqual(result["status"] if "status" in result else "ok", "ok")
        self.assertEqual(result["paths_count"], 1)
        self.assertGreater(result["overall_exploitability_score"], 0)

        path = result["simulated_paths"][0]
        self.assertEqual(path["entry_point"], "internet-node")
        self.assertEqual(path["target"], "role-secops")

        # Verify blast radius
        blast = path["blast_radius"]
        self.assertGreater(blast["total_compromised_count"], 0)
        compute_ids = [c["id"] for c in blast["reachable_compute"]]
        self.assertIn("i-web-prod", compute_ids)
        priv_ids = [p["id"] for p in blast["privileged_identities"]]
        self.assertIn("role-secops", priv_ids)

        # Verify evidence explanation
        exp = path["explanation"]
        self.assertEqual(exp["confidence"], "HIGH")
        self.assertEqual(len(exp["step_by_step_evidence"]), 3)
        self.assertTrue(all(s["verified"] for s in exp["step_by_step_evidence"]))

    @patch("app.services.attack_simulation_service.build_security_graph")
    def test_simulation_rejects_unverified_edges(self, mock_build_graph):
        """Verify that unverified edges (verified: False) are strictly excluded from attack simulation."""
        graph = self._build_mock_graph_with_verified_path()
        # Mark the critical assume role edge as unverified
        graph["edges"][2]["evidence"]["verified"] = False
        mock_build_graph.return_value = graph

        result = simulate_attack_paths(
            user_id=self.user_a,
            account_id=self.account_id,
        )

        self.assertEqual(result["paths_count"], 0)
        self.assertEqual(result["overall_exploitability_score"], 0.0)
        self.assertIsNotNone(result["zero_path_diagnostics"])

    @patch("app.services.attack_simulation_service.build_security_graph")
    def test_zero_path_simulation_reports_accurate_diagnostics(self, mock_build_graph):
        """Verify that a clean or disconnected environment reports accurate zero-path diagnostics."""
        mock_build_graph.return_value = {
            "nodes": [
                {"id": "internet", "type": "PUBLIC_INTERNET"},
                {"id": "isolated-ec2", "type": "EC2"},
            ],
            "edges": [],
            "account_id": self.account_id,
        }

        result = simulate_attack_paths(
            user_id=self.user_a,
            account_id=self.account_id,
        )

        self.assertEqual(result["paths_count"], 0)
        self.assertEqual(result["simulated_paths"], [])
        self.assertIsNotNone(result["zero_path_diagnostics"])
        cat = result["zero_path_diagnostics"].get("zero_path_category")
        self.assertIn(cat, ("GENUINELY_ABSENT", "INCOMPLETE_TOPOLOGY", "MISSING_EVIDENCE"))

    @patch("app.services.attack_simulation_service.build_security_graph")
    def test_choke_point_identification_and_action_mapping(self, mock_build_graph):
        """Verify that the engine identifies the highest-impact choke point and maps to approved actions."""
        mock_build_graph.return_value = self._build_mock_graph_with_verified_path()

        result = simulate_attack_paths(
            user_id=self.user_a,
            account_id=self.account_id,
        )

        choke_points = result.get("choke_points", [])
        self.assertGreater(len(choke_points), 0)

        cp = choke_points[0]
        self.assertEqual(cp["recommended_action_id"], ACTION_VPC_REMOVE_INSECURE_INGRESS)
        self.assertEqual(cp["paths_neutralized_count"], 1)
        self.assertEqual(cp["neutralization_percentage"], 100.0)

    @patch("app.services.attack_simulation_service.build_security_graph")
    def test_remediation_plan_generation_remains_draft_and_non_destructive(self, mock_build_graph):
        """Verify that remediation plans are strictly non-destructive in DRAFT_PLAN status."""
        mock_build_graph.return_value = self._build_mock_graph_with_verified_path()

        sim = simulate_attack_paths(
            user_id=self.user_a,
            account_id=self.account_id,
            organization_id=self.org_a,
        )

        plan = generate_remediation_plan(
            user_id=self.user_a,
            account_id=self.account_id,
            organization_id=self.org_a,
            simulation_id=sim["simulation_id"],
        )

        self.assertIsNotNone(plan)
        self.assertEqual(plan["status"], PLAN_STATUS_DRAFT)
        self.assertTrue(plan["requires_human_approval"])
        self.assertGreater(plan["total_actions_count"], 0)
        self.assertIn("non-destructive", plan["disclaimer"].lower())

        action = plan["actions"][0]
        self.assertEqual(action["approval_state"], PLAN_STATUS_AWAITING_APPROVAL)
        self.assertIn("prerequisites", action)
        self.assertIn("rollback_strategy", action)
        self.assertIn("verification_steps", action)

    @patch("app.services.attack_simulation_service.build_security_graph")
    def test_audit_logging_integrity_for_simulation_and_plan(self, mock_build_graph):
        """Verify that simulation and plan generation write tamper-evident audit logs with valid integrity hashes."""
        mock_build_graph.return_value = self._build_mock_graph_with_verified_path()

        sim = simulate_attack_paths(
            user_id=self.user_a,
            account_id=self.account_id,
            organization_id=self.org_a,
        )

        plan = generate_remediation_plan(
            user_id=self.user_a,
            account_id=self.account_id,
            organization_id=self.org_a,
            simulation_id=sim["simulation_id"],
        )

        # Check simulation audit log
        sim_log = audit_logs_collection.find_one({"event_type": EVENT_ATTACK_SIMULATION_EXECUTED})
        self.assertIsNotNone(sim_log)
        self.assertEqual(sim_log["user_id"], self.user_a)
        self.assertIn("integrity_hash", sim_log)
        self.assertTrue(len(sim_log["integrity_hash"]) == 64)

        # Check plan audit log
        plan_log = audit_logs_collection.find_one({"event_type": EVENT_REMEDIATION_PLAN_GENERATED})
        self.assertIsNotNone(plan_log)
        self.assertEqual(plan_log["user_id"], self.user_a)
        self.assertIn("integrity_hash", plan_log)
        self.assertTrue(len(plan_log["integrity_hash"]) == 64)

    @patch("app.services.attack_simulation_service.build_security_graph")
    def test_tenant_isolation_in_simulation_and_plans(self, mock_build_graph):
        """Verify strict tenant isolation: Tenant B cannot access Tenant A's simulation or plans."""
        mock_build_graph.return_value = self._build_mock_graph_with_verified_path()

        sim = simulate_attack_paths(
            user_id=self.user_a,
            account_id=self.account_id,
            organization_id=self.org_a,
        )

        plan = generate_remediation_plan(
            user_id=self.user_a,
            account_id=self.account_id,
            organization_id=self.org_a,
            simulation_id=sim["simulation_id"],
        )

        # Tenant A can read
        self.assertIsNotNone(get_attack_simulation(sim["simulation_id"], self.user_a))
        self.assertIsNotNone(get_remediation_plan(plan["plan_id"], self.user_a))

        # Tenant B cannot read
        self.assertIsNone(get_attack_simulation(sim["simulation_id"], self.user_b))
        self.assertIsNone(get_remediation_plan(plan["plan_id"], self.user_b))

    @patch("app.services.attack_simulation_service.build_security_graph")
    @patch("app.api.attack_simulation.get_account")
    def test_api_endpoints_via_testclient(self, mock_get_account, mock_build_graph):
        """Verify REST API routes for simulation and remediation planning."""
        mock_build_graph.return_value = self._build_mock_graph_with_verified_path()
        mock_get_account.return_value = {
            "_id": self.account_id,
            "user_id": self.user_a,
            "organization_id": self.org_a,
            "status": "connected",
        }

        client = TestClient(app)

        mock_user = {
            "_id": self.user_a,
            "organization": self.org_a,
            "role": "admin",
        }
        app.dependency_overrides[verify_token] = lambda: mock_user

        try:
            # 1. POST /attack-simulation/simulate
            sim_res = client.post(
                "/attack-simulation/simulate",
                json={"account_id": self.account_id},
            )
            self.assertEqual(sim_res.status_code, 200)
            sim_data = sim_res.json()["data"]
            sim_id = sim_data["simulation_id"]
            self.assertEqual(sim_data["paths_count"], 1)

            # 2. GET /attack-simulation/simulations/{id}
            get_sim_res = client.get(f"/attack-simulation/simulations/{sim_id}")
            self.assertEqual(get_sim_res.status_code, 200)
            self.assertEqual(get_sim_res.json()["data"]["simulation_id"], sim_id)

            # 3. POST /attack-simulation/plans/generate
            plan_res = client.post(
                "/attack-simulation/plans/generate",
                json={
                    "account_id": self.account_id,
                    "simulation_id": sim_id,
                },
            )
            self.assertEqual(plan_res.status_code, 201)
            plan_data = plan_res.json()["data"]
            plan_id = plan_data["plan_id"]
            self.assertEqual(plan_data["status"], "DRAFT_PLAN")

            # 4. GET /attack-simulation/plans/{id}
            get_plan_res = client.get(f"/attack-simulation/plans/{plan_id}")
            self.assertEqual(get_plan_res.status_code, 200)
            self.assertEqual(get_plan_res.json()["data"]["plan_id"], plan_id)

            # 5. Access control check: Account owned by different tenant returns 404
            mock_get_account.return_value = None
            unauth_sim = client.post(
                "/attack-simulation/simulate",
                json={"account_id": "other-account"},
            )
            self.assertEqual(unauth_sim.status_code, 404)

        finally:
            app.dependency_overrides.clear()


if __name__ == "__main__":
    unittest.main()
