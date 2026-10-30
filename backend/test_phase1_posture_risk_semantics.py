# ============================================================
# CloudGuardAI - Phase 1 Posture Score vs Risk Points Regression Suite
# ============================================================

import os
import unittest
from unittest.mock import patch
from bson import ObjectId

from fastapi import FastAPI
from fastapi.testclient import TestClient

os.environ.setdefault("APP_ENV", "test")

from app.api.dashboard import router as dashboard_router
from app.middleware.auth_middleware import verify_token
from app.services.aws_analyzer import (
    analyze,
    _calculate_risk_breakdown,
    _calculate_security_level,
    _calculate_posture,
)
from app.services.monitoring.change_detector import detect_changes


class TestPhase1PostureRiskSemantics(unittest.TestCase):
    """
    Validates Phase 1 corrections:
    1. posture_score: 0-100, where higher indicates healthier posture.
    2. risk_points: 0-100, where higher indicates greater risk.
    3. posture_score + risk_points = 100.
    4. Change detector never reports posture improvements as risk increases.
    5. Dashboard API preserves backward-compatible fields and correctly reports metrics.
    """

    def setUp(self):
        self.app = FastAPI()
        self.user_id = str(ObjectId())
        self.org_id = str(ObjectId())

        def mock_verify_token():
            return {
                "_id": self.user_id,
                "id": self.user_id,
                "email": "auditor@example.com",
                "role": "admin",
                "organization_id": self.org_id,
            }

        self.app.dependency_overrides[verify_token] = mock_verify_token
        self.app.include_router(dashboard_router, prefix="/dashboard")
        self.client = TestClient(self.app)

    def tearDown(self):
        self.app.dependency_overrides.clear()

    # ========================================================
    # 1. AWS ANALYZER POSTURE VS RISK FORMULA
    # ========================================================

    def test_zero_findings_perfect_posture_and_zero_risk(self):
        """Zero findings yields risk_points=0.0 and posture_score=100.0 (Excellent)."""
        breakdown = _calculate_risk_breakdown([])
        self.assertEqual(breakdown["risk_points"], 0.0)
        self.assertEqual(breakdown["posture_score"], 100.0)
        self.assertEqual(breakdown["risk_score"], 100.0)  # legacy alias

        result = analyze(
            resources={"ec2": 5, "s3": 3},
            s3_security=[],
            ec2_security=[],
            iam_security=[],
        )
        self.assertEqual(result["risk_points"], 0.0)
        self.assertEqual(result["posture_score"], 100.0)
        self.assertEqual(result["risk_score"], 100.0)
        self.assertEqual(result["security_level"], "Excellent")
        self.assertEqual(result["security_posture"], "Excellent")

    def test_high_risk_findings_degrades_posture(self):
        """Multiple critical and high findings increase risk_points and decrease posture_score."""
        findings = [
            {"id": "F1", "severity": "CRITICAL", "status": "FAILED", "issue": "S3 Public Bucket"},
            {"id": "F2", "severity": "CRITICAL", "status": "FAILED", "issue": "SSH Open to World"},
            {"id": "F3", "severity": "HIGH", "status": "FAILED", "issue": "No MFA"},
            {"id": "F4", "severity": "HIGH", "status": "FAILED", "issue": "Access Key Unrotated"},
        ]
        breakdown = _calculate_risk_breakdown(findings)

        self.assertGreater(breakdown["risk_points"], 30.0)
        self.assertLess(breakdown["posture_score"], 70.0)
        self.assertAlmostEqual(
            breakdown["risk_points"] + breakdown["posture_score"],
            100.0,
            places=1,
        )

        result = analyze(
            resources={"ec2": 2, "s3": 1, "iam": 2},
            s3_security=[findings[0]],
            ec2_security=[findings[1]],
            iam_security=[findings[2], findings[3]],
        )
        self.assertEqual(result["posture_score"], breakdown["posture_score"])
        self.assertEqual(result["risk_points"], breakdown["risk_points"])
        self.assertIn(result["security_level"], ("Critical", "High Risk"))

    def test_score_boundaries_bounded_at_extremes(self):
        """Critical findings saturate the 30-point critical budget; all severities saturated reach 100 max risk."""
        # Critical findings alone saturate at SEVERITY_BUDGET['CRITICAL'] = 30.0
        massive_critical = [
            {"id": f"F{i}", "severity": "CRITICAL", "status": "FAILED", "issue": "Exploit"}
            for i in range(100)
        ]
        crit_breakdown = _calculate_risk_breakdown(massive_critical)
        self.assertEqual(crit_breakdown["risk_points"], 30.0)
        self.assertEqual(crit_breakdown["posture_score"], 70.0)

        # Saturating all severity budgets reaches exactly MAX_RISK = 100.0 and posture = 0.0
        all_severities = []
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            for i in range(30):
                all_severities.append({"id": f"{sev}_{i}", "severity": sev, "status": "FAILED", "issue": "Problem"})
        for i in range(20):
            all_severities.append({"id": f"rev_{i}", "severity": "MEDIUM", "status": "REVIEW", "issue": "Review"})
            all_severities.append({"id": f"unk_{i}", "severity": "LOW", "status": "UNKNOWN", "issue": "Unknown"})

        full_breakdown = _calculate_risk_breakdown(all_severities)
        self.assertAlmostEqual(full_breakdown["risk_points"], 100.0, delta=0.5)
        self.assertAlmostEqual(full_breakdown["posture_score"], 0.0, delta=0.5)

    # ========================================================
    # 2. CHANGE DETECTOR SEMANTICS
    # ========================================================

    def test_posture_improvement_never_reported_as_risk_increase(self):
        """When posture improves from 40 to 85, change detector must NOT report risk increased."""
        old_scan = {"posture_score": 40.0, "risk_score": 40.0, "findings": [{"id": "1"}]}
        new_scan = {"posture_score": 85.0, "risk_score": 85.0, "findings": []}

        changes = detect_changes(old_scan, new_scan)

        # Must NOT report "Risk increased"
        for change in changes:
            self.assertNotIn("Risk increased", change)

        # Must report posture improved
        self.assertTrue(
            any("posture improved" in c.lower() for c in changes),
            f"Expected posture improvement in changes: {changes}",
        )

    def test_posture_degradation_reported_as_risk_increase(self):
        """When posture decreases from 85 to 40, change detector reports posture decreased / risk increased."""
        old_scan = {"posture_score": 85.0, "risk_score": 85.0, "findings": []}
        new_scan = {"posture_score": 40.0, "risk_score": 40.0, "findings": [{"id": "1"}]}

        changes = detect_changes(old_scan, new_scan)

        self.assertTrue(
            any("posture decreased" in c.lower() and "risk increased" in c.lower() for c in changes),
            f"Expected posture decreased in changes: {changes}",
        )

    def test_risk_points_comparison_takes_precedence(self):
        """When risk_points are explicitly present, change detector compares them directly."""
        old_scan = {"risk_points": 65.0, "findings": [{"id": "1"}]}
        new_scan = {"risk_points": 20.0, "findings": []}

        changes = detect_changes(old_scan, new_scan)
        self.assertIn("Risk decreased 65.0 → 20.0", changes)
        self.assertNotIn("Risk increased", changes)

    def test_change_detector_handles_missing_or_identical_scans(self):
        """None or identical scans do not raise exceptions or report false changes."""
        self.assertEqual(detect_changes(None, {"posture_score": 80.0}), ["First scan created"])

        identical_old = {"posture_score": 80.0, "risk_points": 20.0, "findings": []}
        identical_new = {"posture_score": 80.0, "risk_points": 20.0, "findings": []}
        self.assertEqual(detect_changes(identical_old, identical_new), [])

    # ========================================================
    # 3. DASHBOARD API METRICS & POSTURE SEMANTICS
    # ========================================================

    @patch("app.api.dashboard.get_all_scans")
    def test_dashboard_exposes_explicit_posture_and_risk_metrics(self, mock_get_all_scans):
        """Dashboard exposes explicit posture_score, risk_points, and accurate compliance_score."""
        mock_get_all_scans.return_value = [
            {
                "_id": str(ObjectId()),
                "account_id": "acc-1",
                "aws_account_id": "111122223333",
                "account_name": "Prod",
                "posture_score": 85.0,
                "risk_score": 85.0,
                "risk_points": 15.0,
                "security_level": "Good",
                "resources": {"ec2": 5},
                "findings": [],
                "scan_time": "2026-10-20T10:00:00Z",
                "status": "completed",
            },
            {
                "_id": str(ObjectId()),
                "account_id": "acc-1",
                "aws_account_id": "111122223333",
                "account_name": "Prod",
                "posture_score": 75.0,
                "risk_score": 75.0,
                "risk_points": 25.0,
                "security_level": "Medium",
                "resources": {"ec2": 5},
                "findings": [],
                "scan_time": "2026-10-19T10:00:00Z",
                "status": "completed",
            },
        ]

        response = self.client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        # Explicit posture metrics (higher is healthier)
        self.assertEqual(data["latest_posture_score"], 85.0)
        self.assertEqual(data["average_posture_score"], 80.0)
        self.assertEqual(data["highest_posture_score"], 85.0)
        self.assertEqual(data["lowest_posture_score"], 75.0)

        # Explicit risk points metrics (higher is greater risk)
        self.assertEqual(data["latest_risk_points"], 15.0)
        self.assertEqual(data["average_risk_points"], 20.0)
        self.assertEqual(data["highest_risk_points"], 25.0)
        self.assertEqual(data["lowest_risk_points"], 15.0)

        # Compliance score directly reflects posture health (average 80.0 -> 80.0, NOT 100-80=20)
        self.assertEqual(data["compliance_score"], 80.0)

        # Backward compatibility aliases preserved
        self.assertEqual(data["latest_risk_score"], 85.0)
        self.assertEqual(data["average_risk_score"], 80.0)

        # Trend items contain both explicit fields and legacy alias
        trend_item = data["risk_trend"][0]
        self.assertEqual(trend_item["posture_score"], 85.0)
        self.assertEqual(trend_item["risk_points"], 15.0)
        self.assertEqual(trend_item["risk_score"], 85.0)


if __name__ == "__main__":
    unittest.main()
