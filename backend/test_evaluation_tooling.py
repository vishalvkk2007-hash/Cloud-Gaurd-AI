# ============================================================
# CloudGuardAI2 - Evaluation Tooling Unit & Integration Tests
# ============================================================

import os
import unittest
from unittest.mock import MagicMock

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_NAME", "cloudguardai_test")

from scripts.evaluate_scan import (
    calculate_remediation_metrics,
    create_mock_aws_clients,
    format_evaluation_report,
    group_findings_by_service,
    group_findings_by_severity,
    run_evaluation,
)


class TestEvaluationTooling(unittest.TestCase):
    """
    Test suite for backend/scripts/evaluate_scan.py.
    Validates offline mock execution, measured duration, posture score
    preservation, findings groupings, and explicit denominator calculations.
    """

    def test_default_mock_evaluation_runs_offline_and_measures_duration(self):
        """Evaluation runs against isolated mock clients and reports real duration."""
        result = run_evaluation()

        self.assertIn("measured_scan_duration_seconds", result)
        self.assertGreater(result["measured_scan_duration_seconds"], 0.0)
        self.assertLess(result["measured_scan_duration_seconds"], 5.0)  # sub-second mock execution
        self.assertEqual(result["evaluation_environment"], "isolated_mock_data")
        self.assertGreater(result["total_findings"], 0)
        self.assertIsInstance(result["posture_score"], float)
        self.assertGreaterEqual(result["posture_score"], 0.0)
        self.assertLessEqual(result["posture_score"], 100.0)

    def test_posture_score_semantics_preserved(self):
        """Posture score + risk points must equal 100 per established project logic."""
        result = run_evaluation()
        posture = result["posture_score"]
        risk = result["risk_points"]

        self.assertAlmostEqual(posture + risk, 100.0, places=1)
        self.assertIn(result["security_level"], ["Secure", "Low", "Medium", "High", "Critical"])
        self.assertIn(result["security_posture"], ["Optimal", "Good", "Moderate", "Fair", "Poor", "Critical"])

    def test_findings_grouped_by_severity(self):
        """Findings must be grouped into standard severities with counts and details."""
        sample_findings = [
            {"severity": "CRITICAL", "issue": "S3 bucket public", "resource": "b1", "service": "S3"},
            {"severity": "HIGH", "issue": "SSH open", "resource": "sg1", "service": "EC2"},
            {"severity": "MEDIUM", "issue": "No encryption", "resource": "b2", "service": "S3"},
            {"severity": "LOW", "issue": "Info finding", "resource": "r1", "service": "RDS"},
        ]
        grouped = group_findings_by_severity(sample_findings)

        self.assertEqual(grouped["CRITICAL"]["count"], 1)
        self.assertEqual(grouped["HIGH"]["count"], 1)
        self.assertEqual(grouped["MEDIUM"]["count"], 1)
        self.assertEqual(grouped["LOW"]["count"], 1)
        self.assertEqual(grouped["CRITICAL"]["findings"][0]["resource"], "b1")

    def test_findings_grouped_by_service(self):
        """Findings must be grouped by AWS service."""
        sample_findings = [
            {"severity": "HIGH", "issue": "SSH open", "resource": "sg1", "service": "EC2"},
            {"severity": "CRITICAL", "issue": "Admin policy", "resource": "u1", "service": "IAM"},
            {"severity": "MEDIUM", "issue": "Unencrypted RDS", "resource": "db1", "service": "RDS"},
            {"severity": "HIGH", "issue": "Public bucket", "resource": "b1", "service": "S3"},
        ]
        grouped = group_findings_by_service(sample_findings)

        self.assertIn("EC2", grouped)
        self.assertIn("IAM", grouped)
        self.assertIn("RDS", grouped)
        self.assertIn("S3", grouped)
        self.assertEqual(grouped["IAM"]["count"], 1)
        self.assertEqual(grouped["IAM"]["findings"][0]["resource"], "u1")

    def test_remediation_metrics_not_available_when_no_records(self):
        """When no records exist, report 'not available' rather than inventing a percentage."""
        for empty_val in (None, []):
            metrics = calculate_remediation_metrics(empty_val)
            self.assertEqual(metrics["records_evaluated"], 0)
            self.assertEqual(metrics["remediation_success_rate"], "not available")
            self.assertEqual(metrics["rollback_success_rate"], "not available")
            self.assertEqual(metrics["remediation_attempts_executed"], 0)
            self.assertEqual(metrics["rollback_attempts_executed"], 0)
            self.assertIn("Denominator is 0", metrics["remediation_denominator_definition"])
            self.assertIn("Denominator is 0", metrics["rollback_denominator_definition"])

    def test_remediation_metrics_calculated_with_explicit_denominators(self):
        """When executed records exist, calculate rates with explicit denominators."""
        records = [
            {"remediation_id": "r1", "status": "COMPLETED"},
            {"remediation_id": "r2", "status": "COMPLETED"},
            {"remediation_id": "r3", "status": "FAILED"},
            {"remediation_id": "r4", "status": "ROLLED_BACK"},
            {"remediation_id": "r5", "status": "ROLLBACK_FAILED"},
            {"remediation_id": "r6", "status": "PROPOSED"},  # unexecuted, must be excluded from denominator
            {"remediation_id": "r7", "status": "PENDING_APPROVAL"},  # unexecuted
        ]

        metrics = calculate_remediation_metrics(records)

        # Total evaluated records
        self.assertEqual(metrics["records_evaluated"], 7)

        # Executed remediations: r1, r2, r3, r4, r5 = 5 attempts
        self.assertEqual(metrics["remediation_attempts_executed"], 5)
        # Succeeded: r1 (COMPLETED), r2 (COMPLETED), r4 (ROLLED_BACK: initial succeeded) = 3
        self.assertEqual(metrics["remediations_successful"], 3)
        self.assertEqual(metrics["remediation_success_rate"], "60.0% (3/5)")

        # Rollback attempts: r4 (ROLLED_BACK), r5 (ROLLBACK_FAILED) = 2 attempts
        self.assertEqual(metrics["rollback_attempts_executed"], 2)
        # Succeeded: r4 (ROLLED_BACK) = 1
        self.assertEqual(metrics["rollbacks_successful"], 1)
        self.assertEqual(metrics["rollback_success_rate"], "50.0% (1/2)")

    def test_rollback_metrics_not_available_when_no_rollback_attempts(self):
        """When remediations were executed but zero rollbacks occurred, rollback rate is 'not available'."""
        records = [
            {"remediation_id": "r1", "status": "COMPLETED"},
            {"remediation_id": "r2", "status": "COMPLETED"},
            {"remediation_id": "r3", "status": "FAILED"},
        ]
        metrics = calculate_remediation_metrics(records)

        self.assertEqual(metrics["remediation_success_rate"], "66.67% (2/3)")
        self.assertEqual(metrics["rollback_success_rate"], "not available")
        self.assertEqual(metrics["rollback_attempts_executed"], 0)

    def test_format_evaluation_report_outputs_string(self):
        """format_evaluation_report produces a comprehensive human-readable report."""
        result = run_evaluation()
        report = format_evaluation_report(result)

        self.assertIn("CLOUDGUARDAI2 SCAN EVALUATION REPORT", report)
        self.assertIn("SECURITY POSTURE & RISK METRICS", report)
        self.assertIn("FINDINGS GROUPED BY SEVERITY", report)
        self.assertIn("FINDINGS GROUPED BY SERVICE", report)
        self.assertIn("REMEDIATION & ROLLBACK SUCCESS RATES", report)
        self.assertIn("not available", report)  # default has no remediation records
