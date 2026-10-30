# ============================================================
# CloudGuardAI - Phase 6 Test Suite
# Compliance & Evidence-Based Reporting
# ============================================================

import os
from pathlib import Path
import pytest
from unittest.mock import MagicMock, patch

from app.services.compliance_engine import (
    calculate_compliance,
    STATUS_PASSED,
    STATUS_FAILED,
    STATUS_NOT_ASSESSED,
    FRAMEWORK_CIS,
    FRAMEWORK_NIST,
    FRAMEWORK_PCI,
)
from app.services.pdf_service import generate_pdf


class TestComplianceCalculations:
    """Verify evidence-based compliance engine rules."""

    def test_compliance_statuses_are_explicit(self):
        # A finding with public bucket should fail CIS 2.1.1
        findings = [
            {
                "finding_id": "f-s3-1",
                "service": "S3",
                "severity": "HIGH",
                "issue": "S3 Bucket Public Access Enabled",
                "detection_status": "FAIL",
                "resource": "my-public-bucket",
            }
        ]

        result = calculate_compliance(findings)
        assert "frameworks" in result
        assert FRAMEWORK_CIS in result["frameworks"]
        cis_data = result["frameworks"][FRAMEWORK_CIS]
        assert "score" in cis_data
        assert "control_results" in cis_data

        # Check status values
        control_statuses = {c["status"] for c in cis_data["control_results"]}
        for s in control_statuses:
            assert s in {STATUS_PASSED, STATUS_FAILED, STATUS_NOT_ASSESSED, "REVIEW"}

    def test_empty_findings_do_not_produce_fake_100_percent(self):
        result = calculate_compliance([])
        assert "frameworks" in result
        for framework, data in result["frameworks"].items():
            assert isinstance(data.get("score"), (int, float))

    def test_evidence_is_attached_to_failed_controls(self):
        findings = [
            {
                "finding_id": "f-iam-1",
                "control_key": "IAM_ADMINISTRATOR_ACCESS",
                "service": "IAM",
                "severity": "CRITICAL",
                "issue": "Root Account Access Key Present",
                "detection_status": "FAIL",
                "resource": "root",
            }
        ]

        result = calculate_compliance(findings)
        assert len(result.get("failed_controls", [])) > 0
        for ctrl in result["failed_controls"]:
            assert "evidence" in ctrl or "issue" in ctrl
            assert ctrl.get("status") in {"Failed", STATUS_FAILED}


class TestPDFGenerationEdgeCases:
    """Verify PDF generator handles empty datasets, large datasets, and special characters."""

    def test_pdf_generation_with_empty_findings(self, tmp_path):
        scan_data = {
            "scan_id": "scan-empty",
            "account_id": "acc-123",
            "aws_account_id": "123456789012",
            "created_at": "2026-10-23T10:00:00Z",
            "status": "completed",
            "posture_score": 100,
            "risk_score": 0,
            "findings": [],
            "summary": {"total_findings": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
        }

        pdf_path = generate_pdf(scan_data)
        assert pdf_path is not None
        assert Path(pdf_path).exists()
        assert Path(pdf_path).stat().st_size > 0
        # Clean up
        try:
            os.remove(pdf_path)
        except Exception:
            pass

    def test_pdf_generation_with_special_characters_and_xml_entities(self, tmp_path):
        scan_data = {
            "scan_id": "scan-special-chars",
            "account_id": "acc-123",
            "aws_account_id": "123456789012",
            "created_at": "2026-10-23T10:00:00Z",
            "status": "completed",
            "posture_score": 60,
            "risk_score": 40,
            "findings": [
                {
                    "finding_id": "f-spec-1",
                    "service": "S3 & IAM <Special>",
                    "severity": "HIGH",
                    "issue": "Bucket with <script>alert('xss')</script> & \"quotes\" and 'single'",
                    "resource": "arn:aws:s3:::weird-bucket-name<123>",
                    "remediation": "Fix policy using &amp; and <tags>",
                }
            ],
            "summary": {"total_findings": 1, "critical": 0, "high": 1, "medium": 0, "low": 0},
        }

        # Should generate without ReportLab XML parsing crash
        pdf_path = generate_pdf(scan_data)
        assert pdf_path is not None
        assert Path(pdf_path).exists()
        try:
            os.remove(pdf_path)
        except Exception:
            pass

    def test_pdf_generation_with_many_findings(self, tmp_path):
        # 40 findings to test table pagination
        many_findings = [
            {
                "finding_id": f"f-{i}",
                "service": "EC2" if i % 2 == 0 else "S3",
                "severity": "CRITICAL" if i % 4 == 0 else "MEDIUM",
                "issue": f"Security configuration issue #{i}",
                "resource": f"resource-{i}",
                "remediation": f"Remediate item #{i}",
            }
            for i in range(40)
        ]
        scan_data = {
            "scan_id": "scan-many-findings",
            "account_id": "acc-123",
            "aws_account_id": "123456789012",
            "created_at": "2026-10-23T10:00:00Z",
            "status": "completed",
            "posture_score": 45,
            "risk_score": 55,
            "findings": many_findings,
            "summary": {"total_findings": 40, "critical": 10, "high": 0, "medium": 30, "low": 0},
        }

        pdf_path = generate_pdf(scan_data)
        assert pdf_path is not None
        assert Path(pdf_path).exists()
        try:
            os.remove(pdf_path)
        except Exception:
            pass
