# ============================================================
# CloudGuardAI2 - Phase 8 Test Suite
# ISO/IEC 27001:2022 & SOC 2 Compliance Mapping & Registry
# ============================================================

import pytest
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from app.models.compliance import (
    FRAMEWORK_CIS,
    FRAMEWORK_NIST,
    FRAMEWORK_PCI,
    FRAMEWORK_ISO27001,
    FRAMEWORK_SOC2,
    STATUS_COMPLIANT,
    STATUS_NON_COMPLIANT,
    STATUS_NOT_ASSESSED,
    STATUS_ASSESSED,
    STATUS_NOT_APPLICABLE,
    STATUS_INSUFFICIENT_EVIDENCE,
    SUPPORTED_FRAMEWORKS,
)
from app.services.compliance_engine import (
    calculate_compliance,
    CONTROL_MAPPING,
    STATUS_PASSED,
    STATUS_FAILED,
    STATUS_REVIEW,
)
from app.services.compliance_registry import (
    REGISTRY_VERSION,
    COMPLIANCE_ASSISTANCE_DISCLAIMER,
    ISO_27001_CATALOG,
    SOC2_CATALOG,
    get_compliance_catalog,
    map_finding_to_compliance_controls,
    map_terraform_rule_to_compliance_controls,
)
from app.main import app


# ============================================================
# 1. REGISTRY & CROSSWALK UNIT TESTS
# ============================================================

class TestComplianceRegistry:
    """Validate versioned compliance registry definitions and technical crosswalks."""

    def test_registry_structure_and_disclaimer(self):
        catalog = get_compliance_catalog()
        assert catalog["registry_version"] == REGISTRY_VERSION
        assert catalog["disclaimer"] == COMPLIANCE_ASSISTANCE_DISCLAIMER
        assert FRAMEWORK_ISO27001 in catalog["frameworks"]
        assert FRAMEWORK_SOC2 in catalog["frameworks"]
        assert catalog["frameworks"][FRAMEWORK_ISO27001]["controls_count"] > 0
        assert catalog["frameworks"][FRAMEWORK_SOC2]["controls_count"] > 0

    def test_iso27001_catalog_controls(self):
        assert len(ISO_27001_CATALOG) >= 7
        for cid, control in ISO_27001_CATALOG.items():
            assert control["control_id"] == cid
            assert control["framework"] == FRAMEWORK_ISO27001
            assert control["framework_version"] == "ISO/IEC 27001:2022"
            assert len(control["title"]) > 0
            assert len(control["mapping_rationale"]) > 0
            assert len(control["source_reference"]) > 0
            assert isinstance(control["applicable_finding_keys"], list)
            assert isinstance(control["applicable_terraform_rules"], list)

    def test_soc2_catalog_controls(self):
        assert len(SOC2_CATALOG) >= 7
        for cid, control in SOC2_CATALOG.items():
            assert control["control_id"] == cid
            assert control["framework"] == FRAMEWORK_SOC2
            assert control["framework_version"] == "AICPA TSC 2017/2022"
            assert len(control["title"]) > 0
            assert len(control["mapping_rationale"]) > 0
            assert len(control["source_reference"]) > 0
            assert isinstance(control["applicable_finding_keys"], list)
            assert isinstance(control["applicable_terraform_rules"], list)

    def test_finding_key_crosswalk(self):
        # S3 Public Access maps to ISO A.8.12 or A.8.20 and SOC 2 CC6.6
        s3_crosswalk = map_finding_to_compliance_controls("S3_PUBLIC_ACCESS")
        assert s3_crosswalk["iso"] in ("A.8.12", "A.8.20")
        assert s3_crosswalk["soc2"] == "CC6.6"

        # IAM Administrator Access maps to ISO A.5.15 and SOC 2 CC6.3
        iam_crosswalk = map_finding_to_compliance_controls("IAM_ADMINISTRATOR_ACCESS")
        assert iam_crosswalk["iso"] == "A.5.15"
        assert iam_crosswalk["soc2"] == "CC6.3"

        # S3 Encryption maps to ISO A.8.24 and SOC 2 A1.2
        enc_crosswalk = map_finding_to_compliance_controls("S3_ENCRYPTION")
        assert enc_crosswalk["iso"] == "A.8.24"
        assert enc_crosswalk["soc2"] == "A1.2"

    def test_terraform_rule_crosswalk(self):
        # TF-AWS-S3-001 (S3 public block)
        tf_s3 = map_terraform_rule_to_compliance_controls("TF-AWS-S3-001")
        assert tf_s3["iso"] in ("A.8.12", "A.8.20")
        assert tf_s3["soc2"] == "CC6.6"

        # TF-AWS-IAM-001 (Wildcard Admin)
        tf_iam = map_terraform_rule_to_compliance_controls("TF-AWS-IAM-001")
        assert tf_iam["iso"] == "A.5.15"
        assert tf_iam["soc2"] == "CC6.3"

        # TF-AWS-S3-003 (S3 SSE)
        tf_enc = map_terraform_rule_to_compliance_controls("TF-AWS-S3-003")
        assert tf_enc["iso"] == "A.8.24"
        assert tf_enc["soc2"] == "A1.2"

    def test_unmapped_finding_or_rule_returns_none(self):
        unmapped_finding = map_finding_to_compliance_controls("UNKNOWN_FINDING_KEY_XYZ")
        assert unmapped_finding["iso"] is None
        assert unmapped_finding["soc2"] is None

        unmapped_rule = map_terraform_rule_to_compliance_controls("TF-AWS-UNKNOWN-999")
        assert unmapped_rule["iso"] is None
        assert unmapped_rule["soc2"] is None


# ============================================================
# 2. COMPLIANCE ENGINE ASSESSMENT & SCORING TESTS
# ============================================================

class TestComplianceEngineAssessment:
    """Validate evidence-based state transitions, scoring, and edge cases."""

    def test_iso_soc2_evaluated_in_standard_compliance(self):
        findings = [
            {
                "finding_id": "f-iso-001",
                "service": "S3",
                "issue": "S3 Bucket Public Access Enabled",
                "severity": "HIGH",
                "detection_status": "PUBLIC",
                "workflow_status": "OPEN",
                "control_key": "S3_PUBLIC_ACCESS",
            }
        ]
        result = calculate_compliance(findings)
        assert FRAMEWORK_ISO27001 in result["frameworks"]
        assert FRAMEWORK_SOC2 in result["frameworks"]

        iso_res = result["frameworks"][FRAMEWORK_ISO27001]
        assert iso_res["metadata"]["catalog_version"] == "2022"
        assert len(iso_res["control_results"]) > 0

        # S3_PUBLIC_ACCESS maps to A.8.12 in ISO
        iso_ctrl = next((c for c in iso_res["control_results"] if c["control_id"] == "A.8.12"), None)
        assert iso_ctrl is not None
        assert iso_ctrl["status"] == STATUS_FAILED
        assert iso_ctrl["assessment_state"] == "ASSESSED"

        # S3_PUBLIC_ACCESS maps to CC6.6 in SOC 2
        soc2_res = result["frameworks"][FRAMEWORK_SOC2]
        soc2_ctrl = next((c for c in soc2_res["control_results"] if c["control_id"] == "CC6.6"), None)
        assert soc2_ctrl is not None
        assert soc2_ctrl["status"] == STATUS_FAILED
        assert soc2_ctrl["assessment_state"] == "ASSESSED"

    def test_positive_evidence_marks_passed_and_assessed(self):
        findings = [
            {
                "finding_id": "f-pass-001",
                "service": "S3",
                "issue": "S3 Bucket Public Access Block Configured",
                "severity": "LOW",
                "detection_status": "PROTECTED",
                "workflow_status": "OPEN",
                "control_key": "S3_PUBLIC_ACCESS",
            }
        ]
        result = calculate_compliance(findings, frameworks=[FRAMEWORK_ISO27001, FRAMEWORK_SOC2])
        iso_ctrl = result["frameworks"][FRAMEWORK_ISO27001]["control_results"][0]
        assert iso_ctrl["status"] == STATUS_PASSED
        assert iso_ctrl["assessment_state"] == "ASSESSED"
        assert result["frameworks"][FRAMEWORK_ISO27001]["score"] == 100

    def test_negative_evidence_marks_failed_and_assessed(self):
        findings = [
            {
                "finding_id": "f-fail-001",
                "service": "IAM",
                "issue": "Full Admin Access Wildcard Policy",
                "severity": "CRITICAL",
                "detection_status": "FAIL",
                "workflow_status": "OPEN",
                "control_key": "IAM_ADMINISTRATOR_ACCESS",
            }
        ]
        result = calculate_compliance(findings, frameworks=[FRAMEWORK_ISO27001])
        iso_ctrl = result["frameworks"][FRAMEWORK_ISO27001]["control_results"][0]
        assert iso_ctrl["status"] == STATUS_FAILED
        assert iso_ctrl["assessment_state"] == "ASSESSED"
        assert result["frameworks"][FRAMEWORK_ISO27001]["score"] == 0

    def test_review_marks_insufficient_evidence(self):
        findings = [
            {
                "finding_id": "f-review-001",
                "service": "IAM",
                "issue": "Complex policy requiring manual audit",
                "severity": "MEDIUM",
                "detection_status": "REVIEW",
                "workflow_status": "OPEN",
                "control_key": "IAM_POLICY",
            }
        ]
        result = calculate_compliance(findings, frameworks=[FRAMEWORK_ISO27001])
        iso_ctrl = result["frameworks"][FRAMEWORK_ISO27001]["control_results"][0]
        assert iso_ctrl["status"] == STATUS_REVIEW
        assert iso_ctrl["assessment_state"] == STATUS_INSUFFICIENT_EVIDENCE
        assert result["frameworks"][FRAMEWORK_ISO27001]["controls"]["insufficient_evidence"] == 1

    def test_explicit_not_applicable_assessment_state(self):
        findings = [
            {
                "finding_id": "f-na-001",
                "service": "S3",
                "issue": "Resource out of regulatory scope",
                "severity": "LOW",
                "assessment_state": "NOT_APPLICABLE",
                "control_key": "S3_PUBLIC_ACCESS",
            }
        ]
        result = calculate_compliance(findings, frameworks=[FRAMEWORK_ISO27001])
        iso_ctrl = result["frameworks"][FRAMEWORK_ISO27001]["control_results"][0]
        assert iso_ctrl["status"] == STATUS_NOT_APPLICABLE
        assert iso_ctrl["assessment_state"] == STATUS_NOT_APPLICABLE
        assert result["frameworks"][FRAMEWORK_ISO27001]["controls"]["not_applicable"] == 1

    def test_empty_findings_does_not_produce_false_100_percent(self):
        result = calculate_compliance([])
        assert result["compliance_score"] == 0
        assert result["status"] == STATUS_NOT_ASSESSED
        assert result["assessment"]["has_evaluated_controls"] is False
        assert result["assessment"]["evidence_sufficient"] is False

        for fw, fw_data in result["frameworks"].items():
            assert fw_data["score"] == 0
            assert fw_data["status"] == STATUS_NOT_ASSESSED
            assert fw_data["controls"]["total"] == 0
            assert fw_data["coverage"]["assessed_controls"] == 0

    def test_zero_eligible_controls_returns_not_assessed(self):
        # Finding with an unmapped control key
        findings = [
            {
                "finding_id": "f-unmapped-001",
                "service": "CustomApp",
                "issue": "Arbitrary unmapped event",
                "severity": "LOW",
                "control_key": "COMPLETELY_UNMAPPED_KEY",
            }
        ]
        result = calculate_compliance(findings, frameworks=[FRAMEWORK_ISO27001])
        fw_data = result["frameworks"][FRAMEWORK_ISO27001]
        assert fw_data["status"] == STATUS_NOT_ASSESSED
        assert fw_data["score"] == 0
        assert len(fw_data["control_results"]) == 0

    def test_multi_finding_same_control_worst_state_wins(self):
        # One pass, one fail for S3_PUBLIC_ACCESS
        findings = [
            {
                "finding_id": "f-dup-1",
                "service": "S3",
                "issue": "Protected S3 Bucket",
                "detection_status": "PROTECTED",
                "control_key": "S3_PUBLIC_ACCESS",
            },
            {
                "finding_id": "f-dup-2",
                "service": "S3",
                "issue": "Public S3 Bucket",
                "detection_status": "PUBLIC",
                "control_key": "S3_PUBLIC_ACCESS",
            },
        ]
        result = calculate_compliance(findings, frameworks=[FRAMEWORK_ISO27001])
        fw_data = result["frameworks"][FRAMEWORK_ISO27001]
        assert len(fw_data["control_results"]) == 1
        assert fw_data["control_results"][0]["status"] == STATUS_FAILED
        assert fw_data["score"] == 0

    def test_backward_compatibility_cis_nist_pci(self):
        findings = [
            {
                "finding_id": "f-cis-1",
                "service": "S3",
                "issue": "S3 Bucket Public Access Enabled",
                "detection_status": "FAIL",
                "control_key": "S3_PUBLIC_ACCESS",
            }
        ]
        result = calculate_compliance(findings, frameworks=[FRAMEWORK_CIS, FRAMEWORK_NIST, FRAMEWORK_PCI])
        assert FRAMEWORK_CIS in result["frameworks"]
        assert FRAMEWORK_NIST in result["frameworks"]
        assert FRAMEWORK_PCI in result["frameworks"]
        assert result["frameworks"][FRAMEWORK_CIS]["controls"]["failed"] >= 1
        assert result["frameworks"][FRAMEWORK_NIST]["controls"]["failed"] >= 1
        assert result["frameworks"][FRAMEWORK_PCI]["controls"]["failed"] >= 1


# ============================================================
# 3. API SECURITY & TENANT ISOLATION TESTS
# ============================================================

from app.middleware.auth_middleware import verify_token


class TestComplianceAPI:
    """Validate GET /compliance/registry endpoint, auth, and tenant isolation."""

    @pytest.fixture
    def client(self):
        return TestClient(app)

    @pytest.fixture
    def mock_user_tenant_a(self):
        return {
            "_id": "user-tenant-a-001",
            "email": "tenant-a@example.com",
            "organization_id": "org-tenant-a",
            "role": "admin",
        }

    @pytest.fixture
    def mock_user_tenant_b(self):
        return {
            "_id": "user-tenant-b-002",
            "email": "tenant-b@example.com",
            "organization_id": "org-tenant-b",
            "role": "member",
        }

    def test_registry_unauthorized(self, client):
        app.dependency_overrides.clear()
        response = client.get("/compliance/registry")
        assert response.status_code == 401

    def test_registry_authorized_returns_catalog(self, client, mock_user_tenant_a):
        app.dependency_overrides[verify_token] = lambda: mock_user_tenant_a
        try:
            response = client.get(
                "/compliance/registry",
                headers={"Authorization": "Bearer mock-token-a"},
            )
            assert response.status_code == 200
            data = response.json()
            assert data["status"] == "success"
            assert "registry" in data
            assert "disclaimer" in data
            assert "CloudGuardAI provides" in data["disclaimer"]
            assert FRAMEWORK_ISO27001 in data["registry"]["frameworks"]
            assert FRAMEWORK_SOC2 in data["registry"]["frameworks"]
        finally:
            app.dependency_overrides.clear()

    def test_registry_filter_iso27001(self, client, mock_user_tenant_a):
        app.dependency_overrides[verify_token] = lambda: mock_user_tenant_a
        try:
            response = client.get(
                f"/compliance/registry?framework={FRAMEWORK_ISO27001}",
                headers={"Authorization": "Bearer mock-token-a"},
            )
            assert response.status_code == 200
            data = response.json()
            assert data["registry"]["framework"] == FRAMEWORK_ISO27001
            assert "controls" in data["registry"]
            assert "A.5.15" in data["registry"]["controls"]
        finally:
            app.dependency_overrides.clear()

    def test_registry_filter_soc2(self, client, mock_user_tenant_a):
        app.dependency_overrides[verify_token] = lambda: mock_user_tenant_a
        try:
            response = client.get(
                f"/compliance/registry?framework={FRAMEWORK_SOC2}",
                headers={"Authorization": "Bearer mock-token-a"},
            )
            assert response.status_code == 200
            data = response.json()
            assert data["registry"]["framework"] == FRAMEWORK_SOC2
            assert "controls" in data["registry"]
            assert "CC6.1" in data["registry"]["controls"]
        finally:
            app.dependency_overrides.clear()

    def test_registry_invalid_framework_returns_400(self, client, mock_user_tenant_a):
        app.dependency_overrides[verify_token] = lambda: mock_user_tenant_a
        try:
            response = client.get(
                "/compliance/registry?framework=INVALID_NONEXISTENT_FRAMEWORK",
                headers={"Authorization": "Bearer mock-token-a"},
            )
            assert response.status_code == 400
            data = response.json()
            error_msg = data.get("message") or data.get("detail") or ""
            assert "Invalid framework" in error_msg
        finally:
            app.dependency_overrides.clear()

    def test_tenant_isolation_in_compliance_trend(self, client, mock_user_tenant_a, mock_user_tenant_b):
        """Ensure User A's token scopes trend queries to User A's tenant ID, never User B."""
        app.dependency_overrides[verify_token] = lambda: mock_user_tenant_a
        try:
            with patch("app.api.compliance.get_compliance_trend") as mock_trend:
                mock_trend.return_value = []
                response = client.get(
                    f"/compliance/trend?framework={FRAMEWORK_ISO27001}",
                    headers={"Authorization": "Bearer mock-token-a"},
                )
                assert response.status_code == 200
                # Ensure get_compliance_trend was invoked with user_id for tenant A
                mock_trend.assert_called_once()
                call_kwargs = mock_trend.call_args[1]
                assert call_kwargs["user_id"] == "user-tenant-a-001"
                assert call_kwargs["user_id"] != "user-tenant-b-002"
        finally:
            app.dependency_overrides.clear()
