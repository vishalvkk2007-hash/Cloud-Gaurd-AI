# ============================================================
# CloudGuardAI - Unit & Integration Tests for Gemini Remediation Flow
# Verifies:
#  1. Configurable GEMINI_MODEL defaulting to gemini-3.8-flash
#  2. IAM AdministratorAccess finding structured recommendation flow
#  3. Advisory-only guarantee (no automatic AWS modification)
#  4. Deterministic fallback on API errors, timeouts, or malformed JSON
#  5. Compatibility re-export in app.services.gemini_secure
# ============================================================

import os
import unittest
from unittest.mock import MagicMock, patch

from bson import ObjectId

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_NAME", "cloudguardai_test")

from app.ai.gemini_secure import (
    DEFAULT_GEMINI_MODEL,
    _call_gemini_with_timeout,
    generate_raw_text,
)
from app.services.ai_remediation_proposer import (
    _is_iam_admin_finding,
    _build_iam_admin_structured_recommendation,
    parse_model_output,
    propose_ai_remediation,
)


class TestGeminiModelConfiguration(unittest.TestCase):
    """Verify GEMINI_MODEL environment variable configuration and defaults."""

    def test_default_model_is_gemini_3_8_flash(self):
        """Default model configuration must be gemini-3.8-flash."""
        self.assertEqual(DEFAULT_GEMINI_MODEL, "gemini-3.8-flash")

    @patch("app.ai.gemini_secure._get_client")
    def test_call_gemini_uses_configured_model(self, mock_get_client):
        """_call_gemini_with_timeout must pass the configured GEMINI_MODEL to client.models.generate_content."""
        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.text = '{"status": "ok"}'
        mock_client.models.generate_content.return_value = mock_response
        mock_get_client.return_value = mock_client

        with patch.dict(os.environ, {"GEMINI_MODEL": "gemini-3.8-flash"}):
            result = _call_gemini_with_timeout("Test prompt")
            self.assertEqual(result, '{"status": "ok"}')
            mock_client.models.generate_content.assert_called_once()
            call_kwargs = mock_client.models.generate_content.call_args[1]
            self.assertEqual(call_kwargs["model"], "gemini-3.8-flash")

    @patch("app.ai.gemini_secure._get_client")
    def test_call_gemini_respects_custom_model_env(self, mock_get_client):
        """Custom GEMINI_MODEL override in environment variable is respected."""
        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.text = '{"status": "custom"}'
        mock_client.models.generate_content.return_value = mock_response
        mock_get_client.return_value = mock_client

        with patch.dict(os.environ, {"GEMINI_MODEL": "gemini-custom-enterprise"}):
            result = _call_gemini_with_timeout("Test prompt")
            self.assertEqual(result, '{"status": "custom"}')
            mock_client.models.generate_content.assert_called_once()
            call_kwargs = mock_client.models.generate_content.call_args[1]
            self.assertEqual(call_kwargs["model"], "gemini-custom-enterprise")

    def test_services_gemini_secure_shim_reexports(self):
        """Verify backend/app/services/gemini_secure.py re-exports app.ai.gemini_secure."""
        import app.services.gemini_secure as shim
        self.assertTrue(hasattr(shim, "generate_raw_text"))
        self.assertTrue(hasattr(shim, "ask_gemini"))
        self.assertTrue(hasattr(shim, "sanitize_external_data"))
        self.assertTrue(hasattr(shim, "DEFAULT_GEMINI_MODEL"))
        self.assertEqual(shim.DEFAULT_GEMINI_MODEL, "gemini-3.8-flash")


class TestIAMAdministratorAccessRemediationFlow(unittest.TestCase):
    """Verify structured recommendation, fallback, and advisory nature for IAM AdministratorAccess."""

    def setUp(self):
        self.user_id = str(ObjectId())
        self.org_id = "org-gemini-test-1"
        self.account_id = str(ObjectId())
        self.aws_account_id = "123456789012"
        self.finding_id = "finding-iam-admin-1"

        self.iam_admin_finding = {
            "_id": self.finding_id,
            "finding_id": self.finding_id,
            "user_id": self.user_id,
            "organization_id": self.org_id,
            "account_id": self.account_id,
            "aws_account_id": self.aws_account_id,
            "service": "IAM",
            "resource_type": "IAM User Policy",
            "resource": "sec-ops-admin",
            "user": "sec-ops-admin",
            "policy": "AdministratorAccess",
            "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
            "severity": "CRITICAL",
            "status": "OPEN",
            "issue": "IAM user has the AWS AdministratorAccess managed policy.",
            "description": "IAM principal has full administrative privileges via AdministratorAccess.",
            "recommendation": "Replace full administrator access with narrowly scoped permissions.",
        }

        self.connected_account = {
            "_id": ObjectId(self.account_id),
            "organization_id": self.org_id,
            "user_id": self.user_id,
            "account_id": self.account_id,
            "aws_account_id": self.aws_account_id,
            "status": "connected",
        }

    def test_is_iam_admin_finding_detection(self):
        """Verify _is_iam_admin_finding correctly identifies AdministratorAccess findings."""
        self.assertTrue(_is_iam_admin_finding(self.iam_admin_finding))

        non_admin_finding = {
            "service": "EC2",
            "resource_type": "EC2 Instance",
            "issue": "EC2 instance with public IP address",
            "description": "Instance has public internet route.",
        }
        self.assertFalse(_is_iam_admin_finding(non_admin_finding))

    def test_build_iam_admin_structured_recommendation_contains_all_7_fields(self):
        """Structured recommendation must contain all 7 required dimensions."""
        rec = _build_iam_admin_structured_recommendation(self.iam_admin_finding)
        required_keys = {
            "issue",
            "affected_resource",
            "risk",
            "proposed_least_privilege_approach",
            "prerequisites",
            "verification_steps",
            "rollback_considerations",
        }
        self.assertTrue(required_keys.issubset(set(rec.keys())))
        self.assertIn("AdministratorAccess", rec["issue"])
        self.assertEqual(rec["affected_resource"], "sec-ops-admin")
        self.assertIn("blast radius", rec["risk"].lower())
        self.assertIn("detach", rec["proposed_least_privilege_approach"].lower())
        self.assertIn("cloudtrail", rec["prerequisites"].lower())
        self.assertIn("verify", rec["verification_steps"].lower())
        self.assertIn("attach-user-policy", rec["rollback_considerations"].lower())

    @patch("app.services.ai_remediation_proposer.get_finding")
    @patch("app.services.ai_remediation_proposer.get_account")
    @patch("app.services.ai_remediation_proposer.generate_raw_text")
    @patch("app.services.ai_remediation_proposer.record_remediation_event")
    def test_propose_ai_remediation_iam_admin_success(
        self, mock_audit, mock_gemini, mock_account, mock_finding
    ):
        """When Gemini succeeds, returns structured recommendation without automatic AWS execution."""
        mock_finding.return_value = self.iam_admin_finding
        mock_account.return_value = self.connected_account
        mock_gemini.return_value = """{
            "action_id": null,
            "rationale": "AdministratorAccess cannot be removed automatically to avoid breaking production operations.",
            "confidence": 0.95,
            "risk_notes": "Immediate blast radius is total account compromise.",
            "structured_recommendation": {
                "issue": "IAM user sec-ops-admin has full administrative privileges.",
                "affected_resource": "sec-ops-admin",
                "risk": "Account takeover if credentials leak.",
                "proposed_least_privilege_approach": "Detach AdministratorAccess and attach custom scoped policy.",
                "prerequisites": "Audit CloudTrail event history over past 90 days.",
                "verification_steps": "Test user operations with scoped policy and monitor AccessDenied errors.",
                "rollback_considerations": "Emergency attach command ready in change control."
            }
        }"""

        result = propose_ai_remediation(
            finding_id=self.finding_id,
            user_id=self.user_id,
            organization_id=self.org_id,
            role="admin",
        )

        self.assertEqual(result["status"], "no_action")
        self.assertFalse(result["created"])
        self.assertIsNone(result["action_id"])
        self.assertEqual(result["confidence"], 0.95)
        self.assertIn("structured_recommendation", result)
        rec = result["structured_recommendation"]
        self.assertEqual(rec["affected_resource"], "sec-ops-admin")
        self.assertIn("CloudTrail", rec["prerequisites"])
        self.assertTrue(result.get("advisory_only"))
        mock_audit.assert_called_once()

    @patch("app.services.ai_remediation_proposer.get_finding")
    @patch("app.services.ai_remediation_proposer.get_account")
    @patch("app.services.ai_remediation_proposer.generate_raw_text")
    @patch("app.services.ai_remediation_proposer.record_remediation_event")
    def test_propose_ai_remediation_iam_admin_fallback_on_gemini_error(
        self, mock_audit, mock_gemini, mock_account, mock_finding
    ):
        """When Gemini API fails (e.g. 404 NOT_FOUND or timeout), falls back gracefully rather than crashing."""
        mock_finding.return_value = self.iam_admin_finding
        mock_account.return_value = self.connected_account
        mock_gemini.side_effect = RuntimeError("404 NOT_FOUND: models/gemini-2.0-flash is no longer available.")

        result = propose_ai_remediation(
            finding_id=self.finding_id,
            user_id=self.user_id,
            organization_id=self.org_id,
            role="admin",
        )

        # Must NOT raise exception; returns safe deterministic fallback
        self.assertEqual(result["status"], "no_action")
        self.assertFalse(result["created"])
        self.assertIsNone(result["action_id"])
        self.assertGreaterEqual(result["confidence"], 0.6)
        self.assertIn("structured_recommendation", result)
        rec = result["structured_recommendation"]
        self.assertEqual(rec["affected_resource"], "sec-ops-admin")
        self.assertIn("AdministratorAccess", rec["issue"])
        self.assertIn("proposed_least_privilege_approach", rec)
        self.assertIn("rollback_considerations", rec)
        self.assertTrue(result.get("advisory_only"))

    @patch("app.services.ai_remediation_proposer.get_finding")
    @patch("app.services.ai_remediation_proposer.get_account")
    @patch("app.services.ai_remediation_proposer.generate_raw_text")
    @patch("app.services.ai_remediation_proposer.record_remediation_event")
    def test_propose_ai_remediation_iam_admin_fallback_on_malformed_json(
        self, mock_audit, mock_gemini, mock_account, mock_finding
    ):
        """When Gemini returns invalid JSON, falls back gracefully with structured recommendation."""
        mock_finding.return_value = self.iam_admin_finding
        mock_account.return_value = self.connected_account
        mock_gemini.return_value = "Non-JSON conversational response from model"

        result = propose_ai_remediation(
            finding_id=self.finding_id,
            user_id=self.user_id,
            organization_id=self.org_id,
            role="admin",
        )

        self.assertEqual(result["status"], "no_action")
        self.assertFalse(result["created"])
        self.assertIn("structured_recommendation", result)
        rec = result["structured_recommendation"]
        self.assertEqual(rec["affected_resource"], "sec-ops-admin")


if __name__ == "__main__":
    unittest.main()
