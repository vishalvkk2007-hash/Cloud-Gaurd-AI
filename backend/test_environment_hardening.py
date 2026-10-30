# ============================================================
# CloudGuardAI - Environment Hardening & Startup Validation Tests
# Phase 2: Configuration & Lifespan Validation Test Suite
# ============================================================

import importlib
import os
import unittest
from unittest.mock import patch

from app.core.config_validation import (
    validate_secret_key,
    get_external_id_salt,
    get_cloudguard_aws_account_id,
    validate_lifespan_environment,
    validate_frontend_url,
    normalize_origin,
    parse_cors_origins,
    DEFAULT_DEV_EXTERNAL_ID_SALT,
    DEFAULT_DEV_AWS_ACCOUNT_ID,
)
from app.models.aws_account import generate_external_id, verify_external_id_binding
from app.models.audit_log import (
    is_sensitive_audit_key,
    sanitize_audit_metadata,
    create_audit_log,
    EVENT_SCAN_COMPLETED,
)


class TestSecretKeyValidation(unittest.TestCase):
    """
    Validates SECRET_KEY rules:
    - In test mode: require a non-empty string.
    - Outside test mode: reject empty values and values shorter than 32 characters.
    """

    def test_test_mode_passes_with_non_empty_key(self):
        result = validate_secret_key(secret_key="short-test-key", app_env="test")
        self.assertEqual(result, "short-test-key")

    def test_test_mode_fails_with_empty_key(self):
        with self.assertRaises(ValueError) as ctx:
            validate_secret_key(secret_key="", app_env="test")
        self.assertIn("non-empty", str(ctx.exception))

    def test_test_mode_fails_with_whitespace_key(self):
        with self.assertRaises(ValueError) as ctx:
            validate_secret_key(secret_key="   ", app_env="test")
        self.assertIn("non-empty", str(ctx.exception))

    def test_outside_test_mode_fails_with_empty_key(self):
        for env in ["development", "production", "staging"]:
            with self.assertRaises(ValueError) as ctx:
                validate_secret_key(secret_key="", app_env=env)
            self.assertIn("required", str(ctx.exception))

    def test_outside_test_mode_fails_with_short_key(self):
        short_key = "less_than_32_characters_key"
        self.assertLess(len(short_key), 32)
        for env in ["development", "production", "staging"]:
            with self.assertRaises(ValueError) as ctx:
                validate_secret_key(secret_key=short_key, app_env=env)
            self.assertIn("too short", str(ctx.exception))

    def test_outside_test_mode_passes_with_32_or_more_chars(self):
        valid_32 = "a" * 32
        valid_64 = "b" * 64
        for env in ["development", "production"]:
            self.assertEqual(validate_secret_key(secret_key=valid_32, app_env=env), valid_32)
            self.assertEqual(validate_secret_key(secret_key=valid_64, app_env=env), valid_64)


class TestExternalIdSaltValidation(unittest.TestCase):
    """
    Validates EXTERNAL_ID_SALT rules:
    - Retains development/test default ('cloudguardai-external-id-secret-salt').
    - In production: strictly requires a non-empty salt that is NOT the default dev salt.
    """

    def test_dev_and_test_mode_uses_default_when_unset(self):
        for env in ["development", "test"]:
            salt = get_external_id_salt(salt="", app_env=env)
            self.assertEqual(salt, DEFAULT_DEV_EXTERNAL_ID_SALT)

    def test_dev_and_test_mode_returns_custom_salt_when_set(self):
        for env in ["development", "test"]:
            salt = get_external_id_salt(salt="custom-dev-salt", app_env=env)
            self.assertEqual(salt, "custom-dev-salt")

    def test_production_mode_fails_when_unset(self):
        with self.assertRaises(ValueError) as ctx:
            get_external_id_salt(salt="", app_env="production")
        self.assertIn("explicitly configured", str(ctx.exception))

    def test_production_mode_fails_when_default_dev_salt_used(self):
        with self.assertRaises(ValueError) as ctx:
            get_external_id_salt(salt=DEFAULT_DEV_EXTERNAL_ID_SALT, app_env="production")
        self.assertIn("default development salt", str(ctx.exception))

    def test_production_mode_passes_with_custom_salt(self):
        custom_salt = "super-secret-unique-production-salt-987"
        result = get_external_id_salt(salt=custom_salt, app_env="production")
        self.assertEqual(result, custom_salt)


class TestCloudGuardAwsAccountIdValidation(unittest.TestCase):
    """
    Validates CLOUDGUARDAI_AWS_ACCOUNT_ID rules:
    - Reads CLOUDGUARDAI_AWS_ACCOUNT_ID first.
    - Falls back to legacy misspelled CLOUDGUAARDAI_AWS_ACCOUNT_ID.
    - In dev/test: defaults to '123456789012' if neither is configured.
    - In production: rejects missing, non-12-digit, or fake default placeholder IDs.
    """

    def test_reads_primary_variable(self):
        result = get_cloudguard_aws_account_id(
            primary_id="222233334444",
            legacy_id="",
            app_env="development"
        )
        self.assertEqual(result, "222233334444")

    def test_falls_back_to_legacy_misspelled_variable(self):
        result = get_cloudguard_aws_account_id(
            primary_id="",
            legacy_id="555566667777",
            app_env="development"
        )
        self.assertEqual(result, "555566667777")

    def test_primary_takes_precedence_over_legacy(self):
        result = get_cloudguard_aws_account_id(
            primary_id="111122223333",
            legacy_id="999988887777",
            app_env="development"
        )
        self.assertEqual(result, "111122223333")

    def test_dev_and_test_mode_defaults_when_unset(self):
        for env in ["development", "test"]:
            result = get_cloudguard_aws_account_id(
                primary_id="",
                legacy_id="",
                app_env=env
            )
            self.assertEqual(result, DEFAULT_DEV_AWS_ACCOUNT_ID)

    def test_production_mode_fails_when_unset(self):
        with self.assertRaises(ValueError) as ctx:
            get_cloudguard_aws_account_id(primary_id="", legacy_id="", app_env="production")
        self.assertIn("must be configured in production", str(ctx.exception))

    def test_production_mode_fails_when_not_12_digits(self):
        invalid_ids = ["123", "12345678901", "1234567890123", "abcdefghijkl", "1234-5678-901"]
        for bad_id in invalid_ids:
            with self.assertRaises(ValueError) as ctx:
                get_cloudguard_aws_account_id(primary_id=bad_id, app_env="production")
            self.assertIn("12-digit numeric AWS account ID", str(ctx.exception))

    def test_production_mode_fails_when_fake_placeholder_used(self):
        fake_ids = ["123456789012", "000000000000", "111111111111", "999999999999"]
        for fake_id in fake_ids:
            with self.assertRaises(ValueError) as ctx:
                get_cloudguard_aws_account_id(primary_id=fake_id, app_env="production")
            self.assertIn("fake or default placeholder ID", str(ctx.exception))

    def test_production_mode_passes_with_valid_12_digit_id(self):
        valid_prod_id = "987654321098"
        result = get_cloudguard_aws_account_id(primary_id=valid_prod_id, app_env="production")
        self.assertEqual(result, valid_prod_id)


class TestLifespanEnvironmentValidation(unittest.TestCase):
    """
    Validates complete environment lifecycle validation in lifespan hook.
    """

    def test_lifespan_validation_succeeds_in_test_mode(self):
        with patch.dict(os.environ, {
            "APP_ENV": "test",
            "SECRET_KEY": "valid-test-key",
        }, clear=False):
            summary = validate_lifespan_environment()
            self.assertEqual(summary["environment"], "test")
            self.assertTrue(summary["external_id_salt_set"])

    def test_lifespan_validation_fails_in_production_if_salt_missing(self):
        with patch.dict(os.environ, {
            "APP_ENV": "production",
            "SECRET_KEY": "a" * 32,
            "EXTERNAL_ID_SALT": "",
            "CLOUDGUARDAI_AWS_ACCOUNT_ID": "987654321098",
        }, clear=False):
            with self.assertRaises(ValueError) as ctx:
                validate_lifespan_environment()
            self.assertIn("EXTERNAL_ID_SALT", str(ctx.exception))

    def test_lifespan_validation_fails_in_production_if_account_id_missing(self):
        with patch.dict(os.environ, {
            "APP_ENV": "production",
            "SECRET_KEY": "a" * 32,
            "EXTERNAL_ID_SALT": "secure-prod-salt-12345",
            "CLOUDGUARDAI_AWS_ACCOUNT_ID": "",
            "CLOUDGUAARDAI_AWS_ACCOUNT_ID": "",
        }, clear=False):
            with self.assertRaises(ValueError) as ctx:
                validate_lifespan_environment()
            self.assertIn("CLOUDGUARDAI_AWS_ACCOUNT_ID", str(ctx.exception))

    def test_lifespan_validation_succeeds_in_production_with_valid_config(self):
        with patch.dict(os.environ, {
            "APP_ENV": "production",
            "SECRET_KEY": "a" * 32,
            "EXTERNAL_ID_SALT": "secure-prod-salt-12345",
            "CLOUDGUARDAI_AWS_ACCOUNT_ID": "987654321098",
            "FRONTEND_URL": "https://app.cloudguard.ai",
        }, clear=False):
            summary = validate_lifespan_environment()
            self.assertEqual(summary["environment"], "production")
            self.assertEqual(summary["cloudguard_aws_account_id"], "987654321098")
            self.assertTrue(summary["frontend_url_configured"])


class TestExternalIdBindingIntegration(unittest.TestCase):
    """
    Validates generate_external_id and verify_external_id_binding integration.
    """

    def test_generate_and_verify_external_id(self):
        org_id = "org-test-tenant-123"
        ext_id = generate_external_id(org_id)
        self.assertTrue(ext_id.startswith("cg_org-test_"))
        self.assertTrue(verify_external_id_binding(ext_id, org_id))
        self.assertFalse(verify_external_id_binding(ext_id, "different-org"))

    def test_production_enforces_external_id_salt_during_generation(self):
        with patch.dict(os.environ, {
            "APP_ENV": "production",
            "EXTERNAL_ID_SALT": DEFAULT_DEV_EXTERNAL_ID_SALT,
        }, clear=False):
            with self.assertRaises(ValueError):
                generate_external_id("org-prod-123")


class TestFrontendUrlAndHardeningSecurity(unittest.TestCase):
    """
    Validates FRONTEND_URL production validation, logging redaction, and token safety.
    """

    def test_validate_frontend_url_dev_and_test_allows_localhost(self):
        from app.core.config_validation import validate_frontend_url
        for env in ["development", "test"]:
            url = validate_frontend_url("http://localhost:5173", app_env=env)
            self.assertEqual(url, "http://localhost:5173")

    def test_validate_frontend_url_production_rejects_localhost(self):
        from app.core.config_validation import validate_frontend_url
        with self.assertRaises(ValueError) as ctx:
            validate_frontend_url("http://localhost:5173", app_env="production")
        self.assertIn("insecure localhost origin in production", str(ctx.exception))

    def test_validate_frontend_url_production_allows_localhost_with_override(self):
        from app.core.config_validation import validate_frontend_url
        with patch.dict(os.environ, {"ALLOW_LOCALHOST_IN_PRODUCTION": "true"}):
            url = validate_frontend_url("http://localhost:5173", app_env="production")
            self.assertEqual(url, "http://localhost:5173")

    def test_validate_frontend_url_production_accepts_valid_domain(self):
        from app.core.config_validation import validate_frontend_url
        valid_prod_origin = "https://app.cloudguard.ai,https://admin.cloudguard.ai"
        url = validate_frontend_url(valid_prod_origin, app_env="production")
        self.assertEqual(url, valid_prod_origin)

    def test_logging_redacts_compound_and_custom_secrets(self):
        from app.core.logging_config import _sanitize
        test_payload = {
            "username": "admin",
            "secret_key": "raw_secret_value",
            "external_id_salt": "raw_salt_value",
            "gemini_api_key": "raw_ai_key",
            "razorpay_key_secret": "raw_razorpay_secret",
            "db_password": "raw_password",
            "safe_metadata": "public_data",
        }
        sanitized = _sanitize(test_payload)
        self.assertEqual(sanitized["username"], "admin")
        self.assertEqual(sanitized["safe_metadata"], "public_data")
        self.assertEqual(sanitized["secret_key"], "[REDACTED]")
        self.assertEqual(sanitized["external_id_salt"], "[REDACTED]")
        self.assertEqual(sanitized["gemini_api_key"], "[REDACTED]")
        self.assertEqual(sanitized["razorpay_key_secret"], "[REDACTED]")
        self.assertEqual(sanitized["db_password"], "[REDACTED]")

    def test_jwt_create_access_token_fails_safely_when_secret_key_empty(self):
        from app.utils.jwt_handler import create_access_token
        with patch("app.utils.jwt_handler.SECRET_KEY", ""):
            with self.assertRaises(RuntimeError) as ctx:
                create_access_token({"sub": "user-123"})
            self.assertIn("SECRET_KEY is not configured", str(ctx.exception))


class TestAuditMetadataSanitization(unittest.TestCase):
    """
    Validates audit metadata sanitization rules:
    - Drops compound keys ending in password, passwd, secret, token, api_key, private_key.
    - Drops compound keys containing salt.
    - Handles case-insensitivity, hyphens, and underscores.
    - Recursively sanitizes nested dictionaries, lists, and tuples.
    - Preserves harmless non-sensitive metadata.
    """

    def test_compound_keys_ending_with_sensitive_words_are_dropped(self):
        metadata = {
            "db_password": "super-secret-password",
            "database-password": "secret-pw-2",
            "USER_PASSWD": "user-pass",
            "client_secret": "oauth-client-secret-xyz",
            "app-secret": "top-secret",
            "auth_token": "bearer-token-123",
            "Refresh-Token": "refresh-token-456",
            "gemini_api_key": "ai-api-key-789",
            "external-apikey": "custom-key",
            "tls_private_key": "-----BEGIN RSA PRIVATE KEY-----",
            "ssh_privatekey": "-----BEGIN OPENSSH PRIVATE KEY-----",
            "normal_field": "keep-me",
        }
        sanitized = sanitize_audit_metadata(metadata)
        self.assertEqual(sanitized, {"normal_field": "keep-me"})

    def test_keys_containing_salt_are_dropped(self):
        metadata = {
            "external_id_salt": "some-salt-val",
            "user_salt": "user-salt-val",
            "salt_key": "salt-val-3",
            "Custom-Salt": "salt-val-4",
            "region": "us-east-1",
        }
        sanitized = sanitize_audit_metadata(metadata)
        self.assertEqual(sanitized, {"region": "us-east-1"})

    def test_recursive_nested_dictionaries_and_lists(self):
        nested_metadata = {
            "task_id": "task-001",
            "nested_config": {
                "admin_password": "sensitive_admin_pass",
                "timeout_seconds": 30,
                "deeply_nested": {
                    "api_secret": "deep_secret",
                    "safe_flag": True,
                },
            },
            "user_sessions": [
                {"user": "alice", "access_token": "token-a"},
                {"user": "bob", "access_token": "token-b"},
            ],
            "details_tuple": (
                {"client_secret": "tuple_secret", "action": "verify"},
                {"normal_key": "normal_val"},
            ),
        }
        sanitized = sanitize_audit_metadata(nested_metadata)
        self.assertEqual(sanitized["task_id"], "task-001")
        self.assertEqual(sanitized["nested_config"]["timeout_seconds"], 30)
        self.assertNotIn("admin_password", sanitized["nested_config"])
        self.assertEqual(sanitized["nested_config"]["deeply_nested"], {"safe_flag": True})
        self.assertEqual(
            sanitized["user_sessions"],
            [{"user": "alice"}, {"user": "bob"}]
        )
        self.assertEqual(
            sanitized["details_tuple"],
            [{"action": "verify"}, {"normal_key": "normal_val"}]
        )

    def test_harmless_metadata_not_accidentally_dropped(self):
        harmless = {
            "resource_id": "arn:aws:s3:::my-bucket",
            "service": "s3",
            "region": "us-east-1",
            "token_count": 1500,
            "token_limit": 5000,
            "password_policy_name": "CIS-Compliant-Policy",
            "secret_scanning_enabled": True,
            "duration_seconds": 4.52,
            "findings_count": 12,
            "action_id": "S3_ENABLE_BLOCK_PUBLIC_ACCESS",
            "status": "COMPLETED",
        }
        sanitized = sanitize_audit_metadata(harmless)
        self.assertEqual(sanitized, harmless)

    def test_create_audit_log_metadata_sanitization_integration(self):
        event = create_audit_log(
            user_id="user-test-456",
            event_type=EVENT_SCAN_COMPLETED,
            action="SCAN_EXECUTION",
            metadata={
                "db_password": "raw_db_pass",
                "client_secret": "raw_client_secret",
                "resource_id": "s3-bucket-123",
                "token_count": 42,
            },
        )
        metadata = event.get("metadata", {})
        self.assertNotIn("db_password", metadata)
        self.assertNotIn("client_secret", metadata)
        self.assertEqual(metadata.get("resource_id"), "s3-bucket-123")
        self.assertEqual(metadata.get("token_count"), 42)


class TestCorsOriginNormalization(unittest.TestCase):
    """
    Validates URL-parsed strict CORS origin normalization:
    - Normalizes trailing slashes.
    - Preserves valid comma-separated origins.
    - Rejects invalid schemes, embedded credentials, paths, query strings, and fragments.
    - Enforces fail-closed behavior when unset in production.
    - Enforces localhost rejection in production unless explicitly overridden.
    """

    def test_trailing_slashes_normalized(self):
        normalized = normalize_origin("https://app.cloudguard.ai/")
        self.assertEqual(normalized, "https://app.cloudguard.ai")

        multi = validate_frontend_url(
            "https://app.cloudguard.ai/, https://admin.cloudguard.ai:8443/",
            app_env="production"
        )
        self.assertEqual(
            multi,
            "https://app.cloudguard.ai,https://admin.cloudguard.ai:8443"
        )

    def test_parse_cors_origins_splits_and_normalizes(self):
        origins = parse_cors_origins(
            "https://app.cloudguard.ai/, https://admin.cloudguard.ai/",
            app_env="production"
        )
        self.assertEqual(
            origins,
            ["https://app.cloudguard.ai", "https://admin.cloudguard.ai"]
        )

    def test_empty_origin_fails_closed_in_production(self):
        self.assertEqual(validate_frontend_url("", app_env="production"), "")
        self.assertEqual(parse_cors_origins("", app_env="production"), [])

    def test_invalid_schemes_rejected(self):
        for bad_url in ["ftp://app.cloudguard.ai", "javascript:alert(1)", "file:///tmp", "//app.cloudguard.ai"]:
            with self.assertRaises(ValueError) as ctx:
                normalize_origin(bad_url)
            self.assertIn("scheme", str(ctx.exception).lower())

    def test_embedded_credentials_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            normalize_origin("https://user:password@app.cloudguard.ai")
        self.assertIn("credentials", str(ctx.exception).lower())

    def test_paths_rejected(self):
        for bad_path in ["https://app.cloudguard.ai/api", "https://app.cloudguard.ai/login/callback"]:
            with self.assertRaises(ValueError) as ctx:
                normalize_origin(bad_path)
            self.assertIn("path", str(ctx.exception).lower())

    def test_query_strings_and_fragments_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            normalize_origin("https://app.cloudguard.ai?session=123")
        self.assertIn("query string", str(ctx.exception).lower())

        with self.assertRaises(ValueError) as ctx:
            normalize_origin("https://app.cloudguard.ai#dashboard")
        self.assertIn("fragment", str(ctx.exception).lower())

    def test_production_rejects_localhost_variants_unless_override_set(self):
        localhost_variants = [
            "http://localhost:5173",
            "http://localhost:5173/",
            "http://127.0.0.1:5173",
            "http://[::1]:5173",
        ]
        for url in localhost_variants:
            with self.assertRaises(ValueError) as ctx:
                validate_frontend_url(url, app_env="production")
            self.assertIn("insecure localhost origin", str(ctx.exception).lower())

        # Test explicit override
        with patch.dict(os.environ, {"ALLOW_LOCALHOST_IN_PRODUCTION": "true"}):
            for url in localhost_variants:
                res = validate_frontend_url(url, app_env="production")
                self.assertTrue(res.startswith("http://"))


class TestAwsRegionPrecedence(unittest.TestCase):
    """
    Validates DEFAULT_AWS_REGION > AWS_DEFAULT_REGION > 'ap-south-1' fallback precedence,
    safely accounting for module-level environment binding via module reloading.
    """

    @classmethod
    def tearDownClass(cls):
        # Restore module state cleanly
        with patch.dict(os.environ, {}, clear=False):
            import app.services.aws_connection as aws_conn
            importlib.reload(aws_conn)

    def test_default_aws_region_takes_precedence_over_aws_default_region(self):
        with patch.dict(os.environ, {
            "DEFAULT_AWS_REGION": "eu-west-1",
            "AWS_DEFAULT_REGION": "us-east-1",
        }):
            import app.services.aws_connection as aws_conn
            reloaded = importlib.reload(aws_conn)
            self.assertEqual(reloaded.resolve_default_aws_region(), "eu-west-1")
            self.assertEqual(reloaded.DEFAULT_REGION, "eu-west-1")

    def test_fallback_to_aws_default_region_when_default_aws_region_empty(self):
        with patch.dict(os.environ, {
            "DEFAULT_AWS_REGION": "",
            "AWS_DEFAULT_REGION": "us-east-2",
        }):
            import app.services.aws_connection as aws_conn
            reloaded = importlib.reload(aws_conn)
            self.assertEqual(reloaded.resolve_default_aws_region(), "us-east-2")
            self.assertEqual(reloaded.DEFAULT_REGION, "us-east-2")

    def test_fallback_to_hardcoded_default_when_both_unset(self):
        with patch.dict(os.environ, {
            "DEFAULT_AWS_REGION": "",
            "AWS_DEFAULT_REGION": "",
        }):
            import app.services.aws_connection as aws_conn
            reloaded = importlib.reload(aws_conn)
            self.assertEqual(reloaded.resolve_default_aws_region(), "ap-south-1")
            self.assertEqual(reloaded.DEFAULT_REGION, "ap-south-1")


class TestPdfReportGenerationHardening(unittest.TestCase):
    """
    Offline regression tests for hardened PDF generation:
    - Masks IAM access key resource identifiers (e.g. AKIA****XXXX, ASIA****XXXX).
    - Retains non-sensitive cloud resource identifiers (e.g. S3 buckets, EC2 instances, VPCs).
    - Preserves internal finding objects and resource IDs required for scanning, auditing, and authorization.
    """

    def test_mask_iam_access_key_id_direct(self):
        from app.services.pdf_service import mask_iam_access_key_id

        # Standard 20-character AKIA and ASIA keys
        self.assertEqual(
            mask_iam_access_key_id("AKIAIOSFODNN7EXAMPLE"),
            "AKIA****MPLE",
        )
        self.assertEqual(
            mask_iam_access_key_id("ASIAIOSFODNN7EXAMPLE"),
            "ASIA****MPLE",
        )

        # Embedded inside string/context
        self.assertEqual(
            mask_iam_access_key_id("Active key AKIA1234567890ABCDEF requires rotation"),
            "Active key AKIA****CDEF requires rotation",
        )

        # Preserves non-sensitive resource identifiers
        non_sensitive = [
            "my-production-data-bucket",
            "i-0123456789abcdef0",
            "vpc-0a1b2c3d4e5f67890",
            "sg-0123456789abcdef0",
            "db-production-postgres",
            "arn:aws:iam::123456789012:role/SecurityAuditRole",
            "cloudguard-assessment-log",
        ]
        for item in non_sensitive:
            self.assertEqual(mask_iam_access_key_id(item), item)

        # Null / empty handling
        self.assertEqual(mask_iam_access_key_id(None), "N/A")
        self.assertEqual(mask_iam_access_key_id(""), "N/A")
        self.assertEqual(mask_iam_access_key_id(None, default=""), "")

    def test_generate_pdf_masks_iam_keys_and_preserves_internal_data(self):
        import zlib
        import re
        from pathlib import Path
        from app.services.pdf_service import generate_pdf

        raw_iam_key = "AKIAIOSFODNN7EXAMPLE"
        masked_iam_key = "AKIA****MPLE"
        s3_bucket_name = "corp-confidential-vault-2026"
        ec2_instance_id = "i-0987654321fedcba0"

        scan_data = {
            "scan_id": "test-pdf-masking-scan",
            "account_id": "acc-pdf-audit",
            "aws_account_id": "123456789012",
            "created_at": "2026-10-28T10:00:00Z",
            "status": "completed",
            "posture_score": 75,
            "risk_score": 25,
            "findings": [
                {
                    "finding_id": "f-iam-key-1",
                    "service": "IAM",
                    "severity": "LOW",
                    "issue": "IAM access key is active.",
                    "resource": raw_iam_key,
                    "description": f"IAM access key {raw_iam_key} is active.",
                    "recommendation": "Review the access key regularly and rotate when needed.",
                    "evidence": {"access_key_id": raw_iam_key, "status": "Active"},
                },
                {
                    "finding_id": "f-s3-1",
                    "service": "S3",
                    "severity": "HIGH",
                    "issue": "S3 Block Public Access is disabled.",
                    "resource": s3_bucket_name,
                    "description": f"Bucket {s3_bucket_name} has public access block disabled.",
                    "recommendation": "Enable S3 block public access.",
                },
                {
                    "finding_id": "f-ec2-1",
                    "service": "EC2",
                    "severity": "MEDIUM",
                    "issue": "EC2 instance volume unencrypted.",
                    "resource": ec2_instance_id,
                    "description": f"Instance {ec2_instance_id} root volume is unencrypted.",
                    "recommendation": "Enable EBS encryption by default.",
                },
            ],
            "summary": {
                "total_findings": 3,
                "critical": 0,
                "high": 1,
                "medium": 1,
                "low": 1,
            },
        }

        pdf_path = generate_pdf(scan_data)
        try:
            self.assertIsNotNone(pdf_path)
            self.assertTrue(Path(pdf_path).exists())

            # Read PDF and extract all text streams (handling ASCII85 + Flate compression)
            import base64

            with open(pdf_path, "rb") as f:
                pdf_bytes = f.read()

            extracted_chunks = [pdf_bytes]
            for raw_stream in re.findall(rb"stream\r?\n(.*?)endstream", pdf_bytes, re.DOTALL):
                raw = raw_stream.strip()
                # 1. Try ASCII85 + zlib (ReportLab default for text streams)
                try:
                    a85_input = raw
                    if not a85_input.startswith(b"<~"):
                        a85_input = b"<~" + a85_input
                    if not a85_input.endswith(b"~>"):
                        a85_input = a85_input + b"~>"
                    a85 = base64.a85decode(a85_input, adobe=True)
                    decomp = zlib.decompress(a85)
                    extracted_chunks.append(decomp)
                    continue
                except Exception:
                    pass

                # 2. Try raw zlib
                try:
                    decomp = zlib.decompress(raw)
                    extracted_chunks.append(decomp)
                    continue
                except Exception:
                    pass

            text_content = b" ".join(extracted_chunks).decode("latin-1", errors="replace")

            # 1. The raw unmasked IAM key MUST NOT appear anywhere in the generated PDF text
            self.assertNotIn(
                raw_iam_key,
                text_content,
                "Raw IAM access key leaked into generated PDF output!",
            )

            # 2. The masked IAM key MUST appear in the generated PDF text
            self.assertIn(
                masked_iam_key,
                text_content,
                "Masked IAM access key was not found in generated PDF output!",
            )

            # 3. Non-sensitive identifiers MUST be preserved verbatim in the PDF
            self.assertIn(
                s3_bucket_name,
                text_content,
                "Non-sensitive S3 bucket name was improperly modified or omitted!",
            )
            self.assertIn(
                ec2_instance_id,
                text_content,
                "Non-sensitive EC2 instance ID was improperly modified or omitted!",
            )

            # 4. Critical verification: internal finding objects MUST retain their unmasked resource IDs
            #    for scanning, auditing, and authorization systems
            self.assertEqual(
                scan_data["findings"][0]["resource"],
                raw_iam_key,
                "Internal finding resource was mutated in-place by report generator!",
            )
            self.assertEqual(
                scan_data["findings"][0]["evidence"]["access_key_id"],
                raw_iam_key,
                "Internal finding evidence was mutated in-place by report generator!",
            )

        finally:
            if pdf_path and Path(pdf_path).exists():
                try:
                    os.remove(pdf_path)
                except Exception:
                    pass



