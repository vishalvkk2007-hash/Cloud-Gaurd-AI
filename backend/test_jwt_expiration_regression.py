# ============================================================
# CloudGuardAI - JWT Expiration & Datetime Regression Tests
# Phase 4 Validation Suite
# ============================================================

import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from jose import jwt, ExpiredSignatureError
from fastapi import HTTPException

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_NAME", "cloudguardai_test")

from app.utils.jwt_handler import (
    create_access_token,
    get_access_token_expire_minutes,
    DEFAULT_EXPIRE_MINUTES,
    SECRET_KEY,
    ALGORITHM,
)
from app.middleware.auth_middleware import verify_token


class TestJWTExpirationRegression(unittest.TestCase):
    """
    Regression test suite for JWT creation, expiration configuration,
    timezone-aware UTC handling, and authentication validation.
    """

    def setUp(self):
        self.test_payload = {
            "sub": "user-test-123",
            "email": "analyst@cloudguard.ai",
            "role": "analyst",
            "organization_id": "org-alpha-999",
        }

    def test_default_expire_minutes_is_60(self):
        """When ACCESS_TOKEN_EXPIRE_MINUTES is unset, default is 60 minutes."""
        with patch.dict(os.environ, {}, clear=True):
            minutes = get_access_token_expire_minutes()
            self.assertEqual(minutes, DEFAULT_EXPIRE_MINUTES)
            self.assertEqual(minutes, 60)

    def test_custom_expire_minutes_from_env_respected(self):
        """Configured ACCESS_TOKEN_EXPIRE_MINUTES values are respected."""
        for val in ["15", "120", "1440"]:
            with self.subTest(val=val), patch.dict(os.environ, {"ACCESS_TOKEN_EXPIRE_MINUTES": val}):
                minutes = get_access_token_expire_minutes()
                self.assertEqual(minutes, int(val))

    def test_invalid_expire_minutes_safely_falls_back_to_default(self):
        """Malformed or negative ACCESS_TOKEN_EXPIRE_MINUTES falls back to 60."""
        for bad_val in ["invalid_number", "-30", "0", "   ", ""]:
            with self.subTest(bad_val=bad_val), patch.dict(os.environ, {"ACCESS_TOKEN_EXPIRE_MINUTES": bad_val}):
                minutes = get_access_token_expire_minutes()
                self.assertEqual(minutes, 60)

    def test_create_access_token_uses_timezone_aware_expiration(self):
        """Generated token exp claim is in UTC and matches configured lifetime."""
        with patch.dict(os.environ, {"ACCESS_TOKEN_EXPIRE_MINUTES": "30"}):
            before = datetime.now(timezone.utc)
            token = create_access_token(self.test_payload)
            after = datetime.now(timezone.utc)

            decoded = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
            exp_timestamp = decoded.get("exp")
            self.assertIsNotNone(exp_timestamp)

            exp_dt = datetime.fromtimestamp(exp_timestamp, tz=timezone.utc)
            expected_min = before + timedelta(minutes=30)
            expected_max = after + timedelta(minutes=30)

            self.assertGreaterEqual(exp_dt, expected_min - timedelta(seconds=2))
            self.assertLessEqual(exp_dt, expected_max + timedelta(seconds=2))

    def test_explicit_expires_delta_takes_precedence(self):
        """Explicit expires_delta parameter overrides environment setting."""
        with patch.dict(os.environ, {"ACCESS_TOKEN_EXPIRE_MINUTES": "1440"}):
            before = datetime.now(timezone.utc)
            custom_delta = timedelta(minutes=45)
            token = create_access_token(self.test_payload, expires_delta=custom_delta)

            decoded = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
            exp_timestamp = decoded["exp"]
            exp_dt = datetime.fromtimestamp(exp_timestamp, tz=timezone.utc)

            self.assertAlmostEqual(
                (exp_dt - before).total_seconds(),
                45 * 60,
                delta=5,
            )

    def test_token_preserves_all_claims(self):
        """Decoded token preserves subject, email, role, and organization_id."""
        token = create_access_token(self.test_payload)
        decoded = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

        self.assertEqual(decoded["sub"], "user-test-123")
        self.assertEqual(decoded["email"], "analyst@cloudguard.ai")
        self.assertEqual(decoded["role"], "analyst")
        self.assertEqual(decoded["organization_id"], "org-alpha-999")

    def test_expired_token_rejected_by_verify_token(self):
        """Tokens past expiration raise 401 Invalid or Expired Token."""
        # Create token already expired in the past
        past_delta = timedelta(minutes=-10)
        expired_token = create_access_token(self.test_payload, expires_delta=past_delta)

        # Confirm python-jose decode raises ExpiredSignatureError directly
        with self.assertRaises(ExpiredSignatureError):
            jwt.decode(expired_token, SECRET_KEY, algorithms=[ALGORITHM])

        # Confirm auth middleware returns HTTP 401
        mock_request = MagicMock()
        mock_credentials = MagicMock()
        mock_credentials.credentials = expired_token

        with self.assertRaises(HTTPException) as ctx:
            verify_token(request=mock_request, credentials=mock_credentials)

        self.assertEqual(ctx.exception.status_code, 401)
        self.assertIn("expired", ctx.exception.detail.lower())

    def test_valid_token_accepted_by_verify_token(self):
        """Valid active token is successfully decoded and user state is populated."""
        active_token = create_access_token(self.test_payload)

        mock_request = MagicMock()
        mock_credentials = MagicMock()
        mock_credentials.credentials = active_token

        payload = verify_token(request=mock_request, credentials=mock_credentials)
        self.assertEqual(payload["email"], "analyst@cloudguard.ai")
        self.assertEqual(payload["role"], "analyst")
        self.assertEqual(mock_request.state.user["organization_id"], "org-alpha-999")


if __name__ == "__main__":
    unittest.main()
