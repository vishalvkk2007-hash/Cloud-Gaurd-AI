# ============================================================
# CloudGuardAI - Environment & Configuration Validation
# Phase 2: Environment Hardening
# ============================================================

from __future__ import annotations

import logging
import os
import re
from typing import Any, Dict, Optional, Set

logger = logging.getLogger("cloudguardai.config")

DEFAULT_DEV_EXTERNAL_ID_SALT = "cloudguardai-external-id-secret-salt"
DEFAULT_DEV_AWS_ACCOUNT_ID = "123456789012"
FAKE_PLACEHOLDER_AWS_ACCOUNT_IDS: Set[str] = {
    "123456789012",
    "000000000000",
    "111111111111",
    "999999999999",
}


def validate_secret_key(
    secret_key: Optional[str] = None,
    app_env: Optional[str] = None,
) -> str:
    """
    Validate the JWT secret key according to environment mode.

    Rules:
    - In test mode: require a non-empty string.
    - Outside test mode: reject empty values and values shorter than 32 characters.
    """
    raw_key = secret_key
    if raw_key is None:
        raw_key = os.getenv("SECRET_KEY") or os.getenv("JWT_SECRET_KEY") or ""
    key = str(raw_key).strip()

    env = (app_env if app_env is not None else os.getenv("APP_ENV", "development")).strip().lower()
    is_test = env in ("test", "testing")

    if is_test:
        if not key:
            raise ValueError("SECRET_KEY must be configured and non-empty in test mode.")
        return key

    if not key:
        raise ValueError("SECRET_KEY is required and cannot be empty.")

    if len(key) < 32:
        raise ValueError(
            f"SECRET_KEY is too short ({len(key)} characters); must be at least 32 characters for security."
        )

    return key


def get_external_id_salt(
    salt: Optional[str] = None,
    app_env: Optional[str] = None,
) -> str:
    """
    Retrieve and validate EXTERNAL_ID_SALT.

    Rules:
    - Retains development/test default ('cloudguardai-external-id-secret-salt').
    - In production: strictly requires a non-empty salt that is NOT the default dev salt.
    """
    raw_salt = salt
    if raw_salt is None:
        raw_salt = os.getenv("EXTERNAL_ID_SALT", "")
    resolved_salt = str(raw_salt).strip()

    env = (app_env if app_env is not None else os.getenv("APP_ENV", "development")).strip().lower()

    if env == "production":
        if not resolved_salt:
            raise ValueError(
                "EXTERNAL_ID_SALT must be explicitly configured with a secure, unique value in production."
            )
        if resolved_salt == DEFAULT_DEV_EXTERNAL_ID_SALT:
            raise ValueError(
                "EXTERNAL_ID_SALT cannot use the default development salt in production."
            )
        return resolved_salt

    return resolved_salt or DEFAULT_DEV_EXTERNAL_ID_SALT


def get_cloudguard_aws_account_id(
    primary_id: Optional[str] = None,
    legacy_id: Optional[str] = None,
    app_env: Optional[str] = None,
) -> str:
    """
    Retrieve and validate CloudGuardAI's own AWS account ID.

    Rules:
    - Reads CLOUDGUARDAI_AWS_ACCOUNT_ID first.
    - Falls back to legacy misspelled CLOUDGUAARDAI_AWS_ACCOUNT_ID.
    - In dev/test: defaults to '123456789012' if neither is configured.
    - In production: rejects missing, non-12-digit, or fake default placeholder IDs.
    """
    primary = str(
        primary_id
        if primary_id is not None
        else os.getenv("CLOUDGUARDAI_AWS_ACCOUNT_ID", "")
    ).strip()

    legacy = str(
        legacy_id
        if legacy_id is not None
        else os.getenv("CLOUDGUAARDAI_AWS_ACCOUNT_ID", "")
    ).strip()

    account_id = primary or legacy
    env = (app_env if app_env is not None else os.getenv("APP_ENV", "development")).strip().lower()

    if env == "production":
        if not account_id:
            raise ValueError(
                "CLOUDGUARDAI_AWS_ACCOUNT_ID must be configured in production."
            )
        if not re.match(r"^\d{12}$", account_id):
            raise ValueError(
                f"CLOUDGUARDAI_AWS_ACCOUNT_ID must be a 12-digit numeric AWS account ID, got '{account_id}'."
            )
        if account_id in FAKE_PLACEHOLDER_AWS_ACCOUNT_IDS:
            raise ValueError(
                f"CLOUDGUARDAI_AWS_ACCOUNT_ID cannot be a fake or default placeholder ID in production ('{account_id}')."
            )
        return account_id

    return account_id or DEFAULT_DEV_AWS_ACCOUNT_ID


from urllib.parse import urlsplit


def normalize_origin(origin: str, app_env: str = "development") -> str:
    """
    Safely validate and normalize a single CORS origin.
    - Strips whitespace and trailing slashes.
    - Enforces scheme is 'http' or 'https'.
    - Rejects embedded credentials (user:pass).
    - Rejects paths (other than empty or root '/'), query strings, and fragments.
    - In production, rejects localhost/127.0.0.1 origins unless ALLOW_LOCALHOST_IN_PRODUCTION=true.
    """
    raw = str(origin or "").strip()
    if not raw:
        raise ValueError("CORS origin cannot be empty.")

    parsed = urlsplit(raw)

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"Invalid CORS origin scheme '{parsed.scheme}'; only 'http' and 'https' are allowed ('{raw}')."
        )

    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise ValueError(
            f"CORS origin cannot contain embedded credentials ('{raw}')."
        )

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(
            f"CORS origin must contain a valid host ('{raw}')."
        )
    hostname = hostname.lower()

    if parsed.path not in ("", "/"):
        raise ValueError(
            f"CORS origin cannot contain a path component ('{parsed.path}' in '{raw}')."
        )

    if parsed.query:
        raise ValueError(
            f"CORS origin cannot contain a query string ('{raw}')."
        )

    if parsed.fragment:
        raise ValueError(
            f"CORS origin cannot contain a fragment ('{raw}')."
        )

    env = app_env.strip().lower()
    if env == "production":
        allow_localhost = os.getenv("ALLOW_LOCALHOST_IN_PRODUCTION", "false").strip().lower() in ("true", "1", "yes")
        if not allow_localhost:
            if hostname in ("localhost", "127.0.0.1", "::1") or hostname.endswith(".localhost"):
                raise ValueError(
                    f"FRONTEND_URL contains insecure localhost origin in production ('{raw}'). "
                    "Configure a valid production origin or set ALLOW_LOCALHOST_IN_PRODUCTION=true if intentional."
                )

    port = parsed.port
    port_part = ""
    if port is not None:
        if (scheme == "http" and port != 80) or (scheme == "https" and port != 443):
            port_part = f":{port}"

    host_part = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    return f"{scheme}://{host_part}{port_part}"


def validate_frontend_url(
    frontend_url: Optional[str] = None,
    app_env: Optional[str] = None,
) -> str:
    """
    Validate and normalize FRONTEND_URL according to environment mode.

    Rules:
    - In dev/test: optional; normalizes and returns sanitized origins or empty string.
    - In production: if configured, normalizes trailing slashes and validates origins;
      rejects insecure schemes, credentials, paths, queries, fragments,
      and localhost/127.0.0.1 origins unless ALLOW_LOCALHOST_IN_PRODUCTION=true.
      If unset in production, logs a security warning that CORS will fail closed.
    """
    raw_url = frontend_url
    if raw_url is None:
        raw_url = os.getenv("FRONTEND_URL", "")
    url = str(raw_url).strip()

    env = (app_env if app_env is not None else os.getenv("APP_ENV", "development")).strip().lower()

    if not url:
        if env == "production":
            logger.warning(
                "FRONTEND_URL is not set in production. CORS will fail closed to prevent unauthorized cross-origin requests."
            )
        return ""

    raw_origins = [u.strip() for u in url.split(",") if u.strip()]
    if not raw_origins:
        return ""

    normalized_origins = []
    for orig in raw_origins:
        norm = normalize_origin(orig, app_env=env)
        if norm not in normalized_origins:
            normalized_origins.append(norm)

    return ",".join(normalized_origins)


def parse_cors_origins(
    frontend_url: Optional[str] = None,
    app_env: Optional[str] = None,
) -> list[str]:
    """
    Parse and normalize FRONTEND_URL into a list of distinct, valid CORS origin strings.
    Fails closed to [] if unset.
    """
    validated = validate_frontend_url(frontend_url=frontend_url, app_env=app_env)
    if not validated:
        return []
    return [u.strip() for u in validated.split(",") if u.strip()]


def validate_lifespan_environment() -> Dict[str, Any]:
    """
    Full environment validation hook executed during FastAPI lifespan startup.

    Enforces:
    - SECRET_KEY validity across all environments.
    - Production hardening for EXTERNAL_ID_SALT and CLOUDGUARDAI_AWS_ACCOUNT_ID.
    - FRONTEND_URL validation for production CORS safety.
    """
    env = os.getenv("APP_ENV", "development").strip().lower()

    validated_key = validate_secret_key(app_env=env)
    validated_salt = get_external_id_salt(app_env=env)
    validated_acc_id = get_cloudguard_aws_account_id(app_env=env)
    validated_frontend = validate_frontend_url(app_env=env)

    return {
        "environment": env,
        "secret_key_length": len(validated_key),
        "external_id_salt_set": bool(validated_salt),
        "cloudguard_aws_account_id": validated_acc_id,
        "frontend_url_configured": bool(validated_frontend),
    }
