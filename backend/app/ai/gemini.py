# ============================================================
# CloudGuardAI - Gemini AI Client Entrypoint
# Phase 4: AI Security and Reliability
# ============================================================
#
# This module provides the standard AI interface for CloudGuardAI,
# routing all calls through the hardened, secure implementation in
# `app.ai.gemini_secure`.
#
# Protections enforced:
#   - Timeout protection (configurable)
#   - Input and output size limits
#   - Circuit breaker for consecutive failures
#   - Prompt injection defense for cloud metadata
#   - Schema validation and deterministic rule-based fallback
# ============================================================

from app.ai.gemini_secure import (
    ask_gemini,
    generate_raw_text,
    is_ai_available,
    sanitize_external_data,
    sanitize_finding_for_prompt,
    _get_client,
)

__all__ = [
    "ask_gemini",
    "generate_raw_text",
    "is_ai_available",
    "sanitize_external_data",
    "sanitize_finding_for_prompt",
    "_get_client",
]
