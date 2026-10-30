# ============================================================
# CloudGuardAI - Redis Rate Limiter & Fallback Regression Tests
# Phase 13: Distributed Rate Limiting & Fail-Safe Verification
# ============================================================

import os
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_NAME", "cloudguardai_test")

from app.main import app
from app.middleware.rate_limit import (
    check_memory_limit,
    check_redis_limit,
    get_rate_limit_rule,
    get_rate_limiter_status,
    get_redis_client,
    get_redis_url,
    reset_memory_limiter,
    set_redis_client,
)


class MockAsyncRedis:
    """Simulated in-memory Redis client for testing distributed rate limiting without live Redis."""

    def __init__(self):
        self.store = {}
        self.ttls = {}
        self.fail_mode = False

    async def incr(self, key):
        if self.fail_mode:
            raise ConnectionError("Simulated Redis connection failure")
        current = self.store.get(key, 0) + 1
        self.store[key] = current
        return current

    async def expire(self, key, seconds):
        if self.fail_mode:
            raise ConnectionError("Simulated Redis connection failure")
        self.ttls[key] = seconds
        return True

    async def ttl(self, key):
        if self.fail_mode:
            raise ConnectionError("Simulated Redis connection failure")
        return self.ttls.get(key, 60)


class TestRateLimiterCore(unittest.TestCase):
    """Unit and integration tests for CloudGuardAI's rate limiting middleware."""

    def setUp(self):
        reset_memory_limiter()
        set_redis_client(None)
        self.client = TestClient(app)

    def tearDown(self):
        reset_memory_limiter()
        set_redis_client(None)

    def test_rate_limit_rule_matching(self):
        """Validates rule resolution for sensitive paths and methods."""
        # Non-mutating GET requests to general paths are not rate-limited
        rule_get = get_rate_limit_rule("/auth/login", "GET")
        self.assertIsNone(rule_get)

        # POST /auth/login receives the strict login limit (10 req / 60s)
        rule_login = get_rate_limit_rule("/auth/login", "POST")
        self.assertIsNotNone(rule_login)
        limit, window = rule_login
        self.assertEqual(limit, 10)
        self.assertEqual(window, 60)

        # Expensive AWS scan receives strict scan limit (5 req / 600s)
        rule_scan = get_rate_limit_rule("/cloud/aws/scan", "POST")
        self.assertIsNotNone(rule_scan)
        self.assertEqual(rule_scan, (5, 600))

        # Documentation endpoints are never rate-limited
        self.assertIsNone(get_rate_limit_rule("/docs", "GET"))
        self.assertIsNone(get_rate_limit_rule("/openapi.json", "GET"))

    def test_memory_limiter_counter_and_threshold(self):
        """Memory limiter correctly decrements remaining count and blocks at limit."""
        key = "test:user:action"
        limit = 3
        window = 60

        # Attempt 1
        allowed, rem, retry = check_memory_limit(key, limit, window)
        self.assertTrue(allowed)
        self.assertEqual(rem, 2)
        self.assertEqual(retry, 0)

        # Attempt 2
        allowed, rem, retry = check_memory_limit(key, limit, window)
        self.assertTrue(allowed)
        self.assertEqual(rem, 1)

        # Attempt 3 (hits limit)
        allowed, rem, retry = check_memory_limit(key, limit, window)
        self.assertTrue(allowed)
        self.assertEqual(rem, 0)

        # Attempt 4 (exceeds limit -> blocked)
        allowed, rem, retry = check_memory_limit(key, limit, window)
        self.assertFalse(allowed)
        self.assertEqual(rem, 0)
        self.assertGreater(retry, 0)

    def test_memory_rate_limiter_http_headers(self):
        """Verifies rate-limiting response headers on an active API route."""
        # Test with a POST endpoint that uses memory fallback
        with patch.dict(os.environ, {"REDIS_URL": ""}):
            set_redis_client(None)
            resp = self.client.post("/auth/login", json={"email": "bad@test.com", "password": "wrong"})
            # Regardless of auth outcome (401/422), rate limit headers must be injected
            self.assertIn("x-ratelimit-limit", resp.headers)
            self.assertIn("x-ratelimit-remaining", resp.headers)
            self.assertEqual(resp.headers.get("x-ratelimit-backend"), "memory")

    def test_rate_limiter_status_reporter(self):
        """get_rate_limiter_status accurately reflects current backend without leaking credentials."""
        # Unconfigured Redis -> memory backend
        with patch.dict(os.environ, {"REDIS_URL": ""}):
            set_redis_client(None)
            status = get_rate_limiter_status()
            self.assertEqual(status["backend"], "memory")
            self.assertFalse(status["redis_configured"])
            self.assertFalse(status["multi_instance_safe"])
            self.assertEqual(status["mode"], "local_in_memory")

        # Configured Redis with active mock client -> distributed backend
        with patch.dict(os.environ, {"REDIS_URL": "redis://cluster.internal:6379/0"}):
            mock_redis = MockAsyncRedis()
            set_redis_client(mock_redis)
            status = get_rate_limiter_status()
            self.assertEqual(status["backend"], "redis")
            self.assertTrue(status["redis_configured"])
            self.assertTrue(status["multi_instance_safe"])
            self.assertEqual(status["mode"], "distributed")
            # Ensure no credentials or URLs are leaked in status
            self.assertNotIn("redis://", str(status))

    def test_readiness_probe_exposes_rate_limiter_telemetry(self):
        """GET /health/ready includes rate_limiter operational status."""
        resp = self.client.get("/health/ready")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("rate_limiter", data)
        self.assertIn("backend", data["rate_limiter"])
        self.assertIn("mode", data["rate_limiter"])
        # Verify no sensitive keywords
        for sensitive in ["url", "password", "secret", "credentials"]:
            self.assertNotIn(sensitive, str(data["rate_limiter"]).lower())


class TestRedisRateLimiterAsync(unittest.IsolatedAsyncioTestCase):
    """Async unit tests for check_redis_limit, distributed coordination, and failure handling."""

    def setUp(self):
        reset_memory_limiter()
        set_redis_client(None)
        self.mock_redis = MockAsyncRedis()
        set_redis_client(self.mock_redis)

    def tearDown(self):
        reset_memory_limiter()
        set_redis_client(None)

    async def test_redis_limiter_increments_and_sets_ttl(self):
        """check_redis_limit uses atomic INCR and sets TTL on initial creation."""
        res = await check_redis_limit("user-123", limit=5, window=60)
        self.assertIsNotNone(res)
        allowed, remaining, retry = res
        self.assertTrue(allowed)
        self.assertEqual(remaining, 4)
        self.assertEqual(retry, 0)
        # Verify underlying Redis store
        self.assertEqual(self.mock_redis.store["cloudguardai:ratelimit:user-123"], 1)
        self.assertEqual(self.mock_redis.ttls["cloudguardai:ratelimit:user-123"], 60)

    async def test_redis_limiter_blocks_when_exceeded(self):
        """check_redis_limit blocks requests once counter exceeds limit."""
        key = "attacker-ip"
        limit = 2
        window = 30

        # Attempt 1
        res1 = await check_redis_limit(key, limit, window)
        self.assertTrue(res1[0])
        self.assertEqual(res1[1], 1)

        # Attempt 2
        res2 = await check_redis_limit(key, limit, window)
        self.assertTrue(res2[0])
        self.assertEqual(res2[1], 0)

        # Attempt 3 (exceeded)
        res3 = await check_redis_limit(key, limit, window)
        self.assertFalse(res3[0])
        self.assertEqual(res3[1], 0)
        self.assertGreater(res3[2], 0)

    async def test_shared_storage_behavior_across_simulated_instances(self):
        """Simulated instance A and instance B pointing to same Redis client share the counter."""
        key = "shared:api:endpoint"
        limit = 3
        window = 60

        # Instance A processes 2 requests
        await check_redis_limit(key, limit, window)
        await check_redis_limit(key, limit, window)

        # Instance B processes 1 request (now at limit)
        allowed_b1, rem_b1, _ = await check_redis_limit(key, limit, window)
        self.assertTrue(allowed_b1)
        self.assertEqual(rem_b1, 0)

        # Instance A receives 4th request -> blocked by shared state
        allowed_a3, rem_a3, retry_a3 = await check_redis_limit(key, limit, window)
        self.assertFalse(allowed_a3)
        self.assertEqual(rem_a3, 0)
        self.assertGreater(retry_a3, 0)

    async def test_redis_connection_failure_fails_safe_to_memory(self):
        """When Redis encounters an exception, check_redis_limit returns None and logs warning."""
        self.mock_redis.fail_mode = True

        with self.assertLogs("cloudguardai.rate_limit", level="WARNING") as cm:
            res = await check_redis_limit("test-key", limit=10, window=60)
            self.assertIsNone(res)
            # Verify logged warning about fallback and multi-instance notice
            self.assertTrue(any("Redis rate-limiting backend unavailable" in log for log in cm.output))
            self.assertTrue(any("Failing back safely to local in-memory counters" in log for log in cm.output))


if __name__ == "__main__":
    unittest.main()
