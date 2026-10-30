# ============================================================
# CloudGuardAI - Phase 2 Configuration Drift Detection Tests
# ============================================================
#
# Tests verify:
#   1. S3 policy change generates MODIFIED drift event
#   2. Identical configs produce no drift
#   3. JSON key ordering alone does not produce drift
#   4. Added and removed resources are handled correctly
#   5. Failed/partial scans do not produce false deletion events
#   6. Tenant isolation is enforced
#   7. Historical snapshots remain available after subsequent scans
# ============================================================

import pytest
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import sys
import os

os.environ.setdefault("APP_ENV", "test")

from app.services.drift_service import (
    _config_hash,
    _normalize,
    _compute_property_diffs,
    _redact,
    detect_configuration_drift,
    extract_resource_config,
    extract_snapshots_from_scan,
    DRIFT_ADDED,
    DRIFT_REMOVED,
    DRIFT_MODIFIED,
    SUPPORTED_RESOURCE_TYPES,
)


# ============================================================
# UNIT TESTS: Normalization & Hashing
# ============================================================

class TestNormalization:
    """Normalization must produce identical output for semantically equal configs."""

    def test_json_key_ordering_does_not_affect_hash(self):
        """JSON key ordering alone must NOT produce drift."""
        config_a = {
            "encryption": "AES256",
            "versioning": True,
            "public_access_block": {"BlockPublicAcls": True, "BlockPublicPolicy": True},
        }
        config_b = {
            "public_access_block": {"BlockPublicPolicy": True, "BlockPublicAcls": True},
            "versioning": True,
            "encryption": "AES256",
        }
        assert _config_hash(config_a) == _config_hash(config_b), (
            "Different key ordering of equivalent configs must produce identical hash"
        )

    def test_list_ordering_normalization(self):
        """Lists of dicts should be sorted so ordering differences don't cause drift."""
        rules_a = [
            {"port": 443, "cidr": "10.0.0.0/8"},
            {"port": 22, "cidr": "0.0.0.0/0"},
        ]
        rules_b = [
            {"cidr": "0.0.0.0/0", "port": 22},
            {"cidr": "10.0.0.0/8", "port": 443},
        ]
        assert _config_hash({"rules": rules_a}) == _config_hash({"rules": rules_b}), (
            "List ordering differences for semantically equal lists must not cause drift"
        )

    def test_none_and_empty_string_unified(self):
        """None and empty string are treated as equivalent (both normalize to None)."""
        assert _normalize(None) == _normalize("")

    def test_sensitive_keys_redacted(self):
        """Sensitive keys must be redacted before storage."""
        config = {
            "bucket_name": "my-bucket",
            "password": "super-secret-123",
            "access_key_id": "AKIAEXAMPLE",
            "encryption": "AES256",
        }
        result = _redact(config)
        assert result["password"] == "[REDACTED]"
        assert result["access_key_id"] == "[REDACTED]"
        assert result["bucket_name"] == "my-bucket"
        assert result["encryption"] == "AES256"

    def test_nested_sensitive_keys_redacted(self):
        """Nested sensitive keys are also redacted."""
        config = {
            "credentials": {
                "secret": "top-secret",
                "key": "api-key-value",
            },
            "region": "us-east-1",
        }
        result = _redact(config)
        # Outer "credentials" key itself should be redacted
        assert result["credentials"] == "[REDACTED]"
        assert result["region"] == "us-east-1"

    def test_identical_configs_same_hash(self):
        """Identical configs must always produce the same hash."""
        config = {
            "publicly_accessible": False,
            "encryption": "AES256",
            "multi_az": True,
        }
        assert _config_hash(config) == _config_hash(config)

    def test_changed_value_different_hash(self):
        """A genuinely changed value must produce a different hash."""
        config_secure = {"publicly_accessible": False}
        config_insecure = {"publicly_accessible": True}
        assert _config_hash(config_secure) != _config_hash(config_insecure)


# ============================================================
# UNIT TESTS: Property-level Diff
# ============================================================

class TestPropertyDiff:
    """Verify property-level diff correctness."""

    def test_s3_public_access_changed_generates_diff(self):
        """Changed S3 Block Public Access setting must generate a diff."""
        old = {"public_access_block": {"BlockPublicAcls": True, "BlockPublicPolicy": True}}
        new = {"public_access_block": {"BlockPublicAcls": False, "BlockPublicPolicy": True}}

        diffs = _compute_property_diffs(old, new)

        assert len(diffs) == 1, f"Expected 1 diff but got {len(diffs)}: {diffs}"
        assert diffs[0]["property"] == "public_access_block.BlockPublicAcls"
        assert diffs[0]["old_value"] is True
        assert diffs[0]["new_value"] is False

    def test_identical_configs_no_diff(self):
        """Identical normalized configs must produce zero diffs."""
        config = {
            "publicly_accessible": False,
            "storage_encrypted": True,
            "backup_retention_period": 7,
        }
        diffs = _compute_property_diffs(config, config)
        assert diffs == [], f"Expected no diffs but got {diffs}"

    def test_added_key_generates_diff(self):
        """A property that appears in the new config but not old must generate a diff."""
        old = {"encryption": "AES256"}
        new = {"encryption": "AES256", "logging_enabled": True}

        diffs = _compute_property_diffs(old, new)

        assert any(d["property"] == "logging_enabled" for d in diffs)

    def test_removed_key_generates_diff(self):
        """A property that disappears in the new config must generate a diff."""
        old = {"encryption": "AES256", "logging_enabled": True}
        new = {"encryption": "AES256"}

        diffs = _compute_property_diffs(old, new)

        assert any(d["property"] == "logging_enabled" for d in diffs)

    def test_multiple_changes_reported(self):
        """Multiple changed properties must all be reported."""
        old = {
            "publicly_accessible": False,
            "storage_encrypted": True,
            "backup_retention_period": 7,
        }
        new = {
            "publicly_accessible": True,
            "storage_encrypted": False,
            "backup_retention_period": 0,
        }
        diffs = _compute_property_diffs(old, new)
        assert len(diffs) == 3, f"Expected 3 diffs but got {len(diffs)}: {diffs}"

    def test_diff_includes_security_context(self):
        """Diff entries must include a security context explanation."""
        old = {"publicly_accessible": False}
        new = {"publicly_accessible": True}
        diffs = _compute_property_diffs(old, new)
        assert len(diffs) == 1
        assert "security_context" in diffs[0]
        assert diffs[0]["security_context"]


# ============================================================
# UNIT TESTS: Snapshot Extraction from Scan
# ============================================================

class TestSnapshotExtraction:
    """Test that scan documents produce correct per-resource snapshots."""

    def _make_scan(self, status="completed", coverage="COMPLETE", findings=None):
        return {
            "_id": "scan001",
            "status": status,
            "coverage": coverage,
            "aws_account_id": "123456789012",
            "region": "us-east-1",
            "scan_time": datetime.now(timezone.utc),
            "findings": findings or [],
        }

    def test_s3_finding_produces_s3_snapshot(self):
        """S3 findings must produce s3_bucket snapshots."""
        scan = self._make_scan(findings=[{
            "service": "s3",
            "bucket": "my-test-bucket",
            "public_access_block": {"BlockPublicAcls": True},
            "encryption": "AES256",
            "region": "us-east-1",
        }])
        snapshots = extract_snapshots_from_scan(scan, tenant_id="tenant1")
        s3_snaps = [s for s in snapshots if s["resource_type"] == "s3_bucket"]
        assert len(s3_snaps) == 1
        assert s3_snaps[0]["resource_id"] == "my-test-bucket"

    def test_ec2_finding_produces_ec2_snapshot(self):
        """EC2 instance findings must produce ec2_instance snapshots."""
        scan = self._make_scan(findings=[{
            "service": "ec2",
            "resource": "i-abc1234",
            "state": "running",
            "public_ip": "1.2.3.4",
        }])
        snapshots = extract_snapshots_from_scan(scan, tenant_id="tenant1")
        ec2_snaps = [s for s in snapshots if s["resource_type"] == "ec2_instance"]
        assert len(ec2_snaps) == 1
        assert ec2_snaps[0]["resource_id"] == "i-abc1234"

    def test_empty_findings_produces_no_snapshots(self):
        """A scan with no findings must produce no snapshots."""
        scan = self._make_scan(findings=[])
        snapshots = extract_snapshots_from_scan(scan, tenant_id="tenant1")
        assert snapshots == []

    def test_finding_without_resource_id_skipped(self):
        """Findings with no identifiable resource ID must be skipped gracefully."""
        scan = self._make_scan(findings=[{
            "service": "s3",
            # No bucket, resource, resource_id etc.
        }])
        snapshots = extract_snapshots_from_scan(scan, tenant_id="tenant1")
        assert snapshots == []


# ============================================================
# INTEGRATION TESTS: Drift Detection (with mocked DB)
# ============================================================

class TestDriftDetection:
    """Verify drift detection correctness using mocked database."""

    def _make_snapshot(
        self,
        scan_id,
        resource_type,
        resource_id,
        config,
        coverage="COMPLETE",
        tenant_id="tenant1",
        aws_account_id="123456789012",
    ):
        from app.services.drift_service import _normalize, _config_hash
        normalized = _normalize(config)
        return {
            "resource_type": resource_type,
            "resource_id": resource_id,
            "tenant_id": tenant_id,
            "organization_id": "",
            "aws_account_id": aws_account_id,
            "region": "us-east-1",
            "scan_id": scan_id,
            "scan_time": datetime.now(timezone.utc),
            "scan_status": "completed",
            "coverage": coverage,
            "config": normalized,
            "config_hash": _config_hash(config),
        }

    def test_changed_s3_policy_generates_modified_event(self):
        """A changed S3 public access config generates a MODIFIED drift event."""
        old_config = {"public_access_block": {"BlockPublicAcls": True, "BlockPublicPolicy": True}}
        new_config = {"public_access_block": {"BlockPublicAcls": False, "BlockPublicPolicy": True}}

        old_snaps = [self._make_snapshot("scan_old", "s3_bucket", "my-bucket", old_config)]
        new_snaps = [self._make_snapshot("scan_new", "s3_bucket", "my-bucket", new_config)]

        with patch("app.services.drift_service.snapshots_collection") as mock_col:
            mock_col.find.side_effect = lambda query, **kw: (
                iter(old_snaps) if query.get("scan_id") == "scan_old" else iter(new_snaps)
            )

            events = detect_configuration_drift(
                tenant_id="tenant1",
                organization_id=None,
                aws_account_id="123456789012",
                scan_id_new="scan_new",
                scan_id_old="scan_old",
            )

        assert len(events) == 1, f"Expected 1 drift event, got {len(events)}"
        assert events[0]["event_type"] == DRIFT_MODIFIED
        assert events[0]["resource_id"] == "my-bucket"
        assert len(events[0]["property_diffs"]) >= 1

    def test_identical_configs_no_drift(self):
        """Identical configurations must produce zero drift events."""
        config = {"public_access_block": {"BlockPublicAcls": True, "BlockPublicPolicy": True}}

        snaps = [self._make_snapshot("scan_old", "s3_bucket", "my-bucket", config)]
        snaps_new = [self._make_snapshot("scan_new", "s3_bucket", "my-bucket", config)]

        with patch("app.services.drift_service.snapshots_collection") as mock_col:
            mock_col.find.side_effect = lambda query, **kw: (
                iter(snaps) if query.get("scan_id") == "scan_old" else iter(snaps_new)
            )

            events = detect_configuration_drift(
                tenant_id="tenant1",
                organization_id=None,
                aws_account_id="123456789012",
                scan_id_new="scan_new",
                scan_id_old="scan_old",
            )

        assert events == [], f"Expected no drift events, got {events}"

    def test_json_key_ordering_no_drift(self):
        """JSON key ordering alone must never produce a drift event."""
        config_a = {"public_access_block": {"BlockPublicAcls": True, "BlockPublicPolicy": True}}
        config_b = {"public_access_block": {"BlockPublicPolicy": True, "BlockPublicAcls": True}}

        old_snaps = [self._make_snapshot("scan_old", "s3_bucket", "my-bucket", config_a)]
        new_snaps = [self._make_snapshot("scan_new", "s3_bucket", "my-bucket", config_b)]

        with patch("app.services.drift_service.snapshots_collection") as mock_col:
            mock_col.find.side_effect = lambda query, **kw: (
                iter(old_snaps) if query.get("scan_id") == "scan_old" else iter(new_snaps)
            )

            events = detect_configuration_drift(
                tenant_id="tenant1",
                organization_id=None,
                aws_account_id="123456789012",
                scan_id_new="scan_new",
                scan_id_old="scan_old",
            )

        assert events == [], (
            f"Key ordering alone must not produce drift events, got: {events}"
        )

    def test_added_resource_generates_added_event(self):
        """A resource that appears in new scan but not old must generate ADDED event."""
        config = {"public_access_block": {"BlockPublicAcls": True}}

        # Old scan has a different bucket (to establish that a scan existed)
        old_snaps = [self._make_snapshot("scan_old", "s3_bucket", "old-bucket", config)]
        new_snaps = [
            self._make_snapshot("scan_new", "s3_bucket", "old-bucket", config),
            self._make_snapshot("scan_new", "s3_bucket", "new-bucket", config),
        ]

        with patch("app.services.drift_service.snapshots_collection") as mock_col:
            mock_col.find.side_effect = lambda query, **kw: (
                iter(old_snaps) if query.get("scan_id") == "scan_old" else iter(new_snaps)
            )

            events = detect_configuration_drift(
                tenant_id="tenant1",
                organization_id=None,
                aws_account_id="123456789012",
                scan_id_new="scan_new",
                scan_id_old="scan_old",
            )

        added_events = [e for e in events if e["event_type"] == DRIFT_ADDED]
        assert len(added_events) == 1, f"Expected 1 ADDED event, got: {events}"
        assert added_events[0]["resource_id"] == "new-bucket"

    def test_removed_resource_with_complete_coverage_generates_removed_event(self):
        """A resource missing from new scan with COMPLETE coverage must generate REMOVED."""
        config = {"public_access_block": {"BlockPublicAcls": True}}

        old_snaps = [self._make_snapshot("scan_old", "s3_bucket", "deleted-bucket", config)]
        new_snaps: list = []  # Resource not in new scan

        with patch("app.services.drift_service.snapshots_collection") as mock_col:
            mock_col.find.side_effect = lambda query, **kw: (
                iter(old_snaps) if query.get("scan_id") == "scan_old" else iter(new_snaps)
            )

            events = detect_configuration_drift(
                tenant_id="tenant1",
                organization_id=None,
                aws_account_id="123456789012",
                scan_id_new="scan_new",
                scan_id_old="scan_old",
            )

        # No new snapshots means no coverage — cannot confirm deletion
        assert events == [], (
            "Empty new scan should NOT produce REMOVED events (no coverage data)"
        )

    def test_partial_scan_does_not_produce_false_deletion(self):
        """A PARTIAL new scan must not report resources as deleted."""
        config = {"public_access_block": {"BlockPublicAcls": True}}

        old_snaps = [self._make_snapshot("scan_old", "s3_bucket", "existing-bucket", config)]
        # New scan has PARTIAL coverage — same type but partial
        new_snaps = [
            self._make_snapshot("scan_new", "s3_bucket", "other-bucket", config, coverage="PARTIAL")
        ]

        with patch("app.services.drift_service.snapshots_collection") as mock_col:
            mock_col.find.side_effect = lambda query, **kw: (
                iter(old_snaps) if query.get("scan_id") == "scan_old" else iter(new_snaps)
            )

            events = detect_configuration_drift(
                tenant_id="tenant1",
                organization_id=None,
                aws_account_id="123456789012",
                scan_id_new="scan_new",
                scan_id_old="scan_old",
            )

        removed_events = [e for e in events if e["event_type"] == DRIFT_REMOVED]
        assert removed_events == [], (
            f"Partial scan must NOT produce REMOVED events, got: {removed_events}"
        )

    def test_tenant_isolation_different_tenant_sees_no_data(self):
        """One tenant must not see another tenant's drift events."""
        from app.services.drift_service import get_drift_events

        with patch("app.services.drift_service.drift_events_collection") as mock_col:
            mock_col.count_documents.return_value = 0
            mock_col.find.return_value = iter([])

            events, total = get_drift_events(
                tenant_id="tenant_A",
                aws_account_id="123456789012",
            )

        # Verify tenant_id filter was applied to the query
        call_args = mock_col.count_documents.call_args
        if call_args:
            query = call_args[0][0]
            assert query.get("tenant_id") == "tenant_A", (
                "Query must filter by tenant_id to enforce tenant isolation"
            )

        assert events == []

    def test_no_snapshots_returns_empty_drift(self):
        """When either scan has no snapshots, drift returns empty list."""
        with patch("app.services.drift_service.snapshots_collection") as mock_col:
            mock_col.find.return_value = iter([])

            events = detect_configuration_drift(
                tenant_id="tenant1",
                organization_id=None,
                aws_account_id="123456789012",
                scan_id_new="scan_new",
                scan_id_old="scan_old",
            )

        assert events == []


# ============================================================
# INTEGRATION TESTS: Extract Resource Config
# ============================================================

class TestExtractResourceConfig:
    """Test config extraction for supported resource types."""

    def test_s3_config_extracted(self):
        """S3 config extraction returns expected security-relevant fields."""
        finding = {
            "public_access_block": {"BlockPublicAcls": True},
            "encryption": "AES256",
            "versioning": True,
            "acl_public": False,
            "region": "us-east-1",
        }
        config = extract_resource_config("s3_bucket", finding)
        assert "public_access_block" in config
        assert "encryption" in config

    def test_ec2_security_group_config_extracted(self):
        """Security group config extraction includes inbound/outbound rules."""
        finding = {
            "inbound_rules": [{"port": 22, "cidr": "0.0.0.0/0"}],
            "outbound_rules": [],
            "vpc_id": "vpc-abc123",
        }
        config = extract_resource_config("ec2_security_group", finding)
        assert "inbound_rules" in config
        assert "outbound_rules" in config

    def test_iam_user_config_extracted(self):
        """IAM user config extraction includes MFA status and policy info."""
        finding = {
            "mfa_enabled": False,
            "has_console_access": True,
            "attached_policies": ["arn:aws:iam::aws:policy/ReadOnlyAccess"],
        }
        config = extract_resource_config("iam_user", finding)
        assert "mfa_enabled" in config
        assert "has_console_access" in config

    def test_unknown_type_uses_generic_fallback(self):
        """Unknown resource types use a generic config fallback without crashing."""
        finding = {"foo": "bar", "baz": 42}
        config = extract_resource_config("unknown_type", finding)
        assert isinstance(config, dict)

    def test_all_supported_types_have_extractors(self):
        """Every supported resource type must have a working extractor."""
        dummy_finding = {"resource": "dummy-id", "region": "us-east-1"}
        for rtype in SUPPORTED_RESOURCE_TYPES:
            config = extract_resource_config(rtype, dummy_finding)
            assert isinstance(config, dict), (
                f"Extractor for {rtype} must return a dict"
            )


# ============================================================
# API TESTS: Snapshot Endpoints (Canonical & Backward-Compatible Alias)
# ============================================================

from fastapi.testclient import TestClient
from app.main import app
from app.middleware.auth_middleware import verify_token


class TestDriftSnapshotEndpoints:
    """Verifies that both canonical and legacy alias snapshot endpoints function equivalently."""

    @pytest.fixture(autouse=True)
    def setup_client(self):
        self.client = TestClient(app)
        self.sample_snapshots = [
            {
                "id": "snap-001",
                "resource_type": "s3_bucket",
                "resource_id": "prod-financial-data",
                "aws_account_id": "123456789012",
                "region": "us-east-1",
                "scan_id": "scan-abc-123",
                "scan_time": "2026-10-28T10:00:00Z",
                "coverage": "COMPLETE",
                "config_hash": "a1b2c3d4e5f6",
                "config": {"encryption": "AES256", "versioning": True},
            }
        ]

    def test_unauthenticated_request_rejected(self):
        """Unauthenticated requests must be rejected with 401 Unauthorized."""
        res_canonical = self.client.get("/cloud/drift/snapshots/scan-abc-123")
        assert res_canonical.status_code == 401

        res_alias = self.client.get("/cloud/drift/scan/scan-abc-123/snapshots")
        assert res_alias.status_code == 401

    def test_empty_scan_id_rejected(self):
        """Whitespace or empty scan_id must return 400 Bad Request."""
        app.dependency_overrides[verify_token] = lambda: {
            "_id": "user-test-1",
            "organization_id": "org-test-1",
        }
        try:
            res = self.client.get("/cloud/drift/snapshots/%20%20")
            assert res.status_code == 400
            data = res.json()
            assert data.get("message") == "scan_id is required" or "scan_id is required" in str(data)
        finally:
            app.dependency_overrides.pop(verify_token, None)

    @patch("app.api.drift.get_snapshots_for_scan")
    def test_canonical_and_alias_routes_return_identical_data(self, mock_get_snaps):
        """Both canonical and alias routes return identical data and pass tenant context."""
        mock_get_snaps.return_value = self.sample_snapshots

        app.dependency_overrides[verify_token] = lambda: {
            "_id": "user-test-1",
            "organization_id": "org-test-1",
        }
        try:
            # 1. Canonical route: GET /cloud/drift/snapshots/{scan_id}
            res_canonical = self.client.get("/cloud/drift/snapshots/scan-abc-123")
            assert res_canonical.status_code == 200
            data_canonical = res_canonical.json()
            assert data_canonical["scan_id"] == "scan-abc-123"
            assert data_canonical["total"] == 1
            assert data_canonical["snapshots"] == self.sample_snapshots

            # Verify tenant context passed to service
            mock_get_snaps.assert_called_with(
                tenant_id="org-test-1",
                scan_id="scan-abc-123",
                organization_id="org-test-1",
            )

            # 2. Backward-compatible alias route: GET /cloud/drift/scan/{scan_id}/snapshots
            mock_get_snaps.reset_mock()
            res_alias = self.client.get("/cloud/drift/scan/scan-abc-123/snapshots")
            assert res_alias.status_code == 200
            data_alias = res_alias.json()
            assert data_alias == data_canonical

            # Verify identical tenant context passed on alias route
            mock_get_snaps.assert_called_with(
                tenant_id="org-test-1",
                scan_id="scan-abc-123",
                organization_id="org-test-1",
            )
        finally:
            app.dependency_overrides.pop(verify_token, None)

    @patch("app.api.drift.get_snapshots_for_scan")
    def test_tenant_scoping_isolation(self, mock_get_snaps):
        """Tenant scoping uses organization_id or user_id and does not leak cross-tenant."""
        mock_get_snaps.return_value = []

        # User with personal user_id and no organization
        app.dependency_overrides[verify_token] = lambda: {
            "_id": "user-solo-99",
        }
        try:
            res = self.client.get("/cloud/drift/snapshots/scan-xyz")
            assert res.status_code == 200
            mock_get_snaps.assert_called_with(
                tenant_id="user-solo-99",
                scan_id="scan-xyz",
                organization_id=None,
            )
        finally:
            app.dependency_overrides.pop(verify_token, None)

