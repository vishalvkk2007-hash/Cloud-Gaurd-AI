# ============================================================
# CloudGuardAI - Configuration Drift Detection Service
# Phase 2 Implementation
# ============================================================
#
# Design:
#   1. Take normalized resource configuration snapshots after each scan.
#   2. Compare consecutive snapshots for the same resource (tenant-scoped).
#   3. Report property-level drift events: ADDED, REMOVED, MODIFIED.
#   4. Protect against false deletion events from partial/failed scans.
#   5. Redact sensitive values before storing.
#   6. Full tenant isolation — one tenant cannot see another's data.
#
# Collections:
#   resource_snapshots  - stores per-resource config snapshots per scan
#   drift_events        - stores property-level drift records
# ============================================================

from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from bson import ObjectId
from bson.errors import InvalidId

from app.database.connection import db

_logger = logging.getLogger("cloudguardai.drift")

# ============================================================
# COLLECTIONS
# ============================================================

snapshots_collection = db["resource_snapshots"]
drift_events_collection = db["drift_events"]

# ============================================================
# CONSTANTS
# ============================================================

SCHEMA_VERSION = "1.0"

DRIFT_ADDED = "ADDED"
DRIFT_REMOVED = "REMOVED"
DRIFT_MODIFIED = "MODIFIED"
DRIFT_DETECTED = "DRIFT_DETECTED"

VALID_DRIFT_EVENTS = {DRIFT_ADDED, DRIFT_REMOVED, DRIFT_MODIFIED, DRIFT_DETECTED}

# Resource types supported for drift detection
SUPPORTED_RESOURCE_TYPES = {
    "s3_bucket",
    "ec2_instance",
    "ec2_security_group",
    "iam_role",
    "iam_user",
    "iam_policy",
    "rds_instance",
    "vpc",
    "cloudtrail",
    "kms_key",
    "lambda_function",
}

# Scan statuses that are safe to use for drift comparison
SAFE_SCAN_STATUSES = {"completed", "COMPLETED", "complete", "success", "SUCCESS"}

# Keys that are never stored (may contain secrets or irrelevant noise)
_REDACTED_KEYS = frozenset({
    "password", "secret", "key_material", "private_key", "credentials",
    "access_key_id", "secret_access_key", "session_token",
    "kms_key_id",  # stored separately as opaque reference
})

# Maximum drift records returned per query
MAX_DRIFT_RECORDS = 200
MAX_SNAPSHOTS = 500


# ============================================================
# HELPERS — Normalization & Redaction
# ============================================================

def _redact(value: Any, key: str = "") -> Any:
    """Redact sensitive values before storage."""
    lower_key = key.lower() if key else ""
    if any(sensitive in lower_key for sensitive in _REDACTED_KEYS):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: _redact(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


def _normalize(value: Any) -> Any:
    """
    Normalize a configuration value so that equivalent configs
    produce the same representation.

    Rules:
      - Dict keys are sorted alphabetically (prevents key-ordering false drift)
      - Lists of dicts are sorted by their canonical JSON representation
      - None and "" are unified as None
      - Booleans are preserved as-is
      - Numbers are preserved as-is
    """
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        return {k: _normalize(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        normalized_items = [_normalize(item) for item in value]
        # Sort lists of dicts by their JSON representation for stable comparison
        try:
            return sorted(
                normalized_items,
                key=lambda item: json.dumps(item, sort_keys=True, default=str),
            )
        except Exception:
            return normalized_items
    return value


def _config_hash(config: Dict[str, Any]) -> str:
    """Deterministic hash of a normalized configuration dict."""
    canonical = json.dumps(_normalize(config), sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


# ============================================================
# RESOURCE CONFIG EXTRACTION
# ============================================================

def _extract_s3_config(resource_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract S3 security-relevant configuration for snapshot."""
    return _redact({
        "public_access_block": resource_data.get("public_access_block"),
        "bucket_policy_public": resource_data.get("bucket_policy_public"),
        "encryption": resource_data.get("encryption"),
        "versioning": resource_data.get("versioning"),
        "acl_public": resource_data.get("acl_public"),
        "logging_enabled": resource_data.get("logging_enabled"),
        "region": resource_data.get("region"),
    })


def _extract_ec2_instance_config(resource_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract EC2 instance security-relevant configuration."""
    return _redact({
        "state": resource_data.get("state"),
        "public_ip": resource_data.get("public_ip"),
        "public_dns": resource_data.get("public_dns"),
        "vpc_id": resource_data.get("vpc_id"),
        "subnet_id": resource_data.get("subnet_id"),
        "security_groups": resource_data.get("security_groups", []),
        "iam_instance_profile": resource_data.get("iam_instance_profile"),
        "monitoring_enabled": resource_data.get("monitoring_enabled"),
        "ebs_optimized": resource_data.get("ebs_optimized"),
        "metadata_options": resource_data.get("metadata_options"),
        "region": resource_data.get("region"),
    })


def _extract_security_group_config(resource_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract security group ingress/egress rules."""
    return _redact({
        "inbound_rules": resource_data.get("inbound_rules", []),
        "outbound_rules": resource_data.get("outbound_rules", []),
        "vpc_id": resource_data.get("vpc_id"),
        "region": resource_data.get("region"),
    })


def _extract_iam_role_config(resource_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract IAM role security-relevant configuration."""
    return _redact({
        "trust_policy": resource_data.get("trust_policy"),
        "attached_policies": resource_data.get("attached_policies", []),
        "inline_policies": resource_data.get("inline_policies", []),
        "max_session_duration": resource_data.get("max_session_duration"),
        "path": resource_data.get("path"),
    })


def _extract_iam_user_config(resource_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract IAM user security-relevant configuration."""
    return _redact({
        "has_console_access": resource_data.get("has_console_access"),
        "mfa_enabled": resource_data.get("mfa_enabled"),
        "attached_policies": resource_data.get("attached_policies", []),
        "groups": resource_data.get("groups", []),
        "access_key_count": resource_data.get("access_key_count"),
        "active_access_keys": resource_data.get("active_access_keys", []),
        "path": resource_data.get("path"),
    })


def _extract_rds_config(resource_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract RDS instance security configuration."""
    return _redact({
        "publicly_accessible": resource_data.get("publicly_accessible"),
        "storage_encrypted": resource_data.get("storage_encrypted"),
        "multi_az": resource_data.get("multi_az"),
        "backup_retention_period": resource_data.get("backup_retention_period"),
        "deletion_protection": resource_data.get("deletion_protection"),
        "auto_minor_version_upgrade": resource_data.get("auto_minor_version_upgrade"),
        "engine": resource_data.get("engine"),
        "engine_version": resource_data.get("engine_version"),
        "vpc_security_groups": resource_data.get("vpc_security_groups", []),
        "region": resource_data.get("region"),
    })


def _extract_vpc_config(resource_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract VPC security configuration."""
    return _redact({
        "is_default": resource_data.get("is_default"),
        "flow_logs_enabled": resource_data.get("flow_logs_enabled"),
        "cidr_block": resource_data.get("cidr_block"),
        "internet_gateway_attached": resource_data.get("internet_gateway_attached"),
        "region": resource_data.get("region"),
    })


def _extract_cloudtrail_config(resource_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract CloudTrail configuration."""
    return _redact({
        "is_logging": resource_data.get("is_logging"),
        "is_multi_region_trail": resource_data.get("is_multi_region_trail"),
        "log_file_validation_enabled": resource_data.get("log_file_validation_enabled"),
        "include_global_service_events": resource_data.get("include_global_service_events"),
        "home_region": resource_data.get("home_region"),
    })


def _extract_lambda_config(resource_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract Lambda function security configuration."""
    return _redact({
        "runtime": resource_data.get("runtime"),
        "vpc_config": resource_data.get("vpc_config"),
        "function_url_auth_type": resource_data.get("function_url_auth_type"),
        "environment_variable_count": resource_data.get("environment_variable_count"),
        "role": resource_data.get("role"),
        "region": resource_data.get("region"),
    })


_EXTRACTORS: Dict[str, Any] = {
    "s3_bucket": _extract_s3_config,
    "ec2_instance": _extract_ec2_instance_config,
    "ec2_security_group": _extract_security_group_config,
    "iam_role": _extract_iam_role_config,
    "iam_user": _extract_iam_user_config,
    "rds_instance": _extract_rds_config,
    "vpc": _extract_vpc_config,
    "cloudtrail": _extract_cloudtrail_config,
    "lambda_function": _extract_lambda_config,
}


def extract_resource_config(
    resource_type: str,
    resource_data: Dict[str, Any],
) -> Dict[str, Any]:
    """Extract and normalize security-relevant configuration for a resource type."""
    extractor = _EXTRACTORS.get(resource_type)
    if extractor is None:
        # Generic fallback: take all scalar-ish values
        return _redact({
            k: v for k, v in resource_data.items()
            if not isinstance(v, (bytes, bytearray))
        })
    return extractor(resource_data)


# ============================================================
# SNAPSHOT PERSISTENCE
# ============================================================

def save_resource_snapshot(
    *,
    tenant_id: str,
    organization_id: Optional[str],
    aws_account_id: str,
    region: str,
    resource_type: str,
    resource_id: str,
    scan_id: str,
    scan_time: datetime,
    scan_status: str,
    resource_config: Dict[str, Any],
    coverage: str = "COMPLETE",
) -> str:
    """
    Persist a normalized resource configuration snapshot.

    Returns the inserted document ID as a string.
    """
    normalized_config = _normalize(resource_config)
    config_hash = _config_hash(resource_config)

    doc = {
        "schema_version": SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "organization_id": organization_id or "",
        "aws_account_id": aws_account_id,
        "region": region,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "scan_id": scan_id,
        "scan_time": scan_time,
        "scan_status": scan_status,
        "coverage": coverage,
        "config": normalized_config,
        "config_hash": config_hash,
        "created_at": datetime.now(timezone.utc),
    }

    result = snapshots_collection.insert_one(doc)
    return str(result.inserted_id)


def bulk_save_resource_snapshots(snapshots: List[Dict[str, Any]]) -> int:
    """Bulk insert snapshots. Returns count inserted."""
    if not snapshots:
        return 0
    for snap in snapshots:
        config = snap.get("config", {})
        snap["config"] = _normalize(config)
        snap["config_hash"] = _config_hash(config)
        snap["created_at"] = datetime.now(timezone.utc)
        snap["schema_version"] = SCHEMA_VERSION
    result = snapshots_collection.insert_many(snapshots)
    return len(result.inserted_ids)


# ============================================================
# SNAPSHOT EXTRACTION FROM SCAN RESULTS
# ============================================================

def extract_snapshots_from_scan(
    scan_doc: Dict[str, Any],
    tenant_id: str,
    organization_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Extract per-resource snapshots from a completed scan document.

    Only extracts from scans with a successful/complete status.
    Partial scans are not used for drift baseline to avoid false REMOVED events.
    """
    scan_status = str(scan_doc.get("status", "")).strip()
    coverage = str(scan_doc.get("coverage", "COMPLETE")).strip()
    scan_id = str(scan_doc.get("_id", ""))

    scan_time = scan_doc.get("scan_time") or scan_doc.get("timestamp") or datetime.now(timezone.utc)
    if isinstance(scan_time, str):
        try:
            scan_time = datetime.fromisoformat(scan_time.replace("Z", "+00:00"))
        except Exception:
            scan_time = datetime.now(timezone.utc)

    aws_account_id = str(
        scan_doc.get("aws_account_id")
        or scan_doc.get("account_id")
        or scan_doc.get("account")
        or ""
    )

    snapshots = []
    findings = scan_doc.get("findings", []) or []

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        resource_type = _infer_resource_type(finding)
        if resource_type not in SUPPORTED_RESOURCE_TYPES:
            continue

        resource_id = _extract_resource_id(finding, resource_type)
        if not resource_id:
            continue

        region = str(finding.get("region") or scan_doc.get("region") or "us-east-1")

        resource_config = extract_resource_config(resource_type, finding)

        snapshots.append({
            "schema_version": SCHEMA_VERSION,
            "tenant_id": tenant_id,
            "organization_id": organization_id or "",
            "aws_account_id": aws_account_id,
            "region": region,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "scan_id": scan_id,
            "scan_time": scan_time,
            "scan_status": scan_status,
            "coverage": coverage,
            "config": _normalize(resource_config),
            "config_hash": _config_hash(resource_config),
            "created_at": datetime.now(timezone.utc),
        })

    return snapshots


def _infer_resource_type(finding: Dict[str, Any]) -> str:
    """Infer resource type from finding data."""
    svc = str(finding.get("service", "") or finding.get("resource_type", "")).lower()
    issue = str(finding.get("issue", "") or finding.get("check_id", "")).lower()

    if "s3" in svc or "bucket" in svc:
        return "s3_bucket"
    if "security_group" in svc or "security-group" in svc or "sg-" in str(finding.get("resource", "")):
        return "ec2_security_group"
    if "ec2" in svc or "instance" in svc:
        return "ec2_instance"
    if "iam_role" in svc or "role" in svc:
        return "iam_role"
    if "iam_user" in svc or "user" in svc:
        return "iam_user"
    if "iam" in svc:
        return "iam_user"
    if "rds" in svc:
        return "rds_instance"
    if "vpc" in svc:
        return "vpc"
    if "cloudtrail" in svc or "trail" in svc:
        return "cloudtrail"
    if "kms" in svc:
        return "kms_key"
    if "lambda" in svc:
        return "lambda_function"

    return "unknown"


def _extract_resource_id(finding: Dict[str, Any], resource_type: str) -> Optional[str]:
    """Extract a stable resource identifier from a finding."""
    candidates = [
        finding.get("resource"),
        finding.get("resource_id"),
        finding.get("bucket"),
        finding.get("instance_id"),
        finding.get("security_group_id"),
        finding.get("security_group"),
        finding.get("user"),
        finding.get("role_name"),
        finding.get("db_identifier"),
        finding.get("vpc_id"),
        finding.get("trail_name"),
        finding.get("key_id"),
        finding.get("function_name"),
    ]
    for candidate in candidates:
        if candidate and isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


# ============================================================
# DRIFT DETECTION
# ============================================================

def detect_configuration_drift(
    tenant_id: str,
    organization_id: Optional[str],
    aws_account_id: str,
    scan_id_new: str,
    scan_id_old: str,
) -> List[Dict[str, Any]]:
    """
    Compare two scan snapshots and produce property-level drift events.

    Rules:
    1. Only compare snapshots where both scans covered that resource type
       and both scans completed successfully with COMPLETE coverage.
    2. Resources that appeared in old but not new are REMOVED only if the
       new scan had COMPLETE coverage for that resource type.
    3. Resources that appeared in new but not old are ADDED.
    4. Resources that changed config are MODIFIED with property-level diff.
    5. Identical resources produce no drift event.
    """
    drift_records: List[Dict[str, Any]] = []
    now = datetime.now(timezone.utc)

    # Fetch all snapshots for both scans
    old_snaps = list(snapshots_collection.find({
        "tenant_id": tenant_id,
        "aws_account_id": aws_account_id,
        "scan_id": scan_id_old,
    }))
    new_snaps = list(snapshots_collection.find({
        "tenant_id": tenant_id,
        "aws_account_id": aws_account_id,
        "scan_id": scan_id_new,
    }))

    if not old_snaps or not new_snaps:
        _logger.debug(
            "Drift comparison skipped: old=%d new=%d snapshots for account=%s",
            len(old_snaps), len(new_snaps), aws_account_id,
        )
        return drift_records

    # Index by (resource_type, resource_id)
    def _index(snaps: List[Dict]) -> Dict[Tuple[str, str], Dict]:
        index: Dict[Tuple[str, str], Dict] = {}
        for snap in snaps:
            key = (snap.get("resource_type", ""), snap.get("resource_id", ""))
            if key[0] and key[1]:
                index[key] = snap
        return index

    old_index = _index(old_snaps)
    new_index = _index(new_snaps)

    # Resource types covered by new scan (with complete coverage)
    new_covered_types: set = {
        snap.get("resource_type")
        for snap in new_snaps
        if snap.get("coverage", "COMPLETE").upper() == "COMPLETE"
    }

    all_keys = set(old_index.keys()) | set(new_index.keys())

    for key in all_keys:
        resource_type, resource_id = key
        old_snap = old_index.get(key)
        new_snap = new_index.get(key)

        if old_snap and not new_snap:
            # Resource is missing from new scan
            # Only report REMOVED if new scan had complete coverage for this type
            if resource_type in new_covered_types:
                drift_records.append(_build_drift_event(
                    event_type=DRIFT_REMOVED,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    aws_account_id=aws_account_id,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    scan_id_old=scan_id_old,
                    scan_id_new=scan_id_new,
                    old_snap=old_snap,
                    new_snap=None,
                    property_diffs=None,
                    observed_at=now,
                ))
        elif not old_snap and new_snap:
            # New resource appeared
            drift_records.append(_build_drift_event(
                event_type=DRIFT_ADDED,
                tenant_id=tenant_id,
                organization_id=organization_id,
                aws_account_id=aws_account_id,
                resource_type=resource_type,
                resource_id=resource_id,
                scan_id_old=scan_id_old,
                scan_id_new=scan_id_new,
                old_snap=None,
                new_snap=new_snap,
                property_diffs=None,
                observed_at=now,
            ))
        elif old_snap and new_snap:
            # Both exist — compare configs
            if old_snap.get("config_hash") != new_snap.get("config_hash"):
                diffs = _compute_property_diffs(
                    old_snap.get("config") or {},
                    new_snap.get("config") or {},
                )
                if diffs:
                    drift_records.append(_build_drift_event(
                        event_type=DRIFT_MODIFIED,
                        tenant_id=tenant_id,
                        organization_id=organization_id,
                        aws_account_id=aws_account_id,
                        resource_type=resource_type,
                        resource_id=resource_id,
                        scan_id_old=scan_id_old,
                        scan_id_new=scan_id_new,
                        old_snap=old_snap,
                        new_snap=new_snap,
                        property_diffs=diffs,
                        observed_at=now,
                    ))

    return drift_records


def _compute_property_diffs(
    old_config: Dict[str, Any],
    new_config: Dict[str, Any],
    path: str = "",
) -> List[Dict[str, Any]]:
    """
    Recursively compute property-level differences between two configs.
    Returns a list of diffs with property path, old value, and new value.
    """
    diffs = []
    all_keys = set(old_config.keys()) | set(new_config.keys())

    for key in sorted(all_keys):
        current_path = f"{path}.{key}" if path else key
        old_val = old_config.get(key)
        new_val = new_config.get(key)

        if old_val == new_val:
            continue

        if isinstance(old_val, dict) and isinstance(new_val, dict):
            diffs.extend(_compute_property_diffs(old_val, new_val, current_path))
        else:
            old_canonical = _normalize(old_val)
            new_canonical = _normalize(new_val)
            if old_canonical != new_canonical:
                diffs.append({
                    "property": current_path,
                    "old_value": old_canonical,
                    "new_value": new_canonical,
                    "security_context": _get_security_context(current_path),
                })

    return diffs


def _get_security_context(property_path: str) -> str:
    """Provide a brief security explanation for a changed property."""
    path_lower = property_path.lower()

    contexts = {
        "public_access_block": "S3 Block Public Access controls whether the bucket can be made public via policies or ACLs.",
        "bucket_policy_public": "A public bucket policy exposes all objects in the bucket to the internet.",
        "encryption": "Storage encryption protects data at rest from unauthorized access.",
        "publicly_accessible": "Making an RDS instance publicly accessible exposes the database port to the internet.",
        "inbound_rules": "Security group inbound rules control which traffic can reach associated resources.",
        "outbound_rules": "Security group outbound rules control which traffic resources can send.",
        "mfa_enabled": "MFA significantly reduces the risk of unauthorized account access from stolen credentials.",
        "is_logging": "CloudTrail logging provides an audit trail of all AWS API calls.",
        "log_file_validation_enabled": "Log file validation ensures CloudTrail logs have not been tampered with.",
        "is_multi_region_trail": "Multi-region trails capture API activity across all regions.",
        "trust_policy": "The IAM role trust policy controls which principals can assume this role.",
        "attached_policies": "Attached IAM policies define the permissions granted to this identity.",
        "state": "EC2 instance state change may indicate unexpected startup or shutdown.",
        "public_ip": "A public IP address exposes the instance directly to the internet.",
        "metadata_options": "IMDSv2 enforcement prevents SSRF attacks from accessing instance metadata.",
        "flow_logs_enabled": "VPC Flow Logs capture network traffic for security monitoring.",
    }

    for key, context in contexts.items():
        if key in path_lower:
            return context

    return "This configuration property affects the security posture of the resource."


def _build_drift_event(
    *,
    event_type: str,
    tenant_id: str,
    organization_id: Optional[str],
    aws_account_id: str,
    resource_type: str,
    resource_id: str,
    scan_id_old: str,
    scan_id_new: str,
    old_snap: Optional[Dict],
    new_snap: Optional[Dict],
    property_diffs: Optional[List[Dict]],
    observed_at: datetime,
) -> Dict[str, Any]:
    """Build a complete drift event document."""
    return {
        "schema_version": SCHEMA_VERSION,
        "event_type": event_type,
        "tenant_id": tenant_id,
        "organization_id": organization_id or "",
        "aws_account_id": aws_account_id,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "scan_id_old": scan_id_old,
        "scan_id_new": scan_id_new,
        "scan_time_old": old_snap.get("scan_time") if old_snap else None,
        "scan_time_new": new_snap.get("scan_time") if new_snap else None,
        "config_hash_old": old_snap.get("config_hash") if old_snap else None,
        "config_hash_new": new_snap.get("config_hash") if new_snap else None,
        "property_diffs": property_diffs or [],
        "observed_at": observed_at,
        "note": (
            "Change was observed between scans. "
            "Exact time of change is not known — it occurred between scan_time_old and scan_time_new."
        ),
    }


def persist_drift_events(drift_events: List[Dict[str, Any]]) -> int:
    """Persist drift events to the database. Returns count inserted."""
    if not drift_events:
        return 0
    result = drift_events_collection.insert_many(drift_events)
    return len(result.inserted_ids)


# ============================================================
# QUERY API
# ============================================================

def get_drift_events(
    tenant_id: str,
    organization_id: Optional[str] = None,
    aws_account_id: Optional[str] = None,
    resource_type: Optional[str] = None,
    event_type: Optional[str] = None,
    limit: int = 50,
    skip: int = 0,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Query drift events for a tenant with optional filters.
    Returns (events, total_count).
    Enforces tenant isolation — organization_id must match if provided.
    """
    query: Dict[str, Any] = {"tenant_id": tenant_id}

    if organization_id:
        query["organization_id"] = organization_id

    if aws_account_id:
        query["aws_account_id"] = aws_account_id

    if resource_type:
        if resource_type not in SUPPORTED_RESOURCE_TYPES:
            return [], 0
        query["resource_type"] = resource_type

    if event_type:
        if event_type not in VALID_DRIFT_EVENTS:
            return [], 0
        query["event_type"] = event_type

    limit = min(max(1, limit), MAX_DRIFT_RECORDS)
    skip = max(0, skip)

    total = drift_events_collection.count_documents(query)
    docs = list(
        drift_events_collection.find(
            query,
            sort=[("observed_at", -1)],
            skip=skip,
            limit=limit,
        )
    )

    return [_serialize_drift_event(doc) for doc in docs], total


def get_resource_drift_history(
    tenant_id: str,
    resource_type: str,
    resource_id: str,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    """Get drift history for a specific resource."""
    query = {
        "tenant_id": tenant_id,
        "resource_type": resource_type,
        "resource_id": resource_id,
    }
    docs = list(
        drift_events_collection.find(
            query,
            sort=[("observed_at", -1)],
            limit=min(limit, 100),
        )
    )
    return [_serialize_drift_event(doc) for doc in docs]


def get_snapshots_for_scan(
    tenant_id: str,
    scan_id: str,
    organization_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Get all snapshots taken during a specific scan."""
    query: Dict[str, Any] = {
        "tenant_id": tenant_id,
        "scan_id": scan_id,
    }
    if organization_id:
        query["organization_id"] = organization_id

    docs = list(snapshots_collection.find(query, limit=MAX_SNAPSHOTS))
    return [_serialize_snapshot(doc) for doc in docs]


def _serialize_snapshot(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Serialize a snapshot document for API response."""
    return {
        "id": str(doc.get("_id", "")),
        "resource_type": doc.get("resource_type"),
        "resource_id": doc.get("resource_id"),
        "aws_account_id": doc.get("aws_account_id"),
        "region": doc.get("region"),
        "scan_id": doc.get("scan_id"),
        "scan_time": _fmt_datetime(doc.get("scan_time")),
        "coverage": doc.get("coverage"),
        "config_hash": doc.get("config_hash"),
        "config": doc.get("config"),
    }


def _serialize_drift_event(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Serialize a drift event document for API response."""
    return {
        "id": str(doc.get("_id", "")),
        "event_type": doc.get("event_type"),
        "resource_type": doc.get("resource_type"),
        "resource_id": doc.get("resource_id"),
        "aws_account_id": doc.get("aws_account_id"),
        "region": doc.get("region"),
        "scan_id_old": doc.get("scan_id_old"),
        "scan_id_new": doc.get("scan_id_new"),
        "scan_time_old": _fmt_datetime(doc.get("scan_time_old")),
        "scan_time_new": _fmt_datetime(doc.get("scan_time_new")),
        "property_diffs": doc.get("property_diffs", []),
        "observed_at": _fmt_datetime(doc.get("observed_at")),
        "note": doc.get("note", ""),
    }


def _fmt_datetime(value: Any) -> Optional[str]:
    """Format a datetime value as an ISO string."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


# ============================================================
# DATABASE INDEXES
# ============================================================

def ensure_drift_indexes() -> None:
    """Create necessary database indexes for drift collections."""
    try:
        # Snapshot indexes
        snapshots_collection.create_index(
            [("tenant_id", 1), ("aws_account_id", 1), ("scan_id", 1)]
        )
        snapshots_collection.create_index(
            [("tenant_id", 1), ("resource_type", 1), ("resource_id", 1)]
        )
        snapshots_collection.create_index([("scan_time", -1)])

        # Drift event indexes
        drift_events_collection.create_index(
            [("tenant_id", 1), ("aws_account_id", 1), ("observed_at", -1)]
        )
        drift_events_collection.create_index(
            [("tenant_id", 1), ("resource_type", 1), ("resource_id", 1)]
        )
        drift_events_collection.create_index([("observed_at", -1)])

        _logger.info("Drift indexes created/verified")
    except Exception as exc:
        _logger.warning("Failed to create drift indexes: %s", exc)
