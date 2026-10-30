# ============================================================
# CloudGuardAI2 - Terraform Plan Security Scanner Service
# Phase 7: Offline Infrastructure-as-Code Security Scanning
# Production / Commercial SaaS
# ============================================================

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional, Set, Tuple, Union

logger = logging.getLogger("cloudguardai.terraform_scanner")

# ------------------------------------------------------------
# Constants & Size Limits
# ------------------------------------------------------------

MAX_PLAN_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB payload ceiling

SUPPORTED_ACTIONS: Set[str] = {"create", "update"}

# Severity Weights for Summary Calculations
SEVERITY_LEVELS: List[str] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


# ------------------------------------------------------------
# Helper: Safe Policy Parser
# ------------------------------------------------------------

def _parse_iam_policy_statements(policy_val: Any) -> List[Dict[str, Any]]:
    """
    Safely extract IAM policy statements from a JSON string or dict.
    Returns a list of statement dictionaries.
    """
    if not policy_val:
        return []

    doc = policy_val
    if isinstance(policy_val, str):
        try:
            doc = json.loads(policy_val)
        except Exception:
            return []

    if not isinstance(doc, dict):
        return []

    statement = doc.get("Statement") or doc.get("statement")
    if isinstance(statement, dict):
        return [statement]
    elif isinstance(statement, list):
        return [s for s in statement if isinstance(s, dict)]
    return []


def _normalize_string_list(val: Any) -> List[str]:
    """Normalize a string or list of strings to an uppercase list."""
    if isinstance(val, str):
        return [val.strip().upper()]
    elif isinstance(val, list):
        return [str(x).strip().upper() for x in val if x is not None]
    return []


# ------------------------------------------------------------
# Rule Evaluator Registry
# ------------------------------------------------------------

class TerraformRuleEvaluator:
    """Deterministic, offline rule evaluators for Terraform plan resources."""

    @staticmethod
    def evaluate_s3_bucket(address: str, after: Dict[str, Any], after_unknown: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings = []

        # TF-AWS-S3-001: Public ACL
        acl = str(after.get("acl", "")).strip().lower()
        if acl in ("public-read", "public-read-write"):
            findings.append({
                "rule_id": "TF-AWS-S3-001",
                "resource_address": address,
                "resource_type": "aws_s3_bucket",
                "severity": "CRITICAL",
                "title": "S3 Bucket Configured with Public ACL",
                "explanation": (
                    f"The S3 bucket defines acl = '{acl}', granting unrestricted anonymous "
                    "read or write access to the public internet."
                ),
                "remediation": "Set acl = 'private' or remove the acl attribute in favor of explicit IAM and bucket policies.",
            })

        # TF-AWS-S3-003: Missing Server-Side Encryption
        sse = after.get("server_side_encryption_configuration")
        sse_unknown = bool(after_unknown.get("server_side_encryption_configuration"))
        # If explicitly None/empty and not unknown, flag unencrypted
        if sse is None and not sse_unknown:
            findings.append({
                "rule_id": "TF-AWS-S3-003",
                "resource_address": address,
                "resource_type": "aws_s3_bucket",
                "severity": "MEDIUM",
                "title": "S3 Bucket Missing Server-Side Encryption Configuration",
                "explanation": "The S3 bucket does not declare server-side encryption (SSE), risking unencrypted storage at rest.",
                "remediation": "Configure server_side_encryption_configuration with an AES256 or aws:kms encryption rule.",
            })

        # TF-AWS-S3-004: Versioning Disabled (Inline)
        versioning = after.get("versioning")
        if isinstance(versioning, list) and versioning:
            first_v = versioning[0] if isinstance(versioning[0], dict) else {}
            if first_v.get("enabled") is False:
                findings.append({
                    "rule_id": "TF-AWS-S3-004",
                    "resource_address": address,
                    "resource_type": "aws_s3_bucket",
                    "severity": "LOW",
                    "title": "S3 Bucket Versioning Suspended or Disabled",
                    "explanation": "Bucket object versioning is explicitly disabled, leaving data vulnerable to accidental deletion.",
                    "remediation": "Set versioning { enabled = true } to safeguard object history.",
                })

        return findings

    @staticmethod
    def evaluate_s3_public_access_block(address: str, after: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings = []

        # TF-AWS-S3-002: Public Access Block Disabled
        disabled_flags = []
        for flag in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
            if after.get(flag) is False:
                disabled_flags.append(flag)

        if disabled_flags:
            findings.append({
                "rule_id": "TF-AWS-S3-002",
                "resource_address": address,
                "resource_type": "aws_s3_bucket_public_access_block",
                "severity": "HIGH",
                "title": "S3 Public Access Block Disabled",
                "explanation": (
                    f"S3 Public Access Block explicitly disables protection flags: {', '.join(disabled_flags)}. "
                    "This exposes bucket contents to unintended public disclosure."
                ),
                "remediation": "Set block_public_acls = true, block_public_policy = true, ignore_public_acls = true, and restrict_public_buckets = true.",
            })

        return findings

    @staticmethod
    def evaluate_s3_bucket_versioning(address: str, after: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings = []

        # TF-AWS-S3-004: Versioning Suspended / Disabled
        v_config = after.get("versioning_configuration")
        if isinstance(v_config, dict):
            status = str(v_config.get("status", "")).strip()
            if status in ("Suspended", "Disabled"):
                findings.append({
                    "rule_id": "TF-AWS-S3-004",
                    "resource_address": address,
                    "resource_type": "aws_s3_bucket_versioning",
                    "severity": "LOW",
                    "title": "S3 Bucket Versioning Suspended or Disabled",
                    "explanation": f"Bucket versioning configuration has status = '{status}', disabling version preservation.",
                    "remediation": "Set versioning_configuration { status = 'Enabled' }.",
                })

        return findings

    @staticmethod
    def _check_ingress_rule(
        address: str,
        res_type: str,
        from_port: Optional[int],
        to_port: Optional[int],
        protocol: str,
        cidr_blocks: List[str],
        ipv6_cidr_blocks: List[str],
    ) -> List[Dict[str, Any]]:
        """Evaluate an ingress rule for SSH, RDP, and all-ports exposure."""
        findings = []
        cidrs = [str(c).strip() for c in (cidr_blocks or [])]
        ipv6s = [str(c).strip() for c in (ipv6_cidr_blocks or [])]
        is_public = ("0.0.0.0/0" in cidrs) or ("::/0" in ipv6s)

        if not is_public:
            return findings

        proto = str(protocol).strip().lower()

        # Helper port checker
        def covers_port(target_port: int) -> bool:
            if proto in ("-1", "all"):
                return True
            if proto != "tcp":
                return False
            if from_port is None or to_port is None:
                return False
            return from_port <= target_port <= to_port

        # TF-AWS-SG-001: Public SSH (Port 22)
        if covers_port(22):
            findings.append({
                "rule_id": "TF-AWS-SG-001",
                "resource_address": address,
                "resource_type": res_type,
                "severity": "CRITICAL",
                "title": "Security Group Ingress Allows Public SSH (Port 22)",
                "explanation": (
                    f"Security group rule at '{address}' permits inbound TCP traffic on port 22 (SSH) "
                    "from unrestricted internet CIDR (0.0.0.0/0 or ::/0)."
                ),
                "remediation": "Restrict SSH ingress to specific administrator CIDRs or use AWS Systems Manager Session Manager.",
            })

        # TF-AWS-SG-002: Public RDP (Port 3389)
        if covers_port(3389):
            findings.append({
                "rule_id": "TF-AWS-SG-002",
                "resource_address": address,
                "resource_type": res_type,
                "severity": "CRITICAL",
                "title": "Security Group Ingress Allows Public RDP (Port 3389)",
                "explanation": (
                    f"Security group rule at '{address}' permits inbound TCP traffic on port 3389 (RDP) "
                    "from unrestricted internet CIDR (0.0.0.0/0 or ::/0)."
                ),
                "remediation": "Restrict RDP ingress to authorized corporate VPN or bastion CIDR blocks.",
            })

        # TF-AWS-SG-003: Unrestricted All Ports
        is_all_ports = (
            proto in ("-1", "all")
            or (from_port == 0 and to_port == 0 and proto in ("-1", "all", "tcp", "udp"))
            or (from_port == 0 and to_port == 65535)
        )
        if is_all_ports:
            findings.append({
                "rule_id": "TF-AWS-SG-003",
                "resource_address": address,
                "resource_type": res_type,
                "severity": "HIGH",
                "title": "Security Group Ingress Allows Unrestricted Public Traffic Across All Ports",
                "explanation": (
                    f"Security group rule at '{address}' allows unrestricted inbound traffic across all ports "
                    "from 0.0.0.0/0 or ::/0."
                ),
                "remediation": "Restrict ingress to only the specific application ports and verified CIDR blocks.",
            })

        return findings

    @classmethod
    def evaluate_security_group(cls, address: str, after: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Evaluate inline ingress rules on aws_security_group."""
        findings = []
        ingress_list = after.get("ingress")
        if isinstance(ingress_list, list):
            for rule in ingress_list:
                if not isinstance(rule, dict):
                    continue
                findings.extend(
                    cls._check_ingress_rule(
                        address=address,
                        res_type="aws_security_group",
                        from_port=rule.get("from_port"),
                        to_port=rule.get("to_port"),
                        protocol=rule.get("protocol", ""),
                        cidr_blocks=rule.get("cidr_blocks") or [],
                        ipv6_cidr_blocks=rule.get("ipv6_cidr_blocks") or [],
                    )
                )
        return findings

    @classmethod
    def evaluate_security_group_rule(cls, address: str, after: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Evaluate standalone aws_security_group_rule."""
        rule_type = str(after.get("type", "")).strip().lower()
        if rule_type != "ingress":
            return []

        return cls._check_ingress_rule(
            address=address,
            res_type="aws_security_group_rule",
            from_port=after.get("from_port"),
            to_port=after.get("to_port"),
            protocol=after.get("protocol", ""),
            cidr_blocks=after.get("cidr_blocks") or [],
            ipv6_cidr_blocks=after.get("ipv6_cidr_blocks") or [],
        )

    @staticmethod
    def evaluate_iam_policy(address: str, res_type: str, after: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings = []
        policy_raw = after.get("policy")
        statements = _parse_iam_policy_statements(policy_raw)

        for stmt in statements:
            effect = str(stmt.get("Effect") or stmt.get("effect", "")).strip().upper()
            if effect != "ALLOW":
                continue

            actions = _normalize_string_list(stmt.get("Action") or stmt.get("action"))
            resources = _normalize_string_list(stmt.get("Resource") or stmt.get("resource"))

            # TF-AWS-IAM-001: Full Administrator Privileges (* on *)
            if "*" in actions and "*" in resources:
                findings.append({
                    "rule_id": "TF-AWS-IAM-001",
                    "resource_address": address,
                    "resource_type": res_type,
                    "severity": "CRITICAL",
                    "title": "IAM Policy Grants Unrestricted Administrator Privileges (Action: *, Resource: *)",
                    "explanation": (
                        f"Policy at '{address}' contains an Allow statement granting Action = '*' on Resource = '*', "
                        "giving full, unrestricted control over the entire AWS environment."
                    ),
                    "remediation": "Restrict policy actions to specific APIs and bind resources to explicit target ARNs.",
                })
                continue  # Skip checking IAM-002 if IAM-001 already triggered on this statement

            # TF-AWS-IAM-002: Broad Wildcard on Sensitive Services
            if "*" in resources:
                sensitive_wildcards = [
                    act for act in actions
                    if act in ("IAM:*", "S3:*", "STS:*", "KMS:*", "DYNAMODB:*")
                ]
                if sensitive_wildcards:
                    findings.append({
                        "rule_id": "TF-AWS-IAM-002",
                        "resource_address": address,
                        "resource_type": res_type,
                        "severity": "HIGH",
                        "title": "IAM Policy Grants Broad Wildcard Permissions on Sensitive Services",
                        "explanation": (
                            f"Policy at '{address}' grants broad wildcard privileges ({', '.join(sensitive_wildcards)}) "
                            "across Resource = '*', violating least privilege."
                        ),
                        "remediation": "Scope permissions down to granular read or write actions and limit Resource to designated ARNs.",
                    })

        return findings

    @staticmethod
    def evaluate_db_instance(address: str, after: Dict[str, Any], after_unknown: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings = []

        # TF-AWS-RDS-001: Publicly Accessible Database
        if after.get("publicly_accessible") is True:
            findings.append({
                "rule_id": "TF-AWS-RDS-001",
                "resource_address": address,
                "resource_type": "aws_db_instance",
                "severity": "CRITICAL",
                "title": "RDS Database Instance Publicly Accessible",
                "explanation": (
                    f"RDS instance at '{address}' has publicly_accessible = true, assigning a public IP "
                    "and enabling direct external network probing."
                ),
                "remediation": "Set publicly_accessible = false and deploy inside private VPC database subnets.",
            })

        # TF-AWS-RDS-002: Storage Encryption Disabled
        storage_enc = after.get("storage_encrypted")
        storage_enc_unknown = bool(after_unknown.get("storage_encrypted"))
        if storage_enc is False or (storage_enc is None and not storage_enc_unknown):
            findings.append({
                "rule_id": "TF-AWS-RDS-002",
                "resource_address": address,
                "resource_type": "aws_db_instance",
                "severity": "HIGH",
                "title": "RDS Database Storage Encryption Disabled",
                "explanation": (
                    f"RDS instance at '{address}' does not enable storage encryption (storage_encrypted = false), "
                    "leaving data files, backups, and logs unencrypted at rest."
                ),
                "remediation": "Set storage_encrypted = true and specify an AWS KMS key ID.",
            })

        return findings

    @staticmethod
    def evaluate_ec2_instance(address: str, after: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings = []

        # TF-AWS-EC2-001: Associate Public IP Address
        if after.get("associate_public_ip_address") is True:
            findings.append({
                "rule_id": "TF-AWS-EC2-001",
                "resource_address": address,
                "resource_type": "aws_instance",
                "severity": "MEDIUM",
                "title": "EC2 Instance Configured with Public IP Address",
                "explanation": (
                    f"EC2 instance at '{address}' sets associate_public_ip_address = true, directly exposing "
                    "the instance interface to internet routing."
                ),
                "remediation": "Set associate_public_ip_address = false and place compute nodes in private subnets.",
            })

        # TF-AWS-EC2-002: Root Block Device Unencrypted
        rbd = after.get("root_block_device")
        if isinstance(rbd, list) and rbd:
            first_rbd = rbd[0] if isinstance(rbd[0], dict) else {}
            if first_rbd.get("encrypted") is False:
                findings.append({
                    "rule_id": "TF-AWS-EC2-002",
                    "resource_address": address,
                    "resource_type": "aws_instance",
                    "severity": "MEDIUM",
                    "title": "EC2 Root EBS Volume Encryption Disabled",
                    "explanation": f"EC2 root EBS volume for '{address}' has encrypted = false.",
                    "remediation": "Configure root_block_device { encrypted = true }.",
                })
        elif isinstance(rbd, dict):
            if rbd.get("encrypted") is False:
                findings.append({
                    "rule_id": "TF-AWS-EC2-002",
                    "resource_address": address,
                    "resource_type": "aws_instance",
                    "severity": "MEDIUM",
                    "title": "EC2 Root EBS Volume Encryption Disabled",
                    "explanation": f"EC2 root EBS volume for '{address}' has encrypted = false.",
                    "remediation": "Configure root_block_device { encrypted = true }.",
                })

        # TF-AWS-EC2-003: IMDSv2 Not Enforced
        meta = after.get("metadata_options")
        if isinstance(meta, list) and meta:
            meta_dict = meta[0] if isinstance(meta[0], dict) else {}
            http_tokens = str(meta_dict.get("http_tokens", "")).strip().lower()
            if http_tokens == "optional":
                findings.append({
                    "rule_id": "TF-AWS-EC2-003",
                    "resource_address": address,
                    "resource_type": "aws_instance",
                    "severity": "LOW",
                    "title": "EC2 Instance Metadata Service v2 (IMDSv2) Not Enforced",
                    "explanation": (
                        f"EC2 instance at '{address}' configures http_tokens = 'optional', permitting legacy IMDSv1 "
                        "requests susceptible to SSRF token exfiltration."
                    ),
                    "remediation": "Configure metadata_options { http_tokens = 'required' }.",
                })
        elif isinstance(meta, dict):
            http_tokens = str(meta.get("http_tokens", "")).strip().lower()
            if http_tokens == "optional":
                findings.append({
                    "rule_id": "TF-AWS-EC2-003",
                    "resource_address": address,
                    "resource_type": "aws_instance",
                    "severity": "LOW",
                    "title": "EC2 Instance Metadata Service v2 (IMDSv2) Not Enforced",
                    "explanation": (
                        f"EC2 instance at '{address}' configures http_tokens = 'optional', permitting legacy IMDSv1 "
                        "requests susceptible to SSRF token exfiltration."
                    ),
                    "remediation": "Configure metadata_options { http_tokens = 'required' }.",
                })

        return findings


# ------------------------------------------------------------
# Core Scanning Function
# ------------------------------------------------------------

def scan_terraform_plan(
    plan_data: Union[str, bytes, Dict[str, Any]],
    account_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministically scan a Terraform plan JSON data structure offline.

    Parameters:
      plan_data: String, bytes, or parsed dict representing the JSON output of
                 `terraform show -json <planfile>`.
      account_id: Optional account identifier to associate with the scan results.

    Returns:
      Dictionary containing:
        - status: "success" | "error"
        - format_version: Terraform plan JSON format version string
        - total_resources_evaluated: integer count of managed resources evaluated
        - findings_count: total security misconfigurations detected
        - severity_counts: dictionary of counts grouped by severity
        - scan_status: "PASSED" if 0 CRITICAL and 0 HIGH findings, else "FAILED"
        - findings: list of detected finding dictionaries
        - error: error message string (if status is "error")
    """
    # 1. Payload validation & parsing
    if isinstance(plan_data, (bytes, bytearray)):
        if len(plan_data) > MAX_PLAN_SIZE_BYTES:
            return {
                "status": "error",
                "error": f"Plan payload exceeds maximum supported limit of {MAX_PLAN_SIZE_BYTES // (1024 * 1024)} MB",
                "findings": [],
                "findings_count": 0,
            }
        try:
            raw_text = plan_data.decode("utf-8")
            parsed = json.loads(raw_text)
        except UnicodeDecodeError:
            return {
                "status": "error",
                "error": "Plan payload contains invalid UTF-8 encoding.",
                "findings": [],
                "findings_count": 0,
            }
        except json.JSONDecodeError as exc:
            return {
                "status": "error",
                "error": f"Invalid JSON format: {exc}",
                "findings": [],
                "findings_count": 0,
            }
    elif isinstance(plan_data, str):
        if len(plan_data.encode("utf-8")) > MAX_PLAN_SIZE_BYTES:
            return {
                "status": "error",
                "error": f"Plan payload exceeds maximum supported limit of {MAX_PLAN_SIZE_BYTES // (1024 * 1024)} MB",
                "findings": [],
                "findings_count": 0,
            }
        try:
            parsed = json.loads(plan_data)
        except json.JSONDecodeError as exc:
            return {
                "status": "error",
                "error": f"Invalid JSON format: {exc}",
                "findings": [],
                "findings_count": 0,
            }
    elif isinstance(plan_data, dict):
        parsed = plan_data
    else:
        return {
            "status": "error",
            "error": "Plan data must be a JSON string, bytes, or parsed dictionary.",
            "findings": [],
            "findings_count": 0,
        }

    if not isinstance(parsed, dict):
        return {
            "status": "error",
            "error": "Terraform plan JSON root must be an object.",
            "findings": [],
            "findings_count": 0,
        }

    format_version = str(parsed.get("format_version", "unknown"))
    resource_changes = parsed.get("resource_changes")

    if not isinstance(resource_changes, list):
        # Empty or non-standard plan without resource changes
        return {
            "status": "success",
            "format_version": format_version,
            "total_resources_evaluated": 0,
            "findings_count": 0,
            "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "scan_status": "PASSED",
            "findings": [],
            "message": "No resource changes present in plan.",
        }

    findings: List[Dict[str, Any]] = []
    evaluated_count = 0

    evaluator = TerraformRuleEvaluator()

    for item in resource_changes:
        if not isinstance(item, dict):
            continue

        address = str(item.get("address", "unknown")).strip()
        res_type = str(item.get("type", "")).strip().lower()
        mode = str(item.get("mode", "managed")).strip().lower()

        # Only scan managed resources (skip data sources)
        if mode != "managed":
            continue

        change = item.get("change")
        if not isinstance(change, dict):
            continue

        actions = change.get("actions") or []
        if not isinstance(actions, list):
            continue

        # Handle actions: skip if pure delete or pure no-op/read
        action_set = set(str(a).lower() for a in actions)
        if action_set == {"delete"} or action_set == {"no-op"} or action_set == {"read"}:
            continue

        # Resource is created, updated, or replaced
        has_supported_action = bool(action_set.intersection(SUPPORTED_ACTIONS))
        if not has_supported_action:
            continue

        after = change.get("after")
        if not isinstance(after, dict):
            # If after is None or missing, skip evaluating
            continue

        after_unknown = change.get("after_unknown") or {}
        if not isinstance(after_unknown, dict):
            after_unknown = {}

        evaluated_count += 1
        res_findings: List[Dict[str, Any]] = []

        # Dispatch based on resource type
        if res_type == "aws_s3_bucket":
            res_findings = evaluator.evaluate_s3_bucket(address, after, after_unknown)
        elif res_type == "aws_s3_bucket_public_access_block":
            res_findings = evaluator.evaluate_s3_public_access_block(address, after)
        elif res_type == "aws_s3_bucket_versioning":
            res_findings = evaluator.evaluate_s3_bucket_versioning(address, after)
        elif res_type == "aws_security_group":
            res_findings = evaluator.evaluate_security_group(address, after)
        elif res_type == "aws_security_group_rule":
            res_findings = evaluator.evaluate_security_group_rule(address, after)
        elif res_type in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
            res_findings = evaluator.evaluate_iam_policy(address, res_type, after)
        elif res_type == "aws_db_instance":
            res_findings = evaluator.evaluate_db_instance(address, after, after_unknown)
        elif res_type == "aws_instance":
            res_findings = evaluator.evaluate_ec2_instance(address, after)

        for f in res_findings:
            f["action"] = "/".join(actions)
            if account_id:
                f["account_id"] = account_id
            findings.append(f)

    # Calculate summary metrics
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f.get("severity", "LOW")
        if sev in severity_counts:
            severity_counts[sev] += 1

    scan_status = "PASSED" if (severity_counts["CRITICAL"] == 0 and severity_counts["HIGH"] == 0) else "FAILED"

    return {
        "status": "success",
        "format_version": format_version,
        "total_resources_evaluated": evaluated_count,
        "findings_count": len(findings),
        "severity_counts": severity_counts,
        "scan_status": scan_status,
        "findings": findings,
    }
