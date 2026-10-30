#!/usr/bin/env python3
"""
CloudGuardAI2 - Scan Evaluation Tool
====================================
Measures actual scan duration, evaluates findings across AWS security checkers,
computes posture score using existing project logic, groups findings by
severity and service, and calculates remediation/rollback success rates
using clearly defined denominators without contacting real external services.

By default, runs entirely offline against isolated mock/moto AWS data.
Zero real AWS, Gemini, Razorpay, or production MongoDB operations.
"""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

# ---------------------------------------------------------------------------
# Test Environment Isolation Setup
# ---------------------------------------------------------------------------
# Ensure backend directory is on sys.path
_BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

# Enforce test mode environment variables before any app imports
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_NAME", "cloudguardai_test")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SECURITY_TOKEN", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ.setdefault("EXTERNAL_ID_SALT", "test-salt-evaluation-1234567890")
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-evaluation-32chars")

from app.services.aws_analyzer import analyze
from app.services.cloudtrail_checker import check_cloudtrail
from app.services.ec2_checker import check_ec2
from app.services.iam_checker import check_iam
from app.services.kms_checker import check_kms
from app.services.lambda_checker import check_lambda
from app.services.rds_checker import check_rds
from app.services.s3_checker import check_s3
from app.services.vpc_checker import check_vpc


# ---------------------------------------------------------------------------
# Default Isolated Mock Client Fixtures
# ---------------------------------------------------------------------------

def create_mock_aws_clients() -> Dict[str, Any]:
    """
    Construct offline mock AWS clients representing a standard multi-service
    workload with controlled secure and insecure configurations.
    
    Zero network calls are made. All responses conform to standard Boto3 schemas.
    """
    # 1. S3 Client Mock
    mock_s3 = MagicMock()
    mock_s3.list_buckets.return_value = {
        "Buckets": [
            {"Name": "prod-assets-secured"},
            {"Name": "legacy-public-data"},
        ]
    }
    mock_s3.get_bucket_location.return_value = {"LocationConstraint": None}

    def _s3_get_pab(Bucket=None, **kwargs):
        if Bucket == "prod-assets-secured":
            return {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            }
        # Insecure bucket has no public access block
        from botocore.exceptions import ClientError
        raise ClientError(
            {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration", "Message": "Not found"}},
            "GetPublicAccessBlock",
        )

    mock_s3.get_public_access_block.side_effect = _s3_get_pab

    def _s3_get_policy_status(Bucket=None, **kwargs):
        if Bucket == "legacy-public-data":
            return {"PolicyStatus": {"IsPublic": True}}
        return {"PolicyStatus": {"IsPublic": False}}

    mock_s3.get_bucket_policy_status.side_effect = _s3_get_policy_status
    mock_s3.get_bucket_acl.return_value = {"Grants": []}

    def _s3_get_encryption(Bucket=None, **kwargs):
        if Bucket == "prod-assets-secured":
            return {
                "ServerSideEncryptionConfiguration": {
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
                }
            }
        from botocore.exceptions import ClientError
        raise ClientError(
            {"Error": {"Code": "ServerSideEncryptionConfigurationNotFoundError", "Message": "No encryption"}},
            "GetBucketEncryption",
        )

    mock_s3.get_bucket_encryption.side_effect = _s3_get_encryption

    # 2. EC2 Client Mock
    mock_ec2 = MagicMock()
    mock_ec2.describe_instances.return_value = {
        "Reservations": [
            {"Instances": [{"InstanceId": "i-001a2b3c4d5e6f7g8", "State": {"Name": "running"}}]}
        ]
    }
    mock_ec2.describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "GroupId": "sg-open-internet",
                "GroupName": "open-inbound-sg",
                "Description": "Insecure public ingress security group",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    },
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 3389,
                        "ToPort": 3389,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    },
                ],
            },
            {
                "GroupId": "sg-internal-only",
                "GroupName": "internal-db-sg",
                "Description": "Secure internal security group",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 5432,
                        "ToPort": 5432,
                        "IpRanges": [{"CidrIp": "10.0.0.0/16"}],
                    }
                ],
            },
        ]
    }

    # 3. IAM Client Mock
    mock_iam = MagicMock()
    mock_iam.list_users.return_value = {
        "Users": [
            {
                "UserName": "admin-super",
                "Arn": "arn:aws:iam::123456789012:user/admin-super",
                "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc),
            },
            {
                "UserName": "dev-user",
                "Arn": "arn:aws:iam::123456789012:user/dev-user",
                "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc),
            },
        ]
    }

    def _iam_list_mfa(UserName=None, **kwargs):
        if UserName == "dev-user":
            return {"MFADevices": [{"SerialNumber": "arn:aws:iam::123456789012:mfa/dev-user"}]}
        return {"MFADevices": []}  # admin-super lacks MFA

    mock_iam.list_mfa_devices.side_effect = _iam_list_mfa
    mock_iam.list_access_keys.return_value = {"AccessKeyMetadata": []}

    def _iam_list_attached_policies(UserName=None, **kwargs):
        if UserName == "admin-super":
            return {
                "AttachedPolicies": [
                    {
                        "PolicyName": "AdministratorAccess",
                        "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    }
                ]
            }
        return {
            "AttachedPolicies": [
                {
                    "PolicyName": "ReadOnlyAccess",
                    "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
                }
            ]
        }

    mock_iam.list_attached_user_policies.side_effect = _iam_list_attached_policies

    # 4. RDS Client Mock
    mock_rds = MagicMock()
    mock_rds.describe_db_instances.return_value = {
        "DBInstances": [
            {
                "DBInstanceIdentifier": "prod-postgres-db",
                "PubliclyAccessible": False,
                "StorageEncrypted": True,
                "DeletionProtection": True,
                "BackupRetentionPeriod": 7,
                "Engine": "postgres",
                "DBInstanceClass": "db.t3.medium",
            },
            {
                "DBInstanceIdentifier": "dev-insecure-db",
                "PubliclyAccessible": True,
                "StorageEncrypted": False,
                "DeletionProtection": False,
                "BackupRetentionPeriod": 0,
                "Engine": "mysql",
                "DBInstanceClass": "db.t3.micro",
            },
        ]
    }

    # 5. CloudTrail Client Mock
    mock_cloudtrail = MagicMock()
    mock_cloudtrail.describe_trails.return_value = {
        "trailList": [
            {
                "Name": "account-security-trail",
                "IsMultiRegionTrail": True,
                "HomeRegion": "us-east-1",
            }
        ]
    }
    mock_cloudtrail.get_trail_status.return_value = {"IsLogging": True}

    # 6. Lambda Client Mock
    mock_lambda = MagicMock()
    mock_lambda.list_functions.return_value = {
        "Functions": [
            {
                "FunctionName": "process-webhook",
                "Runtime": "python3.12",
                "Timeout": 30,
            }
        ]
    }

    # 7. KMS Client Mock
    mock_kms = MagicMock()
    mock_kms.list_keys.return_value = {
        "Keys": [{"KeyId": "kms-key-1111-2222-3333"}]
    }

    return {
        "s3": mock_s3,
        "ec2": mock_ec2,
        "iam": mock_iam,
        "rds": mock_rds,
        "cloudtrail": mock_cloudtrail,
        "lambda": mock_lambda,
        "kms": mock_kms,
    }


# ---------------------------------------------------------------------------
# Finding Grouping Utilities
# ---------------------------------------------------------------------------

def _normalize_service_name(finding: Dict[str, Any]) -> str:
    """Normalize finding service name for consistent grouping."""
    raw = str(
        finding.get("service")
        or finding.get("resource_type")
        or "AWS"
    ).strip().upper()

    if "S3" in raw:
        return "S3"
    if "EC2" in raw:
        return "EC2"
    if "VPC" in raw or "SECURITY GROUP" in raw:
        return "VPC"
    if "IAM" in raw:
        return "IAM"
    if "RDS" in raw or "DATABASE" in raw:
        return "RDS"
    if "CLOUDTRAIL" in raw:
        return "CLOUDTRAIL"
    if "LAMBDA" in raw:
        return "LAMBDA"
    if "KMS" in raw:
        return "KMS"
    return raw or "AWS"


def group_findings_by_severity(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Group finding dictionaries by normalized severity."""
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
    grouped: Dict[str, List[Dict[str, Any]]] = {s: [] for s in severity_order}
    grouped["UNKNOWN"] = []

    for f in findings:
        sev = str(f.get("severity", "LOW")).strip().upper()
        if sev not in grouped:
            sev = "UNKNOWN"
        grouped[sev].append(f)

    # Clean up empty non-standard severities
    return {
        sev: {
            "count": len(items),
            "findings": [
                {
                    "issue": item.get("issue") or item.get("description") or "Security finding",
                    "resource": item.get("resource") or item.get("resource_id") or "AWS Resource",
                    "service": _normalize_service_name(item),
                    "severity": sev,
                }
                for item in items
            ],
        }
        for sev, items in grouped.items()
        if items or sev in severity_order
    }


def group_findings_by_service(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Group finding dictionaries by evaluated AWS service."""
    grouped: Dict[str, List[Dict[str, Any]]] = {}

    for f in findings:
        svc = _normalize_service_name(f)
        if svc not in grouped:
            grouped[svc] = []
        grouped[svc].append(f)

    return {
        svc: {
            "count": len(items),
            "findings": [
                {
                    "issue": item.get("issue") or item.get("description") or "Security finding",
                    "resource": item.get("resource") or item.get("resource_id") or "AWS Resource",
                    "severity": str(item.get("severity", "LOW")).strip().upper(),
                }
                for item in items
            ],
        }
        for svc, items in sorted(grouped.items())
    }


# ---------------------------------------------------------------------------
# Remediation & Rollback Success Rate Metrics
# ---------------------------------------------------------------------------

def calculate_remediation_metrics(
    remediation_records: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Calculate remediation and rollback success rates using clearly defined denominators.

    Requirements:
      - If remediation records exist in isolated test data, compute rates with exact counts.
      - If no relevant records exist (denominator is 0), report "not available" rather than
        inventing a percentage or claiming 100%.

    Denominator Definitions:
      - Remediation Denominator: Count of records where remediation execution was attempted
        (terminal execution statuses: 'COMPLETED', 'FAILED', 'ROLLING_BACK', 'ROLLED_BACK',
        'ROLLBACK_FAILED'). Unexecuted proposals ('PROPOSED', 'PENDING_APPROVAL', 'REJECTED',
        'CANCELLED') are excluded.
      - Remediation Numerator: Count of executed records where remediation succeeded
        ('COMPLETED', 'ROLLED_BACK').

      - Rollback Denominator: Count of records where a rollback operation was attempted
        ('ROLLED_BACK', 'ROLLBACK_FAILED', 'ROLLING_BACK').
      - Rollback Numerator: Count of rollback records where rollback completed successfully
        ('ROLLED_BACK').
    """
    if not remediation_records:
        return {
            "records_evaluated": 0,
            "remediation_success_rate": "not available",
            "remediation_denominator_definition": (
                "Total remediation execution attempts (status in COMPLETED, FAILED, "
                "ROLLING_BACK, ROLLED_BACK, ROLLBACK_FAILED). Denominator is 0; rate not available."
            ),
            "remediation_attempts_executed": 0,
            "remediations_successful": 0,
            "rollback_success_rate": "not available",
            "rollback_denominator_definition": (
                "Total rollback operations attempted (status in ROLLED_BACK, "
                "ROLLBACK_FAILED, ROLLING_BACK). Denominator is 0; rate not available."
            ),
            "rollback_attempts_executed": 0,
            "rollbacks_successful": 0,
        }

    # 1. Executed Remediations
    executed_statuses = {
        "COMPLETED",
        "FAILED",
        "ROLLING_BACK",
        "ROLLED_BACK",
        "ROLLBACK_FAILED",
    }
    executed_records = [
        r for r in remediation_records
        if str(r.get("status", "")).strip().upper() in executed_statuses
    ]
    remediation_denominator = len(executed_records)

    successful_remediations = [
        r for r in executed_records
        if str(r.get("status", "")).strip().upper() in {"COMPLETED", "ROLLED_BACK"}
    ]
    remediation_numerator = len(successful_remediations)

    if remediation_denominator > 0:
        rem_pct = round((remediation_numerator / remediation_denominator) * 100.0, 2)
        remediation_rate = f"{rem_pct}% ({remediation_numerator}/{remediation_denominator})"
    else:
        remediation_rate = "not available"

    # 2. Rollback Attempts
    rollback_statuses = {"ROLLED_BACK", "ROLLBACK_FAILED", "ROLLING_BACK"}
    rollback_attempts = [
        r for r in remediation_records
        if str(r.get("status", "")).strip().upper() in rollback_statuses
    ]
    rollback_denominator = len(rollback_attempts)

    successful_rollbacks = [
        r for r in rollback_attempts
        if str(r.get("status", "")).strip().upper() == "ROLLED_BACK"
    ]
    rollback_numerator = len(successful_rollbacks)

    if rollback_denominator > 0:
        rb_pct = round((rollback_numerator / rollback_denominator) * 100.0, 2)
        rollback_rate = f"{rb_pct}% ({rollback_numerator}/{rollback_denominator})"
    else:
        rollback_rate = "not available"

    return {
        "records_evaluated": len(remediation_records),
        "remediation_success_rate": remediation_rate,
        "remediation_denominator_definition": (
            "Total executed remediations with terminal execution status "
            f"(denominator={remediation_denominator})"
        ),
        "remediation_attempts_executed": remediation_denominator,
        "remediations_successful": remediation_numerator,
        "rollback_success_rate": rollback_rate,
        "rollback_denominator_definition": (
            "Total rollback operations attempted "
            f"(denominator={rollback_denominator})"
        ),
        "rollback_attempts_executed": rollback_denominator,
        "rollbacks_successful": rollback_numerator,
    }


# ---------------------------------------------------------------------------
# Core Evaluation Runner
# ---------------------------------------------------------------------------

def run_evaluation(
    clients: Optional[Dict[str, Any]] = None,
    remediation_records: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Execute a full evaluation run against mocked/isolated AWS services.

    Measures:
      1. Actual scan duration in seconds via monotonic high-resolution timer.
      2. Findings generated across all 8 checkers.
      3. Posture score and risk points using existing project logic (aws_analyzer.analyze).
      4. Grouped findings by severity and service.
      5. Remediation and rollback success rates using explicit denominators.

    Returns:
      Comprehensive evaluation dictionary.
    """
    if clients is None:
        clients = create_mock_aws_clients()

    # Resource tally for analyze()
    resources = {
        "s3": 2,
        "ec2": 1,
        "iam": 2,
        "rds": 2,
        "vpc": 2,
        "cloudtrail": 1,
        "lambda": 1,
        "kms": 1,
    }

    # Measure actual checker execution duration
    t_start = time.perf_counter()

    s3_findings = check_s3(clients["s3"])
    ec2_findings = check_ec2(clients["ec2"])
    iam_findings = check_iam(clients["iam"])
    rds_findings = check_rds(clients["rds"])
    vpc_findings = check_vpc(clients["ec2"])
    cloudtrail_findings = check_cloudtrail(clients["cloudtrail"])
    lambda_findings = check_lambda(clients["lambda"])
    kms_findings = check_kms(clients["kms"])

    t_end = time.perf_counter()
    measured_duration_seconds = round(t_end - t_start, 6)

    # Compute posture score and risk breakdown using authoritative project analyzer
    analysis = analyze(
        resources=resources,
        s3_security=s3_findings,
        ec2_security=ec2_findings,
        iam_security=iam_findings,
        cloudtrail_security=cloudtrail_findings,
        vpc_security=vpc_findings,
        rds_security=rds_findings,
        lambda_security=lambda_findings,
        kms_security=kms_findings,
    )

    canonical_findings = analysis.get("findings", [])
    total_findings_count = analysis.get("total_findings", len(canonical_findings))
    posture_score = analysis.get("posture_score", 0.0)
    risk_points = analysis.get("risk_points", 0.0)
    security_level = analysis.get("security_level", "UNKNOWN")
    security_posture = analysis.get("security_posture", "UNKNOWN")

    severity_groups = group_findings_by_severity(canonical_findings)
    service_groups = group_findings_by_service(canonical_findings)
    remediation_metrics = calculate_remediation_metrics(remediation_records)

    return {
        "evaluation_timestamp": datetime.now(timezone.utc).isoformat(),
        "evaluation_environment": "isolated_mock_data",
        "measured_scan_duration_seconds": measured_duration_seconds,
        "total_resources_scanned": sum(resources.values()),
        "resources_breakdown": resources,
        "total_findings": total_findings_count,
        "posture_score": posture_score,
        "risk_points": risk_points,
        "security_level": security_level,
        "security_posture": security_posture,
        "severity_summary": analysis.get("severity_summary", {}),
        "severity_breakdown": severity_groups,
        "service_breakdown": service_groups,
        "remediation_metrics": remediation_metrics,
    }


# ---------------------------------------------------------------------------
# Formatted Output
# ---------------------------------------------------------------------------

def format_evaluation_report(eval_result: Dict[str, Any]) -> str:
    """Format evaluation results into a clear terminal report."""
    lines = [
        "================================================================================",
        " CLOUDGUARDAI2 SCAN EVALUATION REPORT",
        "================================================================================",
        f" Timestamp:           {eval_result['evaluation_timestamp']}",
        f" Environment:         {eval_result['evaluation_environment']} (Offline, zero live AWS calls)",
        f" Measured Duration:   {eval_result['measured_scan_duration_seconds']:.6f} seconds",
        f" Total Resources:     {eval_result['total_resources_scanned']} resources evaluated",
        "--------------------------------------------------------------------------------",
        " SECURITY POSTURE & RISK METRICS (Authoritative Project Logic)",
        "--------------------------------------------------------------------------------",
        f" Posture Score:       {eval_result['posture_score']:.2f} / 100.0  (Higher = Healthier Posture)",
        f" Risk Points:         {eval_result['risk_points']:.2f} / 100.0  (Higher = Greater Risk)",
        f" Security Level:      {eval_result['security_level']}",
        f" Security Posture:    {eval_result['security_posture']}",
        f" Total Findings:      {eval_result['total_findings']}",
        "--------------------------------------------------------------------------------",
        " FINDINGS GROUPED BY SEVERITY",
        "--------------------------------------------------------------------------------",
    ]

    for sev, data in eval_result["severity_breakdown"].items():
        lines.append(f"  [{sev:<14}] Count: {data['count']}")
        for f in data.get("findings", []):
            lines.append(f"     - ({f['service']}) {f['resource']}: {f['issue']}")

    lines.extend([
        "--------------------------------------------------------------------------------",
        " FINDINGS GROUPED BY SERVICE",
        "--------------------------------------------------------------------------------",
    ])

    for svc, data in eval_result["service_breakdown"].items():
        lines.append(f"  [{svc:<12}] Count: {data['count']}")
        for f in data.get("findings", []):
            lines.append(f"     - [{f['severity']}] {f['resource']}: {f['issue']}")

    rem = eval_result["remediation_metrics"]
    lines.extend([
        "--------------------------------------------------------------------------------",
        " REMEDIATION & ROLLBACK SUCCESS RATES (Clearly Defined Denominators)",
        "--------------------------------------------------------------------------------",
        f" Remediation Records Evaluated: {rem['records_evaluated']}",
        f" Remediation Success Rate:       {rem['remediation_success_rate']}",
        f"   -> Denominator Definition:   {rem['remediation_denominator_definition']}",
        f" Rollback Success Rate:          {rem['rollback_success_rate']}",
        f"   -> Denominator Definition:   {rem['rollback_denominator_definition']}",
        "================================================================================",
    ])

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="CloudGuardAI2 Scan Evaluation Tool (Mocked/Offline Benchmark)"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print evaluation results as JSON instead of human-readable report",
    )
    parser.add_argument(
        "--include-remediations",
        action="store_true",
        help="Include isolated sample remediation/rollback records to demonstrate rate calculations",
    )
    args = parser.parse_args()

    # Optional isolated sample remediation records to test rate metrics calculation
    sample_records = None
    if args.include_remediations:
        sample_records = [
            {"remediation_id": "rem-1", "action_type": "S3_ENABLE_BLOCK_PUBLIC_ACCESS", "status": "COMPLETED"},
            {"remediation_id": "rem-2", "action_type": "EC2_STOP_INSTANCE", "status": "COMPLETED"},
            {"remediation_id": "rem-3", "action_type": "IAM_DISABLE_ACCESS_KEY", "status": "COMPLETED"},
            {"remediation_id": "rem-4", "action_type": "VPC_REMOVE_INSECURE_INGRESS", "status": "FAILED"},
            {"remediation_id": "rem-5", "action_type": "RDS_DISABLE_PUBLIC_ACCESS", "status": "ROLLED_BACK"},
            {"remediation_id": "rem-6", "action_type": "CLOUDTRAIL_ENABLE_LOGGING", "status": "ROLLBACK_FAILED"},
            {"remediation_id": "rem-7", "action_type": "EC2_STOP_INSTANCE", "status": "PROPOSED"},  # unexecuted
        ]

    eval_result = run_evaluation(remediation_records=sample_records)

    if args.json:
        print(json.dumps(eval_result, indent=2, default=str))
    else:
        print(format_evaluation_report(eval_result))

    return 0


if __name__ == "__main__":
    sys.exit(main())
