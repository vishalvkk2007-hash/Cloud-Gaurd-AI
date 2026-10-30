# ============================================================
# CloudGuardAI2 - Test Suite: Terraform Plan Security Scanner
# Phase 7
# Production / Commercial SaaS
# ============================================================

import json
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.terraform_scanner_service import (
    scan_terraform_plan,
    MAX_PLAN_SIZE_BYTES,
)
from app.services.tenant_context import TenantContext, get_tenant_context
from app.models.audit_log import EVENT_TERRAFORM_PLAN_SCANNED


# ============================================================
# 1. S3 Storage Rules
# ============================================================

class TestS3Rules:
    """Tests TF-AWS-S3-001 through TF-AWS-S3-004."""

    def test_s3_public_acl_critical(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.public_bucket",
                    "type": "aws_s3_bucket",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {"acl": "public-read", "bucket": "test-public-bucket"},
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert res["status"] == "success"
        assert res["scan_status"] == "FAILED"
        rule_ids = [f["rule_id"] for f in res["findings"]]
        assert "TF-AWS-S3-001" in rule_ids

    def test_s3_private_acl_clean(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.secure_bucket",
                    "type": "aws_s3_bucket",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "acl": "private",
                            "server_side_encryption_configuration": [{"rule": {}}],
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert res["status"] == "success"
        rule_ids = [f["rule_id"] for f in res["findings"]]
        assert "TF-AWS-S3-001" not in rule_ids

    def test_s3_public_access_block_disabled(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_s3_bucket_public_access_block.bad_block",
                    "type": "aws_s3_bucket_public_access_block",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "block_public_acls": False,
                            "block_public_policy": True,
                            "ignore_public_acls": True,
                            "restrict_public_buckets": True,
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-S3-002" for f in res["findings"])

    def test_s3_server_side_encryption_missing(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.unencrypted",
                    "type": "aws_s3_bucket",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {"acl": "private", "server_side_encryption_configuration": None},
                        "after_unknown": {},
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-S3-003" for f in res["findings"])

    def test_s3_versioning_suspended(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_s3_bucket_versioning.versioning_res",
                    "type": "aws_s3_bucket_versioning",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "versioning_configuration": {"status": "Suspended"},
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-S3-004" for f in res["findings"])


# ============================================================
# 2. Security Group & Network Rules
# ============================================================

class TestSecurityGroupRules:
    """Tests TF-AWS-SG-001 through TF-AWS-SG-003."""

    def test_inline_sg_open_ssh(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_security_group.allow_ssh",
                    "type": "aws_security_group",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "ingress": [
                                {
                                    "from_port": 22,
                                    "to_port": 22,
                                    "protocol": "tcp",
                                    "cidr_blocks": ["0.0.0.0/0"],
                                }
                            ]
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-SG-001" for f in res["findings"])

    def test_standalone_sg_rule_open_rdp_ipv6(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_security_group_rule.allow_rdp",
                    "type": "aws_security_group_rule",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "type": "ingress",
                            "from_port": 3389,
                            "to_port": 3389,
                            "protocol": "tcp",
                            "ipv6_cidr_blocks": ["::/0"],
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-SG-002" for f in res["findings"])

    def test_all_ports_unrestricted(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_security_group.wide_open",
                    "type": "aws_security_group",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "ingress": [
                                {
                                    "from_port": 0,
                                    "to_port": 0,
                                    "protocol": "-1",
                                    "cidr_blocks": ["0.0.0.0/0"],
                                }
                            ]
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        rule_ids = [f["rule_id"] for f in res["findings"]]
        assert "TF-AWS-SG-003" in rule_ids

    def test_restricted_ingress_no_false_positive(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_security_group.private_ssh",
                    "type": "aws_security_group",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "ingress": [
                                {
                                    "from_port": 22,
                                    "to_port": 22,
                                    "protocol": "tcp",
                                    "cidr_blocks": ["10.0.0.0/16"],  # Internal private range
                                }
                            ]
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert len(res["findings"]) == 0
        assert res["scan_status"] == "PASSED"


# ============================================================
# 3. IAM Policy Rules
# ============================================================

class TestIAMPolicyRules:
    """Tests TF-AWS-IAM-001 and TF-AWS-IAM-002."""

    def test_iam_admin_wildcard(self):
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*",
                }
            ],
        }
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_iam_policy.admin",
                    "type": "aws_iam_policy",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {"policy": json.dumps(policy_doc)},
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-IAM-001" for f in res["findings"])

    def test_iam_sensitive_wildcard(self):
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:*"],
                    "Resource": "*",
                }
            ],
        }
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_iam_role_policy.s3_broad",
                    "type": "aws_iam_role_policy",
                    "mode": "managed",
                    "change": {
                        "actions": ["update"],
                        "after": {"policy": policy_doc},  # Dict form
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-IAM-002" for f in res["findings"])

    def test_least_privilege_policy_clean(self):
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": ["arn:aws:s3:::my-company-assets/*"],
                }
            ],
        }
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_iam_policy.scoped",
                    "type": "aws_iam_policy",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {"policy": json.dumps(policy_doc)},
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert len(res["findings"]) == 0
        assert res["scan_status"] == "PASSED"


# ============================================================
# 4. RDS Database Rules
# ============================================================

class TestRDSRules:
    """Tests TF-AWS-RDS-001 and TF-AWS-RDS-002."""

    def test_rds_publicly_accessible(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_db_instance.public_db",
                    "type": "aws_db_instance",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "publicly_accessible": True,
                            "storage_encrypted": True,
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-RDS-001" for f in res["findings"])

    def test_rds_unencrypted_storage(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_db_instance.unencrypted_db",
                    "type": "aws_db_instance",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "publicly_accessible": False,
                            "storage_encrypted": False,
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-RDS-002" for f in res["findings"])


# ============================================================
# 5. EC2 Instance Rules
# ============================================================

class TestEC2Rules:
    """Tests TF-AWS-EC2-001 through TF-AWS-EC2-003."""

    def test_ec2_public_ip_enabled(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_instance.bastion",
                    "type": "aws_instance",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {"associate_public_ip_address": True},
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-EC2-001" for f in res["findings"])

    def test_ec2_unencrypted_root_ebs(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_instance.compute",
                    "type": "aws_instance",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "root_block_device": [{"encrypted": False, "volume_size": 20}],
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-EC2-002" for f in res["findings"])

    def test_ec2_imdsv1_allowed(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_instance.legacy_meta",
                    "type": "aws_instance",
                    "mode": "managed",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "metadata_options": [{"http_tokens": "optional"}],
                        },
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-EC2-003" for f in res["findings"])


# ============================================================
# 6. Action Filtering & Edge Case Robustness
# ============================================================

class TestActionFilteringAndEdgeCases:
    """Tests delete actions, replacements, unknown resources, and malformed inputs."""

    def test_delete_action_is_ignored(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.deleted_bucket",
                    "type": "aws_s3_bucket",
                    "mode": "managed",
                    "change": {
                        "actions": ["delete"],
                        "before": {"acl": "public-read"},
                        "after": None,
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert res["status"] == "success"
        assert res["findings_count"] == 0
        assert res["total_resources_evaluated"] == 0

    def test_no_op_action_is_ignored(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.unchanged",
                    "type": "aws_s3_bucket",
                    "mode": "managed",
                    "change": {
                        "actions": ["no-op"],
                        "after": {"acl": "public-read"},
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert res["findings_count"] == 0

    def test_replacement_action_is_evaluated(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.replaced_bucket",
                    "type": "aws_s3_bucket",
                    "mode": "managed",
                    "change": {
                        "actions": ["create", "delete"],
                        "after": {"acl": "public-read"},
                    },
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert any(f["rule_id"] == "TF-AWS-S3-001" for f in res["findings"])

    def test_unknown_resource_type_safely_skipped(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "random_pet.server_name",
                    "type": "random_pet",
                    "mode": "managed",
                    "change": {"actions": ["create"], "after": {"length": 2}},
                }
            ],
        }
        res = scan_terraform_plan(plan)
        assert res["status"] == "success"
        assert res["findings_count"] == 0

    def test_invalid_json_string(self):
        res = scan_terraform_plan("not-valid-json{{{")
        assert res["status"] == "error"
        assert "Invalid JSON format" in res["error"]

    def test_empty_string_input(self):
        res = scan_terraform_plan("")
        assert res["status"] == "error"

    def test_empty_plan_dict(self):
        res = scan_terraform_plan({})
        assert res["status"] == "success"
        assert res["total_resources_evaluated"] == 0
        assert res["findings_count"] == 0

    def test_payload_exceeding_max_size(self):
        large_payload = b" " * (MAX_PLAN_SIZE_BYTES + 1024)
        res = scan_terraform_plan(large_payload)
        assert res["status"] == "error"
        assert "exceeds maximum supported limit" in res["error"]


# ============================================================
# 7. FastAPI API Endpoint & Tenant Isolation Tests
# ============================================================

class TestTerraformScanAPI:
    """Tests POST /terraform/scan endpoint and tenant isolation."""

    def test_scan_api_authorized(self):
        client = TestClient(app)

        mock_context = TenantContext(
            user_id="usr-test-101",
            organization_id="org-test-777",
            role="analyst",
            status="active",
            email="analyst@cloudguard.test",
            membership={"organization_id": "org-test-777", "role": "analyst"},
        )

        app.dependency_overrides[get_tenant_context] = lambda: mock_context

        try:
            payload = {
                "plan": {
                    "format_version": "1.2",
                    "resource_changes": [
                        {
                            "address": "aws_s3_bucket.demo",
                            "type": "aws_s3_bucket",
                            "mode": "managed",
                            "change": {
                                "actions": ["create"],
                                "after": {"acl": "public-read"},
                            },
                        }
                    ],
                },
                "account_id": "123456789012",
            }

            response = client.post("/terraform/scan", json=payload)
            assert response.status_code == 200
            data = response.json()
            assert data["status"] == "success"
            rule_ids = [f["rule_id"] for f in data["scan"]["findings"]]
            assert "TF-AWS-S3-001" in rule_ids
            assert data["scan"]["findings"][0]["account_id"] == "123456789012"
        finally:
            app.dependency_overrides.pop(get_tenant_context, None)

    def test_scan_api_unauthorized_fails(self):
        client = TestClient(app)
        # Ensure no dependency override exists
        app.dependency_overrides.pop(get_tenant_context, None)

        response = client.post("/terraform/scan", json={"plan": {}})
        # Unauthenticated request without JWT token fails closed
        assert response.status_code in (401, 403)
