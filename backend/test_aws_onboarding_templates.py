# ============================================================
# CloudGuardAI - AWS Onboarding Template Static Security Validator
# Phase 13: Infrastructure-as-Code Static Security Validation
# ============================================================

import os
from pathlib import Path
import re
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
CFN_TEMPLATE_PATH = ROOT_DIR / "templates" / "cloudformation" / "cloudguardai-onboarding.yaml"
TF_MAIN_PATH = ROOT_DIR / "templates" / "terraform" / "main.tf"
TF_VARS_PATH = ROOT_DIR / "templates" / "terraform" / "variables.tf"
TF_OUTS_PATH = ROOT_DIR / "templates" / "terraform" / "outputs.tf"

PROHIBITED_DESTRUCTIVE_ACTIONS = {
    "ec2:TerminateInstances",
    "s3:DeleteBucket",
    "s3:DeleteObject",
    "s3:DeleteObjectVersion",
    "rds:DeleteDBInstance",
    "rds:DeleteDBCluster",
    "iam:DeleteUser",
    "iam:DeleteRole",
    "iam:DeletePolicy",
}


class TestCloudFormationOnboardingTemplate(unittest.TestCase):
    """Static security and schema audit for the CloudFormation onboarding template."""

    @classmethod
    def setUpClass(cls):
        cls.assertTrue(
            CFN_TEMPLATE_PATH.exists(),
            f"CloudFormation template not found at {CFN_TEMPLATE_PATH}"
        )
        with open(CFN_TEMPLATE_PATH, "r", encoding="utf-8") as f:
            cls.content = f.read()

    def test_cloudformation_structure_and_version(self):
        """Validates template format version and required top-level sections."""
        self.assertIn('AWSTemplateFormatVersion: "2010-09-09"', self.content)
        self.assertIn("Parameters:", self.content)
        self.assertIn("Resources:", self.content)
        self.assertIn("Outputs:", self.content)

    def test_external_id_parameter_is_protected(self):
        """ExternalId parameter must be marked NoEcho and validate format."""
        self.assertIn("ExternalId:", self.content)
        self.assertIn("NoEcho: true", self.content)
        self.assertIn("AllowedPattern: '^cg_[a-zA-Z0-9_\\-]+$'", self.content)

    def test_trust_policy_enforces_sts_assume_role_and_external_id(self):
        """Trust relationship must require sts:AssumeRole and sts:ExternalId condition."""
        self.assertIn('Action: "sts:AssumeRole"', self.content)
        self.assertIn('"sts:ExternalId": !Ref ExternalId', self.content)
        self.assertIn('StringEquals:', self.content)

    def test_trust_policy_prohibits_wildcard_principal(self):
        """Trust relationship must never allow wildcard '*' principal."""
        self.assertNotIn('AWS: "*"', self.content)
        self.assertNotIn("AWS: '*'", self.content)
        self.assertIn('AWS: !Sub "arn:aws:iam::${CloudGuardAIAccountId}:root"', self.content)

    def test_prohibits_long_lived_iam_keys_or_users(self):
        """Template must only create roles and never create long-lived user access keys."""
        self.assertNotIn("AWS::IAM::AccessKey", self.content)
        self.assertNotIn("AWS::IAM::User", self.content)

    def test_read_only_default_mode(self):
        """Remediation must be opt-in with default set to false."""
        self.assertIn("EnableRemediationPermissions:", self.content)
        self.assertIn('Default: "false"', self.content)

    def test_explicit_deny_on_destructive_actions(self):
        """Destructive operations must be explicitly Denied."""
        for action in PROHIBITED_DESTRUCTIVE_ACTIONS:
            self.assertIn(action, self.content)
        self.assertIn("Effect: Deny", self.content)


class TestTerraformOnboardingTemplate(unittest.TestCase):
    """Static security and syntax audit for the Terraform onboarding module."""

    @classmethod
    def setUpClass(cls):
        cls.assertTrue(TF_MAIN_PATH.exists(), f"Terraform main.tf not found at {TF_MAIN_PATH}")
        cls.assertTrue(TF_VARS_PATH.exists(), f"Terraform variables.tf not found at {TF_VARS_PATH}")
        cls.assertTrue(TF_OUTS_PATH.exists(), f"Terraform outputs.tf not found at {TF_OUTS_PATH}")

        with open(TF_MAIN_PATH, "r", encoding="utf-8") as f:
            cls.main_content = f.read()
        with open(TF_VARS_PATH, "r", encoding="utf-8") as f:
            cls.vars_content = f.read()
        with open(TF_OUTS_PATH, "r", encoding="utf-8") as f:
            cls.outs_content = f.read()

    def test_terraform_external_id_is_sensitive(self):
        """variable external_id must be marked sensitive in variables.tf."""
        self.assertIn('variable "external_id"', self.vars_content)
        self.assertIn("sensitive   = true", self.vars_content)

    def test_terraform_trust_policy_enforces_external_id(self):
        """Terraform trust policy must assert sts:ExternalId condition with StringEquals."""
        self.assertIn('actions = ["sts:AssumeRole"]', self.main_content)
        self.assertIn('variable = "sts:ExternalId"', self.main_content)
        self.assertIn('test     = "StringEquals"', self.main_content)
        self.assertIn('values   = [var.external_id]', self.main_content)

    def test_terraform_explicit_deny_destructive_actions(self):
        """Terraform remediation policy must include explicit Deny block on destructive actions."""
        self.assertIn('effect    = "Deny"', self.main_content.replace('effect = "Deny"', 'effect    = "Deny"'))
        for action in PROHIBITED_DESTRUCTIVE_ACTIONS:
            self.assertIn(action, self.main_content)

    def test_terraform_prohibits_access_keys(self):
        """Terraform module must not create aws_iam_access_key or aws_iam_user."""
        self.assertNotIn("aws_iam_access_key", self.main_content)
        self.assertNotIn("aws_iam_user", self.main_content)


if __name__ == "__main__":
    unittest.main()
