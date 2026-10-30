terraform {
  required_version = ">= 1.0.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 4.0.0"
    }
  }
}

data "aws_caller_identity" "current" {}

# ============================================================
# CROSS-ACCOUNT STS ASSUME-ROLE TRUST POLICY
# ============================================================
data "aws_iam_policy_document" "trust_policy" {
  statement {
    sid     = "CloudGuardAIExternalIdTrustPolicy"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.cloudguardai_account_id}:root"]
    }

    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }
}

resource "aws_iam_role" "cloudguardai_role" {
  name                 = var.role_name
  description          = "Least-privilege cross-account role for CloudGuardAI security posture management."
  assume_role_policy   = data.aws_iam_policy_document.trust_policy.json
}

# ============================================================
# 1. READ-ONLY CSPM AUDIT POLICY (Always Attached)
# ============================================================
data "aws_iam_policy_document" "readonly_cspm" {
  statement {
    sid    = "EC2NetworkPostureDiscovery"
    effect = "Allow"
    actions = [
      "ec2:DescribeInstances",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSecurityGroupRules",
      "ec2:DescribeVpcs",
      "ec2:DescribeSubnets",
      "ec2:DescribeRouteTables",
      "ec2:DescribeInternetGateways",
      "ec2:DescribeNatGateways",
      "ec2:DescribeVpcEndpoints",
      "ec2:DescribeRegions"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "S3StoragePostureDiscovery"
    effect = "Allow"
    actions = [
      "s3:ListAllMyBuckets",
      "s3:GetBucketLocation",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketPolicyStatus",
      "s3:GetBucketAcl",
      "s3:GetEncryptionConfiguration",
      "s3:GetBucketVersioning",
      "s3:GetBucketLogging"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "IAMIdentityPostureDiscovery"
    effect = "Allow"
    actions = [
      "iam:ListUsers",
      "iam:ListRoles",
      "iam:ListPolicies",
      "iam:ListAccessKeys",
      "iam:GetAccountSummary",
      "iam:GetAccountPasswordPolicy",
      "iam:ListAttachedUserPolicies",
      "iam:ListAttachedRolePolicies",
      "iam:GetUser",
      "iam:GetRole"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DatabaseAndAuditPostureDiscovery"
    effect = "Allow"
    actions = [
      "rds:DescribeDBInstances",
      "rds:DescribeDBClusters",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "kms:ListKeys",
      "kms:DescribeKey"
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "readonly_cspm" {
  name   = "CloudGuardAIReadOnlyCSPMPolicy"
  role   = aws_iam_role.cloudguardai_role.id
  policy = data.aws_iam_policy_document.readonly_cspm.json
}

# ============================================================
# 2. GRANULAR REMEDIATION CONTROLS (Attached only if enabled)
# ============================================================
data "aws_iam_policy_document" "remediation" {
  count = var.enable_remediation_permissions ? 1 : 0

  statement {
    sid       = "S3PublicAccessBlockRemediation"
    effect    = "Allow"
    actions   = ["s3:PutBucketPublicAccessBlock"]
    resources = ["arn:aws:s3:::*"]
  }

  statement {
    sid    = "SecurityGroupIngressRevocation"
    effect = "Allow"
    actions = [
      "ec2:RevokeSecurityGroupIngress",
      "ec2:AuthorizeSecurityGroupIngress"
    ]
    resources = ["arn:aws:ec2:*:${data.aws_caller_identity.current.account_id}:security-group/*"]
  }

  statement {
    sid    = "EC2LifecycleRemediation"
    effect = "Allow"
    actions = [
      "ec2:StartInstances",
      "ec2:StopInstances",
      "ec2:RebootInstances"
    ]
    resources = ["arn:aws:ec2:*:${data.aws_caller_identity.current.account_id}:instance/*"]
  }

  statement {
    sid    = "StrictDenyDestructiveActions"
    effect = "Deny"
    actions = [
      "ec2:TerminateInstances",
      "s3:DeleteBucket",
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "rds:DeleteDBInstance",
      "rds:DeleteDBCluster",
      "iam:DeleteUser",
      "iam:DeleteRole",
      "iam:DeletePolicy"
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "remediation" {
  count  = var.enable_remediation_permissions ? 1 : 0
  name   = "CloudGuardAIRemediationPolicy"
  role   = aws_iam_role.cloudguardai_role.id
  policy = data.aws_iam_policy_document.remediation[0].json
}
