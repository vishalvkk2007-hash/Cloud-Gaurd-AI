# CloudGuardAI — Customer AWS Onboarding & Multi-Tenant EC2 Lifecycle Controls

## Overview

CloudGuardAI provides multi-tenant, multi-region cloud governance and safe EC2 lifecycle management (Start, Stop, and Reboot).

To maintain strict security isolation, **CloudGuardAI never requires `AdministratorAccess` and never uses shared universal credentials**. Each customer connects their own AWS account by establishing a dedicated IAM Role within their own AWS account. CloudGuardAI assumes this role on-demand via AWS Security Token Service (`sts:AssumeRole`), cryptographically bound to that customer's organization by a unique `sts:ExternalId`.

---

## Security Architecture Principles

1. **Customer Ownership**: Every customer retains 100% control over the IAM Role in their AWS account. CloudGuardAI never modifies your IAM roles, trust policies, or permissions.
2. **Tenant Isolation**: CloudGuardAI's backend enforces tenant isolation at both the database and identity layers. An authorized tenant user can only access accounts associated with their organization.
3. **STS Caller Identity Assertion**: Before every EC2 mutation, CloudGuardAI queries AWS STS to confirm that the assumed role belongs to the verified AWS account ID stored in the tenant record. Any mismatch immediately aborts the operation.
4. **Least Privilege**: Only the exact permissions needed for inventory (`ec2:DescribeInstances`, `ec2:DescribeRegions`) and lifecycle mutations (`ec2:StartInstances`, `ec2:StopInstances`, `ec2:RebootInstances`) are requested.
5. **Termination Prohibited**: `ec2:TerminateInstances` is strictly rejected by the application and must **never** be included in the IAM policy.
6. **Remediation Governance Gate**: Even with valid IAM permissions, lifecycle mutations remain blocked until an Organization Owner or Admin explicitly enables EC2 Remediation in CloudGuardAI Settings.

---

## Step 1: Initiate Setup and Obtain Your Unique External ID

1. Log in to the CloudGuardAI Dashboard as an **Owner** or **Admin**.
2. Navigate to **Connect AWS** or call `GET /aws/setup-intent`.
3. CloudGuardAI generates a cryptographically random `ExternalId` permanently bound to your organization ID.

---

## Step 2: Create the IAM Role in Your AWS Account

In your AWS Management Console (or using Terraform / AWS CLI):

1. Navigate to **IAM > Roles > Create Role**.
2. Select **Custom Trust Policy**.
3. Paste the following Trust Policy template, replacing `<CLOUDGUAARDAI_ACCOUNT_ID>` with CloudGuardAI's hosting account ID (default: `123456789012` or provided in `/aws/setup-intent`) and `<YOUR_EXTERNAL_ID>` with the External ID generated in Step 1:

### Trust Relationship Policy
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudGuardAITrustPolicyWithExternalId",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::<CLOUDGUAARDAI_ACCOUNT_ID>:root"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "<YOUR_EXTERNAL_ID>"
        }
      }
    }
  ]
}
```

---

## Step 3: Attach the Least-Privilege EC2 Policy

Attach a customer-managed policy or inline policy to the role. Replace `<CUSTOMER_ACCOUNT_ID>` with your 12-digit AWS Account ID.

### Least-Privilege Permissions Policy
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudGuardAIEC2InventoryAndRegionDiscovery",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeInstances",
        "ec2:DescribeRegions"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CloudGuardAIEC2LifecycleControls",
      "Effect": "Allow",
      "Action": [
        "ec2:StartInstances",
        "ec2:StopInstances",
        "ec2:RebootInstances"
      ],
      "Resource": "arn:aws:ec2:*:<CUSTOMER_ACCOUNT_ID>:instance/*"
    }
  ]
}
```

### Permission Details & Limitations

| AWS Action | Required Scope | Purpose |
| :--- | :--- | :--- |
| `ec2:DescribeInstances` | `*` (AWS does not support resource-level restriction for describe) | Discovers EC2 instances and reads current state (`stopped`, `running`). |
| `ec2:DescribeRegions` | `*` (AWS requires wildcard) | Discovers enabled AWS regions for your account. |
| `ec2:StartInstances` | `arn:aws:ec2:*:<CUSTOMER_ACCOUNT_ID>:instance/*` | Starts stopped EC2 instances across supported regions. |
| `ec2:StopInstances` | `arn:aws:ec2:*:<CUSTOMER_ACCOUNT_ID>:instance/*` | Stops running EC2 instances across supported regions. |
| `ec2:RebootInstances` | `arn:aws:ec2:*:<CUSTOMER_ACCOUNT_ID>:instance/*` | Reboots running EC2 instances across supported regions. |

> [!IMPORTANT]
> **Why `ec2:TerminateInstances` is excluded**:
> CloudGuardAI does not allow terminating EC2 instances. Do not add `ec2:TerminateInstances` to your role.

> [!NOTE]
> **Multi-Region Resource ARN**:
> The `arn:aws:ec2:*:<CUSTOMER_ACCOUNT_ID>:instance/*` wildcard in the region position allows managing instances in any enabled AWS region (e.g., `us-east-1`, `ap-south-1`, `eu-west-1`) within your AWS account only. If your organization restricts management to specific regions, you can replace the region wildcard with explicit region ARNs.

---

## Step 4: Register the AWS Account in CloudGuardAI

1. In CloudGuardAI, go to **Connect AWS Account**.
2. Enter:
   - **Account Name**: A friendly label (e.g., `Production Workloads`).
   - **AWS Account ID**: Your 12-digit AWS Account ID.
   - **Role ARN**: The ARN of the role created in Step 2 (e.g., `arn:aws:iam::<CUSTOMER_ACCOUNT_ID>:role/CloudGuardAI-Role`).
   - **Default Region**: Your primary AWS region (e.g., `ap-south-1`).
3. Click **Connect Account**. CloudGuardAI performs preflight STS verification to ensure the role ARN and External ID resolve successfully.

---

## Step 5: Enable EC2 Remediation Governance

By default, all resource mutations are disabled as a safety guardrail.

1. Navigate to **Settings > Remediation Settings**.
2. Locate your connected AWS account.
3. Toggle **EC2 Remediation** to **Enabled**.
4. Confirm the prompt. CloudGuardAI creates an audit record for the governance toggle.

---

---

## Step 6: Managing Instances from the Dashboard

### 1. Single Instance Controls
- Navigate to **EC2 Instances**.
- Select your connected account from the account dropdown. CloudGuardAI dynamically loads the enabled regions for that account.
- Select your target AWS region or choose **All Regions** for inventory visibility.
- Available lifecycle operations:
  - Instances in state **stopped**: Click **Start** to initiate boot.
  - Instances in state **running**: Click **Stop** or **Reboot**.
  - Ineligible transitions (e.g. attempting to start an already running or pending instance) are disabled in the UI and rejected by backend pre-validation.
- Single actions require explicit modal confirmation and produce tamper-evident audit records.

---

## Step 7: Bulk EC2 Lifecycle Controls (Start All / Stop All)

CloudGuardAI provides enterprise-grade bulk lifecycle controls designed with multiple safety layers to prevent unintended mass disruptions or service sprawl.

### Actions Available
1. **Start All Stopped**: Discovers all EC2 instances in state `stopped` within scope and transitions them to `running`.
2. **Stop All Running**: Discovers all EC2 instances in state `running` within scope and gracefully powers them down (`stopped`).

### Bulk Safety Architecture & Guardrails
- **Default Scope**: Bulk actions default strictly to the currently selected connected AWS account and selected AWS region.
- **Preview Before Execution**: Before any AWS mutation occurs, the system generates an exact preview displaying:
  - Total eligible target instance count and total skipped count.
  - Full inventory table with Instance IDs, Names, Regions, Current States, and Intended States.
  - List of skipped instances with clear justifications (e.g. `Already running`, `Already stopped`, `In transitional state: pending`).
  - Batch limit safeguards (clamped at a maximum of 100 instances per batch).
- **Optional All Regions Mode**:
  - Requires explicit opt-in via the "All Regions Mode" toggle.
  - The backend queries AWS for enabled regions and checks accessibility. Any inaccessible regions (e.g. AWS credential or opt-in restrictions) are flagged as warning notices and safely skipped.
  - A separate, mandatory **Multi-Region Confirmation Checkbox** must be checked in addition to the standard confirmation checkbox before execution is permitted. CloudGuardAI **never silently expands a single-region action to all regions**.
- **Bounded Concurrency & Verification**:
  - Processing is executed with bounded concurrency (up to 5 parallel regional workers, batch chunks of 20) to respect AWS API rate limits and avoid throttling.
  - State verification is performed after mutation to verify that instances transition to the expected state.
  - No blind retries: Mutations are never blindly retried upon failure, protecting against race conditions and unexpected state changes.
- **Concurrency & Duplicate Request Locks**:
  - In-flight request locking prevents duplicate parallel submissions for the same account, region, and action. Duplicate requests are rejected immediately with HTTP 409 Conflict.
- **Role-Based Access Control (RBAC) & Governance**:
  - Bulk actions require **Owner** or **Admin** organization roles. Viewers are rejected with HTTP 403 Forbidden.
  - Remediation governance (`is_remediation_enabled`) must be active for the connected account.
- **Comprehensive Audit Trail**:
  - Execution start and completion events (`ec2_bulk_action_execution_started` and `ec2_bulk_action_execution_completed`) are recorded with user identity, organization ID, target count, success count, failure count, and per-instance outcomes.
- **Strict Exclusion of Termination**:
  - `ec2:TerminateInstances` is permanently excluded. The bulk engine only recognizes and permits `start` and `stop`.

