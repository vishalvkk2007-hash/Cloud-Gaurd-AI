# CloudGuardAI2 — Compliance Mapping & Control Registry Specification

**Version:** 2026.1  
**Registry Identifier:** `CloudGuardAI-REG-2026.1`  
**Engine Mapping Version:** `CloudGuardAI-MAP-2.0`  
**Status:** Production  

---

## 1. Executive Summary & Legal Disclaimer

CloudGuardAI provides automated cloud infrastructure configuration analysis, deterministic compliance crosswalks, and telemetry evidence evaluation for AWS cloud environments and Terraform plans. 

> [!IMPORTANT]
> **Technical Configuration Assistance Notice**  
> CloudGuardAI mappings and assessment reports are technical crosswalks and configuration assessment tools designed solely for internal governance and audit-readiness assistance. They do **not** constitute official third-party ISO/IEC 27001:2022 certification, AICPA SOC 2 Type II audit attestation, or formal legal advice. Technical findings evaluate technical cloud controls; they do not assess organizational policies, personnel background checks, physical security, or administrative processes.

---

## 2. Versioned Compliance Catalog

The compliance registry is maintained in [`backend/app/services/compliance_registry.py`](file:///d:/CloudGuardAI2/backend/app/services/compliance_registry.py) and exposed to authenticated tenants via `GET /compliance/registry`.

### 2.1 ISO/IEC 27001:2022 Annex A Control Catalog

| Control ID | Title | Category | Source Reference | Finding Keys | Terraform Rules |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **A.5.15** | Access Control | Organizational Controls | ISO/IEC 27001:2022 A.5.15 | `IAM_ADMINISTRATOR_ACCESS`, `IAM_POLICY` | `TF-AWS-IAM-001`, `TF-AWS-IAM-002` |
| **A.5.17** | Authentication Information | Organizational Controls | ISO/IEC 27001:2022 A.5.17 | `IAM_MFA` | — |
| **A.8.9** | Configuration Management | Technological Controls | ISO/IEC 27001:2022 A.8.9 | `S3_VERSIONING`, `EC2_METADATA_IMDSV2` | `TF-AWS-S3-004`, `TF-AWS-EC2-003` |
| **A.8.12** | Data Leakage Prevention | Technological Controls | ISO/IEC 27001:2022 A.8.12 | `S3_PUBLIC_ACCESS`, `RDS_PUBLIC_ACCESS` | `TF-AWS-S3-001`, `TF-AWS-RDS-001` |
| **A.8.20** | Network Security | Technological Controls | ISO/IEC 27001:2022 A.8.20 | `SECURITY_GROUP_INGRESS`, `S3_PUBLIC_ACCESS` | `TF-AWS-SG-001`, `TF-AWS-SG-002`, `TF-AWS-SG-003` |
| **A.8.24** | Use of Cryptography | Technological Controls | ISO/IEC 27001:2022 A.8.24 | `S3_ENCRYPTION`, `RDS_ENCRYPTION`, `KMS_KEY_ROTATION`, `EC2_EBS_ENCRYPTION` | `TF-AWS-S3-003`, `TF-AWS-RDS-002`, `TF-AWS-EC2-002` |
| **A.8.28** | Secure Coding | Technological Controls | ISO/IEC 27001:2022 A.8.28 | `LAMBDA_FUNCTION_POLICY` | — |

### 2.2 SOC 2 Type II Trust Services Criteria (2017/2022 TSC)

| Control ID | Title | Trust Category | Source Reference | Finding Keys | Terraform Rules |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CC6.1** | Logical Access Controls | Common Criteria / Security | AICPA TSC CC6.1 | `IAM_ADMINISTRATOR_ACCESS`, `IAM_MFA` | `TF-AWS-IAM-001` |
| **CC6.3** | Access Credentials Revocation & Role Assignment | Common Criteria / Security | AICPA TSC CC6.3 | `IAM_ADMINISTRATOR_ACCESS`, `IAM_POLICY` | `TF-AWS-IAM-001`, `TF-AWS-IAM-002` |
| **CC6.6** | Perimeter & Boundary Protection | Common Criteria / Security | AICPA TSC CC6.6 | `SECURITY_GROUP_INGRESS`, `S3_PUBLIC_ACCESS`, `RDS_PUBLIC_ACCESS` | `TF-AWS-SG-001`, `TF-AWS-SG-002`, `TF-AWS-SG-003`, `TF-AWS-S3-001`, `TF-AWS-RDS-001` |
| **CC6.7** | Transmission & Storage Protection | Common Criteria / Security | AICPA TSC CC6.7 | `S3_ENCRYPTION`, `RDS_ENCRYPTION`, `EC2_EBS_ENCRYPTION` | `TF-AWS-S3-003`, `TF-AWS-RDS-002`, `TF-AWS-EC2-002` |
| **CC7.2** | Anomaly & Threat Detection | Common Criteria / Security | AICPA TSC CC7.2 | `CLOUDTRAIL_ENABLED`, `GUARDDUTY_ENABLED` | — |
| **CC8.1** | Change Management & Infrastructure Authorization | Common Criteria / Security | AICPA TSC CC8.1 | `S3_VERSIONING`, `EC2_METADATA_IMDSV2` | `TF-AWS-S3-004`, `TF-AWS-EC2-003` |
| **A1.2** | Environmental & Storage Redundancy | Availability | AICPA TSC A1.2 | `S3_ENCRYPTION`, `RDS_ENCRYPTION`, `KMS_KEY_ROTATION`, `EC2_EBS_ENCRYPTION` | `TF-AWS-S3-003`, `TF-AWS-RDS-002`, `TF-AWS-EC2-002` |

---

## 3. Evidence-Based Assessment States

CloudGuardAI supports four distinct evaluation states:

1. **`ASSESSED`**: A technical configuration check executed against verified positive or negative telemetry.
   - Positive evidence (e.g. S3 Public Access Block enabled, MFA active) -> Status `PASSED`.
   - Negative evidence (e.g. 0.0.0.0/0 SSH open, AdministratorAccess attached) -> Status `FAILED`.
   - *Note: `ASSESSED` alone does not imply compliance.*
2. **`NOT_ASSESSED`**: The control has not been evaluated in this scan scope (e.g. unmonitored scope or empty evidence set).
3. **`NOT_APPLICABLE`**: The control or underlying service does not apply to the tenant's evaluated architecture (e.g., no RDS instances discovered).
4. **`INSUFFICIENT_EVIDENCE`**: Ambiguous, partial, or inconclusive detection (e.g. complex IAM wildcards needing manual policy audit).

### 3.1 Scoring Formula and Denominator Rules

The compliance score is calculated deterministically as follows:

$$\text{Score} = \text{round}\left( \frac{(\text{passed} \times 100) + (\text{review} \times 50) + (\text{failed} \times 0)}{\text{total}} \right)$$

Where:
- $\text{total} = \text{passed} + \text{failed} + \text{review}$
- `NOT_ASSESSED`, `INSUFFICIENT_EVIDENCE`, and `NOT_APPLICABLE` controls are **strictly excluded** from the assessed-control denominator.
- If $\text{total} = 0$ (such as zero findings or zero eligible controls in scope), **Score is 0%** and Status is `NOT_ASSESSED`. A clean scan with no findings **never** receives a false 100% compliance claim.

### 3.2 Worst-State Conflict Resolution

When multiple resources or findings relate to the same control (e.g., one bucket has encryption enabled while another does not):

$$\text{FAILED} > \text{REVIEW / INSUFFICIENT\_EVIDENCE} > \text{PASSED} > \text{NOT\_APPLICABLE}$$

A single failing resource causes the control to be evaluated as `FAILED`.

---

## 4. API Endpoints

### 4.1 Control Registry
`GET /compliance/registry`
- **Authentication:** JWT Bearer token required.
- **Query Parameters:** `framework` (optional): `CIS_AWS_Benchmark`, `NIST_CSF`, `PCI_DSS`, `ISO_27001`, `SOC_2`.
- **Response Structure:**
  ```json
  {
    "status": "success",
    "registry": {
      "registry_version": "CloudGuardAI-REG-2026.1",
      "disclaimer": "...",
      "frameworks": {
        "ISO_27001": { ... },
        "SOC_2": { ... }
      }
    },
    "disclaimer": "..."
  }
  ```

---

## 5. Coverage Limitations & Unsupported Controls

CloudGuardAI focuses strictly on technical cloud infrastructure configurations. The following aspects of ISO 27001 and SOC 2 cannot be assessed via cloud telemetry alone:
- **Human Resources Security:** Background checks, disciplinary processes, offboarding exit interviews.
- **Physical Security:** Office building access badges, clean desk policies, perimeter CCTV.
- **Vendor Management:** Third-party vendor SOC 2 review, SLA contract enforcement.
- **Business Continuity Policies:** Disaster recovery drills, executive crisis committee procedures.

These controls remain documented in the catalog as organizational responsibilities outside automated infrastructure monitoring.
