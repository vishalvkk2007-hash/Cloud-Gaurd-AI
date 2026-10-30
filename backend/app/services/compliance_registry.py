# ============================================================
# CloudGuardAI2 - Compliance Control Registry
# Phase 8: ISO/IEC 27001:2022 and SOC 2 Trust Services Criteria
# Production / Commercial SaaS
# ============================================================

from __future__ import annotations

from typing import Any, Dict, List, Optional

REGISTRY_VERSION = "CloudGuardAI-REG-2026.1"

FRAMEWORK_ISO27001 = "ISO_27001"
FRAMEWORK_SOC2 = "SOC_2"
FRAMEWORK_CIS = "CIS_AWS_Benchmark"
FRAMEWORK_NIST = "NIST_CSF"
FRAMEWORK_PCI = "PCI_DSS"

ASSESSMENT_STATE_ASSESSED = "ASSESSED"
ASSESSMENT_STATE_NOT_ASSESSED = "NOT_ASSESSED"
ASSESSMENT_STATE_NOT_APPLICABLE = "NOT_APPLICABLE"
ASSESSMENT_STATE_INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"

COMPLIANCE_ASSISTANCE_DISCLAIMER = (
    "CloudGuardAI provides automated configuration mapping and telemetry evidence "
    "assistance for informational purposes only. It does not constitute official "
    "third-party ISO/IEC 27001:2022 certification, AICPA SOC 2 Type II audit attestation, "
    "or formal legal advice. Technical findings demonstrate cloud configuration controls, "
    "not holistic organizational or human policy compliance."
)

# ------------------------------------------------------------
# ISO/IEC 27001:2022 Annex A Control Catalog
# ------------------------------------------------------------
ISO_27001_CATALOG: Dict[str, Dict[str, Any]] = {
    "A.5.15": {
        "control_id": "A.5.15",
        "title": "Access Control",
        "category": "Organizational Controls",
        "framework": FRAMEWORK_ISO27001,
        "framework_version": "ISO/IEC 27001:2022",
        "description": "Rules to control physical and logical access to information and other associated assets shall be established and implemented.",
        "mapping_rationale": "Verifies that logical IAM permissions follow the principle of least privilege, preventing unrestricted root or administrator wildcards.",
        "source_reference": "ISO/IEC 27001:2022 Annex A.5.15",
        "applicable_finding_keys": ["IAM_ADMINISTRATOR_ACCESS", "IAM_POLICY"],
        "applicable_terraform_rules": ["TF-AWS-IAM-001", "TF-AWS-IAM-002"],
    },
    "A.5.17": {
        "control_id": "A.5.17",
        "title": "Authentication Information",
        "category": "Organizational Controls",
        "framework": FRAMEWORK_ISO27001,
        "framework_version": "ISO/IEC 27001:2022",
        "description": "Allocation and management of authentication information shall be controlled by a management process, including multi-factor authentication.",
        "mapping_rationale": "Verifies that privileged identity accounts enforce Multi-Factor Authentication (MFA) and secure credential lifecycle.",
        "source_reference": "ISO/IEC 27001:2022 Annex A.5.17",
        "applicable_finding_keys": ["IAM_MFA"],
        "applicable_terraform_rules": [],
    },
    "A.8.9": {
        "control_id": "A.8.9",
        "title": "Configuration Management",
        "category": "Technological Controls",
        "framework": FRAMEWORK_ISO27001,
        "framework_version": "ISO/IEC 27001:2022",
        "description": "Configurations, including security configurations, of hardware, software, services and networks shall be established, documented, implemented, monitored and reviewed.",
        "mapping_rationale": "Enforces secure baseline parameters across object storage versioning and EC2 instance metadata service tokens (IMDSv2).",
        "source_reference": "ISO/IEC 27001:2022 Annex A.8.9",
        "applicable_finding_keys": ["S3_VERSIONING", "EC2_METADATA_IMDSV2"],
        "applicable_terraform_rules": ["TF-AWS-S3-004", "TF-AWS-EC2-003"],
    },
    "A.8.12": {
        "control_id": "A.8.12",
        "title": "Data Leakage Prevention",
        "category": "Technological Controls",
        "framework": FRAMEWORK_ISO27001,
        "framework_version": "ISO/IEC 27001:2022",
        "description": "Data leakage prevention measures shall be applied to systems, networks and any other devices that process, store or transmit sensitive information.",
        "mapping_rationale": "Ensures storage buckets and database instances cannot be read or probed anonymously from the public internet.",
        "source_reference": "ISO/IEC 27001:2022 Annex A.8.12",
        "applicable_finding_keys": ["S3_PUBLIC_ACCESS", "S3_PUBLIC_POLICY", "RDS_PUBLIC"],
        "applicable_terraform_rules": ["TF-AWS-S3-001", "TF-AWS-S3-002", "TF-AWS-RDS-001"],
    },
    "A.8.15": {
        "control_id": "A.8.15",
        "title": "Logging",
        "category": "Technological Controls",
        "framework": FRAMEWORK_ISO27001,
        "framework_version": "ISO/IEC 27001:2022",
        "description": "Logs that record activities, exceptions, faults and other relevant events shall be produced, stored, protected and analyzed.",
        "mapping_rationale": "Validates that AWS CloudTrail audit logging is actively recording multi-region management and data events.",
        "source_reference": "ISO/IEC 27001:2022 Annex A.8.15",
        "applicable_finding_keys": ["CLOUDTRAIL", "CLOUDTRAIL_LOGGING"],
        "applicable_terraform_rules": [],
    },
    "A.8.20": {
        "control_id": "A.8.20",
        "title": "Network Security",
        "category": "Technological Controls",
        "framework": FRAMEWORK_ISO27001,
        "framework_version": "ISO/IEC 27001:2022",
        "description": "Networks and network devices shall be secured, managed and controlled to protect information in systems and applications.",
        "mapping_rationale": "Audits ingress firewall rules to prevent unrestricted exposure of administrative ports (SSH 22, RDP 3389) or all-traffic ingress.",
        "source_reference": "ISO/IEC 27001:2022 Annex A.8.20",
        "applicable_finding_keys": ["SECURITY_GROUP", "SSH_EXPOSED", "RDP_EXPOSED", "UNRESTRICTED_INBOUND", "EC2_PUBLIC_IP"],
        "applicable_terraform_rules": ["TF-AWS-SG-001", "TF-AWS-SG-002", "TF-AWS-SG-003", "TF-AWS-EC2-001"],
    },
    "A.8.24": {
        "control_id": "A.8.24",
        "title": "Use of Cryptography",
        "category": "Technological Controls",
        "framework": FRAMEWORK_ISO27001,
        "framework_version": "ISO/IEC 27001:2022",
        "description": "Rules for the effective use of cryptography, including cryptographic key management, shall be defined and implemented.",
        "mapping_rationale": "Verifies that encryption at rest is enforced across S3 buckets, RDS database storage, and EC2 root EBS volumes.",
        "source_reference": "ISO/IEC 27001:2022 Annex A.8.24",
        "applicable_finding_keys": ["S3_ENCRYPTION", "RDS_ENCRYPTION", "KMS_KEY_ROTATION", "EC2_EBS_ENCRYPTION"],
        "applicable_terraform_rules": ["TF-AWS-S3-003", "TF-AWS-RDS-002", "TF-AWS-EC2-002"],
    },
}

# ------------------------------------------------------------
# SOC 2 Trust Services Criteria (2017/2022 TSC) Catalog
# ------------------------------------------------------------
SOC2_CATALOG: Dict[str, Dict[str, Any]] = {
    "CC6.1": {
        "control_id": "CC6.1",
        "title": "Logical Access Security",
        "category": "Common Criteria - Logical and Physical Access Controls",
        "framework": FRAMEWORK_SOC2,
        "framework_version": "AICPA TSC 2017/2022",
        "description": "The entity implements logical access security software, infrastructure, and architectures over protected information assets.",
        "mapping_rationale": "Verifies that external perimeter firewalls and security groups block unauthorized ingress to administrative compute interfaces.",
        "source_reference": "AICPA Trust Services Criteria CC6.1",
        "applicable_finding_keys": ["SECURITY_GROUP", "SSH_EXPOSED", "RDP_EXPOSED", "UNRESTRICTED_INBOUND", "EC2_PUBLIC_IP"],
        "applicable_terraform_rules": ["TF-AWS-SG-001", "TF-AWS-SG-002", "TF-AWS-SG-003", "TF-AWS-EC2-001"],
    },
    "CC6.3": {
        "control_id": "CC6.3",
        "title": "Least Privilege Role-Based Access",
        "category": "Common Criteria - Logical and Physical Access Controls",
        "framework": FRAMEWORK_SOC2,
        "framework_version": "AICPA TSC 2017/2022",
        "description": "The entity authorizes, modifies, or removes access to data, software, functions, and other protected information assets based on least privilege.",
        "mapping_rationale": "Ensures IAM roles and user policies do not grant unrestricted wildcard permissions (Action: *, Resource: *).",
        "source_reference": "AICPA Trust Services Criteria CC6.3",
        "applicable_finding_keys": ["IAM_ADMINISTRATOR_ACCESS", "IAM_POLICY"],
        "applicable_terraform_rules": ["TF-AWS-IAM-001", "TF-AWS-IAM-002"],
    },
    "CC6.6": {
        "control_id": "CC6.6",
        "title": "Boundary Protection & Public Access Restriction",
        "category": "Common Criteria - Logical and Physical Access Controls",
        "framework": FRAMEWORK_SOC2,
        "framework_version": "AICPA TSC 2017/2022",
        "description": "The entity implements logical boundaries and firewalls to protect against unauthorized incoming and outgoing network traffic.",
        "mapping_rationale": "Audits boundary configurations to ensure S3 buckets and RDS databases are protected against anonymous internet access.",
        "source_reference": "AICPA Trust Services Criteria CC6.6",
        "applicable_finding_keys": ["S3_PUBLIC_ACCESS", "S3_PUBLIC_POLICY", "RDS_PUBLIC"],
        "applicable_terraform_rules": ["TF-AWS-S3-001", "TF-AWS-S3-002", "TF-AWS-RDS-001"],
    },
    "CC6.7": {
        "control_id": "CC6.7",
        "title": "Transmission Data Protection & Secure Endpoints",
        "category": "Common Criteria - Logical and Physical Access Controls",
        "framework": FRAMEWORK_SOC2,
        "framework_version": "AICPA TSC 2017/2022",
        "description": "The entity protects transmission of data across internal and external networks.",
        "mapping_rationale": "Mandates modern IMDSv2 session tokens to protect metadata service communication against tokenless SSRF exploitation.",
        "source_reference": "AICPA Trust Services Criteria CC6.7",
        "applicable_finding_keys": ["EC2_METADATA_IMDSV2"],
        "applicable_terraform_rules": ["TF-AWS-EC2-003"],
    },
    "CC6.8": {
        "control_id": "CC6.8",
        "title": "Prevention of Unauthorized Modification & Data Tampering",
        "category": "Common Criteria - Logical and Physical Access Controls",
        "framework": FRAMEWORK_SOC2,
        "framework_version": "AICPA TSC 2017/2022",
        "description": "The entity implements controls to prevent or detect unauthorized modifications, deletions, or data corruption.",
        "mapping_rationale": "Validates that S3 object versioning is enabled to recover from accidental deletions or malicious tampering.",
        "source_reference": "AICPA Trust Services Criteria CC6.8",
        "applicable_finding_keys": ["S3_VERSIONING"],
        "applicable_terraform_rules": ["TF-AWS-S3-004"],
    },
    "CC7.2": {
        "control_id": "CC7.2",
        "title": "Security Monitoring & Anomaly Detection",
        "category": "Common Criteria - System Operations",
        "framework": FRAMEWORK_SOC2,
        "framework_version": "AICPA TSC 2017/2022",
        "description": "The entity monitors system components and the operation of those components for anomalies and security incidents.",
        "mapping_rationale": "Confirms that continuous audit trails and threat detection systems (CloudTrail, GuardDuty) monitor AWS tenant activities.",
        "source_reference": "AICPA Trust Services Criteria CC7.2",
        "applicable_finding_keys": ["CLOUDTRAIL", "CLOUDTRAIL_LOGGING"],
        "applicable_terraform_rules": [],
    },
    "A1.2": {
        "control_id": "A1.2",
        "title": "Data at Rest Encryption & Availability",
        "category": "Availability Criteria",
        "framework": FRAMEWORK_SOC2,
        "framework_version": "AICPA TSC 2017/2022",
        "description": "The entity protects data assets through environmental and logical controls, including encryption at rest.",
        "mapping_rationale": "Verifies cryptographic encryption at rest for S3 storage, RDS relational databases, and EC2 persistent block devices.",
        "source_reference": "AICPA Trust Services Criteria A1.2",
        "applicable_finding_keys": ["S3_ENCRYPTION", "RDS_ENCRYPTION", "KMS_KEY_ROTATION", "EC2_EBS_ENCRYPTION"],
        "applicable_terraform_rules": ["TF-AWS-S3-003", "TF-AWS-RDS-002", "TF-AWS-EC2-002"],
    },
}


# ------------------------------------------------------------
# Crosswalk Lookup Helpers
# ------------------------------------------------------------

def get_compliance_catalog(framework: Optional[str] = None) -> Dict[str, Any]:
    """Return the complete versioned control catalog for one or all frameworks."""
    clean_fw = (framework or "").strip()
    if clean_fw == FRAMEWORK_ISO27001:
        return {
            "framework": FRAMEWORK_ISO27001,
            "version": "ISO/IEC 27001:2022",
            "controls": ISO_27001_CATALOG,
        }
    elif clean_fw == FRAMEWORK_SOC2:
        return {
            "framework": FRAMEWORK_SOC2,
            "version": "AICPA TSC 2017/2022",
            "controls": SOC2_CATALOG,
        }

    return {
        "registry_version": REGISTRY_VERSION,
        "disclaimer": COMPLIANCE_ASSISTANCE_DISCLAIMER,
        "frameworks": {
            FRAMEWORK_ISO27001: {
                "name": "ISO/IEC 27001:2022",
                "version": "2022",
                "controls_count": len(ISO_27001_CATALOG),
                "controls": ISO_27001_CATALOG,
            },
            FRAMEWORK_SOC2: {
                "name": "SOC 2 Type II (Trust Services Criteria)",
                "version": "2017/2022 TSC",
                "controls_count": len(SOC2_CATALOG),
                "controls": SOC2_CATALOG,
            },
        },
    }


def map_finding_to_compliance_controls(finding_key: str) -> Dict[str, Optional[str]]:
    """
    Resolve finding control keys to ISO 27001 and SOC 2 control identifiers.
    Returns e.g. {"iso": "A.5.15", "soc2": "CC6.3"}
    """
    key = str(finding_key or "").strip().upper()
    iso_id = None
    soc2_id = None

    for cid, cdef in ISO_27001_CATALOG.items():
        if key in cdef.get("applicable_finding_keys", []):
            iso_id = cid
            break

    for cid, cdef in SOC2_CATALOG.items():
        if key in cdef.get("applicable_finding_keys", []):
            soc2_id = cid
            break

    return {"iso": iso_id, "soc2": soc2_id}


def map_terraform_rule_to_compliance_controls(rule_id: str) -> Dict[str, Optional[str]]:
    """
    Resolve Terraform scanner rule IDs (TF-AWS-*) to ISO 27001 and SOC 2 controls.
    """
    rid = str(rule_id or "").strip().upper()
    iso_id = None
    soc2_id = None

    for cid, cdef in ISO_27001_CATALOG.items():
        if rid in cdef.get("applicable_terraform_rules", []):
            iso_id = cid
            break

    for cid, cdef in SOC2_CATALOG.items():
        if rid in cdef.get("applicable_terraform_rules", []):
            soc2_id = cid
            break

    return {"iso": iso_id, "soc2": soc2_id}
