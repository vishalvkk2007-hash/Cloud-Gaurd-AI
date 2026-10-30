# CloudGuardAI2 — Academic Report-to-Code Implementation Mapping (Deliverable G)

**Project:** CloudGuardAI2 — AI-Assisted Cloud Security Posture Management System  
**Academic Validation Level:** Final-Year / Placement Capstone Engineering Project  
**Date:** 2026-10-26  

This document provides a line-by-line verification mapping comparing the statements, architecture claims, and features described in the academic project report / documentation against the actual, verified source code in the repository.

---

## 1. Summary Verification Matrix

| # | Major Feature / Architectural Claim in Report | Actual Source Files | Verification Evidence & Test Suite | Status | Required Report Correction, if any |
|---|---|---|---|---|---|
| **1** | Multi-tenant SaaS architecture with database-level organization isolation | `backend/app/services/tenant_context.py`<br>`backend/app/api/organizations.py` | `test_tenant_context.py` (37 tests passed)<br>`test_findings_tenant_isolation.py` | **VERIFIED** | None. Source code enforces tenant context on all data queries. |
| **2** | JWT authentication & RBAC (Owner, Admin, Analyst, Viewer) | `backend/app/utils/jwt_handler.py`<br>`backend/app/middleware/auth_middleware.py` | `test_jwt_expiration_regression.py`<br>`frontend/src/tests/e2e_integration.test.mjs` | **VERIFIED** | None. Algorithm pinned to HS256 with UTC expiration. |
| **3** | Customer AWS Onboarding via STS AssumeRole & unique ExternalId | `backend/app/services/aws_connection.py`<br>`backend/app/api/aws_accounts.py` | `test_aws_onboarding_templates.py`<br>`test_aws_connection_verification.py` | **VERIFIED** | Report should emphasize that CloudGuardAI *never* requests `AdministratorAccess` and prohibits instance termination. |
| **4** | AWS Multi-Service Resource Discovery (EC2, S3, IAM, RDS, VPC, CloudTrail, KMS, Lambda) | `backend/app/services/*_checker.py`<br>`backend/app/services/ec2_inventory_service.py` | `test_s3_checker_accuracy.py`<br>`test_ec2_resource_controls.py`<br>`test_rds_resource_controls.py` | **VERIFIED** | None. 8 service checkers actively implemented and tested. |
| **5** | Mathematical separation of Security Posture Score (0-100) vs. Risk Points (0-100) | `backend/app/services/aws_analyzer.py`<br>`backend/app/api/dashboard.py` | `test_phase1_posture_risk_semantics.py` (12 tests passed) | **VERIFIED** | Report must clarify that `posture_score = 100 - risk_points`. Higher posture is good; higher risk is dangerous. |
| **6** | Asynchronous Scan Job Lifecycle (queued, running, completed, failed, retrying) | `backend/app/services/scan_job_service.py`<br>`backend/app/api/scan_jobs.py` | `test_scan_job_stages_lifecycle.py`<br>`test_scan_worker_lifecycle.py` | **VERIFIED** | Report should note that background worker can run in-process or as standalone `python worker.py`. |
| **7** | Configuration Drift Detection (baseline vs. observed snapshots across 11 resource types) | `backend/app/services/drift_service.py`<br>`backend/app/api/drift.py` | `test_phase2_drift_detection.py` (30 tests passed) | **VERIFIED** | None. UI includes side-by-side JSON diff viewer. |
| **8** | Safe Remediation with Pre-State Capture & Authoritative Rollback | `backend/app/services/remediation/rollback_service.py`<br>`backend/app/api/remediation.py` | `test_phase3_safe_remediation_rollback.py` (21 tests passed) | **VERIFIED** | Report should highlight that irreversible actions are strictly blocked from rollback. |
| **9** | Authoritative Scan-Driven Finding Resolution (no premature resolution) | `backend/app/services/scan_remediation_reconciler.py` | `test_scan_remediation_resolution.py`<br>`test_s3_checker_accuracy.py` | **VERIFIED** | Fixed UTC datetime normalization bug during audit. Finding only resolves when verified by subsequent scan. |
| **10** | Google Gemini AI Security Assistant with Circuit Breaker & Prompt Injection Defense | `backend/app/ai/gemini_secure.py`<br>`backend/app/api/ai_chat.py` | `test_phase4_ai_security_reliability.py` (15 tests passed) | **VERIFIED** | Report should detail circuit breaker trips after 5 failures and uses `RULE_BASED` fallback. |
| **11** | Bounded Attack Path Analysis & Cycle-Free Security Graph | `backend/app/services/security_graph_service.py`<br>`backend/app/api/security_graph.py` | `test_phase5_attack_path_analysis.py` (10 tests passed) | **VERIFIED** | Report should specify that speculative or unverified edges are excluded from attack paths. |
| **12** | Multi-Framework Compliance Engine (CIS AWS Benchmark, NIST CSF, PCI DSS) | `backend/app/services/compliance_engine.py`<br>`backend/app/api/compliance.py` | `test_compliance_engine.py`<br>`test_phase6_compliance_reporting.py` | **VERIFIED** | Report must reflect strict statuses (`PASSED`, `FAILED`, `REVIEW`, `NOT_ASSESSED`). |
| **13** | Multi-Format Audit Reports (PDF, JSON, CSV) | `backend/app/api/report.py`<br>`backend/app/services/pdf_service.py` | `test_phase6_compliance_reporting.py` | **VERIFIED** | None. Endpoints `/report/pdf`, `/report/json`, `/report/csv` fully implemented. |
| **14** | Distributed Rate Limiting via Redis with In-Memory Fallback | `backend/app/middleware/rate_limit.py` | `test_redis_rate_limit.py` | **VERIFIED** | Report should state Redis is optional; system automatically degrades to local token bucket if Redis is absent. |
| **15** | Commercial SaaS Billing with Razorpay Webhook Integration | `backend/app/api/subscriptions.py`<br>`backend/app/api/razorpay_webhook.py` | `test_quota_cycle.py`<br>`test_trial_expiry.py` | **PARTIALLY VERIFIED** | **Correction for Report:** Mark Razorpay live transactions as "simulated via webhook HMAC verification" in academic demonstrations. |

---

## 2. Inconsistencies & Unsupported Claims Corrected

### Inconsistency 1: Conflation of Risk Score and Posture Health
- **Previous Report Statement:** "The system calculates a single risk score between 0 and 100 representing cloud security health."
- **Source Code Reality:** `aws_analyzer.py` calculates two distinct, inversely proportional metrics:
  1. `posture_score` (0.0 to 100.0, higher is healthier posture).
  2. `risk_points` (0.0 to 100.0, higher represents active exposure).
- **Required Report Correction:** Update Chapter 3 (System Design) and Chapter 4 (Implementation) to explicitly distinguish `posture_score` from `risk_points` with the formula:
  $$\text{posture\_score} = 100.0 - \text{risk\_points}$$

### Inconsistency 2: Remediation Resolution Timing
- **Previous Report Statement:** "When the administrator clicks 'Remediate', the finding is immediately marked as Resolved in the database."
- **Source Code Reality:** `app/services/scan_remediation_reconciler.py` strictly refuses to resolve findings upon action execution. The remediation proposal moves to `COMPLETED`, but the finding remains `OPEN` or `IN_PROGRESS` until a qualifying subsequent AWS scan proves the resource is no longer vulnerable.
- **Required Report Correction:** Document the **Authoritative Scan Reconciliation** lifecycle. This represents a significant academic and engineering strength over naive commercial competitors.

### Inconsistency 3: AI Autonomy and Cloud Mutation
- **Previous Report Statement:** "The Gemini AI model automatically fixes discovered vulnerabilities."
- **Source Code Reality:** The Gemini integration is strictly an **AI Security Assistant & Proposer** (`app/ai/gemini_secure.py`). AI proposals must be approved by an authenticated Human-in-the-Loop (`owner` or `admin` role). CloudGuardAI never permits generative AI models to autonomously issue cloud mutations without human authorization.
- **Required Report Correction:** Clarify that CloudGuardAI implements **Human-in-the-Loop (HITL) AI-Assisted Remediation**, preventing unintended outages from hallucinated model commands.
