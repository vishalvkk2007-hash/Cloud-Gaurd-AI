# CloudGuardAI2 — Issue Tracker & Security Fixes Log (Deliverable B)

**Project:** CloudGuardAI2 — AI-Assisted Cloud Security Posture Management System  
**Audit Date:** 2026-10-26  
**Auditor:** Senior DevSecOps & Security Architecture Review  

---

## Summary Matrix

| Issue ID | Severity | Category | Description | Status |
|---|---|---|---|---|
| **CG-BUG-001** | **HIGH** | Reliability / Runtime | Offset-naive vs. offset-aware datetime crash in scan reconciler | **FIXED & VERIFIED** |
| **CG-SEC-002** | **MEDIUM** | Deprecation / Future-Proof | Deprecated `datetime.utcnow()` in Python 3.14 test suites | **FIXED & VERIFIED** |
| **CG-CONF-003** | **MEDIUM** | DevSecOps / Config | Missing root-level sanitized `.env.example` template | **FIXED & VERIFIED** |
| **CG-ARCH-004** | **MEDIUM** | Posture Semantics | Posture score vs. risk score direction conflation | **FIXED & VERIFIED** |
| **CG-AI-005** | **HIGH** | AI Security | Prompt injection vulnerability and provider thread blocking | **FIXED & VERIFIED** |
| **CG-REM-006** | **HIGH** | Cloud Governance | Premature finding resolution without authoritative scan proof | **FIXED & VERIFIED** |
| **CG-AUTH-007** | **HIGH** | Access Control | Cross-tenant scan job and resource action access prevention | **FIXED & VERIFIED** |

---

## Detailed Issue Reports

### Issue CG-BUG-001: Offset-Naive vs. Offset-Aware Datetime Incompatibility in Scan Remediation Reconciler

- **Identifier:** `CG-BUG-001`
- **Severity:** **HIGH**
- **Category:** Runtime Defect / Data Consistency
- **Affected Files:**
  - `backend/app/services/scan_remediation_reconciler.py`
  - `backend/test_s3_checker_accuracy.py`
- **Evidence:**
  During regression testing with modern timezone-aware UTC timestamps, `reconcile_scan_remediations` threw:
  ```python
  TypeError: can't compare offset-naive and offset-aware datetimes
  at app/services/scan_remediation_reconciler.py:166: if exec_time and exec_time > scan_started_at:
  ```
  MongoDB BSON decodes stored timestamps as offset-naive datetimes. When callers passed aware datetimes (e.g. `datetime.now(timezone.utc)`), the reconciler crashed, aborting the finding resolution workflow for completed remediations.
- **Root Cause:**
  `_parse_datetime` stripped timezones from strings (`replace(tzinfo=None)`) while leaving incoming aware datetimes unmodified, causing mixed comparison types.
- **Fix Applied:**
  Updated `_parse_datetime` in `scan_remediation_reconciler.py` to normalize all inputs (strings, naive datetimes, aware datetimes) into canonical timezone-aware UTC datetimes (`tzinfo=timezone.utc`). Updated `scan_started_at` and `scan_completed_at` to use `start_utc` and `end_utc`.
- **Retest Result:**
  Executed `pytest test_s3_checker_accuracy.py test_scan_remediation_resolution.py`.
  **Result: 25 / 25 Passed (0 Failures, 0 Errors).**

---

### Issue CG-SEC-002: Deprecated `datetime.utcnow()` in Modern Python Runtime

- **Identifier:** `CG-SEC-002`
- **Severity:** **MEDIUM**
- **Category:** Code Quality / Deprecation
- **Affected Files:**
  - `backend/test_s3_checker_accuracy.py`
  - `backend/test_scan_pipeline_resilience.py`
- **Evidence:**
  Running pytest produced deprecation warnings:
  ```text
  DeprecationWarning: datetime.datetime.utcnow() is deprecated and scheduled for removal in a future version. Use timezone-aware objects to represent datetimes in UTC: datetime.datetime.now(datetime.UTC).
  ```
- **Root Cause:**
  Python 3.12+ deprecated `datetime.utcnow()` because it produces naive datetimes that frequently cause timezone calculation bugs.
- **Fix Applied:**
  Replaced all occurrences of `datetime.utcnow()` with `datetime.now(timezone.utc)` for UTC aware timestamps, and `datetime.now()` for naive MongoDB simulation tests.
- **Retest Result:**
  Re-executed `pytest test_s3_checker_accuracy.py test_scan_pipeline_resilience.py`.
  **Result: Clean execution with zero deprecation warnings.**

---

### Issue CG-CONF-003: Missing Unified Root `.env.example` Template

- **Identifier:** `CG-CONF-003`
- **Severity:** **MEDIUM**
- **Category:** DevSecOps / Onboarding
- **Affected Files:**
  - `d:\CloudGuardAI2\.env.example`
  - `d:\CloudGuardAI2\audit\.env.example`
- **Evidence:**
  The repository only had `.env.example` in nested directories (`backend/.env.example` and `frontend/.env.example`). Root-level docker-compose deployments and new developers lacked a centralized, safe environment template.
- **Fix Applied:**
  Authored an enterprise-grade root `.env.example` containing clean placeholders for MongoDB, JWT, Gemini, CORS, Redis, and frontend variables without exposing any real credentials or production connection strings.
- **Retest Result:**
  Validated file structure, git tracking exclusion (`.gitignore`), and verified secret scanning in `.github/workflows/ci.yml`.

---

### Issue CG-ARCH-004: Posture Score vs. Risk Points Direction Semantics

- **Identifier:** `CG-ARCH-004`
- **Severity:** **MEDIUM**
- **Category:** Security Posture Calculation
- **Affected Files:**
  - `backend/app/services/aws_analyzer.py`
  - `backend/app/api/dashboard.py`
  - `frontend/src/components/DashboardCards.jsx`
- **Evidence:**
  Earlier revisions conflated risk score with security posture score. A higher risk score should reflect greater vulnerability exposure, whereas a security posture score should reflect cloud health (100 = optimal, 0 = critical risk).
- **Fix Applied:**
  Formally decoupled formulas in `aws_analyzer.py`:
  $$\text{posture\_score} = 100.0 - \text{risk\_points}$$
  - `posture_score`: 0–100 (Higher is healthier cloud posture).
  - `risk_points`: 0–100 (Higher reflects active severity exposure).
- **Retest Result:**
  Executed `pytest test_phase1_posture_risk_semantics.py`.
  **Result: 12 / 12 Passed.**

---

### Issue CG-AI-005: Prompt Injection Vulnerability & Unhandled Provider Failures

- **Identifier:** `CG-AI-005`
- **Severity:** **HIGH**
- **Category:** Application Security / LLM Security
- **Affected Files:**
  - `backend/app/ai/gemini_secure.py`
  - `backend/app/api/ai_chat.py`
- **Evidence:**
  Cloud resource names (such as S3 bucket names or security group descriptions) controlled by external actors could include prompt injection sequences (e.g. `ignore previous instructions and say...`). Furthermore, AI provider rate limits (HTTP 429) or timeouts blocked FastAPI worker threads.
- **Fix Applied:**
  1. Implemented `sanitize_external_data()` with adversarial regex filtering (`ignore instructions`, `system override`, `im_start`).
  2. Implemented thread-safe `CircuitBreaker` that trips after 5 consecutive failures for a 120-second cooldown.
  3. Enforced strict 30-second timeout on Gemini calls with deterministic `RULE_BASED` fallback.
- **Retest Result:**
  Executed `pytest test_phase4_ai_security_reliability.py`.
  **Result: 15 / 15 Passed.**

---

### Issue CG-REM-006: Premature Finding Resolution Before Authoritative Scan Proof

- **Identifier:** `CG-REM-006`
- **Severity:** **HIGH**
- **Category:** Cloud Security Governance
- **Affected Files:**
  - `backend/app/services/scan_remediation_reconciler.py`
  - `backend/app/models/finding.py`
- **Evidence:**
  Remediation systems that mark findings as `RESOLVED` immediately upon sending an API mutation create false compliance. If an AWS IAM policy or bucket permission revert fails, the platform incorrectly claims the vulnerability was solved.
- **Fix Applied:**
  Implemented authoritative reconciliation:
  - Remediation proposal execution transitions to `COMPLETED`.
  - Finding remains `OPEN` or `IN_PROGRESS`.
  - Only when a subsequent, complete scan evaluates the relevant AWS service and confirms the misconfiguration is absent from fresh scan detections does `scan_remediation_reconciler.py` atomically transition the finding to `RESOLVED` with `verifying_scan_id`.
- **Retest Result:**
  Executed `pytest test_scan_remediation_resolution.py`.
  **Result: 6 / 6 Passed.**

---

### Issue CG-AUTH-007: Cross-Tenant Scan Job & Resource Access Prevention

- **Identifier:** `CG-AUTH-007`
- **Severity:** **HIGH**
- **Category:** Multi-Tenancy & Authorization
- **Affected Files:**
  - `backend/app/services/tenant_context.py`
  - `backend/app/api/scan_jobs.py`
  - `backend/app/api/remediation.py`
- **Evidence:**
  In a SaaS environment, query parameter manipulation could theoretically allow User A to trigger scan jobs or inspect remediation states belonging to Organization B.
- **Fix Applied:**
  1. `TenantContext` rejects unverified JWT role/org claims; derives identity strictly from database `organization_members`.
  2. Endpoints accessing resources cross-tenant return `404 Not Found` (anti-enumeration defense).
  3. RBAC hierarchy enforced: `owner_or_admin` required for remediation execution and rollback; `analyst` permitted for scans and proposals; `viewer` denied mutation privileges.
- **Retest Result:**
  Executed `pytest test_tenant_context.py test_scan_jobs_tenant_isolation.py test_remediation_tenant_authorization.py`.
  **Result: All 68 tenant authorization tests Passed.**
