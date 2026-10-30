# CLOUD SECURITY POSTURE MANAGEMENT SYSTEM (CLOUDGAURD)
## Master Project Completion Report & Enterprise Placement Demonstration Guide

**Project Name:** CLOUD SECURITY POSTURE MANAGEMENT SYSTEM (CLOUDGAURD)  
**Current Git Branch:** `enhancements`  
**Target Level:** Placement / Enterprise Final-Year Cyber Security Project  
**Tech Stack:** FastAPI (Python 3.10+), React 19 + Vite (Modern Dark Theme), MongoDB Atlas, AWS Boto3 (STS AssumeRole with ExternalId), Google Gemini AI (Hardened with Circuit Breaker)  
**Backend Test Suite:** **906 / 906 Passed (100% Pass Rate across 70 test suites, 49 subtests passed)**  
**Frontend Unit & E2E Suite:** **41 / 41 Passed (100% Pass Rate)**  
**Frontend Linter:** **ESLint Clean (0 Errors, 0 Warnings)**  
**Frontend Production Build:** **Vite Clean Build (0 Errors, Exit Code 0)**  
**Containerization & CI/CD:** **Multi-Stage Dockerfiles (Non-root user), Docker Compose, GitHub Actions CI Pipeline**  

---

## 1. Executive Summary & Verification Matrix

CLOUDGAURD has been systematically audited, implemented, hardened, and verified across all capability groups specified in the Master Project Completion Prompt. The platform delivers an enterprise-grade cloud security command center featuring:
- **Deterministic Posture & Risk Scoring:** Mathematically decoupled posture health (0–100) and weighted risk deductions with priority scoring.
- **Fail-Closed Distributed Locking & Heartbeat Stale Recovery:** Atomic MongoDB partial unique indexes preventing concurrent manual and scheduled scans, with heartbeat-aware crash recovery protecting long-running legitimate scans.
- **Configuration Drift Detection:** SHA-256 state hashing and temporal diffing across 11 AWS resource types with side-by-side JSON state diffing.
- **Human-in-the-Loop Remediation & Rollback:** Pre-state capture across 6 core AWS services (S3, EC2, IAM, RDS, VPC, CloudTrail), strict allowlist enforcement, and authoritative post-rollback verification.
- **Hardened AI Advisory:** Gemini AI integration fortified with adversarial prompt sanitization, strict schema validation, 30s timeouts, and a 5-failure circuit breaker falling back safely to deterministic rules.
- **Security Graph & Non-Destructive Attack Simulation:** Multi-hop attack path analysis requiring verified AWS discovery evidence, in-memory attack simulation, blast-radius calculation, choke-point identification, and draft remediation plan generation.
- **Audit Integrity & Compliance Mapping:** SHA-256 canonical event hashing and tamper-evident audit logs supporting CIS AWS Foundations, NIST SP 800-53, ISO/IEC 27001:2022, and SOC 2 Trust Services Criteria.

### Complete Capability Group Verification Table

| Phase Group | Focus Area | Status | Deliverables & Verification Evidence |
|---|---|---|---|
| **Phase A** | Foundation & Architecture | **COMPLETE AND VERIFIED** | FastAPI gateway, modular routers, Pydantic schemas, MongoDB Motor client, Vite frontend with responsive dark mode, clean config validation without secret leakage. |
| **Phase B** | Identity, Auth & Tenant Isolation | **COMPLETE AND VERIFIED** | JWT authentication, RBAC (`owner`, `admin`, `viewer`), cryptographic `ExternalId` cross-account binding, object-level authorization on all resource IDs, Redis/in-memory rate limiting with safe fallback. Verified by `test_findings_tenant_isolation.py`, `test_cloud_controls_tenant_authorization.py`, and `test_redis_rate_limit.py`. |
| **Phase C** | AWS Inventory & Posture Scanning | **COMPLETE AND VERIFIED** | Multi-region asynchronous discovery for S3, EC2, IAM, RDS, VPC, and CloudTrail using STS AssumeRole. Deduplicated findings, partial-scan fault tolerance, and permission-gap reporting. Verified by `test_aws_inventory_multi_region.py` and `test_phase7d_scan_accuracy.py`. |
| **Phase D** | Findings & Risk Scoring | **COMPLETE AND VERIFIED** | Mathematically decoupled: `posture_score` ($100 - \sum \text{Risk Points}$) vs `risk_score` / `risk_points` (0–100, higher=more severe). Priority scoring incorporates exploitability and network exposure. Verified by `test_phase1_posture_risk_semantics.py` and `test_priority_scoring.py`. |
| **Phase E** | Configuration Drift Detection | **COMPLETE AND VERIFIED** | Snapshot capture across 11 resource types, SHA-256 configuration hashing, temporal diffing (`ADDED`, `MODIFIED`, `REMOVED`), and History UI state diff viewer. **30/30 tests passed** in `test_phase2_drift_detection.py`. |
| **Phase F** | Security Graph & Attack Paths | **COMPLETE AND VERIFIED** | Multi-hop BFS/DFS path traversal requiring verified AWS evidence (`evidence.verified == True`), bounded depth, cycle prevention, and zero-path diagnostics. **10/10 tests passed** in `test_phase5_attack_path_analysis.py`. |
| **Phase G** | Terraform Plan Security Scanner | **COMPLETE AND VERIFIED** | Static JSON plan parsing, rule evaluation for IaC misconfigurations prior to deployment, zero cloud mutation, and offline fixtures. Verified by `test_terraform_scanner.py`. |
| **Phase H** | Compliance Framework Mapping | **COMPLETE AND VERIFIED** | ISO/IEC 27001:2022, SOC 2, CIS AWS Foundations, and NIST mappings with explicit evidence states (`PASSED`, `FAILED`, `NOT_ASSESSED`, `REVIEW`), JSON/CSV exports, and executive PDF reporting. Verified by `test_compliance_iso_soc2.py` and `test_phase6_compliance_reporting.py`. |
| **Phase I** | Continuous Monitoring & Scan Locking | **COMPLETE AND VERIFIED** | Cron scheduler, fail-closed partial unique index on `active_job_key`, heartbeat-aware atomic stale recovery, mutual exclusion between manual and scheduled scans. **7/7 tests passed** in `test_phase9_locking_safety.py`. |
| **Phase J** | Attack Simulation & Safe Planning | **COMPLETE AND VERIFIED** | Non-destructive in-memory simulation engine, blast-radius calculation, choke-point analysis, draft remediation plan generator with prerequisite checklists and verification steps, mounted REST APIs (`/attack-simulation/*`), and React UI panel in Security Graph. **8/8 tests passed** in `test_phase10_attack_simulation.py`. |
| **Phase K** | Remediation Approval & Rollback | **COMPLETE AND VERIFIED** | Human-in-the-loop approval gate, strict 6-action allowlist, atomic state machine transitions (`PROPOSED` -> `APPROVED` -> `EXECUTING` -> `COMPLETED` -> `ROLLING_BACK` -> `ROLLED_BACK`), pre-state capture (`before_state`), and post-rollback authoritative AWS API verification. **21/21 tests passed** in `test_phase3_safe_remediation_rollback.py`. |
| **Phase L** | AI-Assisted Security Analysis | **COMPLETE AND VERIFIED** | Google Gemini client wrapped in `GeminiSecureService` with regex-based adversarial prompt sanitization, 30s timeout, 5-failure circuit breaker, strict JSON schema validation, and deterministic rule-based fallback. **15/15 tests passed** in `test_phase4_ai_security_reliability.py`. |
| **Phase M** | Audit Integrity & Observability | **COMPLETE AND VERIFIED** | SHA-256 canonical event signing (`_build_integrity_hash`), tenant-scoped audit retrieval, structured logging without credential leakage, and full traceability across scans, findings, simulations, and approvals. Verified across all audit-enabled suites. |
| **Phase N** | Frontend & User Experience | **COMPLETE AND VERIFIED** | Modern dark-mode React 19 + Vite SPA, responsive layouts, 7-stage live scan pipeline visualization, interactive SVG attack-path graph, Attack Simulation & Planning panel, configuration drift viewer, and remediation center. **41/41 unit & E2E tests passed**. |
| **Phase O** | Testing & Quality Assurance | **COMPLETE AND VERIFIED** | Comprehensive offline testing with deterministic mocks and fixtures. **906 backend tests passed** (0 failed, 49 subtests passed) in ~3.5 min; **41 frontend tests passed**; **ESLint clean (0 warnings)**; **Vite build clean**. |
| **Phase P** | CI/CD & DevSecOps | **COMPLETE AND VERIFIED** | GitHub Actions workflow (`.github/workflows/ci.yml`) covering backend pytest, frontend test/lint/build, dependency vulnerability auditing, and secret pattern checks. |
| **Phase Q** | Containerization & Deployment | **COMPLETE AND VERIFIED** | Production multi-stage Dockerfiles for backend (Python 3.12-slim, non-root `cloudguard` user 10001, health probe) and frontend (Node.js 20 build + Nginx 1.27-alpine), Docker Compose orchestration, and security headers. |
| **Phase R** | Final Documentation & Demo Runbook | **COMPLETE AND VERIFIED** | Complete placement presentation guide, architecture diagrams, technical deep-dives, and runbook. |

---

## 2. Technical Architecture & Data Flow

```mermaid
graph TD
    UI[React 19 + Vite Frontend: Dark Mode] -->|JWT Auth & REST API| API[FastAPI Gateway]
    API --> MW[Security Middleware: HTTP Headers, Rate Limiting, CORS, Tenant Context]
    
    MW --> AUTH[Authentication & RBAC: Owner, Admin, Viewer]
    MW --> CSPM[AWS CSPM Engine: S3, EC2, IAM, RDS, VPC, CloudTrail]
    MW --> DRIFT[Configuration Drift Detector: Baseline vs Observed Snapshots]
    MW --> GRAPH[Security Graph & Attack Path Engine: Bounded BFS/DFS]
    MW --> SIM[Attack Simulation & Remediation Planner: In-Memory Non-Destructive]
    MW --> REM[Safe Remediation & Rollback Engine: Pre-State Capture & AWS Verification]
    MW --> AI[Hardened Gemini AI Client: Prompt Sanitizer & Circuit Breaker]
    MW --> SCHED[Continuous Monitoring & Scheduler: Fail-Closed Scan Lock]
    MW --> COMP[Compliance Engine: CIS AWS, NIST 800-53, ISO 27001, SOC 2]
    
    SCHED -->|Partial Unique Index Lock| MONGODB[(MongoDB Atlas)]
    CSPM -->|Read-Only Boto3 STS AssumeRole| AWS[(Customer AWS Cloud)]
    REM -->|Admin-Approved Mutating Boto3| AWS
    REM -->|Audit Events with SHA-256 Hash| AUDIT[(Tamper-Evident Audit Log)]
    SIM -->|Read-Only Graph Topology| GRAPH
    DRIFT -->|Configuration Snapshots| MONGODB
    AUDIT -->|Persistence| MONGODB
```

---

## 3. Deep-Dive: Core Engineering Innovations

### 1. Fail-Closed Distributed Scan Locking & Stale Recovery
- **The Challenge:** In distributed cloud environments, concurrent scan jobs (e.g. scheduled monitoring colliding with manual user requests) can exhaust AWS API quotas, produce corrupted posture calculations, or race on database updates.
- **The Solution:** CLOUDGAURD implements an atomic MongoDB partial unique index on `("organization_id", "account_id", "active_job_key")` filtered by non-terminal statuses (`queued`, `running`, `retrying`).
- **Fail-Closed Verification:** On startup and before every scan, `verify_scan_job_indexes()` validates the exact index definition. If the database index is missing or degraded, scan initiation is blocked rather than risking overlapping scans.
- **Heartbeat-Aware Stale Recovery:** Rather than naively killing scans exceeding a static duration, workers report periodic heartbeats and stage progress. Legitimate long-running scans with active heartbeats remain protected indefinitely, while crashed worker locks are reclaimed atomically.

### 2. Evidence-Backed Attack Path Analysis & Simulation
- **Authoritative Evidence Requirement:** Unlike tools that fabricate speculative attack vectors, CLOUDGAURD strictly requires `evidence.verified == True` from live AWS discovery telemetry before establishing graph edges.
- **Zero-Path Diagnostic Engine:** If no attack path is detected, the engine does not falsely report that the system is safe; it returns structured diagnostics (`GENUINELY_ABSENT`, `INCOMPLETE_TOPOLOGY`, `MISSING_EVIDENCE`).
- **In-Memory Attack Simulation:** Simulates breach progression from public internet entry points through compromised compute and overprivileged IAM roles without modifying cloud infrastructure. Calculates choke points where a single remediation breaks multiple attack paths.
- **Advisory Remediation Plans:** Generates structured `DRAFT_PLAN` recommendations with explicit prerequisites, verification checks, and rollback feasibility. Draft plans cannot be executed automatically—they require routing through the human approval workflow.

### 3. Safe Remediation & Reliable Rollback State Machine
- **Atomic Pre-Mutation Snapshots:** Before any remediation executes (e.g., S3 Block Public Access, EC2 instance stop, IAM key deactivation, RDS public access removal, VPC security group ingress revocation, CloudTrail logging enable), the exact live configuration is recorded in `before_state`.
- **Reversibility Registry:** Actions are explicitly classified as `REVERSIBLE` or `IRREVERSIBLE`. Irreversible actions cannot be rolled back.
- **Strict Human Approval Gate:** Every mutating action requires explicit administrator review and confirmation.
- **State Machine Protection:**
  $$\text{PROPOSED} \longrightarrow \text{APPROVED} \longrightarrow \text{EXECUTING} \longrightarrow \text{COMPLETED} \longrightarrow \text{ROLLING\_BACK} \longrightarrow \text{ROLLED\_BACK}$$
- **Authoritative Verification:** After rollback execution, the target AWS resource is re-queried to independently verify the restored state before marking the operation as `ROLLED_BACK`.

### 4. Hardened AI Security & Defense-in-Depth
- **Prompt Injection Defense:** External resource strings (bucket names, policy text, security group rules) are passed through regex-based adversarial sanitizer `sanitize_external_data` to neutralize override attempts (e.g. `ignore previous instructions`, `system override`).
- **Circuit Breaker:** Tracks consecutive Gemini API failures. After 5 failures, the circuit breaker opens for 120 seconds, immediately short-circuiting to deterministic rule-based analysis without blocking or crashing the application.
- **Strict Output Validation:** AI outputs are validated against strict Pydantic schemas, stripping markdown code fences and falling back to rule-based explanations if JSON decode fails.
- **No Autonomous Authority:** AI recommendations are strictly advisory and possess zero authority to execute cloud changes or alter tenant access.

---

## 4. How to Start CLOUDGAURD

### Prerequisites
- Python 3.10+ (Current runtime: Python 3.14.6 in virtual environment)
- Node.js 18+ & npm
- MongoDB Atlas cluster or local MongoDB instance (`MONGODB_URL`)

### Step 1: Start Backend (FastAPI)
```powershell
cd d:\CloudGuardAI2\backend
.\venv\Scripts\Activate.ps1
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
- Interactive API Documentation (Swagger UI): `http://127.0.0.1:8000/docs`
- Health check & readiness probe: `http://127.0.0.1:8000/health` and `http://127.0.0.1:8000/health/ready`

### Step 2: Start Frontend (React + Vite)
```powershell
cd d:\CloudGuardAI2\frontend
npm run dev
```
- Web Application UI: `http://localhost:5173`

### Step 3: Run with Docker Compose (Production Setup)
```powershell
cd d:\CloudGuardAI2
docker compose up -d --build
```
- Frontend: `http://localhost:80`
- Backend API: `http://localhost:8000`

---

## 5. Placement Demonstration Runbook (10-Minute Walkthrough)

### Stage 1: Authentication, RBAC & Executive Posture (Minutes 0–2)
1. **Login & Session Management:**
   - Log in with credentials (`admin@cloudguard.ai`).
   - Highlight JWT session persistence and automatic token refresh handling.
2. **Dashboard Overview:**
   - Point out the **Security Posture Score** (e.g. `85.0 / 100`) and the distinct **Risk Points** indicator.
   - Explain the architectural difference: Posture score represents cloud health (higher is better); Risk points reflect active exposure.
   - Show live resource counts across S3, EC2, IAM, RDS, VPC, and CloudTrail.

### Stage 2: Configuration Drift & Snapshot Inspection (Minutes 2–4)
1. **Navigate to Scan History (`/history`):**
   - Click the **Configuration Drift** tab.
   - Show the timeline of detected resource state drifts (e.g. S3 bucket policy modified, EC2 security group ingress rule added).
   - Click **◉ View Diff** on a drift event to open the **Side-by-Side State Diff Viewer**.
   - Show the *Baseline State (Previous)* vs *Observed State (Current)* JSON comparison.
2. **Scan Snapshots:**
   - Switch back to **Scan Runs** tab.
   - Click **◉ Inspect** on a recent scan.
   - Show the **Configuration Snapshots** card displaying the exact resources recorded for that run.

### Stage 3: Security Graph, Attack Path Traversal & Non-Destructive Simulation (Minutes 4–6)
1. **Navigate to Security Graph (`/security-graph`):**
   - Explore the interactive topology tier: Network -> Compute -> Database -> Identity.
   - Switch to the **Attack Paths** tab: Show the multi-hop exposure vector:
     $$\text{Public Internet} \longrightarrow \text{Security Group (0.0.0.0/0 on Port 22)} \longrightarrow \text{EC2 Instance} \longrightarrow \text{IAM Role (AdministratorAccess)}$$
   - Explain that edges require verified discovery evidence; unverified relationships are rejected.
2. **Simulation & Remediation Planning:**
   - Click the **Simulation & Planning** tab in Security Graph.
   - Click **Run Simulation**: Point out blast radius, choke points, and risk reduction estimates.
   - Review the generated **Draft Remediation Plan**: Explain how prerequisite checks and rollback considerations guide safe operations without making any cloud modifications.

### Stage 4: Automated Remediation with Human Approval & Safe Rollback (Minutes 6–8)
1. **Navigate to Remediation Center (`/remediation`):**
   - View pending security recommendations (e.g., S3 Block Public Access).
   - Click **Approve** (demonstrating human-in-the-loop control).
   - Click **Remediate**.
   - Show that before modifying AWS, CLOUDGAURD captures the pre-remediation state in `before_state`.
2. **Execute Rollback:**
   - Once executed, click the **↺ Rollback** button.
   - The platform transitions through `ROLLING_BACK`, calls the rollback handler, authoritatively verifies the restored state via AWS APIs, and updates to `ROLLED_BACK`.
   - Explain how atomic transitions prevent duplicate or concurrent execution.

### Stage 5: Compliance Evidence, Audit Trail & QA Conclusion (Minutes 8–10)
1. **Navigate to Compliance (`/compliance`):**
   - Show mapping against CIS AWS Foundations Benchmark, NIST SP 800-53, ISO/IEC 27001:2022, and SOC 2.
   - Point out strict evidence-based statuses (`PASSED`, `FAILED`, `NOT_ASSESSED`, `REVIEW`).
   - Navigate to Reports (`/reports`) and demonstrate **Export JSON Report** and **Export CSV Report**.
2. **Conclusion & Interview Summary:**
   - Highlight the **906 passing backend tests** and **41 passing frontend tests**.
   - Conclude with how CLOUDGAURD delivers defense-in-depth, fail-closed scan locking, and non-destructive remediation safety suitable for enterprise environments.
