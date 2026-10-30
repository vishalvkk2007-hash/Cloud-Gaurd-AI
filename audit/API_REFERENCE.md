# CloudGuardAI2 — Complete REST API Reference (Deliverable D)

**Authoritative Specification derived from FastAPI OpenAPI Schema and Source Code Registration**  
**Version:** 1.0.0  
**Base URL:** `http://localhost:8000` (or configured `VITE_API_URL`)  
**Global Security Schemes:**
- `HTTPBearer` (`Authorization: Bearer <JWT>`)
- Tenant context propagation (`organization_id` header or JWT-bound org membership)
- Request Tracking: `X-Request-ID` (UUIDv4) attached to every request and response

---

## 1. System Health & Diagnostics

### `GET /health`
- **Method & Path:** `GET /health`
- **Authentication:** Public (No JWT required)
- **Authorization:** None (Liveness probe for orchestrators and load balancers)
- **Request Schema:** None
- **Response Schema:**
  ```json
  {
    "status": "healthy",
    "service": "cloudguardai-api",
    "version": "1.0.0",
    "timestamp": "2026-10-26T05:43:00.000000+00:00"
  }
  ```
- **Status Codes:** `200 OK`
- **Tested:** **Yes** (`test_health_endpoints.py::test_health_liveness_endpoint_returns_200`)

### `GET /health/ready`
- **Method & Path:** `GET /health/ready`
- **Authentication:** Public (No JWT required)
- **Authorization:** None (Readiness probe validating DB ping)
- **Request Schema:** None
- **Response Schema:**
  ```json
  {
    "status": "ready",
    "service": "cloudguardai-api",
    "database": "connected",
    "rate_limiter": "memory",
    "timestamp": "2026-10-26T05:43:00.000000+00:00"
  }
  ```
- **Status Codes:** `200 OK`, `503 Service Unavailable`
- **Error Handling:** Fails closed without exposing stack trace or MongoDB URI.
- **Tested:** **Yes** (`test_health_endpoints.py::test_health_readiness_endpoint_connected`)

### `GET /test-db`
- **Method & Path:** `GET /test-db`
- **Authentication:** Public
- **Response Schema:** `{"status": "success", "message": "MongoDB Connected Successfully"}`
- **Tested:** **Yes**

---

## 2. Authentication & Identity (`/auth`)

### `POST /auth/register`
- **Method & Path:** `POST /auth/register`
- **Authentication:** Public
- **Request Schema:**
  ```json
  {
    "name": "string (required)",
    "email": "user@example.com (required, valid email format)",
    "password": "string (min 8 chars, hashed via bcrypt)"
  }
  ```
- **Response Schema:** `201 Created`
  ```json
  {
    "status": "success",
    "message": "User registered successfully",
    "user": {
      "id": "string (ObjectId)",
      "name": "string",
      "email": "string",
      "role": "owner"
    }
  }
  ```
- **Status Codes:** `201 Created`, `400 Bad Request` (duplicate email), `422 Unprocessable Content`
- **Tested:** **Yes** (`test_tenant_context.py`, E2E test suite)

### `POST /auth/login`
- **Method & Path:** `POST /auth/login`
- **Authentication:** Public
- **Request Schema:**
  ```json
  {
    "email": "user@example.com",
    "password": "secure_password"
  }
  ```
- **Response Schema:** `200 OK`
  ```json
  {
    "status": "success",
    "access_token": "string (JWT HS256 signed)",
    "token_type": "bearer",
    "user": {
      "id": "string",
      "email": "string",
      "name": "string",
      "organization_id": "string",
      "role": "owner | admin | analyst | viewer"
    }
  }
  ```
- **Status Codes:** `200 OK`, `401 Unauthorized` (bad credentials)
- **Tested:** **Yes** (`test_jwt_expiration_regression.py`, `frontend/src/tests/e2e_integration.test.mjs`)

### `GET /auth/profile`
- **Method & Path:** `GET /auth/profile`
- **Authentication:** Required (`Bearer <JWT>`)
- **Status Codes:** `200 OK`, `401 Unauthorized`
- **Tested:** **Yes**

---

## 3. Customer AWS Account Onboarding (`/aws`)

### `GET /aws/setup-intent`
- **Method & Path:** `GET /aws/setup-intent`
- **Authentication:** Required (`Bearer <JWT>`)
- **Authorization:** `owner` or `admin`
- **Response Schema:**
  ```json
  {
    "status": "success",
    "external_id": "string (cryptographic UUIDv4 permanently bound to tenant org)",
    "cloudguard_aws_account_id": "123456789012",
    "required_role_name": "CloudGuardAIScannerRole"
  }
  ```
- **Tested:** **Yes** (`test_aws_onboarding_templates.py`)

### `POST /aws/connect`
- **Method & Path:** `POST /aws/connect`
- **Authentication:** Required (`Bearer <JWT>`)
- **Authorization:** `owner` or `admin`
- **Request Schema:**
  ```json
  {
    "account_name": "Production AWS",
    "aws_account_id": "12-digit string",
    "role_arn": "arn:aws:iam::123456789012:role/CloudGuardAIScannerRole",
    "external_id": "string (must match organization-issued token)",
    "region": "us-east-1"
  }
  ```
- **Validation:** Enforces 12-digit AWS account ID format, valid ARN prefix, and STS verification test.
- **Status Codes:** `200 OK`, `400 Bad Request`, `403 Forbidden`
- **Tested:** **Yes** (`test_aws_connection_verification.py`)

### `GET /aws/accounts`
- **Method & Path:** `GET /aws/accounts`
- **Authentication:** Required (`Bearer <JWT>`)
- **Tenant Restriction:** Strictly filters by `organization_id`
- **Tested:** **Yes**

### `POST /aws/account/{account_id}/test-connection`
- **Method & Path:** `POST /aws/account/{account_id}/test-connection`
- **Authentication:** Required (`Bearer <JWT>`)
- **Tested:** **Yes**

---

## 4. Asynchronous Scan Jobs Pipeline (`/scan-jobs`)

### `POST /scan-jobs`
- **Method & Path:** `POST /scan-jobs?account_id={account_id}`
- **Authentication:** Required (`Bearer <JWT>`)
- **Authorization:** Role `owner`, `admin`, or `analyst` (viewers rejected with `403`)
- **Query Parameters:** `account_id` (string, required)
- **Request Body:** Optional custom regions list
- **Lifecycle Guarantees:** Creates job in `queued` status. Atomic MongoDB uniqueness prevents concurrent active scans for the same account.
- **Response Schema:** `201 Created`
  ```json
  {
    "status": "success",
    "message": "Scan job queued successfully.",
    "job": {
      "job_id": "string",
      "account_id": "string",
      "status": "queued",
      "current_stage": "initializing",
      "created_at": "ISO-8601"
    }
  }
  ```
- **Status Codes:** `201 Created`, `400 Bad Request` (active scan exists), `403 Forbidden`, `404 Not Found`
- **Tested:** **Yes** (`test_scan_job_stages_lifecycle.py`, `test_scan_jobs_tenant_isolation.py`)

### `GET /scan-jobs`
- **Method & Path:** `GET /scan-jobs`
- **Authentication:** Required (`Bearer <JWT>`)
- **Query Parameters:** `status` (optional), `limit` (optional, default 20)
- **Tenant Restriction:** Filtered strictly by authenticated user's `organization_id`
- **Tested:** **Yes**

### `GET /scan-jobs/{job_id}`
- **Method & Path:** `GET /scan-jobs/{job_id}`
- **Authentication:** Required (`Bearer <JWT>`)
- **Authorization:** Rejects cross-tenant requests with `404 Not Found` (anti-enumeration)
- **Response Schema:** Complete job document with stages, duration, and error metadata.
- **Tested:** **Yes**

### `GET /scan-jobs/{job_id}/progress`
- **Method & Path:** `GET /scan-jobs/{job_id}/progress`
- **Authentication:** Required (`Bearer <JWT>`)
- **Response Schema:**
  ```json
  {
    "status": "success",
    "job_id": "string",
    "job_status": "running | completed | failed | retrying",
    "current_stage": "ingesting_resources",
    "total_stages": 7,
    "stages": [
      {"name": "initializing", "status": "completed"},
      {"name": "discovering_services", "status": "completed"},
      {"name": "ingesting_resources", "status": "in_progress"},
      {"name": "evaluating_security_rules", "status": "pending"},
      {"name": "correlating_attack_paths", "status": "pending"},
      {"name": "generating_ai_insights", "status": "pending"},
      {"name": "finalizing_report", "status": "pending"}
    ],
    "resource_counts": {"ec2": 4, "s3": 3},
    "findings_count": 5
  }
  ```
- **Tested:** **Yes** (`test_scan_job_stages_lifecycle.py`)

### `GET /scan-jobs/latest/progress`
- **Method & Path:** `GET /scan-jobs/latest/progress?account_id={account_id}`
- **Authentication:** Required (`Bearer <JWT>`)
- **Tested:** **Yes**

### `POST /scan-jobs/{job_id}/cancel`
- **Method & Path:** `POST /scan-jobs/{job_id}/cancel`
- **Authentication:** Required (`Bearer <JWT>`)
- **Authorization:** `owner` or `admin`
- **Tested:** **Yes** (`test_scan_pipeline_resilience.py`)

---

## 5. Configuration Drift Detection (`/cloud/drift`)

### `GET /cloud/drift`
- **Method & Path:** `GET /cloud/drift?account_id={account_id}&resource_type={type}&limit=50`
- **Authentication:** Required (`Bearer <JWT>`)
- **Tenant Restriction:** Tenant-isolated via `organization_id`
- **Response Schema:**
  ```json
  {
    "status": "success",
    "count": 2,
    "drift_events": [
      {
        "drift_id": "string",
        "resource_type": "s3_bucket",
        "resource_id": "prod-financial-data",
        "change_type": "MODIFIED",
        "property_diffs": [
          {"property": "BlockPublicAcls", "previous": true, "current": false}
        ],
        "detected_at": "ISO-8601"
      }
    ]
  }
  ```
- **Tested:** **Yes** (`test_phase2_drift_detection.py` — 30/30 tests passed)

### `GET /cloud/drift/snapshots/{scan_id}`
- **Method & Path:** `GET /cloud/drift/snapshots/{scan_id}`
- **Authentication:** Required (`Bearer <JWT>`)
- **Response Schema:** Lists all normalized, redacted configuration snapshots captured during that scan run.
- **Tested:** **Yes**

### `GET /cloud/drift/resource/{resource_type}/{resource_id}`
- **Method & Path:** `GET /cloud/drift/resource/{resource_type}/{resource_id}`
- **Authentication:** Required (`Bearer <JWT>`)
- **Response Schema:** Historical timeline of configuration mutations for a specific resource.
- **Tested:** **Yes**

### `GET /cloud/drift/supported-types`
- **Method & Path:** `GET /cloud/drift/supported-types`
- **Authentication:** Required (`Bearer <JWT>`)
- **Response Schema:** `{"supported_types": ["s3_bucket", "ec2_instance", "ec2_security_group", "iam_role", "iam_user", "iam_policy", "rds_instance", "vpc", "cloudtrail", "kms_key", "lambda_function"]}`
- **Tested:** **Yes**

---

## 6. Security Findings Management (`/findings`)

### `GET /findings`
- **Method & Path:** `GET /findings`
- **Authentication:** Required (`Bearer <JWT>`)
- **Query Parameters:** `status` (`OPEN`, `IN_PROGRESS`, `RESOLVED`), `severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), `service`, `account_id`, `skip`, `limit`
- **Tenant Restriction:** Strictly scoped to authenticated user and organization.
- **Tested:** **Yes** (`test_findings_tenant_isolation.py`)

### `GET /findings/{finding_id}`
- **Method & Path:** `GET /findings/{finding_id}`
- **Authentication:** Required (`Bearer <JWT>`)
- **Tested:** **Yes**

### `PATCH /findings/{finding_id}/status`
- **Method & Path:** `PATCH /findings/{finding_id}/status`
- **Authentication:** Required (`Bearer <JWT>`)
- **Authorization:** `owner`, `admin`, or `analyst`
- **Request Schema:** `{"status": "IN_PROGRESS | RESOLVED | OPEN"}`
- **Audit:** Emits audit log entry on workflow state change.
- **Tested:** **Yes**

---

## 7. Remediation Center & Atomic Rollback (`/remediation`)

### `GET /remediation`
- **Method & Path:** `GET /remediation`
- **Authentication:** Required (`Bearer <JWT>`)
- **Query Parameters:** `status`, `account_id`, `limit`
- **Tested:** **Yes** (`test_remediation_tenant_authorization.py`)

### `POST /remediation/actions/{action_id}/proposals`
- **Method & Path:** `POST /remediation/actions/{action_id}/proposals`
- **Authentication:** Required (`Bearer <JWT>`)
- **Authorization:** `analyst_or_above`
- **Request Schema:** `{"finding_id": "string", "account_id": "string", "parameters": {}}`
- **Status:** Creates proposal in `PROPOSED` status with pre-captured `before_state`.
- **Tested:** **Yes**

### `PATCH /remediation/{remediation_id}/approve`
- **Method & Path:** `PATCH /remediation/{remediation_id}/approve`
- **Authentication:** Required (`Bearer <JWT>`)
- **Authorization:** `owner_or_admin` (Analysts cannot self-approve)
- **Lifecycle Transition:** `PROPOSED` -> `APPROVED`
- **Tested:** **Yes**

### `POST /remediation/{remediation_id}/execute`
- **Method & Path:** `POST /remediation/{remediation_id}/execute`
- **Authentication:** Required (`Bearer <JWT>`)
- **Authorization:** `owner_or_admin`
- **Execution Logic:**
  1. Verifies proposal is `APPROVED`.
  2. Queries AWS to capture authoritative `before_state` pre-remediation snapshot.
  3. Executes cloud mutation via STS AssumeRole adapter.
  4. Reads back state from AWS to verify mutation succeeded.
  5. Transitions proposal to `COMPLETED`. Note: Finding remains `OPEN` until authoritatively reconciled by subsequent clean scan.
- **Tested:** **Yes** (`test_phase3_safe_remediation_rollback.py`, `test_s3_remediation_execution.py`)

### `POST /remediation/{remediation_id}/rollback`
- **Method & Path:** `POST /remediation/{remediation_id}/rollback`
- **Authentication:** Required (`Bearer <JWT>`)
- **Authorization:** `owner_or_admin`
- **Rollback Logic:**
  1. Verifies proposal is `COMPLETED`.
  2. Confirms action is classified `REVERSIBLE`. Irreversible actions return `400 UNSUPPORTED_ROLLBACK_ACTION`.
  3. Validates `before_state` exists. Missing state returns `409 PRE_REMEDIATION_STATE_MISSING`.
  4. Transitions to `ROLLING_BACK`.
  5. Applies rollback adapter restoring AWS configuration.
  6. Re-queries AWS to authoritatively verify restored state.
  7. Transitions to `ROLLED_BACK` and emits `EVENT_REMEDIATION_ROLLED_BACK`.
- **Tested:** **Yes** (`test_phase3_safe_remediation_rollback.py` — 21/21 tests passed)

### `GET /remediation/{remediation_id}/reversibility`
- **Method & Path:** `GET /remediation/{remediation_id}/reversibility`
- **Authentication:** Required (`Bearer <JWT>`)
- **Response Schema:** `{"action_id": "string", "is_reversible": true, "reason": "string"}`
- **Tested:** **Yes**

---

## 8. AI Assistant & Security Proposer (`/ai`)

### `POST /ai/chat`
- **Method & Path:** `POST /ai/chat`
- **Authentication:** Required (`Bearer <JWT>`)
- **Request Schema:**
  ```json
  {
    "message": "string (max 1000 chars)",
    "context": {"finding_id": "string", "resource_id": "string"}
  }
  ```
- **Security Defenses:**
  - `sanitize_external_data`: Neutralizes adversarial prompt injections (`ignore previous instructions`, etc.).
  - Circuit Breaker: Tripped after 5 consecutive failures, falls back to deterministic rule-based analysis for 120s.
  - Timeout: 30 seconds bounded execution.
  - Redaction: Sanitizes AWS keys and secrets from prompt payloads.
- **Response Schema:**
  ```json
  {
    "response": "string",
    "model": "gemini-3.8-flash | rule_based_fallback",
    "mode": "AI | RULE_BASED"
  }
  ```
- **Tested:** **Yes** (`test_phase4_ai_security_reliability.py` — 15/15 tests passed, `test_gemini_remediation_flow.py`)

---

## 9. Security Graph & Attack Paths (`/security-graph`)

### `GET /security-graph`
- **Method & Path:** `GET /security-graph?account_id={account_id}`
- **Authentication:** Required (`Bearer <JWT>`)
- **Response Schema:** Bounded graph of nodes (resources) and edges (verified cloud relationships).
- **Tested:** **Yes**

### `GET /security-graph/attack-paths`
- **Method & Path:** `GET /security-graph/attack-paths?account_id={account_id}`
- **Authentication:** Required (`Bearer <JWT>`)
- **Engine Capabilities:** Bounded BFS/DFS with cycle detection. Discovers multi-hop exposure paths (e.g. `Internet -> SG -> EC2 -> IAM Role -> Critical Asset`). Unverified edges are strictly rejected.
- **Tested:** **Yes** (`test_phase5_attack_path_analysis.py` — 10/10 tests passed)

---

## 10. Compliance & Audit Reporting (`/compliance` & `/report`)

### `GET /compliance`
- **Method & Path:** `GET /compliance`
- **Authentication:** Required (`Bearer <JWT>`)
- **Frameworks:** CIS AWS Foundations Benchmark, NIST CSF, PCI DSS.
- **Control Statuses:** `PASSED`, `FAILED`, `REVIEW`, `NOT_ASSESSED`.
- **Tested:** **Yes** (`test_compliance_engine.py`, `test_phase6_compliance_reporting.py`)

### `GET /report/json`
- **Method & Path:** `GET /report/json`
- **Authentication:** Required (`Bearer <JWT>`)
- **Tested:** **Yes** (`test_phase6_compliance_reporting.py`)

### `GET /report/csv`
- **Method & Path:** `GET /report/csv`
- **Authentication:** Required (`Bearer <JWT>`)
- **Response:** CSV attachment with columns `Finding ID, Service, Severity, Resource Type, Resource Identifier, Issue, Remediation, Region`.
- **Tested:** **Yes**

### `GET /report/pdf`
- **Method & Path:** `GET /report/pdf`
- **Authentication:** Required (`Bearer <JWT>`)
- **Response:** Formatted PDF executive security report.
- **Tested:** **Yes**
