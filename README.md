<div align="center">

<p align="center">
  <img src="assets/banner.png" alt="CloudGuardAI Banner" width="100%">
</p>

# ☁️ CloudGuardAI

### Autonomous AI Agent for Policy-as-Code Security in Multi-Cloud Environments

AI-powered cloud security platform that automatically scans cloud resources, detects security misconfigurations, generates remediation recommendations, and provides intelligent security insights using Generative AI.

</div>

---

## 1. Overview

**CloudGuardAI** is an enterprise-grade Cloud Security Posture Management (CSPM) and automated remediation platform engineered for AWS cloud infrastructures. Built with a high-performance **FastAPI** backend and an interactive **React (Vite)** single-page application, CloudGuardAI enables organizations to discover cloud assets, evaluate security configurations deterministically, track configuration drift, visualize resource attack paths, and remediate vulnerabilities safely through human-in-the-loop governance.

### Core Objectives
- **Automated Resource Discovery:** Seamless inventory discovery across core AWS services (Amazon S3, EC2, IAM, RDS, VPC, and CloudTrail) across multiple AWS regions.
- **Deterministic Posture Scoring:** Transparent, mathematical security evaluation separating posture score ($Score = 100 - \sum \text{Risk Points}$) from aggregate risk deductions.
- **Human-in-the-Loop AI Advisory:** Google Gemini Generative AI analyzes security findings and generates structured, schema-validated remediation proposals. Remediation is strictly advisory—every mutating action requires explicit administrator review and confirmation.
- **Safe, Reversible Remediations:** Every automated fix captures an atomic pre-mutation state snapshot, enabling immediate, lossless rollback if required.
- **Scan-Driven Authoritative Verification:** Remediation actions do not unilaterally mark findings as resolved; resolution is verified exclusively by subsequent independent security scans.

---

## 2. Key Features

- **Asynchronous Security Scan Pipeline:** Asynchronous job processing queue with stage-by-stage progress telemetry (Initialization, S3, IAM, EC2, RDS, VPC, CloudTrail, AI Analysis, and Metrics Completion).
- **Multi-Tenant & Cross-Account Isolation:** Tenant isolation enforced across all database queries, API endpoints, and AWS STS role assumptions. AWS cross-account scanning uses cryptographic, organization-bound `ExternalId` parameters to defend against Confused Deputy attacks.
- **Deterministic Security Rule Checkers:** Built-in security inspection engines covering:
  - **Amazon S3:** Public bucket policies, Block Public Access settings, server-side encryption, and versioning.
  - **Amazon EC2:** Publicly exposed security groups (e.g. 0.0.0.0/0 on SSH port 22 or RDP port 3389), unencrypted EBS volumes, IMDSv1 vs IMDSv2 enforcement, and instance lifecycle controls (start, stop, reboot).
  - **AWS IAM:** Root account MFA enforcement, inactive access keys (>90 days), and overprivileged policies (e.g. `AdministratorAccess`).
  - **Amazon RDS:** Public database accessibility, storage encryption status, and automated backup retention windows.
  - **Amazon VPC:** Default VPC usage, unrestricted internet gateways, and open ingress rules.
  - **AWS CloudTrail:** Multi-region logging status, log file validation, and CloudWatch integration.
- **Interactive Security Attack-Path Graph:** Dynamic SVG-based resource dependency visualization mapping network, compute, database, and identity tiers with real-time filtering.
- **Configuration Drift Detection:** Historical diffing tracking state modifications, newly exposed attack surfaces, and compliance regressions across scan runs.
- **Compliance Framework Mapping:** Alignment with CIS AWS Foundations Benchmark, NIST SP 800-53, and ISO/IEC 27001 standards with automated PDF executive report exports.
- **Role-Based Access Control (RBAC):** Organization-scoped roles (`owner`, `admin`, `viewer`) with tamper-evident audit logging for every authentication event, scan, and remediation execution.

---

## 3. Architecture

CloudGuardAI employs an event-driven, decoupled SaaS architecture. All cloud interactions are ephemeral and operate with zero static AWS credentials stored on disk or in the database.

### Remediation & Verification Lifecycle

```mermaid
flowchart TD
    A["1. AWS Security Scan"] -->|"Boto3 STS AssumeRole & Resource Discovery"| B["2. Security Findings Recorded"]
    B -->|"Deterministic Checker & Gemini AI Advisor"| C["3. Structured Remediation Proposal"]
    C -->|"Admin / Owner Review"| D{"4. Explicit Admin Approval"}
    D -->|Rejected| E["Proposal Dismissed / Archived"]
    D -->|Approved & Confirmed| F["5. Remediation Execution & State Snapshot"]
    F -->|"Authoritative Scan Reconciler"| G{"6. Verification Scan"}
    G -->|Confirmed Absent| H["Finding Status: RESOLVED"]
    G -->|Still Present / Detected| I["Finding Status: IN_PROGRESS / FAILED"]
    F -.->|"Emergency / Manual Reversal"| J["7. Safe Rollback Service"]
    J -.->|"Restore Before-State Snapshot"| K["Resource Restored to Original State"]
```

### Architectural Principles
1. **Zero Static Long-Lived Credentials:** All customer cloud access is negotiated via AWS STS `AssumeRole` using ephemeral, short-lived session tokens.
2. **Confused Deputy Prevention:** External IDs generated for customer IAM trust policies are cryptographically signed using an HMAC salt bound to the customer's organization ID.
3. **Decoupled Background Workers:** Long-running security scans execute on dedicated background worker threads or standalone worker processes, preventing HTTP request blocking.
4. **Authoritative Reconciliation:** Findings transition from `OPEN` to `RESOLVED` only after a subsequent qualifying scan verifies the vulnerability has been removed from the live cloud environment.

---

## 4. Tech Stack

| Layer | Technologies |
|---|---|
| **Backend Framework** | Python 3.12+, FastAPI, Uvicorn (ASGI) |
| **Cloud SDK & Security** | AWS Boto3 SDK, Botocore, AWS STS |
| **Database & ORM** | MongoDB Atlas / Local MongoDB (PyMongo 4.x), BSON |
| **Caching & Rate Limiting** | Redis (Distributed rate limiter) with in-memory token-bucket fallback |
| **Authentication & Tokens** | Python-Jose (JWT with HMAC-SHA256), Passlib (Bcrypt) |
| **Generative AI** | Google Gemini 2.0 / 3.8 Flash (`google-genai` SDK) |
| **Frontend Framework** | React 19, Vite 8, Vanilla CSS (Custom Design System) |
| **Frontend Testing** | Node.js Native Test Runner (`node --test`), ESLint |
| **Backend Testing** | Pytest 9.x, Unittest, Motor/Mocking |

---

## 5. Project Structure

```text
CloudGuardAI2/
├── .github/
│   └── workflows/
│       └── ci.yml                     # Continuous integration workflow
├── assets/
│   └── banner.png                     # Platform banner image
├── backend/
│   ├── app/
│   │   ├── ai/                        # Google Gemini secure integration & circuit breaker
│   │   ├── api/                       # FastAPI route controllers (auth, cloud, scan-jobs, etc.)
│   │   ├── core/                      # Environment validation & structured logging
│   │   ├── database/                  # MongoDB client initialization & connection lifecycle
│   │   ├── middleware/                # JWT authentication, rate limiting, and request correlation
│   │   ├── models/                    # Database schemas, collection models, and ExternalId logic
│   │   ├── services/                  # Business logic (checkers, remediation, drift, reconciler)
│   │   └── utils/                     # JWT encoding/decoding and datetime utilities
│   ├── conftest.py                    # Pytest configuration and test environment bootstrap
│   ├── requirements.txt               # Backend Python dependencies
│   └── test_*.py                      # Automated unit, integration, and security test suites
├── docs/
│   ├── api/                           # Endpoint reference documentation
│   ├── architecture/                  # System architecture specifications
│   ├── deployment/                    # Production deployment and Docker guides
│   ├── project/                       # Academic project overviews and presentations
│   └── testing/                       # Testing strategies and test execution guides
├── frontend/
│   ├── src/
│   │   ├── components/                # Reusable UI widgets, cards, and modal components
│   │   ├── layouts/                   # DashboardLayout and responsive shell
│   │   ├── pages/                     # Application views (Dashboard, Findings, History, etc.)
│   │   ├── services/                  # Frontend API consumers (scanJobService, findingsService)
│   │   └── styles/                    # Global CSS variables and modular stylesheets
│   ├── package.json                   # Frontend dependencies and npm scripts
│   └── vite.config.js                 # Vite bundler configuration
├── .env.example                       # Root master environment variable template
└── README.md                          # Repository documentation
```

---

## 6. Setup and Installation

### Prerequisites
- **Python:** 3.12 or higher
- **Node.js:** v20.x or higher (npm 10+)
- **MongoDB:** MongoDB Atlas cluster or local MongoDB instance (v6.0+)
- **Redis (Optional):** Redis instance for distributed rate limiting (in-memory token bucket used if omitted)
- **AWS Account:** AWS Account with permissions to create an IAM Role for scanning
- **Google AI Studio Key:** API Key for Google Gemini (optional for AI features)

---

### Backend Setup

1. **Navigate to the backend directory and initialize virtual environment:**
   ```bash
   cd backend
   python -m venv venv
   ```

2. **Activate the virtual environment:**
   - **Windows:**
     ```powershell
     .\venv\Scripts\activate
     ```
   - **Linux / macOS:**
     ```bash
     source venv/bin/activate
     ```

3. **Install dependencies:**
   ```bash
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

4. **Configure environment variables:**
   ```bash
   cp .env.example .env
   ```
   *Edit `.env` and supply your MongoDB URL and secure 64-character JWT secret key.*

5. **Start the FastAPI backend server:**
   ```bash
   uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
   ```
   *The API will be available at `http://localhost:8000` with interactive Swagger docs at `http://localhost:8000/docs`.*

---

### Frontend Setup

1. **Navigate to the frontend directory:**
   ```bash
   cd frontend
   ```

2. **Install Node dependencies:**
   ```bash
   npm install
   ```

3. **Configure environment variables:**
   ```bash
   cp .env.example .env
   ```

4. **Start the Vite development server:**
   ```bash
   npm run dev
   ```
   *The application UI will be accessible at `http://localhost:5173`.*

---

### Service Configuration Details

- **MongoDB:** Configured via `MONGODB_URL`. CloudGuardAI initializes required collection indexes (audit logs, scan jobs, organizations, and drift tracking) automatically on startup.
- **Redis (Optional):** Configured via `REDIS_URL`. If Redis is offline or not configured, the system automatically falls back to an in-memory sliding token bucket without interrupting API operations.
- **Google Gemini:** Configured via `GEMINI_API_KEY`. If the key is omitted, the platform seamlessly degrades to deterministic rule-based remediation templates and marks AI recommendations as `RULE_BASED`.

---

## 7. Environment Variables

The table below lists all environment variables recognized by CloudGuardAI. **Never commit actual secret values or keys to version control.**

| Variable Name | Required / Optional | Purpose |
|---|---|---|
| `MONGODB_URL` | **Required** | MongoDB connection URI (`mongodb+srv://...` or `mongodb://...`). |
| `DATABASE_NAME` | **Required** | Target database name (default: `cloudguardai`; tests strictly use `cloudguardai_test`). |
| `MONGODB_DIRECT_URL` | Optional | Direct replica-set fallback connection string if SRV DNS discovery fails. |
| `SECRET_KEY` | **Required** | Secret key for signing JWT tokens (min 32 chars; outside test mode, shorter keys are rejected). |
| `JWT_SECRET_KEY` | Optional | Legacy alias fallback for `SECRET_KEY`. |
| `ALGORITHM` | Optional | JWT cryptographic algorithm (default: `HS256`). |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Optional | JWT access token validity period in minutes (default: `1440` / 24 hours). |
| `EXTERNAL_ID_SALT` | **Required in Prod** | Cryptographic salt used for AWS STS ExternalId binding. Defaults to dev salt in dev/test. |
| `CLOUDGUARDAI_AWS_ACCOUNT_ID` | **Required in Prod** | 12-digit AWS account ID of the CloudGuardAI platform for customer trust policies. |
| `CLOUDGUAARDAI_AWS_ACCOUNT_ID` | Optional | Legacy misspelled alias fallback for `CLOUDGUARDAI_AWS_ACCOUNT_ID`. |
| `GEMINI_API_KEY` | Optional | Google Gemini API key for AI-assisted posture analysis and remediation proposals. |
| `GEMINI_MODEL` | Optional | Gemini model identifier (default: `gemini-3.8-flash`; supports other Gemini models). |
| `GEMINI_TIMEOUT_SECONDS` | Optional | Maximum timeout in seconds for Gemini API calls (default: `30`). |
| `GEMINI_MAX_OUTPUT_CHARS` | Optional | Maximum output character limit from Gemini (default: `8192`). |
| `GEMINI_MAX_INPUT_CHARS` | Optional | Maximum prompt input character limit for Gemini (default: `32768`). |
| `GEMINI_MAX_RETRIES` | Optional | Retry attempts on transient Gemini API failures (default: `1`). |
| `APP_ENV` | Optional | Application runtime environment (`development`, `production`, `test`). |
| `FRONTEND_URL` | Optional | Comma-separated list of allowed frontend origins for CORS headers. |
| `ENABLE_INPROCESS_SCAN_WORKER` | Optional | Toggle in-process background scan worker thread (default: `true`). |
| `SCAN_WORKER_SECRET` | Optional | Shared secret header for internal scan worker endpoints. |
| `REDIS_URL` | Optional | Redis connection URL for distributed rate limiting. |
| `LOG_LEVEL` | Optional | Logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`; default: `INFO`). |
| `LOG_FILE` | Optional | File path for rotating file-based logging output. |
| `RAZORPAY_KEY_ID` | Optional | Razorpay key ID for SaaS billing. |
| `RAZORPAY_KEY_SECRET` | Optional | Razorpay key secret for payment processing. |
| `RAZORPAY_WEBHOOK_SECRET` | Optional | Razorpay webhook signature verification secret. |
| `DEFAULT_AWS_REGION` | Optional | Default AWS region for scanning operations (default: `us-east-1`). |
| `AWS_DEFAULT_REGION` | Optional | Fallback default AWS region (default: `us-east-1`). |
| `VITE_API_URL` | Optional | Frontend API base URL consumed by the Vite application (default: `http://localhost:8000`). |

> **Note on Customer Role ARNs:** Customer AWS IAM Role ARNs (`role_arn`) are supplied **per onboarded customer account** via the `/aws/accounts` onboarding API, rather than through an unused global `AWS_ROLE_ARN`.

---

## 8. Running Tests

CloudGuardAI includes comprehensive automated test suites for both backend and frontend layers.

### Backend Tests (Pytest)

Run the full backend test suite:
```powershell
cd backend
.\venv\Scripts\pytest.exe -q
```

Run specific test categories:
- **Environment Hardening & Startup Validation:**
  ```powershell
  pytest test_environment_hardening.py -v
  ```
- **AWS Onboarding & IAM Templates:**
  ```powershell
  pytest test_aws_onboarding_templates.py -v
  ```
- **S3 & Scan Reconciler Regression:**
  ```powershell
  pytest test_s3_checker_accuracy.py test_scan_remediation_resolution.py -v
  ```
- **Pipeline Resilience & Datetime Handling:**
  ```powershell
  pytest test_scan_pipeline_resilience.py -v
  ```

### Frontend Tests (Node Native Test Runner)

Run the frontend test suite:
```bash
cd frontend
npm test
```

Run frontend static code analysis:
```bash
cd frontend
npm run lint
```

---

## 9. Security Design & Threat Mitigation

- **Confused Deputy Attack Mitigation:** To prevent third parties from tricking CloudGuardAI into assuming roles in arbitrary accounts, customer trust policies require an `ExternalId` strictly bound to the customer's organization ID via HMAC-SHA256.
- **Fail-Closed IAM Verification:** When verifying AWS connections, any mismatch between the expected AWS Account ID and the caller identity retrieved from `sts:GetCallerIdentity` immediately aborts the connection with an authentication error.
- **Non-Destructive Boundary Invariant:** Destructive actions such as EC2 instance termination or bucket deletion are strictly forbidden and rejected at the service boundary.
- **Hardened AI Circuit Breaker:** The Gemini client enforces maximum character boundaries, strips prompt injection markers from cloud metadata, and automatically trips a circuit breaker after 5 consecutive failures, falling back to deterministic security rules.
- **Tenant Scoping:** All database collections (accounts, findings, scan jobs, remediation records, audit logs) are indexed and query-filtered by `organization_id`.

---

## 10. Current Implementation Scope

- **Cloud Provider Support:** Exclusively **Amazon Web Services (AWS)** via Boto3.
- **Covered AWS Services:** Amazon S3, Amazon EC2, AWS IAM, Amazon RDS, Amazon VPC, and AWS CloudTrail.
- **Remediation Execution:** Human-in-the-loop only. Remediation suggestions produced by the AI or deterministic rules are strictly advisory proposals. Execution requires manual review and explicit approval by an authorized administrator.

---

## 11. Limitations

- **Single-Cloud Support:** The current implementation supports AWS only. Multi-cloud environments (such as Microsoft Azure or Google Cloud Platform) are not currently supported in the active codebase.
- **No Autonomous Execution:** There is no autonomous AI agent authorized to execute cloud infrastructure mutations without human administrator approval.
- **Infrastructure as Code (IaC) Scanning:** Live runtime scanning inspects active AWS infrastructure. Pre-deployment Terraform plan scanning is not currently part of the active scan execution pipeline.

---

## 12. Future Work

- **Multi-Cloud Expansion:** Extend discovery and compliance checkers to Microsoft Azure (Azure Resource Manager) and Google Cloud Platform (GCP Cloud Asset Inventory).
- **Terraform Plan Scanning (Phase 7):** Implement static analysis of Terraform execution plans (`terraform show -json`) to detect security violations prior to deployment.
- **Automated Webhook Notifications:** Integration with Slack, Microsoft Teams, and PagerDuty for real-time critical severity alert dispatching.
- **Extended Compliance Frameworks:** Automated policy mapping for HIPAA, PCI-DSS v4.0, and SOC 2 Type II controls.

---

## 13. Documentation Links

For detailed architectural specifications, API schemas, and deployment guides, refer to the documentation under `docs/`:

- [System Architecture Specification](docs/architecture/ARCHITECTURE.md)
- [Production Deployment & DevSecOps Guide](docs/deployment/DEPLOYMENT.md)
- [Comprehensive Testing Documentation](docs/testing/TESTING.md)
- [API Reference Guide](docs/api/API_REFERENCE.md)
- [Customer AWS Onboarding & EC2 Controls Guide](docs/CUSTOMER_AWS_ONBOARDING_EC2_CONTROLS.md)
- [Final Completion Report & Academic Handover](docs/FINAL_COMPLETION_REPORT_AND_DEMO_GUIDE.md)