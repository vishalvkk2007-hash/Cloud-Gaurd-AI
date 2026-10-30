# CloudGuardAI2 — Security Scan Evaluation Documentation

---

## 1. Overview and Evaluation Method

This document describes the offline evaluation tooling and benchmark methodology for CloudGuardAI2's security scanning engine, finding categorization, posture scoring, and remediation metrics.

### Evaluation Method
The evaluation tool (`backend/scripts/evaluate_scan.py`) evaluates the detection and scoring pipeline using isolated, offline AWS client mocks conforming to standard Boto3 response schemas. 

The evaluation method:
1. **Isolated Execution**: Runs entirely in local memory with zero external requests. It does not contact real AWS APIs, Gemini AI, Razorpay, or production MongoDB Atlas.
2. **Comprehensive Checker Invocation**: Executes all eight core security checkers across cloud services:
   - **S3 Checker** (`app.services.s3_checker`)
   - **EC2 Checker** (`app.services.ec2_checker`)
   - **IAM Checker** (`app.services.iam_checker`)
   - **RDS Checker** (`app.services.rds_checker`)
   - **VPC Checker** (`app.services.vpc_checker`)
   - **CloudTrail Checker** (`app.services.cloudtrail_checker`)
   - **Lambda Checker** (`app.services.lambda_checker`)
   - **KMS Checker** (`app.services.kms_checker`)
3. **Execution Timing**: Measures wall-clock execution duration using high-resolution monotonic timers (`time.perf_counter()`).
4. **Deterministic Analysis**: Feeds raw checker findings into CloudGuardAI2's authoritative analysis engine (`app.services.aws_analyzer.analyze`), verifying findings normalization, deduplication, and posture score computation.
5. **Auditable Metric Derivation**: Calculates findings breakdown by severity and service, and evaluates remediation/rollback rates using explicit, non-invented denominators.

---

## 2. Setup and Prerequisites

### Prerequisites
- Python 3.10+ (compatible with Python 3.14)
- Dependencies installed in backend virtual environment (`backend/requirements.txt`)

### Automated Test Environment Configuration
The evaluation tool automatically enforces test-mode environment variables during startup:
```bash
APP_ENV=test
DATABASE_NAME=cloudguardai_test
AWS_DEFAULT_REGION=us-east-1
AWS_ACCESS_KEY_ID=testing
AWS_SECRET_ACCESS_KEY=testing
AWS_SECURITY_TOKEN=testing
AWS_SESSION_TOKEN=testing
EXTERNAL_ID_SALT=test-salt-evaluation-1234567890
SECRET_KEY=test-secret-key-for-evaluation-32chars
```
No live AWS account credentials, Gemini API key, or MongoDB connection strings are needed or used.

---

## 3. Commands to Run

### Run Default Evaluation (Human-Readable Report)
```bash
# From repository root:
python backend/scripts/evaluate_scan.py

# Or from backend directory:
cd backend
python scripts/evaluate_scan.py
```

### Run Evaluation with Sample Remediation Records
Demonstrates remediation and rollback rate calculation with isolated sample data:
```bash
python backend/scripts/evaluate_scan.py --include-remediations
```

### Run Evaluation with JSON Output
Outputs structured JSON suitable for CI/CD telemetry and automated analysis:
```bash
python backend/scripts/evaluate_scan.py --json
```

### Run Evaluation Tooling Tests
```bash
pytest backend/test_evaluation_tooling.py -v
```

---

## 4. Evaluated Metrics & Formulas

### 1. Scan Duration
- **Metric**: `measured_scan_duration_seconds`
- **Measurement**: Actual elapsed seconds between the start of the first checker and completion of the final checker, measured using `time.perf_counter()`.

### 2. Findings Grouped by Severity
- Grouped into standard severity tiers: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, and `INFORMATIONAL`.
- Reports the count and specific findings (issue, resource, and service) per severity tier.

### 3. Findings Grouped by Service
- Grouped by cloud service: `S3`, `EC2`, `IAM`, `RDS`, `VPC`, `CLOUDTRAIL`, `LAMBDA`, and `KMS`.
- Reports the count and specific findings (issue, resource, and severity) per service.

### 4. Security Posture Score & Risk Points
Calculated strictly using existing project logic from `backend/app/services/aws_analyzer.py`:
- **Posture Score**: $0.0 \le \text{Posture Score} \le 100.0$ (Higher indicates a healthier posture).
- **Risk Points**: $0.0 \le \text{Risk Points} \le 100.0$ (Higher indicates greater risk).
- **Mathematical Invariant**: $\text{Posture Score} + \text{Risk Points} = 100.0$.
- **Security Level**: Categorized into `Secure`, `Low`, `Medium`, `High`, or `Critical`.
- **Security Posture**: Categorized into `Optimal`, `Good`, `Moderate`, `Fair`, `Poor`, or `Critical`.

### 5. Remediation Success Rate
- **Denominator**: Total remediation execution attempts with terminal execution statuses:
  $$\text{Denominator} = \text{Count}(\text{status} \in \{\text{COMPLETED}, \text{FAILED}, \text{ROLLING\_BACK}, \text{ROLLED\_BACK}, \text{ROLLBACK\_FAILED}\})$$
  *(Unexecuted proposals in `PROPOSED`, `PENDING_APPROVAL`, `REJECTED`, or `CANCELLED` states are strictly excluded).*
- **Numerator**: Remediations that completed successfully:
  $$\text{Numerator} = \text{Count}(\text{status} \in \{\text{COMPLETED}, \text{ROLLED\_BACK}\})$$
- **Success Rate**:
  $$\text{Remediation Success Rate} = \frac{\text{Numerator}}{\text{Denominator}} \times 100\%$$
- **Zero-Denominator Rule**: If $\text{Denominator} = 0$, the tool reports **`not available`** with an explicit denominator definition rather than inventing a percentage.

### 6. Rollback Success Rate
- **Denominator**: Total rollback operations attempted:
  $$\text{Denominator} = \text{Count}(\text{status} \in \{\text{ROLLED\_BACK}, \text{ROLLBACK\_FAILED}, \text{ROLLING\_BACK}\})$$
- **Numerator**: Rollback operations that completed successfully:
  $$\text{Numerator} = \text{Count}(\text{status} == \text{ROLLED\_BACK})$$
- **Success Rate**:
  $$\text{Rollback Success Rate} = \frac{\text{Numerator}}{\text{Denominator}} \times 100\%$$
- **Zero-Denominator Rule**: If $\text{Denominator} = 0$, the tool reports **`not available`** with an explicit denominator definition rather than inventing a percentage.

---

## 5. Assumptions

1. **Schema Fidelity**: Mock Boto3 client return dictionaries accurately reflect the structure of AWS API responses (e.g., `describe_security_groups`, `list_buckets`, `describe_db_instances`).
2. **Isolated Environment**: Evaluation runs offline without network connectivity dependencies, avoiding transient external failures.
3. **Execution Safety**: Checkers evaluate read-only AWS client outputs and perform zero state mutations.
4. **Data Honesty**: Metrics are reported solely from measured test runs; no benchmark scores, tool comparison numbers, or pass rates are invented.

---

## 6. Limitations

1. **Synthetic Latency vs. Live Network Latency**: The measured scan duration reflects local CPU execution time for checking rules. It does not include wide-area network latency or AWS API throttling delays encountered during live cloud scans.
2. **Mock Scope**: The offline mock dataset models common security risks across eight services, but cannot simulate dynamic AWS IAM permission boundaries or complex service quotas.
3. **AI Proposal Isolation**: External Gemini API calls are not executed during offline evaluation to ensure reproducibility and prevent external API quotas or failures from affecting the evaluation.

---

## 7. CSPM Tool Comparison Table

The following comparison table is provided as a structured evaluation template. In accordance with platform integrity rules, **no invented benchmark results or unverified claims are included**. This table will be populated during empirical side-by-side evaluations against identical live AWS test environments.

| check/resource | CloudGuardAI2 detected | Prowler detected | ScoutSuite detected | false positive | notes |
| --- | --- | --- | --- | --- | --- |
