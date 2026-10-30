# CloudGuardAI2 — Attack-Path-Aware Priority Scoring Specification

## Overview

CloudGuardAI2 calculates an independent, deterministic **Priority Score** ($0.0 - 100.0$) for every security finding. Unlike the holistic tenant **Posture Score** (where $100\%$ indicates optimal security and deductions occur per vulnerability) or static severity labels, the **Priority Score** quantifies immediate remediation urgency by blending static vulnerability severity with topology and attack graph proximity.

A finding with high theoretical severity but buried deep within an isolated VPC behind multiple non-routable boundaries receives a lower priority score than a medium-severity finding that is directly exposed to the public Internet and sitting on an active attack path toward administrative privilege escalation.

---

## Mathematical Formulation

For any security finding $F$, the Priority Score $P(F)$ is computed as:

$$P(F) = \text{clamp}\Big(B(S) + M_{\text{internet}} + M_{\text{priv\_esc}} + M_{\text{path}}(H), 0.0, 100.0\Big)$$

where:

$$\text{clamp}(x, 0.0, 100.0) = \max\Big(0.0, \min(100.0, x)\Big)$$

All calculated scores are rounded to two decimal places.

---

## Formula Components

### 1. Base Severity Score $B(S)$ (Graph Data Present)

When security graph context is attached to the finding, baseline points are assigned strictly based on the normalized finding severity:

| Finding Severity $S$ | Base Score $B(S)$ | Description |
| :--- | :---: | :--- |
| **CRITICAL** | $50.0$ | Severe direct vulnerability, unauthenticated exploit, or active root compromise |
| **HIGH** | $35.0$ | High-impact configuration weakness, overly permissive resource policy |
| **MEDIUM** | $20.0$ | Standard misconfiguration, missing encryption-in-transit or rotation |
| **LOW** | $10.0$ | Informational hygiene, minor telemetry gap, non-critical drift |
| **INFORMATIONAL / UNKNOWN** | $5.0$ | Informational observation or unmapped scanner severity |

---

### 2. Internet Exposure Modifier $M_{\text{internet}}$

Public Internet access allows remote unauthenticated adversaries to directly probe and exploit the resource:

$$M_{\text{internet}} = \begin{cases} +20.0 & \text{if resource has public IPv4/IPv6, 0.0.0.0/0 ingress, or direct gateway route} \\ 0.0 & \text{otherwise} \end{cases}$$

---

### 3. Privilege Escalation Modifier $M_{\text{priv\_esc}}$

Resources or identities capable of escalating privilege (e.g., IAM roles with `iam:PassRole`, unrestricted `sts:AssumeRole`, or `AdministratorAccess`) present an existential risk to the AWS tenant:

$$M_{\text{priv\_esc}} = \begin{cases} +15.0 & \text{if graph identifies privilege escalation or finding touches administrative privilege} \\ 0.0 & \text{otherwise} \end{cases}$$

---

### 4. Attack Path Proximity Modifier $M_{\text{path}}(H)$

$H$ is the effective hop count along the shortest directed attack path from an entry point (e.g., Internet, untrusted CIDR, or assumed identity) to the targeted resource:

| Hop Count $H$ | Proximity Category | Modifier $M_{\text{path}}(H)$ | Rationale |
| :---: | :---: | :---: | :--- |
| $1 \le H \le 2$ | **Immediate Threat** | $+15.0$ | 1 to 2 hops from entry point; trivial pivot |
| $3 \le H \le 4$ | **Short Lateral Chain** | $+10.0$ | Moderate lateral movement required |
| $H \ge 5$ | **Extended Chain** | $+5.0$ | Multi-stage lateral pivot required |
| $H = 0$ | **No Active Path** | $0.0$ | Disconnected from identified attack trajectories |

---

## Deterministic Fallback Specification (Graph Data Missing or Empty)

When security graph data is absent, `None`, empty (`{}`), or completely lacking relationships and topology signals, the system falls back safely to a deterministic severity-only score:

| Finding Severity | Fallback Score $P_{\text{fallback}}$ |
| :--- | :---: |
| **CRITICAL** | $70.0$ |
| **HIGH** | $50.0$ |
| **MEDIUM** | $30.0$ |
| **LOW** | $15.0$ |
| **INFORMATIONAL / UNKNOWN** | $5.0$ |

---

## Edge Case & Safety Guarantees

1. **Cycle Detection**:
   Attack path traversals track visited node identifiers in a hash set. If a cycle is detected ($A \to B \to A$), traversal terminates immediately at the repeated node. This prevents infinite loops and artificial hop count inflation.
2. **Malformed or Corrupted Graph Data**:
   If `security_graph` is not a dictionary, contains non-list `attack_path` entries, or contains non-string/non-dict nodes, `extract_attack_path_hops()` safely returns $0$ hops without throwing exceptions.
3. **Missing or Non-Standard Severity**:
   Severities not in `{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}` default safely to `"UNKNOWN"` with a baseline of $5.0$.
4. **Range Clamping**:
   Calculated scores are strictly bounded within $[0.0, 100.0]$. No combination of modifiers can produce a score above $100.0$ or below $0.0$.
5. **No Interference with Existing Metrics**:
   - The platform's overall `posture_score` ($0-100$ tenant grade) remains unchanged.
   - Individual finding `risk_points` ($1-10$ weights) remain unchanged.
   - Finding `severity` classifications remain unchanged.
   - Remediation rules, proposals, approvals, rollbacks, and hash chains remain unchanged.

---

## API & Client Backward Compatibility

1. **Findings API (`GET /findings`)**:
   - Every serialized finding exposes `priority_score` as an optional float between $0.0$ and $100.0$.
   - Supports optional query parameter `sort_by=priority` or `sort_by=priority_score` to sort returned findings descending by priority.
   - If `sort_by` is omitted, findings default to sorting by creation timestamp (`created_at: -1`).
   - Legacy API clients that ignore unrecognized dictionary fields remain 100% compatible.
2. **Frontend UI Integration**:
   - Rendered as a dedicated, sortable "Priority" column in `Findings.jsx`.
   - Distinctive visual badges reflecting urgency thresholds:
     - $\ge 70$: Critical priority (red badge)
     - $45 - 69$: High priority (orange badge)
     - $25 - 44$: Medium priority (yellow badge)
     - $< 25$: Low priority (emerald badge)
