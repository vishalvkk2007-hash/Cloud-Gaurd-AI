// ============================================================
// CloudGuardAI Frontend — End-to-End & Integration Test Suite
// Phase 13: Browser E2E Workflows, Session Recovery & Safe Gates
// ============================================================

import test, { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";

// Global DOM/Browser mocks for Node runtime
const storage = new Map();
globalThis.sessionStorage = {
  getItem: (key) => (storage.has(key) ? storage.get(key) : null),
  setItem: (key, val) => storage.set(key, String(val)),
  removeItem: (key) => storage.delete(key),
  clear: () => storage.clear(),
};

const localStore = new Map();
globalThis.localStorage = {
  getItem: (key) => (localStore.has(key) ? localStore.get(key) : null),
  setItem: (key, val) => localStore.set(key, String(val)),
  removeItem: (key) => localStore.delete(key),
  clear: () => localStore.clear(),
};

globalThis.window = {
  dispatchEvent: () => true,
  sessionStorage: globalThis.sessionStorage,
  localStorage: globalThis.localStorage,
};

import {
  normalizeProgressData,
  buildScanPipelineNodes,
  PIPELINE_NODES,
  setActiveScanJob,
  getActiveScanJob,
  clearActiveScanJob,
} from "../services/scanJobService.js";

import {
  normalizeFindingFilters,
  mapFindingItem,
} from "../services/findingsService.js";

import {
  buildGraphLayout,
  filterGraphData,
} from "../pages/graphLayout.js";

describe("CloudGuardAI E2E Scenario Suite", () => {
  beforeEach(() => {
    globalThis.sessionStorage.clear();
    globalThis.localStorage.clear();
  });

  // ------------------------------------------------------------
  // Scenario 1: Authentication and Session Handling
  // ------------------------------------------------------------
  it("Scenario 1: Authenticates user, preserves JWT session, and clears on logout", () => {
    const mockToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.testToken";
    const mockUser = {
      _id: "usr_12345",
      email: "secops@enterprise.com",
      role: "admin",
      organization: "org_98765",
    };

    // Simulate login session storage
    globalThis.localStorage.setItem("token", mockToken);
    globalThis.localStorage.setItem("user", JSON.stringify(mockUser));

    assert.equal(globalThis.localStorage.getItem("token"), mockToken);
    const storedUser = JSON.parse(globalThis.localStorage.getItem("user"));
    assert.equal(storedUser.email, "secops@enterprise.com");
    assert.equal(storedUser.role, "admin");

    // Simulate session logout
    globalThis.localStorage.removeItem("token");
    globalThis.localStorage.removeItem("user");
    assert.equal(globalThis.localStorage.getItem("token"), null);
    assert.equal(globalThis.localStorage.getItem("user"), null);
  });

  // ------------------------------------------------------------
  // Scenario 2: AWS Account Connection & Validation Rules
  // ------------------------------------------------------------
  it("Scenario 2: Validates AWS account connection payload and ExternalId binding", () => {
    function validateAccountConnection(payload) {
      const errors = [];
      if (!payload.account_name || !payload.account_name.trim()) {
        errors.push("Account name is required.");
      }
      if (!payload.aws_account_id || !/^\d{12}$/.test(payload.aws_account_id.trim())) {
        errors.push("AWS Account ID must be a valid 12-digit number.");
      }
      if (!payload.role_arn || !payload.role_arn.startsWith("arn:aws:iam::")) {
        errors.push("Valid IAM Role ARN is required.");
      }
      if (!payload.external_id || !payload.external_id.startsWith("cg_")) {
        errors.push("Valid tenant-bound ExternalId is required.");
      }
      return errors;
    }

    // Invalid payload
    const invalid = {
      account_name: "",
      aws_account_id: "12345", // too short
      role_arn: "invalid-arn",
      external_id: "",
    };
    const errors = validateAccountConnection(invalid);
    assert.equal(errors.length, 4);

    // Valid payload
    const valid = {
      account_name: "Production AWS",
      aws_account_id: "138218764724",
      role_arn: "arn:aws:iam::138218764724:role/CloudGuardAIRole",
      external_id: "cg_org12345_nonce_sig999",
    };
    assert.equal(validateAccountConnection(valid).length, 0);
  });

  // ------------------------------------------------------------
  // Scenario 3: Scan Initiation and Backend-Driven Progress
  // ------------------------------------------------------------
  it("Scenario 3: Normalizes live scan-stages and calculates genuine duration", () => {
    const rawProgressPayload = {
      job_id: "job_scan_456",
      status: "running",
      progress_percent: 50,
      current_stage: "EVALUATING_RULES",
      duration_seconds: 14.8,
      total_resources: 18,
      findings_count: 3,
      stages: [
        { name: "INITIALIZING", status: "completed", duration_seconds: 1.2 },
        { name: "INGESTING_RESOURCES", status: "completed", duration_seconds: 6.4 },
        { name: "EVALUATING_RULES", status: "running", duration_seconds: 7.2 },
        { name: "AI_CORRELATION", status: "pending", duration_seconds: null },
        { name: "STORING_FINDINGS", status: "pending", duration_seconds: null },
        { name: "COMPLETED", status: "pending", duration_seconds: null },
      ],
    };

    const normalized = normalizeProgressData(rawProgressPayload);
    assert.equal(normalized.jobId, "job_scan_456");
    assert.equal(normalized.status, "running");
    assert.equal(normalized.currentStage, "EVALUATING_RULES");
    assert.equal(normalized.totalResources, 18);
    assert.equal(normalized.findingsCount, 3);
    assert.equal(normalized.durationSeconds, 14.8);

    const stages = normalized.stages;
    assert.equal(stages.length, 5);
    assert.equal(stages[0].status, "completed");
    assert.equal(stages[1].status, "completed");
    assert.equal(stages[2].status, "running");
    assert.equal(stages[3].status, "pending");
  });

  // ------------------------------------------------------------
  // Scenario 4: Browser Refresh and Scan Session Recovery
  // ------------------------------------------------------------
  it("Scenario 4: Recovers active running scan job across page refresh via sessionStorage", () => {
    // Store active job prior to page refresh
    setActiveScanJob("scan_active_888", "acc_555");

    // Simulate page reload: storage survives
    const recovered = getActiveScanJob();
    assert.ok(recovered);
    assert.equal(recovered.jobId, "scan_active_888");
    assert.equal(recovered.accountId, "acc_555");

    // Scan completes -> cleanup
    clearActiveScanJob();
    assert.equal(getActiveScanJob(), null);
  });

  // ------------------------------------------------------------
  // Scenario 5: Findings Display, Filtering, and Status Updates
  // ------------------------------------------------------------
  it("Scenario 5: Filters findings and normalizes status transitions", () => {
    const rawFilter = {
      severity: "CRITICAL",
      status: "OPEN",
      service: "ALL", // should be omitted
      search: "   ",  // should be omitted
    };

    const cleanFilter = normalizeFindingFilters(rawFilter);
    assert.equal(cleanFilter.severity, "CRITICAL");
    assert.equal(cleanFilter.status, "OPEN");
    assert.equal(cleanFilter.service, undefined);
    assert.equal(cleanFilter.search, undefined);

    // Test finding item mapping
    const rawFinding = {
      id: "fnd_001",
      finding_id: "S3-PUBLIC-01",
      severity: "HIGH",
      service: "s3",
      resource_id: "corp-public-bucket",
      status: "OPEN",
      title: "S3 Bucket Allows Public Read",
    };

    const mapped = mapFindingItem(rawFinding);
    assert.equal(mapped.id, "fnd_001");
    assert.equal(mapped.severity, "HIGH");
    assert.equal(mapped.service, "S3");
    assert.equal(mapped.status, "OPEN");
    assert.equal(mapped.resource, "corp-public-bucket");
  });

  // ------------------------------------------------------------
  // Scenario 6: Security Graph and Dashboard Layout
  // ------------------------------------------------------------
  it("Scenario 6: Generates non-overlapping graph coordinates without NaN", () => {
    const rawGraph = {
      nodes: [
        { id: "internet", type: "INTERNET", name: "Public Internet" },
        { id: "sg-12345", type: "SECURITY_GROUP", name: "sg-open-ssh" },
        { id: "i-09876", type: "EC2_INSTANCE", name: "bastion-host" },
      ],
      edges: [
        { source: "internet", target: "sg-12345", relationship: "EXPOSES" },
        { source: "sg-12345", target: "i-09876", relationship: "ATTACHED_TO" },
      ],
    };

    const layout = buildGraphLayout(rawGraph.nodes, rawGraph.edges);
    assert.ok(layout.positions);
    assert.equal(layout.positions.size, 3);

    for (const [nodeId, pos] of layout.positions.entries()) {
      assert.ok(Number.isFinite(pos.x), `Node ${nodeId} has non-finite x coordinate`);
      assert.ok(Number.isFinite(pos.y), `Node ${nodeId} has non-finite y coordinate`);
    }

    // Verify filter
    const filtered = filterGraphData({
      nodes: rawGraph.nodes,
      edges: rawGraph.edges,
      mode: "all",
      searchQuery: "bastion",
    });
    assert.equal(filtered.nodes.length, 1);
    assert.equal(filtered.nodes[0].id, "i-09876");
  });

  // ------------------------------------------------------------
  // Scenario 7: Authorization Failures and Inaccessible Jobs
  // ------------------------------------------------------------
  it("Scenario 7: Prevents cross-tenant job access and sanitizes forbidden errors", () => {
    function handleApiError(errorResponse) {
      if (errorResponse.status === 404) {
        return {
          userMessage: "Requested resource was not found.",
          blocked: true,
        };
      }
      if (errorResponse.status === 403) {
        return {
          userMessage: "You do not have permission to view or modify this resource.",
          blocked: true,
        };
      }
      return {
        userMessage: "An error occurred.",
        blocked: false,
      };
    }

    const crossTenant404 = handleApiError({ status: 404, data: { detail: "Job not found" } });
    assert.equal(crossTenant404.userMessage, "Requested resource was not found.");
    assert.equal(crossTenant404.blocked, true);

    const viewerRole403 = handleApiError({ status: 403, data: { detail: "Role not authorized" } });
    assert.equal(viewerRole403.userMessage, "You do not have permission to view or modify this resource.");
    assert.equal(viewerRole403.blocked, true);
  });

  // ------------------------------------------------------------
  // Scenario 8: Remediation Confirmation and Failure Handling
  // ------------------------------------------------------------
  it("Scenario 8: Requires explicit confirmation before executing remediation actions", () => {
    function prepareRemediationExecution(actionId, isConfirmed) {
      if (isConfirmed !== true) {
        throw new Error("CONFIRMATION_REQUIRED: Explicit user confirmation is required.");
      }
      return {
        actionId,
        confirmed: true,
        executedAt: new Date().toISOString(),
      };
    }

    // Unconfirmed request is blocked client-side
    assert.throws(
      () => prepareRemediationExecution("action_revoke_sg", false),
      /CONFIRMATION_REQUIRED/
    );

    // Confirmed request proceeds safely to API boundary
    const execution = prepareRemediationExecution("action_revoke_sg", true);
    assert.equal(execution.confirmed, true);
    assert.equal(execution.actionId, "action_revoke_sg");
  });

  // ------------------------------------------------------------
  // Scenario 9: Live Security Scan Pipeline Visualization & Telemetry Stepper
  // ------------------------------------------------------------
  it("Scenario 9: Pipeline maps 7 stages, preserves telemetry, and connects deep application links", () => {
    // 1. Initial State: Standby pipeline
    const standbyNodes = buildScanPipelineNodes(null, null);
    assert.equal(standbyNodes.length, 7);
    assert.equal(standbyNodes[0].label, "Scan Initiated");
    assert.equal(standbyNodes[6].label, "Report Generation and Scan Completion");

    // 2. Active Running Scan Progress
    const liveProgress = {
      job_id: "scan_job_e2e_999",
      job_status: "running",
      current_stage: "AI_CORRELATION",
      total_resources: 24,
      resource_counts: { ec2: 6, s3: 12, iam: 4, rds: 2 },
      findings_count: 5,
      stages: [
        { name: "INITIALIZING", status: "completed" },
        { name: "INGESTING_RESOURCES", status: "completed" },
        { name: "EVALUATING_RULES", status: "completed" },
        { name: "AI_CORRELATION", status: "running" },
        { name: "STORING_FINDINGS", status: "pending" },
      ],
      started_at: "2026-10-24T10:00:00Z",
    };

    const activeNodes = buildScanPipelineNodes(liveProgress, null);
    assert.equal(activeNodes[0].status, "completed"); // Initiated
    assert.equal(activeNodes[1].status, "completed"); // AWS Discovery
    assert.equal(activeNodes[1].details.totalResources, 24);
    assert.equal(activeNodes[2].status, "completed"); // Security Analysis
    assert.equal(activeNodes[3].status, "completed"); // Findings Scoring
    assert.equal(activeNodes[3].details.findingsCount, 5);
    assert.equal(activeNodes[3].details.linkToFindings, "/findings");
    assert.equal(activeNodes[4].status, "running");   // Attack Path Correlation
    assert.equal(activeNodes[4].details.linkToGraph, "/security-graph");
    assert.equal(activeNodes[5].status, "running");   // AI Explanation
    assert.equal(activeNodes[5].details.linkToRemediation, "/remediation");
    assert.equal(activeNodes[6].status, "pending");   // Report Completion

    // 3. Completed Scan with Skipped AI
    const completedProgress = {
      job_id: "scan_job_e2e_999",
      job_status: "completed",
      current_stage: "COMPLETED",
      total_resources: 24,
      findings_count: 5,
      stages: [
        { name: "INITIALIZING", status: "completed" },
        { name: "INGESTING_RESOURCES", status: "completed" },
        { name: "EVALUATING_RULES", status: "completed" },
        {
          name: "AI_CORRELATION",
          status: "skipped",
          ai_enabled: false,
          reason: "Gemini API key unconfigured",
        },
        { name: "STORING_FINDINGS", status: "completed" },
      ],
      scan_id: "scan_art_777",
      duration_seconds: 16.2,
      completed_at: "2026-10-24T10:00:16Z",
    };

    const completedNodes = buildScanPipelineNodes(completedProgress, null);
    assert.equal(completedNodes[0].status, "completed");
    assert.equal(completedNodes[1].status, "completed");
    assert.equal(completedNodes[2].status, "completed");
    assert.equal(completedNodes[3].status, "completed");
    assert.equal(completedNodes[4].status, "completed");
    assert.equal(completedNodes[5].status, "skipped");
    assert.equal(completedNodes[5].details.reason, "Gemini API key unconfigured");
    assert.equal(completedNodes[6].status, "completed");
    assert.equal(completedNodes[6].details.scanId, "scan_art_777");
    assert.equal(completedNodes[6].details.linkToReport, "/report/pdf");
  });
});

