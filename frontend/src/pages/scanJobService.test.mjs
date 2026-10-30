import { test, describe, beforeEach } from "node:test";
import assert from "node:assert/strict";

import {
  ORDERED_STAGES,
  STAGE_DISPLAY_NAMES,
  PIPELINE_NODES,
  buildScanPipelineNodes,
  normalizeProgressData,
  setActiveScanJob,
  getActiveScanJob,
  clearActiveScanJob,
} from "../services/scanJobService.js";

// Mock minimal sessionStorage in Node test runner
const storage = new Map();
globalThis.window = {
  sessionStorage: {
    setItem(key, value) {
      storage.set(key, String(value));
    },
    getItem(key) {
      return storage.has(key) ? storage.get(key) : null;
    },
    removeItem(key) {
      storage.delete(key);
    },
    clear() {
      storage.clear();
    },
  },
};

describe("scanJobService Progress Telemetry & Session Management", () => {
  beforeEach(() => {
    storage.clear();
  });

  test("normalizeProgressData handles null and empty input gracefully", () => {
    const norm = normalizeProgressData(null);
    assert.equal(norm.jobId, null);
    assert.equal(norm.status, "queued");
    assert.equal(norm.totalResources, null);
    assert.equal(norm.findingsCount, null);
    assert.equal(norm.stages.length, ORDERED_STAGES.length);
    assert.equal(norm.stages[0].status, "pending");
  });

  test("normalizeProgressData maps active running stages and real counters", () => {
    const raw = {
      job_id: "job-test-456",
      job_status: "running",
      current_stage: "INGESTING_RESOURCES",
      stages: [
        {
          name: "INITIALIZING",
          status: "completed",
          started_at: "2026-10-24T08:00:00Z",
          completed_at: "2026-10-24T08:00:01Z",
        },
        {
          name: "INGESTING_RESOURCES",
          status: "running",
          started_at: "2026-10-24T08:00:01Z",
        },
      ],
      resource_counts: { ec2: 5, s3: 12 },
      total_resources: 17,
      findings_count: null,
      duration_seconds: 4.5,
    };

    const norm = normalizeProgressData(raw);
    assert.equal(norm.jobId, "job-test-456");
    assert.equal(norm.status, "running");
    assert.equal(norm.currentStage, "INGESTING_RESOURCES");
    assert.equal(norm.totalResources, 17);
    assert.equal(norm.findingsCount, null);
    assert.equal(norm.durationSeconds, 4.5);

    // Verify stage states
    const initStage = norm.stages.find((s) => s.name === "INITIALIZING");
    assert.equal(initStage.status, "completed");
    assert.equal(initStage.displayName, STAGE_DISPLAY_NAMES.INITIALIZING);

    const ingStage = norm.stages.find((s) => s.name === "INGESTING_RESOURCES");
    assert.equal(ingStage.status, "running");

    const rulesStage = norm.stages.find((s) => s.name === "EVALUATING_RULES");
    assert.equal(rulesStage.status, "pending");
  });

  test("normalizeProgressData accurately captures skipped AI stages", () => {
    const raw = {
      job_id: "job-no-ai",
      job_status: "completed",
      current_stage: "COMPLETED",
      stages: [
        { name: "INITIALIZING", status: "completed" },
        { name: "INGESTING_RESOURCES", status: "completed" },
        { name: "EVALUATING_RULES", status: "completed" },
        {
          name: "AI_CORRELATION",
          status: "skipped",
          ai_enabled: false,
          reason: "AI correlation not configured or skipped",
        },
        { name: "STORING_FINDINGS", status: "completed" },
      ],
      total_resources: 10,
      findings_count: 2,
    };

    const norm = normalizeProgressData(raw);
    assert.equal(norm.status, "completed");
    const aiStage = norm.stages.find((s) => s.name === "AI_CORRELATION");
    assert.equal(aiStage.status, "skipped");
    assert.equal(aiStage.aiEnabled, false);
    assert.equal(aiStage.reason, "AI correlation not configured or skipped");
  });

  test("setActiveScanJob, getActiveScanJob, and clearActiveScanJob persist across reloads", () => {
    assert.equal(getActiveScanJob(), null);

    setActiveScanJob("job-persist-789", "acc-123");
    const retrieved = getActiveScanJob();
    assert.notEqual(retrieved, null);
    assert.equal(retrieved.jobId, "job-persist-789");
    assert.equal(retrieved.accountId, "acc-123");

    clearActiveScanJob();
    assert.equal(getActiveScanJob(), null);
  });
});

describe("Live Security Scan Pipeline Visualization Mapping", () => {
  test("PIPELINE_NODES defines all 7 required stages in exact chronological sequence", () => {
    assert.equal(PIPELINE_NODES.length, 7);
    const expectedIds = [
      "scan_initiated",
      "aws_discovery",
      "security_analysis",
      "findings_scoring",
      "attack_path_compliance",
      "ai_explanation",
      "report_completion",
    ];
    assert.deepEqual(PIPELINE_NODES.map((n) => n.id), expectedIds);
    assert.equal(PIPELINE_NODES[0].label, "Scan Initiated");
    assert.equal(PIPELINE_NODES[1].label, "AWS Authentication and Resource Discovery");
    assert.equal(PIPELINE_NODES[2].label, "Security Configuration Analysis");
    assert.equal(PIPELINE_NODES[3].label, "Findings and Severity Scoring");
    assert.equal(PIPELINE_NODES[4].label, "Attack Path and Compliance Analysis");
    assert.equal(PIPELINE_NODES[5].label, "AI-Assisted Explanation");
    assert.equal(PIPELINE_NODES[6].label, "Report Generation and Scan Completion");
  });

  test("buildScanPipelineNodes returns 7 pending nodes when no scan or job exists", () => {
    const nodes = buildScanPipelineNodes(null, null);
    assert.equal(nodes.length, 7);
    for (const node of nodes) {
      assert.equal(node.status, "pending");
    }
  });

  test("buildScanPipelineNodes correctly maps live running job at resource discovery stage", () => {
    const rawProgress = {
      job_id: "scan-job-live-101",
      job_status: "running",
      current_stage: "INGESTING_RESOURCES",
      stages: [
        {
          name: "INITIALIZING",
          status: "completed",
          started_at: "2026-10-24T09:00:00Z",
          completed_at: "2026-10-24T09:00:02Z",
        },
        {
          name: "INGESTING_RESOURCES",
          status: "running",
          started_at: "2026-10-24T09:00:02Z",
        },
      ],
      resource_counts: { ec2: 4, s3: 10, iam: 6 },
      total_resources: 20,
      findings_count: null,
      queued_at: "2026-10-24T08:59:59Z",
      started_at: "2026-10-24T09:00:00Z",
    };

    const nodes = buildScanPipelineNodes(rawProgress, null);
    assert.equal(nodes.length, 7);

    // Node 1: Scan Initiated -> completed
    assert.equal(nodes[0].id, "scan_initiated");
    assert.equal(nodes[0].status, "completed");
    assert.equal(nodes[0].details.jobId, "scan-job-live-101");

    // Node 2: AWS Discovery -> running
    assert.equal(nodes[1].id, "aws_discovery");
    assert.equal(nodes[1].status, "running");
    assert.equal(nodes[1].details.totalResources, 20);
    assert.equal(nodes[1].details.resourceCounts.ec2, 4);

    // Node 3, 4, 5, 6, 7 -> pending
    assert.equal(nodes[2].status, "pending");
    assert.equal(nodes[3].status, "pending");
    assert.equal(nodes[4].status, "pending");
    assert.equal(nodes[5].status, "pending");
    assert.equal(nodes[6].status, "pending");
  });

  test("buildScanPipelineNodes reflects failed scan with error details", () => {
    const failedProgress = {
      job_id: "scan-job-failed-202",
      job_status: "failed",
      current_stage: "INGESTING_RESOURCES",
      stages: [
        { name: "INITIALIZING", status: "completed" },
        { name: "INGESTING_RESOURCES", status: "failed" },
      ],
      error_message: "AccessDenied: User is not authorized to perform sts:AssumeRole",
    };

    const nodes = buildScanPipelineNodes(failedProgress, null);
    assert.equal(nodes[0].status, "completed");
    assert.equal(nodes[1].status, "failed");
    assert.equal(nodes[6].status, "failed");
    assert.equal(nodes[6].details.error, "AccessDenied: User is not authorized to perform sts:AssumeRole");
  });

  test("buildScanPipelineNodes captures skipped AI stage accurately", () => {
    const completedWithoutAI = {
      job_id: "scan-job-noai-303",
      job_status: "completed",
      current_stage: "COMPLETED",
      stages: [
        { name: "INITIALIZING", status: "completed" },
        { name: "INGESTING_RESOURCES", status: "completed" },
        { name: "EVALUATING_RULES", status: "completed" },
        {
          name: "AI_CORRELATION",
          status: "skipped",
          ai_enabled: false,
          reason: "Gemini API key not configured",
        },
        { name: "STORING_FINDINGS", status: "completed" },
      ],
      total_resources: 15,
      findings_count: 5,
      scan_id: "scan_persisted_999",
      duration_seconds: 8.7,
    };

    const nodes = buildScanPipelineNodes(completedWithoutAI, null);
    assert.equal(nodes[0].status, "completed");
    assert.equal(nodes[1].status, "completed");
    assert.equal(nodes[2].status, "completed");
    assert.equal(nodes[3].status, "completed");
    assert.equal(nodes[4].status, "completed");

    // Node 6 (AI Explanation) must be "skipped", not completed
    assert.equal(nodes[5].id, "ai_explanation");
    assert.equal(nodes[5].status, "skipped");
    assert.equal(nodes[5].details.reason, "Gemini API key not configured");

    // Node 7 (Report Generation) -> completed
    assert.equal(nodes[6].id, "report_completion");
    assert.equal(nodes[6].status, "completed");
    assert.equal(nodes[6].details.scanId, "scan_persisted_999");
    assert.equal(nodes[6].details.durationSeconds, 8.7);
  });

  test("buildScanPipelineNodes constructs full pipeline from latest completed scan baseline", () => {
    const latestScan = {
      _id: "scan_baseline_555",
      scan_started_at: "2026-10-24T07:00:00Z",
      scan_completed_at: "2026-10-24T07:00:15Z",
      total_resources: 25,
      resources: { ec2: 5, s3: 15, iam: 5 },
      findings: [{ id: "f-1", severity: "HIGH" }, { id: "f-2", severity: "LOW" }],
      coverage: "COMPLETE",
      gemini_analysis: { summary: "Good security baseline" },
      status: "completed",
    };

    const nodes = buildScanPipelineNodes(null, latestScan);
    assert.equal(nodes.length, 7);
    for (const node of nodes) {
      assert.equal(node.status, "completed");
    }
    assert.equal(nodes[1].details.totalResources, 25);
    assert.equal(nodes[3].details.findingsCount, 2);
    assert.equal(nodes[5].details.aiEnabled, true);
    assert.equal(nodes[6].details.scanId, "scan_baseline_555");
  });

  test("buildScanPipelineNodes strictly isolates active scan from historical latestScan findings", () => {
    // Historical latestScan has 23 findings and 19 resources
    const historicalScan = {
      _id: "scan_historical_old",
      total_resources: 19,
      findings: Array.from({ length: 23 }, (_, i) => ({ id: `old-f-${i}` })),
    };

    // Active queued job with 0 resources and null findings count
    const activeQueuedProgress = {
      job_id: "scan_job_active_queued",
      job_status: "queued",
      current_stage: "INITIALIZING",
      stages: [],
      total_resources: 0,
      findings_count: null,
    };

    const nodes = buildScanPipelineNodes(activeQueuedProgress, historicalScan);
    assert.equal(nodes.length, 7);

    // Node 1 (Scan Initiated) should be running
    assert.equal(nodes[0].status, "running");

    // Node 2 (AWS Discovery) should report 0 total resources, not 19 from historicalScan
    assert.equal(nodes[1].details.totalResources, 0);

    // Node 4 (Findings and Severity Scoring) should report null findingsCount, never 23!
    assert.equal(nodes[3].details.findingsCount, null);
    assert.equal(nodes[3].status, "pending");
  });
});

