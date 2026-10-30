import api from "./api.js";

const ACTIVE_JOB_STORAGE_KEY = "cloudguardai_active_scan_job";

export const STAGE_DISPLAY_NAMES = {
  INITIALIZING: "AWS Connection & Identity",
  INGESTING_RESOURCES: "Resource Ingestion",
  EVALUATING_RULES: "Security & CIS Evaluation",
  AI_CORRELATION: "AI Correlation & Attack Paths",
  STORING_FINDINGS: "Persisting Findings & Telemetry",
  COMPLETED: "Scan Complete",
  FAILED: "Scan Failed",
};

export const ORDERED_STAGES = [
  "INITIALIZING",
  "INGESTING_RESOURCES",
  "EVALUATING_RULES",
  "AI_CORRELATION",
  "STORING_FINDINGS",
];

/**
 * Normalizes progress data returned by the backend.
 * Never fabricates percentages or resource counts.
 */
export function normalizeProgressData(data) {
  if (!data || typeof data !== "object") {
    return {
      jobId: null,
      status: "queued",
      currentStage: null,
      stages: ORDERED_STAGES.map((name) => ({
        name,
        displayName: STAGE_DISPLAY_NAMES[name] || name,
        status: "pending",
      })),
      resourceCounts: {},
      totalResources: null,
      findingsCount: null,
      durationSeconds: null,
      error: null,
      attempts: 0,
      maxAttempts: 3,
    };
  }

  const rawStages = Array.isArray(data.stages) ? data.stages : [];
  const stagesMap = new Map();
  for (const s of rawStages) {
    if (s && s.name) {
      stagesMap.set(s.name, s);
    }
  }

  const normalizedStages = ORDERED_STAGES.map((name) => {
    const recorded = stagesMap.get(name);
    return {
      name,
      displayName: STAGE_DISPLAY_NAMES[name] || name,
      status: recorded?.status || "pending",
      startedAt: recorded?.started_at || null,
      completedAt: recorded?.completed_at || null,
      aiEnabled: recorded?.ai_enabled,
      reason: recorded?.reason || null,
    };
  });

  return {
    jobId: data.job_id || null,
    status: (data.job_status || data.status || "queued").toLowerCase(),
    currentStage: data.current_stage || null,
    stages: normalizedStages,
    resourceCounts: data.resource_counts || {},
    totalResources: typeof data.total_resources === "number" ? data.total_resources : null,
    findingsCount: typeof data.findings_count === "number" ? data.findings_count : null,
    durationSeconds: typeof data.duration_seconds === "number" ? data.duration_seconds : null,
    startedAt: data.started_at || null,
    queuedAt: data.queued_at || null,
    completedAt: data.completed_at || null,
    failedAt: data.failed_at || null,
    error: data.error_message || null,
    attempts: data.attempts || 0,
    maxAttempts: data.max_attempts || 3,
    scanId: data.scan_id || null,
  };
}

/**
 * Creates a new queued AWS scan job.
 */
export async function createScanJob(accountId) {
  const response = await api.post(`/scan-jobs?account_id=${encodeURIComponent(accountId)}`);
  return response.data;
}

/**
 * Retrieves a single scan job.
 */
export async function getScanJob(jobId, signal = null) {
  const response = await api.get(`/scan-jobs/${encodeURIComponent(jobId)}`, { signal });
  return response.data;
}

/**
 * Retrieves real-time scan job stage progress, resource counts, and telemetry.
 */
export async function getScanJobProgress(jobId, signal = null) {
  const response = await api.get(`/scan-jobs/${encodeURIComponent(jobId)}/progress`, { signal });
  return response.data;
}

/**
 * Retrieves progress telemetry for the most recent scan job in the organization.
 */
export async function getLatestScanJobProgress(accountId = null, signal = null) {
  const query = accountId ? `?account_id=${encodeURIComponent(accountId)}` : "";
  const response = await api.get(`/scan-jobs/latest/progress${query}`, { signal });
  return response.data;
}

/**
 * Cancels an active queued or retrying scan job.
 */
export async function cancelScanJob(jobId) {
  const response = await api.post(`/scan-jobs/${encodeURIComponent(jobId)}/cancel`);
  return response.data;
}

export const PIPELINE_NODES = [
  {
    id: "scan_initiated",
    label: "Scan Initiated",
    order: 1,
    description: "Scan job queued and assigned to background worker pool.",
  },
  {
    id: "aws_discovery",
    label: "AWS Authentication and Resource Discovery",
    order: 2,
    description: "STS AssumeRole authentication and multi-service resource ingestion.",
  },
  {
    id: "security_analysis",
    label: "Security Configuration Analysis",
    order: 3,
    description: "Evaluating CIS AWS Foundations Benchmark and security policies.",
  },
  {
    id: "findings_scoring",
    label: "Findings and Severity Scoring",
    order: 4,
    description: "Deterministic severity scoring across Critical, High, Medium, Low.",
  },
  {
    id: "attack_path_compliance",
    label: "Attack Path and Compliance Analysis",
    order: 5,
    description: "Graph relationship enrichment and attack path correlation.",
  },
  {
    id: "ai_explanation",
    label: "AI-Assisted Explanation",
    order: 6,
    description: "Gemini AI security analysis and prioritized remediation proposals.",
  },
  {
    id: "report_completion",
    label: "Report Generation and Scan Completion",
    order: 7,
    description: "Security graph persistence, audit logging, and executive report readiness.",
  },
];

/**
 * Maps raw backend scan telemetry or latest scan snapshot to the 7 pipeline visualization nodes.
 * Displays only authentic states (pending, running, completed, failed, skipped) without fabrication.
 */
export function buildScanPipelineNodes(progressData = null, latestScan = null) {
  // Case A: Real-time scan job telemetry available
  if (progressData && typeof progressData === "object" && (progressData.job_id || progressData.jobId || progressData.job_status || progressData.status)) {
    const norm = normalizeProgressData(progressData);
    const jobStatus = (norm.status || "queued").toLowerCase();
    const currentStage = norm.currentStage;
    const stagesMap = new Map((norm.stages || []).map((s) => [s.name, s]));

    const initStage = stagesMap.get("INITIALIZING");
    const ingestStage = stagesMap.get("INGESTING_RESOURCES");
    const rulesStage = stagesMap.get("EVALUATING_RULES");
    const aiStage = stagesMap.get("AI_CORRELATION");
    const storingStage = stagesMap.get("STORING_FINDINGS");

    // Node 1: Scan Initiated
    let node1Status = "pending";
    if (norm.jobId) {
      node1Status = jobStatus === "queued" ? "running" : "completed";
    }

    // Node 2: AWS Discovery
    let node2Status = "pending";
    if (jobStatus === "completed" || ingestStage?.status === "completed") {
      node2Status = "completed";
    } else if (initStage?.status === "failed" || ingestStage?.status === "failed" || (jobStatus === "failed" && (currentStage === "INITIALIZING" || currentStage === "INGESTING_RESOURCES"))) {
      node2Status = "failed";
    } else if (initStage?.status === "running" || ingestStage?.status === "running" || currentStage === "INITIALIZING" || currentStage === "INGESTING_RESOURCES") {
      node2Status = "running";
    }

    // Node 3: Security Configuration Analysis
    let node3Status = "pending";
    if (jobStatus === "completed" || rulesStage?.status === "completed" || storingStage?.status === "completed") {
      node3Status = "completed";
    } else if (rulesStage?.status === "failed" || (jobStatus === "failed" && currentStage === "EVALUATING_RULES")) {
      node3Status = "failed";
    } else if (rulesStage?.status === "running" || currentStage === "EVALUATING_RULES") {
      node3Status = "running";
    }

    // Node 4: Findings and Severity Scoring
    let node4Status = "pending";
    if (jobStatus === "completed" || rulesStage?.status === "completed") {
      node4Status = "completed";
    } else if (rulesStage?.status === "failed" || (jobStatus === "failed" && currentStage === "EVALUATING_RULES")) {
      node4Status = "failed";
    } else if (rulesStage?.status === "running" || currentStage === "EVALUATING_RULES") {
      node4Status = "running";
    }

    // Node 5: Attack Path and Compliance Analysis
    let node5Status = "pending";
    if (jobStatus === "completed" || storingStage?.status === "completed") {
      node5Status = "completed";
    } else if (storingStage?.status === "failed" || (jobStatus === "failed" && currentStage === "STORING_FINDINGS")) {
      node5Status = "failed";
    } else if (storingStage?.status === "running" || currentStage === "STORING_FINDINGS" || (rulesStage?.status === "completed" && currentStage === "AI_CORRELATION")) {
      node5Status = "running";
    }

    // Node 6: AI-Assisted Explanation
    let node6Status = "pending";
    if (aiStage?.status === "skipped") {
      node6Status = "skipped";
    } else if (aiStage?.status === "completed") {
      node6Status = "completed";
    } else if (aiStage?.status === "failed" || (jobStatus === "failed" && currentStage === "AI_CORRELATION")) {
      node6Status = "failed";
    } else if (aiStage?.status === "running" || currentStage === "AI_CORRELATION") {
      node6Status = "running";
    } else if (jobStatus === "completed") {
      node6Status = aiStage?.status === "skipped" ? "skipped" : "completed";
    }

    // Node 7: Report Generation and Scan Completion
    let node7Status = "pending";
    if (jobStatus === "completed") {
      node7Status = "completed";
    } else if (jobStatus === "failed") {
      node7Status = "failed";
    } else if (storingStage?.status === "running" || currentStage === "STORING_FINDINGS" || currentStage === "COMPLETED") {
      node7Status = "running";
    }

    return [
      {
        id: "scan_initiated",
        label: "Scan Initiated",
        order: 1,
        status: node1Status,
        timestamp: norm.startedAt || norm.queuedAt,
        description: "Scan job queued and assigned to background worker pool.",
        details: {
          jobId: norm.jobId,
          queuedAt: norm.queuedAt,
          startedAt: norm.startedAt,
          attempts: norm.attempts,
          maxAttempts: norm.maxAttempts,
          status: norm.status,
        },
      },
      {
        id: "aws_discovery",
        label: "AWS Authentication and Resource Discovery",
        order: 2,
        status: node2Status,
        timestamp: ingestStage?.completedAt || ingestStage?.startedAt || initStage?.startedAt,
        description: "STS AssumeRole authentication and multi-service resource ingestion.",
        details: {
          totalResources: norm.totalResources,
          resourceCounts: norm.resourceCounts,
          initStatus: initStage?.status || "pending",
          ingestStatus: ingestStage?.status || "pending",
        },
      },
      {
        id: "security_analysis",
        label: "Security Configuration Analysis",
        order: 3,
        status: node3Status,
        timestamp: rulesStage?.completedAt || rulesStage?.startedAt,
        description: "Evaluating CIS AWS Foundations Benchmark and security policies.",
        details: {
          benchmark: "CIS AWS Foundations Benchmark",
          evaluatingStatus: rulesStage?.status || "pending",
          scopedServices: Object.keys(norm.resourceCounts || {}),
        },
      },
      {
        id: "findings_scoring",
        label: "Findings and Severity Scoring",
        order: 4,
        status: node4Status,
        timestamp: rulesStage?.completedAt,
        description: "Deterministic severity scoring across Critical, High, Medium, Low.",
        details: {
          findingsCount: norm.findingsCount,
          scoringStatus: rulesStage?.status === "completed" ? "Completed" : "Pending",
          linkToFindings: "/findings",
        },
      },
      {
        id: "attack_path_compliance",
        label: "Attack Path and Compliance Analysis",
        order: 5,
        status: node5Status,
        timestamp: storingStage?.startedAt || storingStage?.completedAt,
        description: "Graph relationship enrichment and attack path correlation.",
        details: {
          topologyGraph: norm.scanId || jobStatus === "completed" ? "Active Topology Mapped" : "Correlation Pending",
          linkToGraph: "/security-graph",
        },
      },
      {
        id: "ai_explanation",
        label: "AI-Assisted Explanation",
        order: 6,
        status: node6Status,
        timestamp: aiStage?.completedAt || aiStage?.startedAt,
        description: "Gemini AI security analysis and prioritized remediation proposals.",
        details: {
          aiEnabled: aiStage?.aiEnabled,
          reason: aiStage?.reason || (node6Status === "skipped" ? "AI correlation skipped or not configured" : null),
          model: "Google Gemini 2.5 Flash",
          linkToRemediation: "/remediation",
        },
      },
      {
        id: "report_completion",
        label: "Report Generation and Scan Completion",
        order: 7,
        status: node7Status,
        timestamp: norm.completedAt || norm.failedAt,
        description: "Security graph persistence, audit logging, and executive report readiness.",
        details: {
          scanId: norm.scanId,
          durationSeconds: norm.durationSeconds,
          completedAt: norm.completedAt,
          failedAt: norm.failedAt,
          error: norm.error,
          linkToReport: "/report/pdf",
          linkToHistory: "/history",
        },
      },
    ];
  }

  // Case B: Snapshot from completed latest scan record
  if (latestScan && typeof latestScan === "object") {
    const scanId = latestScan._id || latestScan.id || null;
    const scanTimestamp = latestScan.scan_completed_at || latestScan.scan_started_at || latestScan.timestamp || latestScan.created_at;
    const findingsList = Array.isArray(latestScan.findings)
      ? latestScan.findings
      : Array.isArray(latestScan?.scan?.findings)
      ? latestScan.scan.findings
      : [];
    const resources = latestScan.resources || latestScan.resource_counts || {};
    const totalResources = typeof latestScan.total_resources === "number"
      ? latestScan.total_resources
      : typeof latestScan.protected_resources === "number"
      ? latestScan.protected_resources
      : Object.values(resources).reduce((sum, v) => sum + (Number(v) || 0), 0) || null;
    const hasAI = Boolean(latestScan.gemini_analysis || latestScan.ai_explanations);

    return [
      {
        id: "scan_initiated",
        label: "Scan Initiated",
        order: 1,
        status: "completed",
        timestamp: latestScan.scan_started_at || scanTimestamp,
        description: "Scan job queued and assigned to background worker pool.",
        details: { scanId, status: "completed" },
      },
      {
        id: "aws_discovery",
        label: "AWS Authentication and Resource Discovery",
        order: 2,
        status: "completed",
        timestamp: scanTimestamp,
        description: "STS AssumeRole authentication and multi-service resource ingestion.",
        details: { totalResources, resourceCounts: resources },
      },
      {
        id: "security_analysis",
        label: "Security Configuration Analysis",
        order: 3,
        status: "completed",
        timestamp: scanTimestamp,
        description: "Evaluating CIS AWS Foundations Benchmark and security policies.",
        details: { benchmark: "CIS AWS Foundations Benchmark", coverage: latestScan.coverage || "COMPLETE" },
      },
      {
        id: "findings_scoring",
        label: "Findings and Severity Scoring",
        order: 4,
        status: "completed",
        timestamp: scanTimestamp,
        description: "Deterministic severity scoring across Critical, High, Medium, Low.",
        details: { findingsCount: findingsList.length, linkToFindings: "/findings" },
      },
      {
        id: "attack_path_compliance",
        label: "Attack Path and Compliance Analysis",
        order: 5,
        status: "completed",
        timestamp: scanTimestamp,
        description: "Graph relationship enrichment and attack path correlation.",
        details: { topologyGraph: "Verified Relationship Inventory", linkToGraph: "/security-graph" },
      },
      {
        id: "ai_explanation",
        label: "AI-Assisted Explanation",
        order: 6,
        status: hasAI ? "completed" : "skipped",
        timestamp: scanTimestamp,
        description: "Gemini AI security analysis and prioritized remediation proposals.",
        details: {
          aiEnabled: hasAI,
          reason: hasAI ? null : "AI correlation not configured for baseline scan",
          model: "Google Gemini 2.5 Flash",
          linkToRemediation: "/remediation",
        },
      },
      {
        id: "report_completion",
        label: "Report Generation and Scan Completion",
        order: 7,
        status: String(latestScan.status || "completed").toLowerCase() === "failed" ? "failed" : "completed",
        timestamp: latestScan.scan_completed_at || scanTimestamp,
        description: "Security graph persistence, audit logging, and executive report readiness.",
        details: {
          scanId,
          completedAt: latestScan.scan_completed_at || scanTimestamp,
          linkToReport: "/report/pdf",
          linkToHistory: "/history",
        },
      },
    ];
  }

  // Case C: Standby / Idle (No scan run yet)
  return PIPELINE_NODES.map((node) => ({
    id: node.id,
    label: node.label,
    order: node.order,
    status: "pending",
    timestamp: null,
    description: node.description,
    details: {},
  }));
}

/**
 * Saves active job ID and account to sessionStorage to support browser refresh recovery.
 */
export function setActiveScanJob(jobId, accountId = null) {
  try {
    if (typeof window !== "undefined" && window.sessionStorage) {
      window.sessionStorage.setItem(
        ACTIVE_JOB_STORAGE_KEY,
        JSON.stringify({ jobId, accountId, timestamp: Date.now() })
      );
    }
  } catch (err) {
    console.warn("Could not save active scan job to sessionStorage:", err);
  }
}

/**
 * Retrieves currently active scan job from sessionStorage if not expired (>24h).
 */
export function getActiveScanJob() {
  try {
    if (typeof window !== "undefined" && window.sessionStorage) {
      const stored = window.sessionStorage.getItem(ACTIVE_JOB_STORAGE_KEY);
      if (!stored) return null;
      const parsed = JSON.parse(stored);
      if (parsed && parsed.jobId) {
        // Discard stale entries older than 2 hours
        if (Date.now() - (parsed.timestamp || 0) < 2 * 60 * 60 * 1000) {
          return parsed;
        }
        clearActiveScanJob();
      }
    }
  } catch (err) {
    console.warn("Could not parse active scan job from sessionStorage:", err);
  }
  return null;
}

/**
 * Clears active scan job from sessionStorage when job is completed or failed.
 */
export function clearActiveScanJob() {
  try {
    if (typeof window !== "undefined" && window.sessionStorage) {
      window.sessionStorage.removeItem(ACTIVE_JOB_STORAGE_KEY);
    }
  } catch (err) {
    console.warn("Could not clear active scan job from sessionStorage:", err);
  }
}

