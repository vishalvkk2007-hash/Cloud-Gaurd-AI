import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Database,
  ExternalLink,
  FileText,
  Minus,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  Sparkles,
  XCircle,
} from "lucide-react";

import {
  buildScanPipelineNodes,
  clearActiveScanJob,
  createScanJob,
  getActiveScanJob,
  getLatestScanJobProgress,
  getScanJobProgress,
  normalizeProgressData,
  setActiveScanJob,
} from "../services/scanJobService.js";

import "./LiveScanPipeline.css";

function formatSeconds(totalSec) {
  if (totalSec == null || Number.isNaN(totalSec)) return null;
  const sec = Math.max(0, Number(totalSec));
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}m ${s}s`;
}

function maskId(id) {
  if (!id || typeof id !== "string") return "";
  if (id.length <= 12) return id;
  return `${id.slice(0, 8)}...${id.slice(-4)}`;
}

export default function LiveScanPipeline({
  account = null,
  latestScan = null,
  onScanCompleted = null,
  className = "",
}) {
  const navigate = useNavigate();

  const [activeJobId, setActiveJobId] = useState(null);
  const [progressData, setProgressData] = useState(null);
  const [expandedNodeId, setExpandedNodeId] = useState(null);
  const [expandAll, setExpandAll] = useState(false);
  const [isStartingScan, setIsStartingScan] = useState(false);
  const [isSyncing, setIsSyncing] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [lastSynced, setLastSynced] = useState(null);
  const [networkError, setNetworkError] = useState(null);
  const [copied, setCopied] = useState(false);

  const pollingRef = useRef(null);
  const isMountedRef = useRef(true);
  const retryCountRef = useRef(0);
  const MAX_RETRIES = 5;

  // Stop active polling
  const stopPolling = useCallback(() => {
    if (pollingRef.current) {
      clearTimeout(pollingRef.current);
      clearInterval(pollingRef.current);
      pollingRef.current = null;
    }
  }, []);

  // Poll progress for a specific job ID with bounded backoff and classification
  const pollJob = useCallback(
    (jobId, immediateSync = false) => {
      stopPolling();
      if (!jobId) return;

      if (immediateSync) {
        retryCountRef.current = 0;
      }

      const scheduleNext = (delayMs = 2000) => {
        stopPolling();
        if (!isMountedRef.current) return;
        pollingRef.current = setTimeout(checkProgress, delayMs);
      };

      const checkProgress = async () => {
        if (!isMountedRef.current) return;
        try {
          setIsSyncing(true);
          const data = await getScanJobProgress(jobId);
          if (!isMountedRef.current || !data) return;

          setProgressData(data);
          setLastSynced(new Date());
          setNetworkError(null);
          retryCountRef.current = 0;

          const status = (data.job_status || data.status || "queued").toLowerCase();

          if (status === "completed") {
            stopPolling();
            clearActiveScanJob();
            if (onScanCompleted) {
              onScanCompleted();
            }
          } else if (status === "failed") {
            stopPolling();
            clearActiveScanJob();
          } else {
            // Actively running, queued, or retrying: schedule regular poll
            scheduleNext(2000);
          }
        } catch (err) {
          if (!isMountedRef.current) return;
          const statusCode = err?.response?.status;

          if (statusCode === 404) {
            // Job does not exist or belongs to another organization
            stopPolling();
            clearActiveScanJob();
            setActiveJobId(null);
            setNetworkError(null);
            return;
          }

          if (statusCode === 401) {
            stopPolling();
            setNetworkError("Authentication session expired. Please log in again to view scan telemetry.");
            return;
          }

          if (statusCode === 403) {
            stopPolling();
            setNetworkError("Access restricted. You do not have permission to view this scan job.");
            return;
          }

          retryCountRef.current += 1;
          const attempts = retryCountRef.current;

          if (attempts >= MAX_RETRIES) {
            stopPolling();
            setNetworkError(
              "Unable to reach scan telemetry service after multiple attempts. Polling paused — click Sync Telemetry to reconnect."
            );
          } else {
            const backoffMs = Math.min(10000, 2000 * Math.pow(1.5, attempts - 1));
            const is5xx = statusCode >= 500 && statusCode < 600;
            const message = is5xx
              ? `Backend service error (HTTP ${statusCode}). Retrying telemetry (${attempts}/${MAX_RETRIES})...`
              : `Temporary connectivity interruption. Retrying (${attempts}/${MAX_RETRIES})...`;
            setNetworkError(message);
            scheduleNext(backoffMs);
          }
        } finally {
          if (isMountedRef.current) {
            setIsSyncing(false);
          }
        }
      };

      // Check immediately
      checkProgress();
    },
    [onScanCompleted, stopPolling]
  );

  // 1. Initial Mount: Check sessionStorage or query backend for active/latest job
  useEffect(() => {
    isMountedRef.current = true;

    const sessionJob = getActiveScanJob();
    if (sessionJob && sessionJob.jobId) {
      setActiveJobId(sessionJob.jobId);
      pollJob(sessionJob.jobId);
    } else {
      // Check if backend has a recent or running scan job for this organization
      getLatestScanJobProgress(account?._id)
        .then((latest) => {
          if (!isMountedRef.current) return;
          if (latest && latest.job_id) {
            const status = (latest.job_status || latest.status || "").toLowerCase();
            if (status === "running" || status === "queued" || status === "retrying") {
              setActiveJobId(latest.job_id);
              setActiveScanJob(latest.job_id, account?._id);
              pollJob(latest.job_id);
            } else {
              // Populate completed telemetry from latest job
              setProgressData(latest);
              setLastSynced(new Date());
            }
          }
        })
        .catch(() => {
          // Fall back gracefully to latestScan from dashboard props
        });
    }

    // Listen for scan triggers launched elsewhere (e.g. EnterpriseHeader or QuickActions)
    const handleScanStarted = (evt) => {
      const jobId = evt?.detail?.jobId;
      if (jobId) {
        setActiveJobId(jobId);
        pollJob(jobId);
      }
    };
    window.addEventListener("cloudguardai:scan-started", handleScanStarted);

    return () => {
      isMountedRef.current = false;
      stopPolling();
      window.removeEventListener("cloudguardai:scan-started", handleScanStarted);
    };
  }, [account?._id, pollJob, stopPolling]);

  // 2. Live timer computation
  const normalized = useMemo(
    () => (progressData ? normalizeProgressData(progressData) : null),
    [progressData]
  );

  const isRunning = normalized?.status === "running";
  const isQueued = normalized?.status === "queued";
  const isRetrying = normalized?.status === "retrying";
  const isCompleted = normalized?.status === "completed";
  const isFailed = normalized?.status === "failed";
  const isActive = isRunning || isQueued || isRetrying;

  useEffect(() => {
    if (normalized?.durationSeconds != null) {
      setElapsed(normalized.durationSeconds);
      return;
    }

    if (!isActive) return;

    const startTs = normalized?.startedAt
      ? new Date(normalized.startedAt).getTime()
      : Date.now();

    const timer = setInterval(() => {
      const diffSec = Math.max(0, (Date.now() - startTs) / 1000);
      setElapsed(diffSec);
    }, 250);

    return () => clearInterval(timer);
  }, [isActive, normalized?.startedAt, normalized?.durationSeconds]);

  // 3. Trigger manual scan
  const handleStartScan = async () => {
    if (!account?._id) {
      navigate("/connect-aws");
      return;
    }

    try {
      setIsStartingScan(true);
      setNetworkError(null);
      const res = await createScanJob(account._id);
      const job = res?.job;
      const jobId = job?._id || res?.job_id;

      if (!jobId) {
        throw new Error("Server did not return a valid scan job ID.");
      }

      setActiveJobId(jobId);
      setActiveScanJob(jobId, account._id);
      window.dispatchEvent(
        new CustomEvent("cloudguardai:scan-started", {
          detail: { jobId, accountId: account._id },
        })
      );
      pollJob(jobId);
    } catch (err) {
      const msg =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        err.message ||
        "Could not initiate scan job.";
      setNetworkError(msg);
    } finally {
      setIsStartingScan(false);
    }
  };

  // Copy Job ID
  const handleCopyJobId = (id) => {
    if (!id || typeof navigator === "undefined" || !navigator.clipboard) return;
    navigator.clipboard.writeText(id);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  // Build the 7 pipeline nodes
  const nodes = useMemo(
    () => buildScanPipelineNodes(progressData, latestScan),
    [progressData, latestScan]
  );

  // Toggle stage detail expansion
  const toggleNodeExpand = (nodeId) => {
    if (expandAll) {
      setExpandAll(false);
      setExpandedNodeId(nodeId);
    } else {
      setExpandedNodeId((prev) => (prev === nodeId ? null : nodeId));
    }
  };

  const handleNodeKeyDown = (e, nodeId) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      toggleNodeExpand(nodeId);
    }
  };

  // Authoritative current status label
  let overallStatus = "Standby";
  if (isRunning) overallStatus = "Running";
  else if (isQueued) overallStatus = "Queued";
  else if (isRetrying) overallStatus = `Retrying (${normalized?.attempts || 1}/${normalized?.maxAttempts || 3})`;
  else if (isCompleted) overallStatus = "Completed";
  else if (isFailed) overallStatus = "Failed";
  else if (latestScan) overallStatus = "Audit Baseline";

  const currentJobId = normalized?.jobId || activeJobId;

  // Real-time telemetry values, strictly separating active scan telemetry from historical baseline
  let totalResourcesDisplay = null;
  let findingsDisplay = null;

  if (isActive) {
    // ACTIVE SCAN: Only show telemetry from the in-flight job. Never invent counts or fall back to previous scan findings.
    if (normalized?.totalResources != null) {
      totalResourcesDisplay = {
        label: `${normalized.totalResources} Resources`,
        title: "Discovered AWS Resources in Active Scan",
      };
    } else {
      totalResourcesDisplay = {
        label: "Discovering Resources...",
        title: "AWS resource discovery in progress",
      };
    }

    if (normalized?.findingsCount != null) {
      findingsDisplay = {
        label: `${normalized.findingsCount} Findings`,
        className: normalized.findingsCount > 0 ? "is-failed" : "is-completed",
        title: "Security Findings Detected in Active Scan",
      };
    } else {
      findingsDisplay = {
        label: "Evaluating...",
        className: "is-queued",
        title: "Security rule evaluation in progress",
      };
    }
  } else if (isCompleted) {
    const resCount = normalized?.totalResources ?? latestScan?.total_resources ?? 0;
    const findCount =
      normalized?.findingsCount ??
      (Array.isArray(latestScan?.findings) ? latestScan.findings.length : 0);
    totalResourcesDisplay = {
      label: `${resCount} Resources`,
      title: "Discovered AWS Resources",
    };
    findingsDisplay = {
      label: `${findCount} Findings`,
      className: findCount > 0 ? "is-failed" : "is-completed",
      title: "Security Findings Detected",
    };
  } else if (latestScan) {
    // STANDBY AUDIT BASELINE: Show previous scan results clearly labeled as Baseline
    const resCount =
      latestScan?.total_resources ??
      (latestScan?.resources
        ? Object.values(latestScan.resources).reduce(
            (a, b) => a + (typeof b === "number" ? b : 0),
            0
          )
        : null);
    const findCount = Array.isArray(latestScan?.findings) ? latestScan.findings.length : null;

    if (resCount != null) {
      totalResourcesDisplay = {
        label: `${resCount} Resources (Baseline)`,
        title: "Discovered AWS Resources from Previous Baseline Scan",
      };
    }
    if (findCount != null) {
      findingsDisplay = {
        label: `${findCount} Findings (Baseline)`,
        className: findCount > 0 ? "is-failed" : "is-completed",
        title: "Historical Baseline Findings from Previous Scan",
      };
    }
  }

  return (
    <section
      className={`live-scan-pipeline ${isActive ? "is-active" : ""} ${isFailed ? "is-failed" : ""} ${className}`}
      aria-label="Live Security Scan Pipeline Visualization"
      role="region"
    >
      {/* ─────────────────────────────────────────
          PIPELINE HEADER & TELEMETRY
      ───────────────────────────────────────── */}
      <div className="pipeline-header">
        <div className="pipeline-title-group">
          <div className={`pipeline-mark ${isActive ? "pulse" : ""}`} aria-hidden="true">
            <Activity size={18} />
          </div>
          <div className="pipeline-titles">
            <span className="pipeline-eyebrow">AUTOMATED TELEMETRY PIPELINE</span>
            <h3 className="pipeline-heading">
              <span>Live Security Scan Pipeline</span>
            </h3>
          </div>
        </div>

        {/* Real-time telemetry chips */}
        <div className="pipeline-telemetry-chips">
          <span
            className={`pipeline-chip is-${
              isRunning
                ? "running"
                : isQueued || isRetrying
                ? "queued"
                : isCompleted || overallStatus === "Audit Baseline"
                ? "completed"
                : isFailed
                ? "failed"
                : "standby"
            }`}
          >
            <span
              className={`pipeline-chip-dot ${isActive ? "pulse" : ""}`}
              aria-hidden="true"
            />
            <span>{overallStatus}</span>
          </span>

          {currentJobId && (
            <span className="pipeline-chip mono" title={`Job ID: ${currentJobId}`}>
              <span>Job:</span>
              <strong>{maskId(currentJobId)}</strong>
              <button
                type="button"
                className="pipeline-btn icon-only"
                style={{ padding: "2px 4px", border: "none", background: "transparent" }}
                onClick={() => handleCopyJobId(currentJobId)}
                title="Copy Full Job ID"
                aria-label="Copy Full Job ID"
              >
                {copied ? <Check size={12} color="#10b981" /> : <Copy size={12} />}
              </button>
            </span>
          )}

          {elapsed > 0 && (
            <span className="pipeline-chip" title="Scan Duration">
              <Clock size={12} aria-hidden="true" />
              <span>{formatSeconds(elapsed)}</span>
            </span>
          )}

          {totalResourcesDisplay && (
            <span className="pipeline-chip" title={totalResourcesDisplay.title}>
              <Database size={12} aria-hidden="true" />
              <span>{totalResourcesDisplay.label}</span>
            </span>
          )}

          {findingsDisplay && (
            <span
              className={`pipeline-chip ${findingsDisplay.className || ""}`}
              title={findingsDisplay.title}
            >
              <AlertTriangle size={12} aria-hidden="true" />
              <span>{findingsDisplay.label}</span>
            </span>
          )}
        </div>

        {/* Action buttons */}
        <div className="pipeline-actions">
          <button
            type="button"
            className="pipeline-btn"
            onClick={() => {
              if (expandAll) {
                setExpandAll(false);
                setExpandedNodeId(null);
              } else {
                setExpandAll(true);
                setExpandedNodeId(null);
              }
            }}
            title={expandAll ? "Collapse all stage details" : "Expand all stage details"}
            aria-expanded={expandAll}
          >
            {expandAll ? (
              <>
                <ChevronUp size={13} aria-hidden="true" />
                <span>Collapse All</span>
              </>
            ) : (
              <>
                <ChevronDown size={13} aria-hidden="true" />
                <span>Expand All</span>
              </>
            )}
          </button>

          {!isActive && (
            <button
              type="button"
              className="pipeline-btn primary"
              onClick={handleStartScan}
              disabled={isStartingScan}
              aria-label="Run live security scan on connected AWS account"
            >
              {isStartingScan ? (
                <>
                  <RefreshCw size={13} className="step-spinner" aria-hidden="true" />
                  <span>Initiating...</span>
                </>
              ) : (
                <>
                  <Play size={13} aria-hidden="true" />
                  <span>Run Live Scan</span>
                </>
              )}
            </button>
          )}

          {isActive && (
            <button
              type="button"
              className={`pipeline-btn icon-only ${isSyncing ? "is-syncing" : ""}`}
              onClick={() => pollJob(currentJobId, true)}
              disabled={isSyncing}
              title="Sync Telemetry"
              aria-label="Sync Telemetry"
            >
              <RefreshCw size={13} className={isSyncing ? "step-spinner" : ""} aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      {/* Network Warning Banner with bounded retry recovery and session reset */}
      {networkError && (
        <div
          className="pipeline-network-banner"
          style={{
            padding: "8px 12px",
            background: "rgba(245, 158, 11, 0.12)",
            border: "1px solid rgba(245, 158, 11, 0.3)",
            borderRadius: 6,
            fontSize: 12,
            color: "#fbbf24",
            marginBottom: 14,
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
          }}
          role="alert"
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <AlertTriangle size={14} aria-hidden="true" />
            <span>{networkError}</span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            {currentJobId && (
              <button
                type="button"
                className="pipeline-btn"
                style={{
                  padding: "3px 8px",
                  fontSize: 11,
                  border: "1px solid rgba(245, 158, 11, 0.5)",
                  background: "rgba(245, 158, 11, 0.2)",
                  color: "#fef3c7",
                  cursor: "pointer",
                }}
                onClick={() => pollJob(currentJobId, true)}
                disabled={isSyncing}
              >
                {isSyncing ? "Connecting..." : "Retry Now"}
              </button>
            )}
            <button
              type="button"
              className="pipeline-btn"
              style={{
                padding: "3px 8px",
                fontSize: 11,
                border: "1px solid rgba(239, 68, 68, 0.5)",
                background: "rgba(239, 68, 68, 0.15)",
                color: "#fca5a5",
                cursor: "pointer",
              }}
              onClick={() => {
                stopPolling();
                clearActiveScanJob();
                setActiveJobId(null);
                setNetworkError(null);
              }}
              title="Reset stuck session"
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      {/* ─────────────────────────────────────────
          PIPELINE STEPPER TRACK (7 NODES)
      ───────────────────────────────────────── */}
      <div className="pipeline-track" role="list">
        {nodes.map((node) => {
          const isExpanded = expandAll || expandedNodeId === node.id;
          const isNodeRunning = node.status === "running";
          const isNodeCompleted = node.status === "completed";
          const isNodeSkipped = node.status === "skipped";
          const isNodeFailed = node.status === "failed";

          let statusTag = "Pending";
          if (isNodeCompleted) statusTag = "Done";
          else if (isNodeRunning) statusTag = "In Progress";
          else if (isNodeSkipped) statusTag = "Skipped";
          else if (isNodeFailed) statusTag = "Failed";

          return (
            <div
              key={node.id}
              role="listitem"
              tabIndex={0}
              aria-label={`${node.order}. ${node.label} (${statusTag}). Click or press Enter to inspect details.`}
              aria-expanded={isExpanded}
              aria-controls={`pipeline-stage-detail-${node.id}`}
              className={`pipeline-node is-${node.status} ${isExpanded ? "is-expanded" : ""}`}
              onClick={() => toggleNodeExpand(node.id)}
              onKeyDown={(e) => handleNodeKeyDown(e, node.id)}
            >
              <div className="node-circle">
                {isNodeCompleted ? (
                  <CheckCircle2 size={16} aria-hidden="true" />
                ) : isNodeRunning ? (
                  <div className="step-spinner" aria-hidden="true" />
                ) : isNodeSkipped ? (
                  <Minus size={14} aria-hidden="true" />
                ) : isNodeFailed ? (
                  <XCircle size={16} aria-hidden="true" />
                ) : (
                  <span>{node.order}</span>
                )}
              </div>

              <div className="node-content-wrap">
                <span className="node-order">Stage {node.order}</span>
                <span className="node-label">{node.label}</span>
                <span className="node-status-tag">{statusTag}</span>
              </div>
            </div>
          );
        })}
      </div>

      {/* ─────────────────────────────────────────
          EXPANDED STAGE DETAIL CARDS
      ───────────────────────────────────────── */}
      {nodes.map((node) => {
        const isExpanded = expandAll || expandedNodeId === node.id;
        if (!isExpanded) return null;

        const details = node.details || {};

        return (
          <div
            key={`detail-${node.id}`}
            id={`pipeline-stage-detail-${node.id}`}
            className="pipeline-detail-card"
            role="region"
            aria-label={`${node.label} Details`}
          >
            <div className="detail-card-header">
              <div className="detail-card-title">
                <Shield size={16} className="text-emerald" aria-hidden="true" />
                <h4>
                  Stage {node.order}: {node.label}
                </h4>
              </div>
              <span className={`node-status-tag is-${node.status}`}>
                {node.status.toUpperCase()}
              </span>
            </div>

            <p className="detail-description">{node.description}</p>

            {/* Stage-Specific Key-Value Telemetry Grid */}
            <div className="detail-telemetry-grid">
              {/* Stage 1: Initiated */}
              {node.id === "scan_initiated" && (
                <>
                  <div className="telemetry-item">
                    <span className="telemetry-label">Job ID</span>
                    <span className="telemetry-value mono">{details.jobId || "Queued"}</span>
                  </div>
                  {details.startedAt && (
                    <div className="telemetry-item">
                      <span className="telemetry-label">Started At</span>
                      <span className="telemetry-value">
                        {new Date(details.startedAt).toLocaleTimeString()}
                      </span>
                    </div>
                  )}
                  {details.attempts > 0 && (
                    <div className="telemetry-item">
                      <span className="telemetry-label">Attempts</span>
                      <span className="telemetry-value">
                        {details.attempts} / {details.maxAttempts || 3}
                      </span>
                    </div>
                  )}
                </>
              )}

              {/* Stage 2: AWS Discovery */}
              {node.id === "aws_discovery" && (
                <>
                  <div className="telemetry-item">
                    <span className="telemetry-label">Total Resources</span>
                    <span className="telemetry-value">
                      {details.totalResources != null ? details.totalResources : "Scanning..."}
                    </span>
                  </div>
                  {details.resourceCounts && Object.keys(details.resourceCounts).length > 0 && (
                    <div className="telemetry-item" style={{ gridColumn: "span 2" }}>
                      <span className="telemetry-label">Discovered Inventory Breakdown</span>
                      <div className="telemetry-chips-row">
                        {Object.entries(details.resourceCounts).map(([svc, count]) => (
                          <span key={svc} className="telemetry-subchip">
                            {svc.toUpperCase()}: <strong>{count}</strong>
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              )}

              {/* Stage 3: Security Analysis */}
              {node.id === "security_analysis" && (
                <>
                  <div className="telemetry-item">
                    <span className="telemetry-label">Benchmark Standard</span>
                    <span className="telemetry-value">CIS AWS Foundations v1.4</span>
                  </div>
                  <div className="telemetry-item">
                    <span className="telemetry-label">Evaluation Engine</span>
                    <span className="telemetry-value">Deterministic Rule Engine</span>
                  </div>
                  {details.scopedServices && (
                    <div className="telemetry-item">
                      <span className="telemetry-label">Target Cloud Scope</span>
                      <span className="telemetry-value">
                        {details.scopedServices.length > 0
                          ? `${details.scopedServices.length} Active Services`
                          : "Account Monitored Scope"}
                      </span>
                    </div>
                  )}
                </>
              )}

              {/* Stage 4: Findings Scoring */}
              {node.id === "findings_scoring" && (
                <>
                  <div className="telemetry-item">
                    <span className="telemetry-label">Findings Count</span>
                    <span className="telemetry-value">
                      {details.findingsCount != null ? details.findingsCount : "Evaluating..."}
                    </span>
                  </div>
                  <div className="telemetry-item">
                    <span className="telemetry-label">Severity Scoring</span>
                    <span className="telemetry-value">{details.scoringStatus || "Active"}</span>
                  </div>
                </>
              )}

              {/* Stage 5: Attack Path */}
              {node.id === "attack_path_compliance" && (
                <>
                  <div className="telemetry-item">
                    <span className="telemetry-label">Security Topology</span>
                    <span className="telemetry-value">{details.topologyGraph}</span>
                  </div>
                  <div className="telemetry-item">
                    <span className="telemetry-label">Attack Path Engine</span>
                    <span className="telemetry-value">Relationship Graph Correlation</span>
                  </div>
                </>
              )}

              {/* Stage 6: AI-Assisted Explanation */}
              {node.id === "ai_explanation" && (
                <>
                  <div className="telemetry-item">
                    <span className="telemetry-label">AI Reasoning Engine</span>
                    <span className="telemetry-value">{details.model || "Google Gemini 2.5 Flash"}</span>
                  </div>
                  <div className="telemetry-item">
                    <span className="telemetry-label">Status &amp; Reason</span>
                    <span className="telemetry-value">
                      {details.reason ? details.reason : details.aiEnabled ? "Active (Security Analysis)" : "Configured"}
                    </span>
                  </div>
                </>
              )}

              {/* Stage 7: Report & Completion */}
              {node.id === "report_completion" && (
                <>
                  {details.scanId && (
                    <div className="telemetry-item">
                      <span className="telemetry-label">Scan Artifact ID</span>
                      <span className="telemetry-value mono">{maskId(details.scanId)}</span>
                    </div>
                  )}
                  {details.durationSeconds != null && (
                    <div className="telemetry-item">
                      <span className="telemetry-label">Total Duration</span>
                      <span className="telemetry-value">{formatSeconds(details.durationSeconds)}</span>
                    </div>
                  )}
                  {details.error && (
                    <div className="telemetry-item" style={{ gridColumn: "span 2" }}>
                      <span className="telemetry-label" style={{ color: "#ef4444" }}>
                        Execution Error
                      </span>
                      <span className="telemetry-value" style={{ color: "#f87171" }}>
                        {details.error}
                      </span>
                    </div>
                  )}
                </>
              )}
            </div>

            {/* Direct navigation links to application pages */}
            <div className="detail-actions-row">
              {node.id === "findings_scoring" && (
                <Link to="/findings" className="detail-action-link">
                  <span>Open Findings Workspace</span>
                  <ExternalLink size={12} aria-hidden="true" />
                </Link>
              )}

              {node.id === "attack_path_compliance" && (
                <Link to="/security-graph" className="detail-action-link">
                  <span>Inspect Security Graph</span>
                  <ExternalLink size={12} aria-hidden="true" />
                </Link>
              )}

              {node.id === "ai_explanation" && (
                <Link to="/remediation" className="detail-action-link">
                  <span>View AI Remediation Proposals</span>
                  <ExternalLink size={12} aria-hidden="true" />
                </Link>
              )}

              {node.id === "report_completion" && (
                <>
                  <Link to="/history" className="detail-action-link">
                    <span>View Scan History</span>
                    <ArrowRight size={12} aria-hidden="true" />
                  </Link>
                  <Link to="/reports" className="detail-action-link">
                    <span>Reports Hub</span>
                    <FileText size={12} aria-hidden="true" />
                  </Link>
                </>
              )}
            </div>
          </div>
        );
      })}
    </section>
  );
}
