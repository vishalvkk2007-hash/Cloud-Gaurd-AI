import { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Database,
  RefreshCw,
  Shield,
  XCircle,
} from "lucide-react";
import { normalizeProgressData } from "../services/scanJobService.js";
import "./ScanProgressModal.css";

function formatSeconds(totalSec) {
  if (totalSec == null || Number.isNaN(totalSec)) return null;
  const sec = Math.max(0, Number(totalSec));
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}m ${s}s`;
}

function ScanProgressModal({
  open,
  jobId = null,
  progress = null,
  status = "queued",
  completed = false,
  error = null,
  onClose,
  onComplete,
  onRetry = null,
}) {
  const [elapsed, setElapsed] = useState(0);

  // Normalize progress telemetry from backend
  const normalized = normalizeProgressData(
    progress || {
      job_id: jobId,
      job_status: status,
      error_message: error,
    }
  );

  const currentStatus = (normalized.status || status || "queued").toLowerCase();
  const isQueued = currentStatus === "queued";
  const isRunning = currentStatus === "running";
  const isRetrying = currentStatus === "retrying";
  const isCompleted = currentStatus === "completed" || completed;
  const isFailed = currentStatus === "failed";

  // Live elapsed timer while active
  useEffect(() => {
    if (!open) {
      setElapsed(0);
      return;
    }

    if (normalized.durationSeconds != null) {
      setElapsed(normalized.durationSeconds);
      return;
    }

    const startTs = normalized.startedAt
      ? new Date(normalized.startedAt).getTime()
      : Date.now();

    const interval = setInterval(() => {
      if (isRunning || isRetrying || isQueued) {
        const diffSec = Math.max(0, (Date.now() - startTs) / 1000);
        setElapsed(diffSec);
      }
    }, 250);

    return () => clearInterval(interval);
  }, [open, isRunning, isRetrying, isQueued, normalized.startedAt, normalized.durationSeconds]);

  if (!open) {
    return null;
  }

  // Authoritative status description
  let statusText = "Preparing security scan...";
  if (isQueued) {
    statusText = "Scan job queued. Waiting for worker assignment...";
  } else if (isRetrying) {
    statusText = `Scan worker retrying (Attempt ${normalized.attempts} of ${normalized.maxAttempts})...`;
  } else if (isRunning) {
    statusText = `Executing AWS scan stage: ${normalized.currentStage || "Active"}`;
  } else if (isCompleted) {
    statusText = "AWS security scan completed successfully.";
  } else if (isFailed) {
    statusText = "AWS security scan failed.";
  }

  return (
    <div className="scan-overlay" role="dialog" aria-modal="true" aria-labelledby="scan-modal-title">
      <div className="scan-modal">
        <div className="scan-header-badge">
          <Shield className="scan-shield-icon" size={20} />
          <span>CloudGuardAI Enterprise Scanner</span>
        </div>

        <h2 id="scan-modal-title">
          {isCompleted
            ? "Scan Finished"
            : isFailed
            ? "Scan Interrupted"
            : "Live Cloud Assessment"}
        </h2>

        <p className="scan-subtitle">{statusText}</p>

        {/* Real-time telemetry chips */}
        <div className="scan-telemetry-bar">
          {elapsed > 0 && (
            <div className="telemetry-chip" title="Real elapsed scan duration">
              <Clock size={13} />
              <span>{formatSeconds(elapsed)}</span>
            </div>
          )}

          {normalized.totalResources != null && (
            <div className="telemetry-chip" title="Total AWS resources discovered">
              <Database size={13} />
              <span>{normalized.totalResources} Resources</span>
            </div>
          )}

          {normalized.findingsCount != null && (
            <div className="telemetry-chip warning" title="Total security findings identified">
              <AlertTriangle size={13} />
              <span>{normalized.findingsCount} Findings</span>
            </div>
          )}

          {isRetrying && (
            <div className="telemetry-chip retrying" title="Scan retry backoff active">
              <RefreshCw size={13} className="spin" />
              <span>Retry {normalized.attempts}/{normalized.maxAttempts}</span>
            </div>
          )}
        </div>

        {/* Progress bar */}
        <div className={`progress-bar ${isRunning || isRetrying ? "is-indeterminate" : ""}`}>
          <div
            className={`progress-fill ${isRunning || isRetrying ? "progress-pulse" : ""}`}
            style={{
              width: isCompleted ? "100%" : isFailed ? "100%" : isRunning ? "100%" : "5%",
              background: isFailed ? "#ef4444" : undefined,
            }}
          />
        </div>

        {/* Real-time stage stepper */}
        <div className="scan-steps">
          {normalized.stages.map((stage, idx) => {
            const isStageCompleted = stage.status === "completed" || isCompleted;
            const isStageRunning =
              !isCompleted &&
              !isFailed &&
              (stage.status === "running" ||
                (isRunning && normalized.currentStage === stage.name));
            const isStageSkipped = stage.status === "skipped";
            const isStageFailed = stage.status === "failed" || (isFailed && normalized.currentStage === stage.name);

            let statusLabel = "Pending";
            if (isStageCompleted) statusLabel = "Done";
            else if (isStageRunning) statusLabel = "In Progress";
            else if (isStageSkipped) statusLabel = "Skipped";
            else if (isStageFailed) statusLabel = "Failed";

            return (
              <div
                key={stage.name || idx}
                className={`scan-step ${
                  isStageCompleted
                    ? "completed"
                    : isStageRunning
                    ? "active"
                    : isStageSkipped
                    ? "skipped"
                    : isStageFailed
                    ? "failed"
                    : "pending"
                }`}
              >
                <div className="step-icon">
                  {isStageCompleted ? (
                    <CheckCircle2 size={16} className="text-emerald" />
                  ) : isStageRunning ? (
                    <div className="step-spinner" />
                  ) : isStageSkipped ? (
                    <span className="step-dash">—</span>
                  ) : isStageFailed ? (
                    <XCircle size={16} className="text-rose" />
                  ) : (
                    <span className="step-dot">○</span>
                  )}
                </div>

                <div className="step-content">
                  <div className="step-title">{stage.displayName}</div>
                  <div className="step-desc">
                    {stage.reason ? stage.reason : statusLabel}
                  </div>
                </div>

                <div className="step-status-tag">
                  {statusLabel}
                </div>
              </div>
            );
          })}
        </div>

        {/* Terminal Success State */}
        {isCompleted && (
          <div className="scan-terminal-banner success">
            <CheckCircle2 size={24} className="text-emerald" />
            <div>
              <h4>Scan Completed Successfully</h4>
              <p>Security findings, posture scoring, and topology snapshots are ready.</p>
            </div>
            <div className="terminal-actions">
              <button
                type="button"
                className="action-btn primary"
                onClick={() => {
                  if (onComplete) onComplete();
                  if (onClose) onClose();
                }}
              >
                View Results
              </button>
            </div>
          </div>
        )}

        {/* Terminal Failure State */}
        {isFailed && (
          <div className="scan-terminal-banner failure">
            <XCircle size={24} className="text-rose" />
            <div>
              <h4>Security Scan Failed</h4>
              <p>{normalized.error || error || "An unexpected error occurred during scan execution."}</p>
            </div>
            <div className="terminal-actions">
              {onRetry && (
                <button
                  type="button"
                  className="action-btn secondary"
                  onClick={() => onRetry()}
                >
                  <RefreshCw size={14} /> Retry Scan
                </button>
              )}
              <button
                type="button"
                className="action-btn close"
                onClick={onClose}
              >
                Close
              </button>
            </div>
          </div>
        )}

        {/* Running background dismiss */}
        {!isCompleted && !isFailed && (
          <div className="scan-footer-note">
            <span>Runs asynchronously in background worker.</span>
            <button
              type="button"
              className="text-btn"
              onClick={onClose}
              title="Close modal and let scan continue in background"
            >
              Minimize
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

export default ScanProgressModal;