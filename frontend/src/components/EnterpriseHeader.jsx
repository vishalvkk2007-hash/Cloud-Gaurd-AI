import { useState, useRef, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  FileText,
  Globe,
  Loader2,
  Play,
  ShieldCheck,
} from "lucide-react";

import "./EnterpriseHeader.css";
import api from "../services/api";
import ScanProgressModal from "./ScanProgressModal";
import {
  createScanJob,
  getScanJobProgress,
  setActiveScanJob,
  getActiveScanJob,
  clearActiveScanJob,
} from "../services/scanJobService.js";

function EnterpriseHeader({
  onRefresh,
  awsConnected,
  lastScan,
  isScanning = false,
  lastScanStatus = "completed",
  awsRegion,
  accountName,
}) {
  const navigate = useNavigate();

  const [showScanner, setShowScanner] = useState(false);
  const [activeJobId, setActiveJobId] = useState(null);
  const [scanProgress, setScanProgress] = useState(null);
  const [scanStatus, setScanStatus] = useState("queued");
  const [scanError, setScanError] = useState("");
  const [startingScan, setStartingScan] = useState(false);

  const pollingRef = useRef(null);

  // Browser refresh recovery
  useEffect(() => {
    const active = getActiveScanJob();
    if (active && active.jobId) {
      setActiveJobId(active.jobId);
      setShowScanner(true);
      startPolling(active.jobId);
    }
    return () => stopPolling();
  }, []);

  // ==========================================================
  // STOP POLLING
  // ==========================================================

  const stopPolling = () => {
    if (pollingRef.current) {
      clearInterval(pollingRef.current);
      pollingRef.current = null;
    }
  };

  // ==========================================================
  // CHECK SCAN JOB
  // ==========================================================

  const checkScanJob = async (jobId) => {
    try {
      const progressData = await getScanJobProgress(jobId);

      if (!progressData) {
        console.warn("[SCAN JOB] No progress returned");
        return;
      }

      setScanProgress(progressData);
      const status = (progressData.job_status || progressData.status || "queued").toLowerCase();

      console.log("[SCAN JOB STATUS]", status);

      setScanStatus(status);

      // ------------------------------------------------------
      // COMPLETED
      // ------------------------------------------------------

      if (status === "completed") {
        stopPolling();
        clearActiveScanJob();

        setScanStatus("completed");
        setStartingScan(false);

        if (onRefresh) {
          onRefresh();
        }

        return;
      }

      // ------------------------------------------------------
      // FAILED
      // ------------------------------------------------------

      if (status === "failed") {
        stopPolling();
        clearActiveScanJob();

        setScanStatus("failed");
        setStartingScan(false);

        const message =
          progressData.error_message ||
          "AWS Security Scan Failed.";

        setScanError(message);

        console.error("[SCAN FAILED]", message);

        return;
      }

      // ------------------------------------------------------
      // OTHER STATES
      // queued / running / retrying
      // ------------------------------------------------------

      setScanStatus(status);
    } catch (err) {
      console.error(
        "[SCAN JOB POLLING ERROR]",
        err
      );
    }
  };

  // ==========================================================
  // START POLLING
  // ==========================================================

  const pollScanJob = (jobId) => {
    stopPolling();

    // Check immediately
    checkScanJob(jobId);

    // Continue every 2 seconds
    pollingRef.current = setInterval(() => {
      checkScanJob(jobId);
    }, 2000);
  };

  // ==========================================================
  // START AWS SCAN
  // ==========================================================

  const startScan = async () => {
    console.log("[START SCAN] Button clicked");

    try {
      // Prevent duplicate scans
      if (startingScan) {
        console.log(
          "[START SCAN] Scan already starting..."
        );
        return;
      }

      setStartingScan(true);
      setScanError("");
      setScanStatus("queued");

      // Open scanner immediately
      setShowScanner(true);

      // ------------------------------------------------------
      // GET AWS ACCOUNTS
      // ------------------------------------------------------

      console.log(
        "[START SCAN] Getting AWS accounts..."
      );

      const accountResponse =
        await api.get("/aws/accounts");

      console.log(
        "[START SCAN] AWS accounts response:",
        accountResponse.data
      );

      const accounts =
        accountResponse.data?.accounts;

      if (
        !accounts ||
        accounts.length === 0
      ) {
        setShowScanner(false);
        setStartingScan(false);

        alert(
          "No AWS Account Connected. Please connect an AWS account first."
        );

        return;
      }

      const accountId =
        accounts[0]?._id;

      if (!accountId) {
        throw new Error(
          "Connected AWS account ID was not found."
        );
      }

      console.log(
        "[START SCAN] Account ID:",
        accountId
      );

      // ------------------------------------------------------
      // CREATE SCAN JOB
      // ------------------------------------------------------

      console.log(
        "[START SCAN] Creating scan job..."
      );

      const response = await createScanJob(accountId);

      console.log(
        "[START SCAN] Scan job response:",
        response
      );

      const job =
        response?.job;

      const jobId =
        job?._id;

      if (!jobId) {
        throw new Error(
          "Scan job ID was not returned by the server."
        );
      }

      setActiveJobId(jobId);
      setActiveScanJob(jobId, accountId);
      setScanError("");

      console.log(
        "[START SCAN] Job ID:",
        jobId
      );

      const initialStatus =
        job.status || "queued";

      setScanStatus(initialStatus);

      // ------------------------------------------------------
      // START POLLING
      // ------------------------------------------------------

      pollScanJob(jobId);
    } catch (err) {
      console.error(
        "[AWS SCAN ERROR]",
        err
      );

      stopPolling();

      setStartingScan(false);

      setShowScanner(false);

      const message =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        err.message ||
        "Failed to Start AWS Scan.";

      alert(message);
    }
  };

  // ==========================================================
  // DOWNLOAD SECURITY REPORT
  // ==========================================================

  const downloadReport = async () => {
    try {
      alert(
        "Generating Security Report..."
      );

      const response =
        await api.get(
          "/report/pdf",
          {
            responseType: "blob",
          }
        );

      const blob = new Blob(
        [response.data],
        {
          type: "application/pdf",
        }
      );

      const url =
        window.URL.createObjectURL(blob);

      const link =
        document.createElement("a");

      link.href = url;

      link.download =
        "CLOUDGAURD_Security_Report.pdf";

      document.body.appendChild(link);

      link.click();

      link.remove();

      window.URL.revokeObjectURL(url);

      alert(
        "Security Report Generated Successfully"
      );
    } catch (err) {
      console.error(
        "[REPORT DOWNLOAD ERROR]",
        err
      );

      let message =
        "Failed to Generate Security Report.";

      if (
        err.response?.data instanceof Blob
      ) {
        try {
          const text =
            await err.response.data.text();

          const data =
            JSON.parse(text);

          message =
            data.detail ||
            message;
        } catch {
          // Keep default message
        }
      } else if (
        err.response?.data?.detail
      ) {
        message =
          err.response.data.detail;
      }

      alert(message);
    }
  };

  // ==========================================================
  // CLOSE SCANNER
  // ==========================================================

  const closeScanner = () => {
    stopPolling();

    setShowScanner(false);
    setStartingScan(false);
    setScanError("");
  };

  // ==========================================================
  // VIEW RESULTS
  // ==========================================================

  const viewResults = () => {
    stopPolling();

    setShowScanner(false);
    setStartingScan(false);

    if (onRefresh) {
      onRefresh();
    }

    navigate("/findings");
  };

  // ==========================================================
  // CLEANUP
  // ==========================================================

  useEffect(() => {
    return () => {
      stopPolling();
    };
  }, []);

  // ==========================================================
  // UI
  // ==========================================================

  return (
    <>
      <div className="enterprise-header">
        <div className="header-top">

          {/* HEADER TITLE */}
          <div className="header-title">
            <div className="header-eyebrow">
              <ShieldCheck size={14} aria-hidden="true" />
              <span>ENTERPRISE CLOUD POSTURE</span>
            </div>

            <h1>
              Cloud Security Overview
            </h1>

            <p>
              Continuous cloud posture assessment, active risk detection, and automated compliance monitoring across your AWS infrastructure.
            </p>

            <div className="scan-info-row">
              {startingScan || isScanning ? (
                <span className="scan-badge is-running">
                  <Loader2 size={13} className="spin-icon" />
                  <span>Security scan in progress...</span>
                </span>
              ) : lastScanStatus === "failed" ? (
                <span className="scan-badge is-failed">
                  <AlertTriangle size={13} />
                  <span>Last scan failed &bull; {lastScan}</span>
                </span>
              ) : lastScanStatus === "partial" ? (
                <span className="scan-badge is-warning">
                  <AlertTriangle size={13} />
                  <span>Last scan partial &bull; {lastScan}</span>
                </span>
              ) : lastScan && lastScan !== "Never" && lastScan !== "Unavailable" ? (
                <span className="scan-badge is-success">
                  <CheckCircle2 size={13} />
                  <span>Last successful scan: {lastScan}</span>
                </span>
              ) : (
                <span className="scan-badge is-empty">
                  <span>No scans recorded yet</span>
                </span>
              )}

              {awsRegion && (
                <span className="scan-badge is-region" title={`Monitored AWS Region: ${awsRegion}`}>
                  <Globe size={13} aria-hidden="true" />
                  <span>Region: {awsRegion}</span>
                </span>
              )}

              <span
                className={`scan-badge ${awsConnected ? "is-connected" : "is-disconnected"}`}
                title={awsConnected ? "AWS Account Linked" : "No AWS Account Connected"}
              >
                <Cloud size={13} aria-hidden="true" />
                <span>{awsConnected ? (accountName || "AWS Connected") : "AWS Not Connected"}</span>
              </span>

              <span
                className="scan-badge is-monitoring"
                title="Continuous Security Monitoring Active (30m interval)"
              >
                <span className="monitoring-dot" aria-hidden="true" />
                <span>Continuous Monitoring (30m)</span>
              </span>
            </div>
          </div>

          {/* HEADER ACTIONS */}
          <div className="header-actions">
            <button
              type="button"
              className="header-btn primary-btn"
              onClick={startScan}
              disabled={startingScan || isScanning}
              aria-label="Start new AWS security scan"
            >
              {startingScan || isScanning ? (
                <Loader2 size={15} className="spin-icon" />
              ) : (
                <Play size={15} />
              )}
              <span>{startingScan || isScanning ? "Scanning..." : "Start New Scan"}</span>
            </button>

            <button
              type="button"
              className="header-btn secondary-btn"
              onClick={downloadReport}
              aria-label="Generate and download PDF security report"
            >
              <FileText size={15} />
              <span>Generate Report</span>
            </button>
          </div>
        </div>
      </div>

      {/* ======================================================
          SCAN MODAL
      ====================================================== */}
      <ScanProgressModal
        open={showScanner}
        jobId={activeJobId}
        progress={scanProgress}
        status={scanStatus}
        completed={scanStatus === "completed"}
        error={scanError}
        onClose={closeScanner}
        onComplete={viewResults}
        onRetry={startScan}
      />
    </>
  );
}

export default EnterpriseHeader;