
import { useCallback, useEffect, useMemo, useState } from "react";
import api from "../services/api";
import { getDriftEvents, getScanSnapshots } from "../services/driftService";
import "./History.css";

function History() {
  const [activeTab, setActiveTab] = useState("scans"); // "scans" | "drift"
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedScan, setSelectedScan] = useState(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("All");
  const [error, setError] = useState("");

  // Drift states
  const [driftEvents, setDriftEvents] = useState([]);
  const [driftLoading, setDriftLoading] = useState(false);
  const [driftFilterType, setDriftFilterType] = useState("ALL");
  const [driftFilterEvent, setDriftFilterEvent] = useState("ALL");
  const [driftSearch, setDriftSearch] = useState("");
  const [selectedDriftEvent, setSelectedDriftEvent] = useState(null);
  const [scanSnapshots, setScanSnapshots] = useState([]);
  const [snapshotsLoading, setSnapshotsLoading] = useState(false);

  // ============================================================
  // LOAD SCAN HISTORY
  // ============================================================

  const loadHistory = useCallback(async () => {
    try {
      setLoading(true);
      setError("");

      const response = await api.get("/cloud/history");

      const data = response.data;

      let history = [];

      if (Array.isArray(data)) {
        history = data;
      } else if (Array.isArray(data?.history)) {
        history = data.history;
      } else if (Array.isArray(data?.data)) {
        history = data.data;
      } else if (Array.isArray(data?.scans)) {
        history = data.scans;
      }

      // Newest first
      history.sort((a, b) => {
        const dateA = new Date(
          a?.scan_time ||
            a?.created_at ||
            a?.timestamp ||
            0
        ).getTime();

        const dateB = new Date(
          b?.scan_time ||
            b?.created_at ||
            b?.timestamp ||
            0
        ).getTime();

        return dateB - dateA;
      });

      setScans(history);
    } catch (err) {
      console.error("[HISTORY LOAD ERROR]", err);

      setError(
        err?.response?.data?.detail ||
          err?.message ||
          "Failed to load scan history."
      );

      setScans([]);
    } finally {
      setLoading(false);
    }
  }, []);

  // ============================================================
  // INITIAL LOAD
  // ============================================================

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  // ============================================================
  // LOAD DRIFT EVENTS
  // ============================================================

  const loadDriftEvents = useCallback(async () => {
    try {
      setDriftLoading(true);
      setError("");
      const params = {};
      if (driftFilterType !== "ALL") params.resourceType = driftFilterType;
      if (driftFilterEvent !== "ALL") params.eventType = driftFilterEvent;
      const res = await getDriftEvents(params);
      setDriftEvents(Array.isArray(res?.events) ? res.events : []);
    } catch (err) {
      console.error("[DRIFT LOAD ERROR]", err);
      setDriftEvents([]);
    } finally {
      setDriftLoading(false);
    }
  }, [driftFilterType, driftFilterEvent]);

  useEffect(() => {
    if (activeTab === "drift") {
      loadDriftEvents();
    }
  }, [activeTab, loadDriftEvents]);

  // ============================================================
  // INSPECT SCAN
  // ============================================================

  const inspectScan = async (scan) => {
    if (!scan?._id) {
      console.error("Scan ID missing:", scan);
      alert("Scan ID is missing.");
      return;
    }

    try {
      setDetailsLoading(true);
      setError("");

      // Show existing row immediately
      setSelectedScan(scan);

      console.log(
        "[INSPECT] Loading scan:",
        scan._id
      );

      const response = await api.get(
        `/cloud/history/${scan._id}`
      );

      console.log(
        "[INSPECT] Response:",
        response.data
      );

      const details =
        response.data?.scan ||
        response.data?.data ||
        response.data;

      if (details) {
        setSelectedScan(details);
        setScans((prevScans) =>
          prevScans.map((s) => (s._id === scan._id ? { ...s, ...details } : s))
        );
      } else {
        setSelectedScan(scan);
      }

      // Load configuration snapshots for this scan run
      setSnapshotsLoading(true);
      setScanSnapshots([]);
      try {
        const snaps = await getScanSnapshots(scan._id);
        setScanSnapshots(Array.isArray(snaps) ? snaps : []);
      } catch {
        setScanSnapshots([]);
      } finally {
        setSnapshotsLoading(false);
      }
    } catch (err) {
      console.error(
        "[INSPECT ERROR]",
        err
      );

      // Keep the existing scan visible
      setSelectedScan(scan);

      alert(
        err?.response?.data?.detail ||
          err?.message ||
          "Failed to load scan details."
      );
    } finally {
      setDetailsLoading(false);
    }
  };

  // ============================================================
  // DELETE SCAN
  // ============================================================

  const deleteScan = async (id) => {
    if (!id) {
      alert("Scan ID is missing.");
      return;
    }

    const confirmed = window.confirm(
      "Delete this scan history entry?"
    );

    if (!confirmed) {
      return;
    }

    try {
      console.log(
        "[DELETE] Scan:",
        id
      );

      await api.delete(
        `/cloud/history/${id}`
      );

      // Remove immediately from UI
      setScans((current) =>
        current.filter(
          (scan) => scan._id !== id
        )
      );

      // Close modal if deleted item was open
      if (selectedScan?._id === id) {
        setSelectedScan(null);
      }

      console.log(
        "[DELETE] Scan deleted successfully"
      );
    } catch (err) {
      console.error(
        "[DELETE ERROR]",
        err
      );

      alert(
        err?.response?.data?.detail ||
          err?.message ||
          "Failed to delete scan."
      );
    }
  };

  // ============================================================
  // FILTER + SEARCH
  // ============================================================

  const filteredScans = useMemo(() => {
    const keyword = search
      .trim()
      .toLowerCase();

    return scans.filter((scan) => {
      const account = String(
        scan?.account ||
          scan?.account_id ||
          scan?.aws_account_id ||
          ""
      ).toLowerCase();

      const level = String(
        scan?.security_level ||
          ""
      );

      const risk = String(
        scan?.risk_score ??
          ""
      );

      const matchesSearch =
        !keyword ||
        account.includes(keyword) ||
        level.toLowerCase().includes(keyword) ||
        risk.includes(keyword);

      const matchesFilter =
        filter === "All" ||
        level.toLowerCase() ===
          filter.toLowerCase();

      return (
        matchesSearch &&
        matchesFilter
      );
    });
  }, [scans, search, filter]);

  // ============================================================
  // HELPERS
  // ============================================================

  const getScanId = (scan) =>
    scan?._id ||
    scan?.scan_id ||
    scan?.id;

  const getAccount = (scan) =>
    scan?.account ||
    scan?.account_id ||
    scan?.aws_account_id ||
    "—";

  const getPostureScore = (scan) => {
    const value = scan?.posture_score;
    if (value === null || value === undefined || value === "") {
      return "—";
    }
    const number = Number(value);
    return Number.isFinite(number) ? number.toFixed(1) : String(value);
  };

  const getRiskScore = (scan) => {
    const value =
      scan?.risk_score ??
      scan?.risk_points ??
      scan?.riskScore;

    if (
      value === null ||
      value === undefined ||
      value === ""
    ) {
      return "—";
    }

    const number = Number(value);

    return Number.isFinite(number)
      ? number.toFixed(1)
      : String(value);
  };

  const getSecurityLevel = (scan) => {
    if (scan?.security_level) {
      return scan.security_level;
    }

    let score = null;
    if (scan?.posture_score !== undefined && scan?.posture_score !== null) {
      score = Number(scan.posture_score);
    } else if (scan?.risk_score !== undefined && scan?.risk_score !== null) {
      score = Math.max(0, 100 - Number(scan.risk_score));
    }

    if (score === null || !Number.isFinite(score)) {
      return "Unknown";
    }

    if (score >= 90) {
      return "Excellent";
    }

    if (score >= 75) {
      return "Good";
    }

    if (score >= 60) {
      return "Moderate Risk";
    }

    if (score >= 40) {
      return "High Risk";
    }

    return "Critical";
  };

  const getScanDate = (scan) => {
    const value =
      scan?.scan_time ||
      scan?.created_at ||
      scan?.timestamp;

    if (!value) {
      return "—";
    }

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
      return String(value);
    }

    return date.toLocaleString();
  };

  const getFindings = (scan) => {
    if (Array.isArray(scan?.findings)) {
      return scan.findings;
    }

    if (
      Array.isArray(
        scan?.scan?.findings
      )
    ) {
      return scan.scan.findings;
    }

    if (
      Array.isArray(
        scan?.result?.findings
      )
    ) {
      return scan.result.findings;
    }

    return [];
  };

  const getFindingTitle = (finding) =>
    finding?.issue ||
    finding?.title ||
    finding?.finding ||
    finding?.description ||
    "Security issue detected";

  const getSeverity = (finding) =>
    String(
      finding?.severity ||
        "UNKNOWN"
    ).toUpperCase();

  const getSeverityClass = (severity) =>
    `severity-${String(
      severity
    ).toLowerCase()}`;

  const getS3CoverageInfo = (scan) => {
    if (!scan) return { status: "UNAVAILABLE", total_buckets: 0, evaluated: false };
    if (scan.s3_coverage && typeof scan.s3_coverage === "object") {
      return {
        status: scan.s3_coverage.status || "UNKNOWN",
        total_buckets: scan.s3_coverage.total_buckets ?? (Array.isArray(scan.s3_inventory) ? scan.s3_inventory.length : 0),
        evaluated: Boolean(scan.s3_coverage.evaluated),
        error: scan.s3_coverage.error || null,
        uninspected_buckets: Array.isArray(scan.s3_coverage.uninspected_buckets) ? scan.s3_coverage.uninspected_buckets : [],
        message: scan.s3_coverage.message || null,
      };
    }
    if (Array.isArray(scan.s3_inventory)) {
      return {
        status: scan.s3_inventory.length === 0 ? "ZERO_DISCOVERED" : "COMPLETE",
        total_buckets: scan.s3_inventory.length,
        evaluated: true,
        error: null,
        uninspected_buckets: [],
        message: null,
      };
    }
    return {
      status: "UNAVAILABLE",
      total_buckets: scan?.resources?.s3 || 0,
      evaluated: false,
      error: null,
      uninspected_buckets: [],
      message: "S3 inventory and coverage details were not recorded in this historical scan.",
    };
  };

  const getS3Inventory = (scan) => {
    if (Array.isArray(scan?.s3_inventory)) {
      return scan.s3_inventory;
    }
    return null;
  };

  const getPostureClass = (posture) => {
    const p = String(posture || "").toUpperCase();
    if (p === "SECURE") return "posture-secure";
    if (p === "CRITICAL") return "posture-critical";
    if (p === "RISK") return "posture-risk";
    if (p === "EVALUATED") return "posture-evaluated";
    return "posture-unknown";
  };

  const getCoverageBadge = (coverage) => {
    if (!coverage) {
      return {
        label: "UNAVAILABLE",
        bg: "rgba(148, 163, 184, 0.12)",
        color: "#94a3b8",
        border: "1px solid rgba(148, 163, 184, 0.25)",
      };
    }
    const norm = String(coverage).toUpperCase();
    if (norm === "COMPLETE") {
      return {
        label: "COMPLETE",
        bg: "rgba(16, 185, 129, 0.15)",
        color: "#10b981",
        border: "1px solid rgba(16, 185, 129, 0.3)",
      };
    }
    if (norm === "PARTIAL") {
      return {
        label: "PARTIAL",
        bg: "rgba(245, 158, 11, 0.15)",
        color: "#f59e0b",
        border: "1px solid rgba(245, 158, 11, 0.3)",
      };
    }
    return {
      label: norm,
      bg: "rgba(239, 68, 68, 0.15)",
      color: "#ef4444",
      border: "1px solid rgba(239, 68, 68, 0.3)",
    };
  };

  const filteredDriftEvents = useMemo(() => {
    const q = driftSearch.trim().toLowerCase();
    return driftEvents.filter((evt) => {
      if (driftFilterType !== "ALL" && String(evt?.resource_type).toUpperCase() !== driftFilterType) {
        return false;
      }
      if (driftFilterEvent !== "ALL" && String(evt?.event_type).toUpperCase() !== driftFilterEvent) {
        return false;
      }
      if (!q) return true;
      const rid = String(evt?.resource_id || "").toLowerCase();
      const acc = String(evt?.aws_account_id || "").toLowerCase();
      const typ = String(evt?.resource_type || "").toLowerCase();
      return rid.includes(q) || acc.includes(q) || typ.includes(q);
    });
  }, [driftEvents, driftSearch, driftFilterType, driftFilterEvent]);

  // ============================================================
  // UI
  // ============================================================

  return (
    <div className="history-page">
      {/* HEADER */}
      <div className="history-header">
        <div>
          <div className="history-eyebrow">
            CLOUD AUDIT & DRIFT
          </div>

          <h1>{activeTab === "scans" ? "Scan History" : "Configuration Drift Timeline"}</h1>

          <p>
            {activeTab === "scans"
              ? "Complete historical log of automated and manual cloud scans."
              : "Timeline of detected state drifts and baseline configuration differences across monitored AWS resources."}
          </p>
        </div>

        <div className="history-header-actions">
          <div className="history-tabs">
            <button
              className={`history-tab-btn ${activeTab === "scans" ? "active" : ""}`}
              onClick={() => setActiveTab("scans")}
            >
              Scan Runs ({scans.length})
            </button>
            <button
              className={`history-tab-btn ${activeTab === "drift" ? "active" : ""}`}
              onClick={() => {
                setActiveTab("drift");
                loadDriftEvents();
              }}
            >
              Configuration Drift ({driftEvents.length})
            </button>
          </div>

          <button
            className="history-refresh-btn"
            onClick={activeTab === "scans" ? loadHistory : loadDriftEvents}
            disabled={loading || driftLoading}
          >
            ↻ {loading || driftLoading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {/* ERROR */}
      {error && (
        <div className="history-error">
          {error}
        </div>
      )}

      {/* TAB 1: SCAN RUNS */}
      {activeTab === "scans" && (
        <>
          {/* TOOLBAR */}
          <div className="history-toolbar">
            <input
              type="text"
              value={search}
              onChange={(event) =>
                setSearch(event.target.value)
              }
              placeholder="Search Account ID or Security Level..."
            />

            <select
              value={filter}
              onChange={(event) =>
                setFilter(event.target.value)
              }
            >
              <option value="All">All</option>
              <option value="Critical">Critical</option>
              <option value="High Risk">High Risk</option>
              <option value="Medium Risk">Medium Risk</option>
              <option value="Low Risk">Low Risk</option>
            </select>
          </div>

          {/* TABLE */}
          <div className="history-card">
            <div className="history-table-wrapper">
              <table className="history-table">
                <thead>
                  <tr>
                    <th>Date & Time</th>
                    <th>AWS Account</th>
                    <th>Posture Score</th>
                    <th>Risk Points</th>
                    <th>Security Level</th>
                    <th>Coverage</th>
                    <th>Actions</th>
                  </tr>
                </thead>

                <tbody>
                  {loading ? (
                    <tr>
                      <td colSpan="7" className="history-empty">
                        Loading scan history...
                      </td>
                    </tr>
                  ) : filteredScans.length === 0 ? (
                    <tr>
                      <td colSpan="7" className="history-empty">
                        No scan records found.
                      </td>
                    </tr>
                  ) : (
                    filteredScans.map((scan) => {
                      const id = getScanId(scan);
                      const level = getSecurityLevel(scan);

                      return (
                        <tr key={id}>
                          <td>
                            {getScanDate(scan)}
                            <div style={{ marginTop: "4px" }}>
                              <span
                                className={`scan-trigger-badge ${scan?.trigger === "continuous_monitor" ? "is-scheduled" : "is-manual"}`}
                              >
                                {scan?.trigger === "continuous_monitor" ? "Scheduled" : "On-Demand"}
                              </span>
                            </div>
                          </td>
                          <td><strong>{getAccount(scan)}</strong></td>
                          <td>
                            <strong className="posture-score" style={{ color: "#10b981" }}>
                              {getPostureScore(scan)}
                            </strong>
                          </td>
                          <td>
                            <strong className="risk-score">
                              {getRiskScore(scan)}
                            </strong>
                          </td>
                          <td>
                            <span
                              className={`security-level ${String(level).toLowerCase().replace(/\s+/g, "-")}`}
                            >
                              {level}
                            </span>
                          </td>
                          <td>
                            {(() => {
                              const badge = getCoverageBadge(scan.coverage);
                              return (
                                <span
                                  style={{
                                    display: "inline-block",
                                    padding: "2px 8px",
                                    borderRadius: "4px",
                                    fontSize: "12px",
                                    fontWeight: "600",
                                    backgroundColor: badge.bg,
                                    color: badge.color,
                                    border: badge.border,
                                  }}
                                >
                                  {badge.label}
                                </span>
                              );
                            })()}
                          </td>
                          <td>
                            <div className="history-actions">
                              <button
                                className="inspect-button"
                                onClick={() => inspectScan(scan)}
                              >
                                ◉ Inspect
                              </button>
                              <button
                                className="delete-button"
                                onClick={() => deleteScan(id)}
                              >
                                🗑 Delete
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* TAB 2: CONFIGURATION DRIFT */}
      {activeTab === "drift" && (
        <>
          {/* DRIFT TOOLBAR */}
          <div className="history-toolbar">
            <input
              type="text"
              value={driftSearch}
              onChange={(e) => setDriftSearch(e.target.value)}
              placeholder="Filter by Resource ID, Account ID, or Resource Type..."
            />

            <select
              value={driftFilterType}
              onChange={(e) => setDriftFilterType(e.target.value)}
            >
              <option value="ALL">All Resource Types</option>
              <option value="S3">S3</option>
              <option value="EC2">EC2</option>
              <option value="IAM">IAM</option>
              <option value="RDS">RDS</option>
              <option value="VPC">VPC</option>
              <option value="CLOUDTRAIL">CloudTrail</option>
            </select>

            <select
              value={driftFilterEvent}
              onChange={(e) => setDriftFilterEvent(e.target.value)}
            >
              <option value="ALL">All Event Types</option>
              <option value="MODIFIED">MODIFIED (Drift)</option>
              <option value="ADDED">ADDED (New Resource)</option>
              <option value="REMOVED">REMOVED (Deleted)</option>
            </select>
          </div>

          {/* DRIFT TABLE */}
          <div className="history-card">
            <div className="history-table-wrapper">
              <table className="history-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Resource Type</th>
                    <th>Resource ID</th>
                    <th>AWS Account</th>
                    <th>Drift Event</th>
                    <th>Findings Detected</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {driftLoading ? (
                    <tr>
                      <td colSpan="7" className="history-empty">
                        Loading configuration drift events...
                      </td>
                    </tr>
                  ) : filteredDriftEvents.length === 0 ? (
                    <tr>
                      <td colSpan="7" className="history-empty">
                        No configuration drift events recorded yet. Run consecutive scans to detect resource changes.
                      </td>
                    </tr>
                  ) : (
                    filteredDriftEvents.map((evt) => {
                      const eventType = String(evt?.event_type || "MODIFIED").toUpperCase();
                      const eventClass =
                        eventType === "ADDED"
                          ? "drift-badge-added"
                          : eventType === "REMOVED"
                          ? "drift-badge-removed"
                          : "drift-badge-modified";
                      const findingsCount = Array.isArray(evt?.findings_detected)
                        ? evt.findings_detected.length
                        : 0;

                      return (
                        <tr key={evt?._id || `${evt?.resource_type}-${evt?.resource_id}-${evt?.timestamp}`}>
                          <td>{evt?.timestamp ? new Date(evt.timestamp).toLocaleString() : "—"}</td>
                          <td>
                            <span className="drift-res-type">{evt?.resource_type || "UNKNOWN"}</span>
                          </td>
                          <td style={{ fontFamily: "monospace", fontSize: "12px" }}>
                            {evt?.resource_id || "—"}
                          </td>
                          <td><strong>{evt?.aws_account_id || "—"}</strong></td>
                          <td>
                            <span className={`drift-badge ${eventClass}`}>{eventType}</span>
                          </td>
                          <td>
                            {findingsCount > 0 ? (
                              <span className="drift-findings-pill">{findingsCount} finding(s)</span>
                            ) : (
                              <span style={{ color: "var(--text-muted)", fontSize: "12px" }}>None</span>
                            )}
                          </td>
                          <td>
                            <button
                              className="inspect-button"
                              onClick={() => setSelectedDriftEvent(evt)}
                            >
                              ◉ View Diff
                            </button>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* ========================================================
          INSPECTION MODAL
      ======================================================== */}

      {selectedScan && (
        <div
          className="scan-detail-modal-overlay"
          onClick={() =>
            setSelectedScan(null)
          }
        >
          <div
            className="scan-detail-modal"
            onClick={(event) =>
              event.stopPropagation()
            }
          >
            {/* MODAL HEADER */}
            <div className="scan-detail-header">
              <h2>
                Scan Inspection Details
              </h2>

              <button
                className="modal-close-button"
                onClick={() =>
                  setSelectedScan(null)
                }
              >
                ×
              </button>
            </div>

            {/* SUMMARY */}
            <div className="scan-detail-summary">
              <div>
                <span>
                  Account ID
                </span>

                <strong>
                  {getAccount(
                    selectedScan
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Posture Score
                </span>

                <strong style={{ color: "#10b981" }}>
                  {getPostureScore(
                    selectedScan
                  )} / 100
                </strong>
              </div>

              <div>
                <span>
                  Risk Points
                </span>

                <strong style={{ color: "#ef4444" }}>
                  {getRiskScore(
                    selectedScan
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Security Level
                </span>

                <strong>
                  {getSecurityLevel(
                    selectedScan
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Timestamp
                </span>

                <strong>
                  {getScanDate(
                    selectedScan
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Scan Coverage
                </span>

                <strong
                  style={{
                    color: getCoverageBadge(selectedScan?.coverage).color,
                  }}
                >
                  {getCoverageBadge(selectedScan?.coverage).label}
                </strong>
              </div>

              <div>
                <span>
                  Trigger
                </span>

                <strong style={{ color: selectedScan?.trigger === "continuous_monitor" ? "#38bdf8" : "var(--text-primary)" }}>
                  {selectedScan?.trigger === "continuous_monitor"
                    ? "Scheduled Monitoring"
                    : "On-Demand Scan"}
                </strong>
              </div>
            </div>

            {selectedScan?.service_coverage && typeof selectedScan.service_coverage === "object" && Object.keys(selectedScan.service_coverage).length > 0 && (
              <div className="scan-service-coverage-section" style={{ marginTop: "16px", padding: "16px", background: "var(--bg-elevated)", borderRadius: "var(--radius-lg)", border: "1px solid var(--border-default)" }}>
                <h3 style={{ fontSize: "12px", fontWeight: "700", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "12px" }}>
                  Verified Service Coverage
                </h3>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: "10px" }}>
                  {Object.entries(selectedScan.service_coverage).map(([svc, info]) => {
                    const status = info?.status || "UNKNOWN";
                    const isComplete = status === "COMPLETE";
                    const isPartial = status === "PARTIAL";
                    const color = isComplete ? "#10b981" : isPartial ? "#f59e0b" : "#ef4444";
                    const bg = isComplete ? "rgba(16, 185, 129, 0.1)" : isPartial ? "rgba(245, 158, 11, 0.1)" : "rgba(239, 68, 68, 0.1)";
                    const border = isComplete ? "rgba(16, 185, 129, 0.25)" : isPartial ? "rgba(245, 158, 11, 0.25)" : "rgba(239, 68, 68, 0.25)";
                    return (
                      <div key={svc} style={{ padding: "10px", borderRadius: "var(--radius-md)", background: bg, border: `1px solid ${border}` }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "4px" }}>
                          <span style={{ fontSize: "11px", fontWeight: "700", color: "var(--text-bright)", textTransform: "uppercase" }}>{svc}</span>
                          <span style={{ fontSize: "10px", fontWeight: "700", color }}>{status}</span>
                        </div>
                        {info?.checks_total > 0 && (
                          <div style={{ fontSize: "11px", color: "var(--text-secondary)" }}>
                            {info.checks_passed}/{info.checks_total} checks verified
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {detailsLoading && (
              <div className="details-loading">
                Loading complete scan
                details...
              </div>
            )}

            {/* S3 INVENTORY & COVERAGE */}
            {(() => {
              if (
                detailsLoading &&
                selectedScan?.s3_coverage === undefined &&
                selectedScan?.s3_inventory === undefined
              ) {
                return (
                  <div className="scan-s3-section">
                    <div className="scan-s3-header">
                      <h3>S3 INVENTORY & COVERAGE</h3>
                      <span className="s3-coverage-badge badge-loading">
                        Loading details...
                      </span>
                    </div>
                    <div className="details-loading">
                      Loading S3 inventory & coverage details...
                    </div>
                  </div>
                );
              }

              const s3Coverage = getS3CoverageInfo(selectedScan);
              const s3Inventory = getS3Inventory(selectedScan);

              return (
                <div className="scan-s3-section">
                  <div className="scan-s3-header">
                    <h3>S3 INVENTORY & COVERAGE</h3>
                    <span className={`s3-coverage-badge badge-${s3Coverage.status.toLowerCase()}`}>
                      {s3Coverage.status === "COMPLETE" && "✓ Complete Coverage"}
                      {s3Coverage.status === "PARTIAL" && "⚠ Partial Coverage"}
                      {s3Coverage.status === "ZERO_DISCOVERED" && "0 Buckets Discovered"}
                      {s3Coverage.status === "FAILED" && "✕ Discovery Failed"}
                      {s3Coverage.status === "UNAVAILABLE" && "Historical (Unavailable)"}
                      {!["COMPLETE", "PARTIAL", "ZERO_DISCOVERED", "FAILED", "UNAVAILABLE"].includes(s3Coverage.status) && s3Coverage.status}
                    </span>
                  </div>

                  {s3Coverage.status === "UNAVAILABLE" && (
                    <div className="s3-notice-box notice-unavailable">
                      <div className="notice-title">S3 Inventory Not Recorded</div>
                      <p className="notice-desc">
                        {s3Coverage.message || "S3 bucket inventory and regional security posture were not captured in this historical scan. Run a fresh scan to view detailed S3 inventory."}
                      </p>
                      {selectedScan?.resources?.s3 !== undefined && (
                        <span className="notice-subtext">Historical Count: {selectedScan.resources.s3} S3 bucket(s)</span>
                      )}
                    </div>
                  )}

                  {s3Coverage.status === "FAILED" && (
                    <div className="s3-notice-box notice-failed">
                      <div className="notice-title">✕ S3 Discovery Failed</div>
                      <p className="notice-desc">
                        {s3Coverage.error || "The scanner encountered an error attempting to list or inspect S3 buckets."}
                      </p>
                      <span className="notice-subtext">Existing findings for S3 and other services are preserved and not falsely resolved.</span>
                    </div>
                  )}

                  {s3Coverage.status === "ZERO_DISCOVERED" && (
                    <div className="s3-notice-box notice-zero">
                      <div className="notice-title">No S3 Buckets Discovered</div>
                      <p className="notice-desc">
                        0 S3 buckets were discovered in this AWS account. S3 service posture has been evaluated as clean.
                      </p>
                    </div>
                  )}

                  {s3Coverage.status === "PARTIAL" && s3Coverage.uninspected_buckets?.length > 0 && (
                    <div className="s3-notice-box notice-warning">
                      <div className="notice-title">⚠ Partial S3 Inspection</div>
                      <p className="notice-desc">
                        {s3Coverage.uninspected_buckets.length} bucket(s) could not be fully verified: {s3Coverage.uninspected_buckets.join(", ")}. These resources were excluded from automatic finding resolution.
                      </p>
                    </div>
                  )}

                  {Array.isArray(s3Inventory) && s3Inventory.length > 0 && (
                    <div className="s3-inventory-list">
                      {s3Inventory.map((bucket, index) => {
                        const postureClass = getPostureClass(bucket?.security_posture);
                        return (
                          <div
                            key={bucket?.bucket_name || bucket?.resource || index}
                            className="s3-bucket-card"
                          >
                            <div className="s3-bucket-header">
                              <div className="s3-bucket-title">
                                <span className="s3-bucket-icon">🪣</span>
                                <span className="s3-bucket-name">{bucket?.bucket_name || bucket?.resource}</span>
                                <span className="s3-bucket-region">{bucket?.region || "Unknown"}</span>
                              </div>
                              <div className="s3-bucket-badges">
                                <span className={`s3-posture-badge ${postureClass}`}>
                                  {bucket?.security_posture || "UNKNOWN"}
                                </span>
                                <span className={`s3-cov-badge ${bucket?.coverage === "COMPLETE" ? "cov-complete" : "cov-partial"}`}>
                                  {bucket?.coverage || "PARTIAL"}
                                </span>
                              </div>
                            </div>

                            {bucket?.inspection_error && (
                              <div className="bucket-error-pill">
                                <strong>Inspection Error ({bucket.inspection_error.stage || "S3"}):</strong>{" "}
                                {bucket.inspection_error.message || bucket.inspection_error.error_code}
                              </div>
                            )}

                            <div className="s3-checks-grid">
                              <div className="s3-check-item">
                                <span className="check-label">Block Public Access</span>
                                <span className={`check-value ${bucket?.block_public_access?.all_protected ? "check-pass" : "check-warn"}`}>
                                  {bucket?.block_public_access?.all_protected ? "Protected" : (bucket?.block_public_access?.status || "Risk")}
                                </span>
                              </div>
                              <div className="s3-check-item">
                                <span className="check-label">Bucket Policy</span>
                                <span className={`check-value ${bucket?.bucket_policy?.is_public ? "check-fail" : "check-pass"}`}>
                                  {bucket?.bucket_policy?.is_public ? "Public" : (bucket?.bucket_policy?.status === "NO_POLICY" ? "None" : (bucket?.bucket_policy?.status || "Restricted"))}
                                </span>
                              </div>
                              <div className="s3-check-item">
                                <span className="check-label">Bucket ACL</span>
                                <span className={`check-value ${bucket?.acl?.public ? "check-fail" : "check-pass"}`}>
                                  {bucket?.acl?.public ? "Public ACL" : (bucket?.acl?.status || "Private")}
                                </span>
                              </div>
                              <div className="s3-check-item">
                                <span className="check-label">Server Encryption</span>
                                <span className={`check-value ${bucket?.encryption?.enabled ? "check-pass" : "check-warn"}`}>
                                  {bucket?.encryption?.enabled ? (bucket.encryption?.algorithm || "Enabled") : (bucket?.encryption?.status || "Disabled")}
                                </span>
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })()}

            {/* FINDINGS */}
            <div className="scan-findings-section">
              <h3>
                FINDINGS (
                {
                  getFindings(
                    selectedScan
                  ).length
                }
                )
              </h3>

              {getFindings(
                selectedScan
              ).length === 0 ? (
                <div className="no-findings">
                  No findings were returned
                  for this scan.
                </div>
              ) : (
                <div className="finding-list">
                  {getFindings(
                    selectedScan
                  ).map(
                    (
                      finding,
                      index
                    ) => {
                      const severity =
                        getSeverity(
                          finding
                        );

                      return (
                        <div
                          className="finding-item"
                          key={
                            finding?._id ||
                            finding?.id ||
                            index
                          }
                        >
                          <span
                            className={`finding-severity ${getSeverityClass(
                              severity
                            )}`}
                          >
                            {severity}
                          </span>

                          <span className="finding-title">
                            {getFindingTitle(
                              finding
                            )}
                          </span>
                        </div>
                      );
                    }
                  )}
                </div>
              )}
            </div>

            {/* EXTRA DETAILS */}
            {selectedScan.generated_policies &&
              Array.isArray(
                selectedScan.generated_policies
              ) &&
              selectedScan
                .generated_policies
                .length > 0 && (
                <div className="generated-policies">
                  <h3>
                    GENERATED POLICIES
                  </h3>

                  {selectedScan.generated_policies.map(
                    (
                      policy,
                      index
                    ) => (
                      <div
                        key={index}
                        className="policy-item"
                      >
                        {typeof policy ===
                        "string"
                          ? policy
                          : JSON.stringify(
                              policy
                            )}
                      </div>
                    )
                  )}
                </div>
              )}

            {/* RESOURCE CONFIGURATION SNAPSHOTS */}
            <div className="scan-snapshots-section" style={{ marginTop: "16px", padding: "16px", background: "var(--bg-elevated)", borderRadius: "var(--radius-lg)", border: "1px solid var(--border-default)" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}>
                <h3 style={{ fontSize: "12px", fontWeight: "700", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.05em", margin: 0 }}>
                  Configuration Snapshots ({scanSnapshots.length})
                </h3>
                {snapshotsLoading && (
                  <span style={{ fontSize: "11px", color: "var(--text-secondary)" }}>
                    Loading snapshots...
                  </span>
                )}
              </div>
              {scanSnapshots.length === 0 && !snapshotsLoading ? (
                <p style={{ fontSize: "12px", color: "var(--text-muted)", margin: 0 }}>
                  No configuration drift snapshots were recorded for this scan.
                </p>
              ) : (
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: "10px" }}>
                  {scanSnapshots.slice(0, 12).map((snap, sIdx) => (
                    <div
                      key={snap?._id || snap?.resource_id || sIdx}
                      style={{
                        padding: "10px",
                        borderRadius: "var(--radius-md)",
                        background: "rgba(255, 255, 255, 0.03)",
                        border: "1px solid var(--border-subtle)",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "4px" }}>
                        <span style={{ fontSize: "10px", fontWeight: "700", color: "var(--accent-primary)", textTransform: "uppercase" }}>
                          {snap?.resource_type || "RESOURCE"}
                        </span>
                        <span style={{ fontSize: "10px", color: "var(--text-muted)" }}>
                          {snap?.region || "global"}
                        </span>
                      </div>
                      <div style={{ fontSize: "12px", fontFamily: "monospace", color: "var(--text-bright)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {snap?.resource_id || "—"}
                      </div>
                    </div>
                  ))}
                  {scanSnapshots.length > 12 && (
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "center", padding: "10px", fontSize: "11px", color: "var(--text-muted)" }}>
                      +{scanSnapshots.length - 12} more snapshots recorded
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* FOOTER */}
            <div className="scan-detail-footer">
              <button
                className="close-details-button"
                onClick={() =>
                  setSelectedScan(null)
                }
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ========================================================
          DRIFT DIFF MODAL
      ======================================================== */}
      {selectedDriftEvent && (
        <div
          className="scan-detail-modal-overlay"
          onClick={() => setSelectedDriftEvent(null)}
        >
          <div
            className="scan-detail-modal"
            style={{ maxWidth: "860px" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="scan-detail-header">
              <h2>Configuration Drift Inspection</h2>
              <button
                className="modal-close-button"
                onClick={() => setSelectedDriftEvent(null)}
              >
                ×
              </button>
            </div>

            <div className="scan-detail-summary">
              <div>
                <span>Resource Type</span>
                <strong>{selectedDriftEvent?.resource_type || "—"}</strong>
              </div>
              <div>
                <span>Resource ID</span>
                <strong style={{ fontFamily: "monospace", fontSize: "12px" }}>
                  {selectedDriftEvent?.resource_id || "—"}
                </strong>
              </div>
              <div>
                <span>AWS Account</span>
                <strong>{selectedDriftEvent?.aws_account_id || "—"}</strong>
              </div>
              <div>
                <span>Event Type</span>
                <strong style={{ color: selectedDriftEvent?.event_type === "ADDED" ? "#10b981" : selectedDriftEvent?.event_type === "REMOVED" ? "#ef4444" : "#f59e0b" }}>
                  {selectedDriftEvent?.event_type || "MODIFIED"}
                </strong>
              </div>
              <div>
                <span>Timestamp</span>
                <strong>{selectedDriftEvent?.timestamp ? new Date(selectedDriftEvent.timestamp).toLocaleString() : "—"}</strong>
              </div>
            </div>

            {/* STATE DIFF VIEWER */}
            <div style={{ marginTop: "20px" }}>
              <h3 style={{ fontSize: "13px", fontWeight: "700", color: "var(--text-bright)", marginBottom: "12px" }}>
                STATE CONFIGURATION COMPARISON
              </h3>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "14px" }}>
                <div>
                  <div style={{ fontSize: "11px", fontWeight: "700", color: "var(--text-muted)", textTransform: "uppercase", marginBottom: "6px" }}>
                    Baseline State (Previous)
                  </div>
                  <pre
                    style={{
                      margin: 0,
                      padding: "12px",
                      background: "rgba(0, 0, 0, 0.4)",
                      border: "1px solid var(--border-default)",
                      borderRadius: "var(--radius-md)",
                      fontSize: "11px",
                      lineHeight: "1.5",
                      color: "#94a3b8",
                      overflow: "auto",
                      maxHeight: "320px",
                    }}
                  >
                    {JSON.stringify(selectedDriftEvent?.before_state ?? "No previous state (NEW)", null, 2)}
                  </pre>
                </div>
                <div>
                  <div style={{ fontSize: "11px", fontWeight: "700", color: "var(--text-muted)", textTransform: "uppercase", marginBottom: "6px" }}>
                    Observed State (Current)
                  </div>
                  <pre
                    style={{
                      margin: 0,
                      padding: "12px",
                      background: "rgba(0, 0, 0, 0.4)",
                      border: "1px solid var(--border-default)",
                      borderRadius: "var(--radius-md)",
                      fontSize: "11px",
                      lineHeight: "1.5",
                      color: "#38bdf8",
                      overflow: "auto",
                      maxHeight: "320px",
                    }}
                  >
                    {JSON.stringify(selectedDriftEvent?.after_state ?? "Resource removed (DELETED)", null, 2)}
                  </pre>
                </div>
              </div>
            </div>

            {/* FINDINGS DETECTED */}
            {Array.isArray(selectedDriftEvent?.findings_detected) && selectedDriftEvent.findings_detected.length > 0 && (
              <div style={{ marginTop: "20px" }}>
                <h3 style={{ fontSize: "13px", fontWeight: "700", color: "var(--text-bright)", marginBottom: "8px" }}>
                  FINDINGS GENERATED BY THIS DRIFT ({selectedDriftEvent.findings_detected.length})
                </h3>
                <div className="finding-list">
                  {selectedDriftEvent.findings_detected.map((f, i) => (
                    <div key={i} className="finding-item">
                      <span className="finding-severity severity-high">DRIFT</span>
                      <span className="finding-title">{typeof f === "string" ? f : f?.issue || f?.title || JSON.stringify(f)}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="scan-detail-footer">
              <button
                className="close-details-button"
                onClick={() => setSelectedDriftEvent(null)}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default History;

