import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  Check,
  CircleHelp,
  Search,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import {
  getFindings,
  updateFindingStatus,
  assignFinding,
  updateFindingNotes,
} from "../services/findingsService";
import { createBatchAIRemediationProposals } from "../services/remediationService";
import FindingRemediation from "../components/FindingRemediation";
import "./Findings.css";

function Findings() {
  const [searchParams] = useSearchParams();
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [accountId, setAccountId] = useState(null);

  const activeRequestRef = useRef(null);

  // Workflow management state for selected finding
  const [statusDraft, setStatusDraft] = useState("OPEN");
  const [resolutionDraft, setResolutionDraft] = useState("");
  const [assigneeDraft, setAssigneeDraft] = useState("");
  const [notesDraft, setNotesDraft] = useState("");
  const [workflowSubmitting, setWorkflowSubmitting] = useState(false);
  const [workflowFeedback, setWorkflowFeedback] = useState(null);

  const navigate = useNavigate();
  const [search, setSearch] = useState(() => searchParams.get("search") || "");
  const [severity, setSeverity] = useState("ALL");
  const [service, setService] = useState("ALL");
  const [resource, setResource] = useState("ALL");
  const [status, setStatus] = useState("ALL");
  const [sortBy, setSortBy] = useState("severity");

  const [selectedFindingIds, setSelectedFindingIds] = useState(new Set());
  const [batchAiLoading, setBatchAiLoading] = useState(false);
  const [batchAiResult, setBatchAiResult] = useState(null);

  const toggleSelectFinding = (findingId) => {
    setSelectedFindingIds((prev) => {
      const next = new Set(prev);
      if (next.has(findingId)) {
        next.delete(findingId);
      } else {
        if (next.size >= 25) {
          return next;
        }
        next.add(findingId);
      }
      return next;
    });
  };

  const toggleSelectAllVisible = () => {
    if (selectedFindingIds.size > 0) {
      setSelectedFindingIds(new Set());
    } else {
      const ids = filteredFindings
        .map((f) => f.finding_id || f.id)
        .filter(Boolean)
        .slice(0, 25);
      setSelectedFindingIds(new Set(ids));
    }
  };

  const handleBatchProposeAI = async () => {
    const ids = Array.from(selectedFindingIds);
    if (!ids.length) return;
    setBatchAiLoading(true);
    try {
      const res = await createBatchAIRemediationProposals(ids);
      setBatchAiResult(res);
      setSelectedFindingIds(new Set());
    } catch (err) {
      setBatchAiResult({
        error:
          err?.response?.data?.detail ||
          err?.message ||
          "Failed to generate batch AI proposals",
      });
    } finally {
      setBatchAiLoading(false);
    }
  };

  // Sync selected finding draft states
  useEffect(() => {
    if (selectedFinding) {
      setStatusDraft(selectedFinding.status || "OPEN");
      setResolutionDraft(selectedFinding.resolution || "");
      setAssigneeDraft(selectedFinding.assigned_to || "");
      setNotesDraft(selectedFinding.notes || "");
      setWorkflowFeedback(null);
    }
  }, [selectedFinding]);

  // ============================================================
  // LOAD FINDINGS FROM GET /findings ENDPOINT
  // ============================================================

  const loadFindings = useCallback(async () => {
    if (activeRequestRef.current) {
      activeRequestRef.current.abort();
    }
    const controller = new AbortController();
    activeRequestRef.current = controller;

    try {
      setLoading(true);
      setLoadError(false);
      setErrorMessage("");

      const filters = {
        status: status !== "ALL" ? status : undefined,
        severity: severity !== "ALL" ? severity : undefined,
        service: service !== "ALL" ? service : undefined,
        accountId: accountId && accountId !== "ALL" ? accountId : undefined,
      };

      const data = await getFindings(filters, controller.signal);
      const rawFindings = data?.findings || [];

      const mapped = rawFindings.map((finding, index) => {
        const id = finding._id || finding.id || `f-${index}`;
        const rawPriority = finding.priority_score;
        const priority_score =
          typeof rawPriority === "number" && !isNaN(rawPriority)
            ? Math.round(rawPriority)
            : rawPriority != null && !isNaN(Number(rawPriority))
            ? Math.round(Number(rawPriority))
            : null;
        return {
          ...finding,
          id,
          finding_id: finding.finding_id || finding._id || `F-${index + 1}`,
          priority_score,
          account_id: finding.account_id || null,
          service: finding.service ? String(finding.service).toUpperCase() : "AWS",
          severity: finding.severity ? String(finding.severity).toUpperCase() : "LOW",
          status: String(finding.status || finding.workflow_status || "OPEN").toUpperCase(),
          workflow_status: String(finding.workflow_status || finding.status || "OPEN").toUpperCase(),
          resource:
            finding.resource_id ||
            finding.resource ||
            finding.bucket ||
            finding.security_group ||
            finding.user ||
            "AWS Resource",
          resource_id: finding.resource_id || finding.resource || "",
          resource_type: finding.resource_type || "",
          issue: finding.issue || finding.description || "Security Finding",
          description: finding.description || finding.issue || "",
          recommendation: finding.recommendation || finding.remediation || "",
          impact: finding.impact || "",
          evidence: finding.evidence || {},
          assigned_to: finding.assigned_to || "",
          notes: finding.notes || "",
          resolution: finding.resolution || null,
        };
      });

      setFindings(mapped);
      if (mapped.length > 0 && mapped[0].account_id && !accountId) {
        setAccountId(mapped[0].account_id);
      }
    } catch (error) {
      if (
        error?.name === "CanceledError" ||
        error?.name === "AbortError" ||
        error?.code === "ERR_CANCELED"
      ) {
        return;
      }
      console.error("Findings loading error:", error);
      setLoadError(true);
      setErrorMessage(
        error?.response?.data?.detail ||
        error?.message ||
        "Failed to load security findings. Please try again."
      );
      setFindings([]);
    } finally {
      setLoading(false);
    }
  }, [severity, service, status, accountId]);

  useEffect(() => {
    loadFindings();
    return () => {
      if (activeRequestRef.current) {
        activeRequestRef.current.abort();
      }
    };
  }, [loadFindings]);

  // ============================================================
  // WORKFLOW ACTION HANDLERS
  // ============================================================

  const handleUpdateStatus = async (newStatus, resolution) => {
    const targetId = selectedFinding?._id || selectedFinding?.id || selectedFinding?.finding_id;
    if (!targetId) return;
    setWorkflowSubmitting(true);
    setWorkflowFeedback(null);
    try {
      const res = await updateFindingStatus(targetId, newStatus, resolution);
      const updatedResolution = resolution || (newStatus === "RESOLVED" ? "Resolved" : null);
      setSelectedFinding((prev) => (prev ? { ...prev, status: newStatus, resolution: updatedResolution } : null));
      setFindings((prev) =>
        prev.map((f) =>
          f.id === targetId || f._id === targetId || f.finding_id === targetId
            ? { ...f, status: newStatus, resolution: updatedResolution }
            : f
        )
      );
      setWorkflowFeedback({ type: "success", message: `Status updated to ${newStatus}` });
    } catch (err) {
      setWorkflowFeedback({
        type: "error",
        message: err?.response?.data?.detail || err?.message || "Failed to update workflow status",
      });
    } finally {
      setWorkflowSubmitting(false);
    }
  };

  const handleUpdateAssignee = async (assignedTo) => {
    const targetId = selectedFinding?._id || selectedFinding?.id || selectedFinding?.finding_id;
    if (!targetId) return;
    setWorkflowSubmitting(true);
    setWorkflowFeedback(null);
    try {
      await assignFinding(targetId, assignedTo);
      setSelectedFinding((prev) => (prev ? { ...prev, assigned_to: assignedTo } : null));
      setFindings((prev) =>
        prev.map((f) =>
          f.id === targetId || f._id === targetId || f.finding_id === targetId
            ? { ...f, assigned_to: assignedTo }
            : f
        )
      );
      setWorkflowFeedback({ type: "success", message: `Assigned to ${assignedTo || "unassigned"}` });
    } catch (err) {
      setWorkflowFeedback({
        type: "error",
        message: err?.response?.data?.detail || err?.message || "Failed to update assignment",
      });
    } finally {
      setWorkflowSubmitting(false);
    }
  };

  const handleUpdateNotes = async (notesText) => {
    const targetId = selectedFinding?._id || selectedFinding?.id || selectedFinding?.finding_id;
    if (!targetId) return;
    setWorkflowSubmitting(true);
    setWorkflowFeedback(null);
    try {
      await updateFindingNotes(targetId, notesText);
      setSelectedFinding((prev) => (prev ? { ...prev, notes: notesText } : null));
      setFindings((prev) =>
        prev.map((f) =>
          f.id === targetId || f._id === targetId || f.finding_id === targetId
            ? { ...f, notes: notesText }
            : f
        )
      );
      setWorkflowFeedback({ type: "success", message: "Analyst notes saved successfully" });
    } catch (err) {
      setWorkflowFeedback({
        type: "error",
        message: err?.response?.data?.detail || err?.message || "Failed to save analyst notes",
      });
    } finally {
      setWorkflowSubmitting(false);
    }
  };

  // ============================================================
  // SERVICE NAME
  // ============================================================

  const getService = (finding) => {
    if (finding.service) {
      return String(finding.service).toUpperCase();
    }

    if (finding.resource_type) {
      return String(finding.resource_type).toUpperCase();
    }

    if (finding.bucket) {
      return "S3";
    }

    if (finding.security_group) {
      return "EC2";
    }

    if (finding.user) {
      return "IAM";
    }

    return "AWS";
  };

  // ============================================================
  // STATUS
  // ============================================================

  const getStatus = (finding) => {
    const value = String(
      finding.status || "OPEN"
    ).toUpperCase();

    if (
      value === "FAILED" ||
      value === "FAIL" ||
      value === "RISK"
    ) {
      return "OPEN";
    }

    if (
      value === "PROTECTED" ||
      value === "PASS" ||
      value === "PASSED"
    ) {
      return "PROTECTED";
    }

    if (
      value === "REVIEW" ||
      value === "WARNING"
    ) {
      return "REVIEW";
    }

    if (value === "UNKNOWN") {
      return "UNKNOWN";
    }

    return value;
  };

  // ============================================================
  // SEVERITY
  // ============================================================

  const severityOrder = {
    CRITICAL: 1,
    HIGH: 2,
    MEDIUM: 3,
    LOW: 4,
  };

  // ============================================================
  // SERVICES
  // ============================================================

  const services = useMemo(() => {
    const values = findings.map(getService);

    return [...new Set(values)].sort();
  }, [findings]);

  const resources = useMemo(() => {
    return [...new Set(findings.map((finding) => (
      finding.resource ||
      finding.bucket ||
      finding.security_group ||
      finding.user ||
      "AWS Resource"
    )))]
      .filter(Boolean)
      .sort();
  }, [findings]);

  // ============================================================
  // FILTER + SEARCH + SORT
  // ============================================================

  const filteredFindings = useMemo(() => {
    let result = [...findings];

    // Severity
    if (severity !== "ALL") {
      result = result.filter(
        (finding) =>
          String(finding.severity || "LOW").toUpperCase() ===
          severity
      );
    }

    // Service
    if (service !== "ALL") {
      result = result.filter(
        (finding) => getService(finding) === service
      );
    }

    if (resource !== "ALL") {
      result = result.filter((finding) => (
        finding.resource ||
        finding.bucket ||
        finding.security_group ||
        finding.user ||
        "AWS Resource"
      ) === resource);
    }

    // Status
    if (status !== "ALL") {
      result = result.filter(
        (finding) => getStatus(finding) === status
      );
    }

    // Search
    if (search.trim()) {
      const query = search.toLowerCase();

      result = result.filter((finding) => {
        const searchable = [
          finding.issue,
          finding.resource,
          finding.resource_type,
          finding.recommendation,
          finding.bucket,
          finding.security_group,
          finding.user,
          getService(finding),
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();

        return searchable.includes(query);
      });
    }

    // Sort
    if (sortBy === "priority") {
      result.sort((a, b) => {
        const scoreA = typeof a.priority_score === "number" ? a.priority_score : -1;
        const scoreB = typeof b.priority_score === "number" ? b.priority_score : -1;
        return scoreB - scoreA;
      });
    }

    if (sortBy === "severity") {
      result.sort(
        (a, b) =>
          (severityOrder[
            String(a.severity || "LOW").toUpperCase()
          ] || 5) -
          (severityOrder[
            String(b.severity || "LOW").toUpperCase()
          ] || 5)
      );
    }

    if (sortBy === "service") {
      result.sort((a, b) =>
        getService(a).localeCompare(getService(b))
      );
    }

    if (sortBy === "resource") {
      result.sort((a, b) =>
        String(a.resource || "").localeCompare(
          String(b.resource || "")
        )
      );
    }

    return result;
  }, [
    findings,
    severity,
    service,
    resource,
    status,
    search,
    sortBy,
  ]);

  // ============================================================
  // STATISTICS
  // ============================================================

  const stats = useMemo(() => {
    return {
      total: findings.length,

      critical: findings.filter(
        (f) =>
          String(f.severity || "").toUpperCase() ===
          "CRITICAL"
      ).length,

      high: findings.filter(
        (f) =>
          String(f.severity || "").toUpperCase() ===
          "HIGH"
      ).length,

      medium: findings.filter(
        (f) =>
          String(f.severity || "").toUpperCase() ===
          "MEDIUM"
      ).length,

      low: findings.filter(
        (f) =>
          String(f.severity || "").toUpperCase() ===
          "LOW"
      ).length,
    };
  }, [findings]);

  // ============================================================
  // SEVERITY CLASS
  // ============================================================

  const severityClass = (value) => {
    return String(value || "LOW")
      .toLowerCase()
      .replace(/\s+/g, "-");
  };

  const priorityClass = (score) => {
    if (score == null || isNaN(score)) return "p-none";
    if (score >= 70) return "p-critical";
    if (score >= 45) return "p-high";
    if (score >= 25) return "p-medium";
    return "p-low";
  };

  // ============================================================
  // RENDER
  // ============================================================

  return (
    <div className="findings-page">

      {/* ======================================================
          PAGE HEADER
      ====================================================== */}

      <div className="findings-header">

        <div>
          <div className="page-kicker">
            SECURITY OPERATIONS
          </div>

          <h1>Findings</h1>

          <p>
            Identify, investigate and prioritize cloud
            security risks across your environment.
          </p>
        </div>

        <button
          className="refresh-findings"
          onClick={loadFindings}
          disabled={loading}
        >
          ↻ {loading ? "Refreshing..." : "Refresh"}
        </button>

      </div>

      {/* ======================================================
          STAT CARDS
      ====================================================== */}

      <div className="finding-stats">

        <div className="finding-stat total">
          <span className="stat-icon"><ShieldAlert size={17} /></span>

          <div>
            <span className="stat-label">
              Total Findings
            </span>

            <strong>{stats.total}</strong>
          </div>
        </div>

        <div className="finding-stat critical">
          <span className="stat-icon"><AlertTriangle size={17} /></span>

          <div>
            <span className="stat-label">
              Critical
            </span>

            <strong>{stats.critical}</strong>
          </div>
        </div>

        <div className="finding-stat high">
          <span className="stat-icon"><AlertTriangle size={17} /></span>

          <div>
            <span className="stat-label">
              High
            </span>

            <strong>{stats.high}</strong>
          </div>
        </div>

        <div className="finding-stat medium">
          <span className="stat-icon"><AlertTriangle size={17} /></span>

          <div>
            <span className="stat-label">
              Medium
            </span>

            <strong>{stats.medium}</strong>
          </div>
        </div>

        <div className="finding-stat low">
          <span className="stat-icon"><CircleHelp size={17} /></span>

          <div>
            <span className="stat-label">
              Low
            </span>

            <strong>{stats.low}</strong>
          </div>
        </div>

      </div>

      {/* ======================================================
          FILTER BAR
      ====================================================== */}

      <div className="findings-toolbar">

        <div className="finding-search">

          <Search size={16} aria-hidden="true" />

          <input
            type="text"
            placeholder="Search findings, resources, services..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />

          {search && (
            <button
              type="button"
              onClick={() => setSearch("")}
            >
              <X size={15} aria-hidden="true" />
            </button>
          )}

        </div>

        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="ALL">
            All Severities
          </option>
          <option value="CRITICAL">
            Critical
          </option>
          <option value="HIGH">
            High
          </option>
          <option value="MEDIUM">
            Medium
          </option>
          <option value="LOW">
            Low
          </option>
        </select>

        <select
          value={service}
          onChange={(e) => setService(e.target.value)}
        >
          <option value="ALL">
            All Services
          </option>

          {services.map((item) => (
            <option key={item} value={item}>
              {item}
            </option>
          ))}
        </select>

        <select
          value={resource}
          onChange={(e) => setResource(e.target.value)}
        >
          <option value="ALL">All Resources</option>
          {resources.map((item) => (
            <option key={item} value={item}>{item}</option>
          ))}
        </select>

        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
        >
          <option value="ALL">All Status</option>
          <option value="OPEN">Open</option>
          <option value="IN_PROGRESS">In Progress</option>
          <option value="RESOLVED">Resolved</option>
          <option value="IGNORED">Ignored</option>
          <option value="NOT_APPLICABLE">Not Applicable</option>
        </select>

        <select
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value)}
        >
          <option value="severity">
            Sort: Risk
          </option>
          <option value="priority">
            Sort: Priority
          </option>
          <option value="service">
            Sort: Service
          </option>
          <option value="resource">
            Sort: Resource
          </option>
        </select>

      </div>

      {/* ======================================================
          RESULT INFORMATION
      ====================================================== */}

      <div className="findings-result-bar">

        <span>
          Showing{" "}
          <strong>{filteredFindings.length}</strong>{" "}
          of{" "}
          <strong>{findings.length}</strong> findings
        </span>

        <span className="latest-scan-label">
          Latest security scan
        </span>

      </div>

      {/* ======================================================
          BATCH ACTIONS BAR
      ====================================================== */}

      {selectedFindingIds.size > 0 && (
        <div className="findings-batch-bar" role="region" aria-label="Batch actions">
          <div className="batch-info">
            <span className="batch-sparkle">✨</span>
            <span>
              <strong>{selectedFindingIds.size}</strong> finding{selectedFindingIds.size > 1 ? "s" : ""} selected
              {selectedFindingIds.size >= 25 ? " (Batch limit reached: max 25)" : ""}
            </span>
          </div>
          <div className="batch-actions">
            <button
              type="button"
              className="batch-button-ai"
              onClick={handleBatchProposeAI}
              disabled={batchAiLoading}
            >
              <Sparkles size={14} />
              {batchAiLoading ? "Evaluating with Gemini..." : "Batch Propose AI Remediations"}
            </button>
            <button
              type="button"
              className="batch-button-clear"
              onClick={() => setSelectedFindingIds(new Set())}
              disabled={batchAiLoading}
            >
              Clear
            </button>
          </div>
        </div>
      )}

      {/* ======================================================
          FINDINGS TABLE
      ====================================================== */}

      <div className="findings-table-card">

        {loading ? (

          <div className="findings-empty">
            <div className="loading-spinner"></div>

            <h3>Loading findings...</h3>

            <p>
              Fetching the latest cloud security results.
            </p>
          </div>

        ) : loadError ? (

          <div className="findings-empty">
            <div className="empty-icon error-state-mark">!</div>
            <h3>Findings could not be loaded</h3>
            <p>{errorMessage || "Try refreshing the workspace to retrieve the latest security results."}</p>
            <button type="button" className="refresh-findings" onClick={loadFindings}>Try again</button>
          </div>

        ) : filteredFindings.length === 0 ? (

          <div className="findings-empty">

            <div className="empty-icon">
              ✓
            </div>

            <h3>
              No findings found
            </h3>

            <p>
              No findings match your current filters.
            </p>

          </div>

        ) : (

          <div className="findings-table-wrapper">

            <table className="findings-table">

              <thead>
                <tr>
                  <th className="checkbox-th">
                    <input
                      type="checkbox"
                      checked={
                        filteredFindings.length > 0 &&
                        selectedFindingIds.size > 0 &&
                        selectedFindingIds.size === Math.min(filteredFindings.length, 25)
                      }
                      onChange={toggleSelectAllVisible}
                      aria-label="Select visible findings (up to 25)"
                    />
                  </th>
                  <th>Severity</th>
                  <th
                    onClick={() => setSortBy("priority")}
                    style={{ cursor: "pointer" }}
                    title="Click to sort by Priority Score"
                  >
                    Priority {sortBy === "priority" && "▼"}
                  </th>
                  <th>Finding</th>
                  <th>Service</th>
                  <th>Resource</th>
                  <th>Region</th>
                  <th>Status</th>
                  <th>Detected</th>
                  <th></th>
                </tr>
              </thead>

              <tbody>

                {filteredFindings.map((finding) => (

                  <tr
                    key={finding.id}
                    className={selectedFindingIds.has(finding.finding_id || finding.id) ? "row-selected" : ""}
                    onClick={() =>
                      setSelectedFinding(finding)
                    }
                  >
                    <td className="checkbox-td" onClick={(e) => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        checked={selectedFindingIds.has(finding.finding_id || finding.id)}
                        onChange={() => toggleSelectFinding(finding.finding_id || finding.id)}
                        aria-label={`Select finding ${finding.finding_id || finding.id}`}
                      />
                    </td>

                    <td>
                      <span
                        className={`severity-badge ${severityClass(
                          finding.severity
                        )}`}
                      >
                        {String(finding.severity || "LOW").toUpperCase()}
                      </span>
                    </td>

                    <td>
                      {finding.priority_score != null ? (
                        <span
                          className={`priority-badge ${priorityClass(
                            finding.priority_score
                          )}`}
                          title={`Attack-path-aware priority score: ${finding.priority_score}/100`}
                        >
                          {finding.priority_score}
                        </span>
                      ) : (
                        <span className="priority-badge p-none">—</span>
                      )}
                    </td>

                    <td>
                      <div className="finding-name-cell">

                        <div
                          className={`finding-severity-dot ${severityClass(
                            finding.severity
                          )}`}
                        ></div>

                        <div>

                          <strong>
                            {finding.issue ||
                              "Security Finding"}
                          </strong>

                          <span>
                            {finding.finding_id}
                          </span>

                        </div>

                      </div>
                    </td>

                    <td>
                      <span className="service-badge">
                        {getService(finding)}
                      </span>
                    </td>

                    <td>
                      <span className="resource-name">
                        {finding.resource ||
                          finding.bucket ||
                          finding.security_group ||
                          finding.user ||
                          "AWS Resource"}
                      </span>
                    </td>

                    <td>
                      <span className="region-badge">
                        {finding.region || (finding.evidence && finding.evidence.region) || "global"}
                      </span>
                    </td>

                    <td>
                      <span
                        className={`status-badge-finding ${String(
                          getStatus(finding)
                        ).toLowerCase()}`}
                      >
                        {getStatus(finding)}
                      </span>
                    </td>

                    <td>
                      <span className="detected-value">
                        {finding.detected_at || finding.detected || finding.created_at || finding.scan_time || "—"}
                      </span>
                    </td>

                    <td>
                      <button
                        type="button"
                        className="view-finding"
                        onClick={(event) => {
                          event.stopPropagation();
                          setSelectedFinding(finding);
                        }}
                      >
                        View →
                      </button>
                    </td>

                  </tr>

                ))}

              </tbody>

            </table>

          </div>

        )}

      </div>

      {/* ======================================================
          FINDING DETAILS PANEL
      ====================================================== */}

      {selectedFinding && (

        <div
          className="finding-overlay"
          onClick={() => setSelectedFinding(null)}
        >

          <div
            className="finding-details"
            onClick={(event) => event.stopPropagation()}
          >

            <div className="details-header">

              <div>

                <span className="details-kicker">
                  SECURITY FINDING
                </span>

                <h2>
                  {selectedFinding.issue ||
                    "Security Finding"}
                </h2>

                <span className="finding-id">
                  {selectedFinding.finding_id}
                </span>

              </div>

              <button
                type="button"
                className="details-close"
                onClick={() =>
                  setSelectedFinding(null)
                }
              >
                <X size={18} aria-label="Close finding details" />
              </button>

            </div>

            {/* Severity + Status */}

            <div className="details-status-row">

              <span
                className={`severity-badge large ${severityClass(
                  selectedFinding.severity
                )}`}
              >
                {String(
                  selectedFinding.severity || "LOW"
                ).toUpperCase()}
              </span>

              {selectedFinding.priority_score != null && (
                <span
                  className={`priority-badge large ${priorityClass(
                    selectedFinding.priority_score
                  )}`}
                  title={`Attack-path-aware priority score: ${selectedFinding.priority_score}/100`}
                >
                  Priority: {selectedFinding.priority_score}/100
                </span>
              )}

              <span
                className={`status-badge-finding large ${String(
                  getStatus(selectedFinding)
                ).toLowerCase()}`}
              >
                {getStatus(selectedFinding)}
              </span>

              <span className="service-badge large">
                {getService(selectedFinding)}
              </span>

            </div>

            <div className="details-layout">
              <div className="details-primary">

            {/* Affected Resource */}

            <section className="details-section">

              <h3>
                Affected Resource
              </h3>

              <div className="resource-box">

                <span>
                  Resource
                </span>

                <strong>
                  {selectedFinding.resource ||
                    selectedFinding.bucket ||
                    selectedFinding.security_group ||
                    selectedFinding.user ||
                    "AWS Resource"}
                </strong>

              </div>

              {selectedFinding.resource_type && (
                <div className="resource-meta">

                  <span>
                    Type
                  </span>

                  <strong>
                    {selectedFinding.resource_type}
                  </strong>

                </div>
              )}

              {(selectedFinding.region || selectedFinding.evidence?.region) && (
                <div className="resource-meta">
                  <span>Region</span>
                  <strong>{selectedFinding.region || selectedFinding.evidence?.region}</strong>
                </div>
              )}

            </section>

            {/* What is wrong */}

            <section className="details-section">

              <h3>
                What is wrong?
              </h3>

              <p>
                {selectedFinding.description || selectedFinding.issue || "No description was included in this finding."}
              </p>

            </section>

            {/* Evidence */}

            <section className="details-section">

              <h3>
                Security Evidence
              </h3>

              <div className="evidence-box">

                {selectedFinding.evidence && typeof selectedFinding.evidence === "object" ? (
                  Object.entries(selectedFinding.evidence).map(([key, value]) => (
                    <div className="evidence-row" key={`ev-${key}`}>
                      <span>{key.replaceAll("_", " ")}</span>
                      <strong>
                        {typeof value === "object"
                          ? JSON.stringify(value)
                          : String(value)}
                      </strong>
                    </div>
                  ))
                ) : null}

                {Object.entries(selectedFinding)
                  .filter(
                    ([key]) =>
                      ![
                        "id",
                        "finding_id",
                        "scan_id",
                        "issue",
                        "recommendation",
                        "severity",
                        "status",
                        "evidence",
                        "description",
                        "impact",
                        "ai_analysis",
                        "gemini_analysis",
                      ].includes(key)
                  )
                  .slice(0, 10)
                  .map(([key, value]) => (

                    <div
                      className="evidence-row"
                      key={key}
                    >

                      <span>
                        {key.replaceAll("_", " ")}
                      </span>

                      <strong>
                        {typeof value === "object"
                          ? JSON.stringify(value)
                          : String(value)}
                      </strong>

                    </div>

                  ))}

              </div>

            </section>

              </div>
              <aside className="details-secondary">

            {selectedFinding.impact && (
              <section className="details-section">
                <h3>Why it matters</h3>
                <p>{selectedFinding.impact}</p>
              </section>
            )}

            {/* Workflow & Governance */}
            <section className="workflow-control-section" aria-label="Finding Workflow Management">
              <h3>Workflow & Governance</h3>

              {/* Status Update */}
              <div className="workflow-field-group">
                <label className="workflow-field-label" htmlFor="finding-status-select">
                  Workflow Status
                </label>
                <div className="workflow-input-row">
                  <select
                    id="finding-status-select"
                    className="workflow-select"
                    value={statusDraft}
                    onChange={(e) => setStatusDraft(e.target.value)}
                    disabled={workflowSubmitting}
                  >
                    <option value="OPEN">Open</option>
                    <option value="IN_PROGRESS">In Progress</option>
                    <option value="RESOLVED">Resolved</option>
                    <option value="IGNORED">Ignored</option>
                    <option value="NOT_APPLICABLE">Not Applicable</option>
                  </select>
                  <button
                    type="button"
                    className="workflow-btn"
                    onClick={() => handleUpdateStatus(statusDraft, resolutionDraft)}
                    disabled={workflowSubmitting || statusDraft === selectedFinding.status}
                  >
                    {workflowSubmitting ? "Updating..." : "Update Status"}
                  </button>
                </div>
              </div>

              {/* Optional Resolution input if status is RESOLVED */}
              {statusDraft === "RESOLVED" && (
                <div className="workflow-field-group">
                  <label className="workflow-field-label" htmlFor="finding-resolution-input">
                    Resolution Details
                  </label>
                  <input
                    id="finding-resolution-input"
                    type="text"
                    className="workflow-input"
                    placeholder="Reason or remediation reference..."
                    value={resolutionDraft}
                    onChange={(e) => setResolutionDraft(e.target.value)}
                    disabled={workflowSubmitting}
                  />
                </div>
              )}

              {/* Assignee */}
              <div className="workflow-field-group">
                <label className="workflow-field-label" htmlFor="finding-assignee-input">
                  Assigned To
                </label>
                <div className="workflow-input-row">
                  <input
                    id="finding-assignee-input"
                    type="text"
                    className="workflow-input"
                    placeholder="User ID, email, or team..."
                    value={assigneeDraft}
                    onChange={(e) => setAssigneeDraft(e.target.value)}
                    disabled={workflowSubmitting}
                  />
                  <button
                    type="button"
                    className="workflow-btn"
                    onClick={() => handleUpdateAssignee(assigneeDraft)}
                    disabled={workflowSubmitting || assigneeDraft === (selectedFinding.assigned_to || "")}
                  >
                    {workflowSubmitting ? "Saving..." : "Assign"}
                  </button>
                </div>
              </div>

              {/* Analyst Notes */}
              <div className="workflow-field-group">
                <label className="workflow-field-label" htmlFor="finding-notes-textarea">
                  Analyst Notes
                </label>
                <textarea
                  id="finding-notes-textarea"
                  className="workflow-textarea"
                  placeholder="Record investigative notes, risk context, or exceptions..."
                  value={notesDraft}
                  onChange={(e) => setNotesDraft(e.target.value)}
                  disabled={workflowSubmitting}
                  rows={3}
                />
                <div style={{ marginTop: "6px", display: "flex", justifyContent: "flex-end" }}>
                  <button
                    type="button"
                    className="workflow-btn"
                    onClick={() => handleUpdateNotes(notesDraft)}
                    disabled={workflowSubmitting || notesDraft === (selectedFinding.notes || "")}
                  >
                    {workflowSubmitting ? "Saving..." : "Save Notes"}
                  </button>
                </div>
              </div>

              {/* Feedback banner */}
              {workflowFeedback && (
                <div className={`workflow-feedback-alert ${workflowFeedback.type}`} role="alert">
                  {workflowFeedback.message}
                </div>
              )}
            </section>

            {/* Remediation */}

            <FindingRemediation finding={selectedFinding} accountId={accountId} />

            {(selectedFinding.ai_analysis || selectedFinding.gemini_analysis) && (
            <section className="details-section ai-section">

              <div className="ai-title">
                <Sparkles size={16} />

                <h3>
                  AI Security Analysis
                </h3>
              </div>

              <p>
                {selectedFinding.ai_analysis || selectedFinding.gemini_analysis}
              </p>

            </section>
            )}

              </aside>
            </div>

          </div>

        </div>

      )}

      {/* ======================================================
          BATCH AI PROPOSAL RESULTS MODAL
      ====================================================== */}

      {batchAiResult && (
        <div className="findings-batch-modal-overlay" onClick={() => setBatchAiResult(null)}>
          <div className="findings-batch-modal" onClick={(e) => e.stopPropagation()}>
            <div className="batch-modal-header">
              <div className="batch-modal-title">
                <Sparkles size={18} className="ai-modal-sparkle" />
                <h3>Batch AI Remediation Proposals</h3>
              </div>
              <button
                type="button"
                className="batch-modal-close"
                onClick={() => setBatchAiResult(null)}
                aria-label="Close modal"
              >
                <X size={18} />
              </button>
            </div>

            {batchAiResult.error ? (
              <div className="batch-modal-alert error">
                <strong>Batch proposal generation failed</strong>
                <p>{batchAiResult.error}</p>
              </div>
            ) : (
              <div className="batch-modal-body">
                <div className="batch-summary-stats">
                  <div className="batch-stat-card success">
                    <span>PROPOSALS CREATED</span>
                    <strong>{batchAiResult.successful || 0}</strong>
                  </div>
                  <div className="batch-stat-card neutral">
                    <span>NO ACTION NEEDED</span>
                    <strong>{batchAiResult.no_action || 0}</strong>
                  </div>
                  <div className="batch-stat-card fail">
                    <span>FAILED / INELIGIBLE</span>
                    <strong>{batchAiResult.failed || 0}</strong>
                  </div>
                </div>

                <p className="batch-modal-note">
                  AI proposals start in <strong>Proposed</strong> status. Per strict safety controls, human approval is required before execution.
                </p>

                <div className="batch-results-list">
                  {(batchAiResult.results || []).map((res) => (
                    <div key={res.finding_id} className={`batch-result-row ${res.status}`}>
                      <div className="batch-result-info">
                        <strong>{res.finding_id}</strong>
                        <span>
                          {res.status === "success"
                            ? res.deduplicated
                              ? "Active proposal already exists in queue"
                              : "New AI proposal generated and queued"
                            : res.status === "no_action"
                              ? res.reason || "No automated action recommended"
                              : res.error_message || "Evaluation failed"}
                        </span>
                      </div>
                      <span className={`batch-status-tag ${res.status}`}>
                        {res.status === "success"
                          ? res.deduplicated
                            ? "Deduplicated"
                            : "Proposed"
                          : res.status === "no_action"
                            ? "No Action"
                            : "Error"}
                      </span>
                    </div>
                  ))}
                </div>

                <div className="batch-modal-footer">
                  <button
                    type="button"
                    className="batch-modal-btn primary"
                    onClick={() => {
                      setBatchAiResult(null);
                      navigate("/remediation");
                    }}
                  >
                    Go to Remediation Center &rarr;
                  </button>
                  <button
                    type="button"
                    className="batch-modal-btn secondary"
                    onClick={() => setBatchAiResult(null)}
                  >
                    Close
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

    </div>
  );
}

export default Findings;