import api from "./api.js";

/**
 * Normalizes filter parameters for GET /findings.
 * Only sends valid supported query parameters to the backend.
 */
export function normalizeFindingFilters({ status, severity, service, accountId, sortBy } = {}) {
  const params = {};
  if (status && status !== "ALL") {
    params.status = status.toUpperCase();
  }
  if (severity && severity !== "ALL") {
    params.severity = severity.toUpperCase();
  }
  if (service && service !== "ALL") {
    params.service = service.toUpperCase();
  }
  if (accountId && accountId !== "ALL") {
    params.account_id = accountId;
  }
  if (sortBy && (sortBy === "priority" || sortBy === "priority_score")) {
    params.sort_by = "priority";
  }
  return params;
}

/**
 * Fetch findings scoped to authenticated tenant organization.
 */
export async function getFindings(filters = {}, signal = null) {
  const params = normalizeFindingFilters(filters);
  const response = await api.get("/findings", { params, signal });
  return response.data;
}

/**
 * Fetch finding statistics.
 */
export async function getFindingStatistics(signal = null) {
  const response = await api.get("/findings/statistics", { signal });
  return response.data;
}

/**
 * Fetch single finding details.
 */
export async function getFindingById(findingId, signal = null) {
  const response = await api.get(`/findings/${encodeURIComponent(findingId)}`, { signal });
  return response.data;
}

/**
 * Update finding status (requires role analyst or above).
 */
export async function updateFindingStatus(findingId, status, resolution = null) {
  const payload = { status };
  if (resolution) {
    payload.resolution = resolution;
  }
  const response = await api.patch(`/findings/${encodeURIComponent(findingId)}/status`, payload);
  return response.data;
}

/**
 * Assign finding to user or team (requires role analyst or above).
 */
export async function assignFinding(findingId, assignedTo) {
  const response = await api.patch(`/findings/${encodeURIComponent(findingId)}/assign`, {
    assigned_to: assignedTo || null,
  });
  return response.data;
}

/**
 * Update analyst notes on a finding (requires role analyst or above).
 */
export async function updateFindingNotes(findingId, notes) {
  const response = await api.patch(`/findings/${encodeURIComponent(findingId)}/notes`, {
    notes: notes || "",
  });
  return response.data;
}

/**
 * Normalizes a raw backend finding object for UI display and tables.
 */
export function mapFindingItem(finding) {
  if (!finding) return null;
  const id = finding._id || finding.id || finding.finding_id;
  const rawPriority = finding.priority_score;
  const priority_score =
    typeof rawPriority === "number" && !isNaN(rawPriority)
      ? Math.round(rawPriority)
      : rawPriority != null && !isNaN(Number(rawPriority))
      ? Math.round(Number(rawPriority))
      : null;
  return {
    id,
    finding_id: id,
    account_id: finding.account_id || "",
    service: String(finding.service || finding.resource_type || "AWS").toUpperCase(),
    severity: String(finding.severity || "LOW").toUpperCase(),
    priority_score,
    status: String(finding.status || finding.workflow_status || "OPEN").toUpperCase(),
    resource: finding.resource_id || finding.resource || finding.bucket || finding.instance || "—",
    issue: finding.issue || finding.title || "",
    description: finding.description || "",
    recommendation: finding.recommendation || "",
    assigned_to: finding.assigned_to || null,
    notes: finding.notes || "",
  };
}

