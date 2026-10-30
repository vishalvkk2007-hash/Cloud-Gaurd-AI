import api from "./api";

/**
 * Fetch configuration drift events for the tenant.
 */
export async function getDriftEvents({
  awsAccountId,
  resourceType,
  eventType,
  limit = 50,
  skip = 0,
} = {}) {
  const params = { limit, skip };
  if (awsAccountId) params.aws_account_id = awsAccountId;
  if (resourceType) params.resource_type = resourceType;
  if (eventType) params.event_type = eventType;

  const response = await api.get("/cloud/drift", { params });
  return response?.data || { total: 0, events: [] };
}

/**
 * Fetch drift timeline for a specific resource.
 */
export async function getResourceDriftHistory(resourceType, resourceId) {
  const response = await api.get(
    `/cloud/drift/resource/${encodeURIComponent(resourceType)}/${encodeURIComponent(resourceId)}`
  );
  return response?.data?.events || [];
}

/**
 * Fetch snapshots for a specific scan.
 */
export async function getScanSnapshots(scanId) {
  const response = await api.get(
    `/cloud/drift/snapshots/${encodeURIComponent(scanId)}`
  );
  return response?.data?.snapshots || [];
}
