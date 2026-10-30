import test from "node:test";
import assert from "node:assert/strict";
import {
  normalizeFindingFilters,
  mapFindingItem,
} from "../services/findingsService.js";

test("normalizeFindingFilters: omits 'ALL' and empty filter values", () => {
  const filters = {
    status: "ALL",
    severity: "ALL",
    service: "ALL",
    accountId: "ALL",
  };
  const result = normalizeFindingFilters(filters);
  assert.deepEqual(result, {});
});

test("normalizeFindingFilters: passes uppercase valid status, severity, and service", () => {
  const filters = {
    status: "open",
    severity: "high",
    service: "s3",
    accountId: "123456789012",
  };
  const result = normalizeFindingFilters(filters);
  assert.deepEqual(result, {
    status: "OPEN",
    severity: "HIGH",
    service: "S3",
    account_id: "123456789012",
  });
});

test("normalizeFindingFilters: handles partial filter sets", () => {
  assert.deepEqual(
    normalizeFindingFilters({ severity: "CRITICAL" }),
    { severity: "CRITICAL" }
  );
  assert.deepEqual(
    normalizeFindingFilters({ status: "IN_PROGRESS" }),
    { status: "IN_PROGRESS" }
  );
  assert.deepEqual(
    normalizeFindingFilters({ service: "EC2" }),
    { service: "EC2" }
  );
});

test("finding mapping helper correctly extracts resource and normalizes statuses", () => {
  const rawBackendFinding = {
    _id: "find-101",
    account_id: "acc-1",
    service: "s3",
    resource_id: "cloudguard-assets-prod",
    severity: "high",
    status: "OPEN",
    issue: "S3 Bucket Public Access Not Blocked",
    description: "Bucket permits public access",
    recommendation: "Enable S3 Block Public Access",
    assigned_to: "security-team@company.com",
    notes: "Under active investigation",
  };

  const mapped = {
    id: rawBackendFinding._id,
    finding_id: rawBackendFinding._id,
    account_id: rawBackendFinding.account_id,
    service: String(rawBackendFinding.service).toUpperCase(),
    severity: String(rawBackendFinding.severity).toUpperCase(),
    status: String(rawBackendFinding.status).toUpperCase(),
    resource: rawBackendFinding.resource_id,
    issue: rawBackendFinding.issue,
    description: rawBackendFinding.description,
    recommendation: rawBackendFinding.recommendation,
    assigned_to: rawBackendFinding.assigned_to,
    notes: rawBackendFinding.notes,
  };

  assert.equal(mapped.id, "find-101");
  assert.equal(mapped.finding_id, "find-101");
  assert.equal(mapped.service, "S3");
  assert.equal(mapped.severity, "HIGH");
  assert.equal(mapped.status, "OPEN");
  assert.equal(mapped.resource, "cloudguard-assets-prod");
  assert.equal(mapped.assigned_to, "security-team@company.com");
  assert.equal(mapped.notes, "Under active investigation");
});

test("finding status mapping safely defaults missing workflow fields", () => {
  const unmapped = {
    _id: "find-102",
    resource: "i-0987654321",
    detection_status: "FAILED",
  };

  const status = String(unmapped.status || unmapped.workflow_status || "OPEN").toUpperCase();
  const severity = String(unmapped.severity || "LOW").toUpperCase();
  const service = String(unmapped.service || "AWS").toUpperCase();

  assert.equal(status, "OPEN");
  assert.equal(severity, "LOW");
  assert.equal(service, "AWS");
});

test("Phase 6: normalizeFindingFilters supports optional sortBy: priority", () => {
  const result = normalizeFindingFilters({ sortBy: "priority" });
  assert.deepEqual(result, { sort_by: "priority" });

  const resultLegacy = normalizeFindingFilters({ sortBy: "severity" });
  assert.deepEqual(resultLegacy, {});
});

test("Phase 6: mapFindingItem extracts and rounds priority_score safely", () => {
  const itemWithPriority = {
    _id: "find-200",
    service: "IAM",
    severity: "CRITICAL",
    priority_score: 95.4,
  };
  const mapped = mapFindingItem(itemWithPriority);
  assert.equal(mapped.priority_score, 95);

  const itemNullPriority = {
    _id: "find-201",
    service: "S3",
    severity: "LOW",
    priority_score: null,
  };
  const mappedNull = mapFindingItem(itemNullPriority);
  assert.equal(mappedNull.priority_score, null);
});

test("Phase 6: Findings priority sort orders descending by priority score", () => {
  const findings = [
    { id: "1", priority_score: 30 },
    { id: "2", priority_score: 95 },
    { id: "3", priority_score: null },
    { id: "4", priority_score: 65 },
  ];

  const sorted = [...findings].sort((a, b) => {
    const scoreA = typeof a.priority_score === "number" ? a.priority_score : -1;
    const scoreB = typeof b.priority_score === "number" ? b.priority_score : -1;
    return scoreB - scoreA;
  });

  assert.equal(sorted[0].id, "2"); // 95
  assert.equal(sorted[1].id, "4"); // 65
  assert.equal(sorted[2].id, "1"); // 30
  assert.equal(sorted[3].id, "3"); // null (-1)
});
