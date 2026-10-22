import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Boxes,
  Bot,
  CheckCircle2,
  Cloud,
  Database,
  Gauge,
  HardDrive,
  Layers,
  Radar,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Users,
} from "lucide-react";
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import api from "../services/api";
import EnterpriseHeader from "../components/EnterpriseHeader";
import AWSAccountCard from "../components/AWSAccountCard";
import QuickActions from "../components/QuickActions";
import AIChatWidget from "../components/AIChatWidget";

import "./dashboard.css";

const SEVERITY_SERIES = [
  { key: "CRITICAL", label: "Critical", color: "#ef4444" },
  { key: "HIGH", label: "High", color: "#f97316" },
  { key: "MEDIUM", label: "Medium", color: "#f59e0b" },
  { key: "LOW", label: "Low", color: "#10b981" },
];

const SUPPORTED_SERVICES = [
  {
    key: "ec2",
    name: "EC2",
    label: "EC2 Instances",
    path: "/ec2-instances",
    icon: Server,
    desc: "Compute & Security Groups",
  },
  {
    key: "s3",
    name: "S3",
    label: "S3 Buckets",
    path: "/s3-resources",
    icon: Database,
    desc: "Storage & Access Controls",
  },
  {
    key: "iam",
    name: "IAM",
    label: "IAM Identities",
    path: "/iam-management",
    icon: Users,
    desc: "Roles, Policies & Keys",
  },
  {
    key: "rds",
    name: "RDS",
    label: "RDS Databases",
    path: "/rds-resources",
    icon: HardDrive,
    desc: "Database Instances & Clusters",
  },
  {
    key: "vpc",
    name: "VPC",
    label: "VPC & Networks",
    path: "/network-resources",
    icon: Layers,
    desc: "Subnets & Security Groups",
  },
  {
    key: "cloudtrail",
    name: "CloudTrail",
    label: "CloudTrail & Audit",
    path: "/security-center",
    icon: ShieldCheck,
    desc: "Governance & Event History",
  },
];

function normalizeHistory(data) {
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.scans)) return data.scans;
  if (Array.isArray(data?.history)) return data.history;
  if (Array.isArray(data?.data)) return data.data;
  return [];
}

function getScanFindings(scan) {
  const findings =
    scan?.findings ??
    scan?.scan?.findings ??
    scan?.result?.findings;

  return Array.isArray(findings) ? findings : null;
}

function getScanTimestamp(scan) {
  return (
    scan?.scan_completed_at ??
    scan?.scan_time ??
    scan?.created_at ??
    scan?.timestamp
  );
}

/**
 * Safely parse UTC or ISO timestamps without timezone drift.
 */
function parseTimestamp(value) {
  if (!value) return null;
  if (typeof value === "number") {
    if (value < 10000000000) return new Date(value * 1000);
    return new Date(value);
  }
  const str = String(value).trim();
  if (
    !str ||
    str.toLowerCase() === "unknown" ||
    str.toLowerCase() === "none"
  ) {
    return null;
  }
  const hasTimezone = str.endsWith("Z") || /[+-]\d{2}:?\d{2}$/.test(str);
  const normalizedStr = hasTimezone ? str : `${str}Z`;
  const date = new Date(normalizedStr);
  if (!Number.isFinite(date.getTime())) {
    const fallback = new Date(str);
    return Number.isFinite(fallback.getTime()) ? fallback : null;
  }
  return date;
}

function formatAge(value) {
  const date = parseTimestamp(value);
  if (!date) return "—";

  const timestamp = date.getTime();
  const now = Date.now();
  const diffMs = now - timestamp;

  if (diffMs < 0 && diffMs > -60000) return "Just now";
  if (diffMs < 0) {
    return date.toLocaleDateString(undefined, {
      month: "short",
      day: "numeric",
      year: "numeric",
    });
  }

  const minutes = Math.floor(diffMs / 60000);
  if (minutes < 1) return "Just now";
  if (minutes < 60) return `${minutes}m ago`;

  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;

  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;

  return date.toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
}

function formatFullDateTime(value) {
  const date = parseTimestamp(value);
  if (!date) return "Never";
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function getFindingsTrend(history, days) {
  const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;

  return history
    .map((scan) => {
      const rawTimestamp = getScanTimestamp(scan);
      const dateObj = parseTimestamp(rawTimestamp);
      const time = dateObj ? dateObj.getTime() : NaN;
      const findings = getScanFindings(scan);

      if (
        !Number.isFinite(time) ||
        time < cutoff ||
        time > Date.now() ||
        !findings
      ) {
        return null;
      }

      const counts = Object.fromEntries(
        SEVERITY_SERIES.map(({ key }) => [key, 0])
      );

      findings.forEach((finding) => {
        const severity = String(
          finding?.severity || ""
        ).toUpperCase();

        if (Object.hasOwn(counts, severity)) {
          counts[severity] += 1;
        }
      });

      return {
        date: dateObj.toLocaleDateString(undefined, {
          month: "short",
          day: "numeric",
        }),
        fullDate: dateObj.toLocaleString(),
        timestamp: time,
        ...counts,
      };
    })
    .filter(Boolean)
    .sort((a, b) => a.timestamp - b.timestamp);
}

function getResourceCounts(dashboard, latestScan) {
  const resources =
    dashboard?.resource_distribution ??
    dashboard?.resources ??
    latestScan?.resources;

  if (!resources || typeof resources !== "object") return [];

  const services = [
    ["EC2", "ec2"],
    ["S3", "s3"],
    ["IAM", "iam"],
    ["RDS", "rds"],
    ["VPC", "vpc"],
    ["CloudTrail", "cloudtrail"],
    ["Lambda", "lambda"],
    ["Other", "other"],
  ];

  return services.flatMap(([name, key]) => {
    const value =
      resources[key] ??
      resources[name] ??
      resources[name.toUpperCase()];

    if (
      value === undefined ||
      value === null ||
      !Number.isFinite(Number(value))
    ) {
      return [];
    }

    return [{ name, key, value: Number(value) }];
  });
}

function getService(finding) {
  if (finding?.service || finding?.resource_type) {
    return String(
      finding.service || finding.resource_type
    ).toUpperCase();
  }

  if (finding?.bucket) return "S3";
  if (finding?.security_group || finding?.instance) return "EC2";
  if (finding?.user) return "IAM";
  if (finding?.database) return "RDS";
  if (finding?.function) return "LAMBDA";

  return "AWS";
}

function getResource(finding) {
  return (
    finding?.resource ||
    finding?.resource_id ||
    finding?.bucket ||
    finding?.security_group ||
    finding?.instance ||
    finding?.user ||
    finding?.database ||
    finding?.function ||
    "—"
  );
}

function maskAccountId(value) {
  if (!value) return "—";

  const digits = String(value).replace(/\D/g, "");

  if (digits.length <= 4) return value;

  return `•••• •••• ${digits.slice(-4)}`;
}

/**
 * Deduplicate recommendations deterministically by normalized title + resource + service,
 * prioritized by severity (Critical > High > Medium > Low).
 */
function getUniqueRecommendations(analysis) {
  if (!analysis) return [];

  const rawList = Array.isArray(analysis.recommendations)
    ? analysis.recommendations
    : Array.isArray(analysis.insights)
    ? analysis.insights
    : [];

  if (rawList.length === 0) return [];

  const seen = new Set();
  const unique = [];

  for (const item of rawList) {
    if (!item) continue;

    const title = (
      item.title ||
      item.name ||
      item.finding ||
      item.issue ||
      ""
    ).trim();

    const resource = (
      item.resource ||
      item.resource_id ||
      item.target ||
      item.affected_resource ||
      ""
    ).trim();

    const service = (item.service || "").trim();

    const dedupKey = `${title.toLowerCase()}::${resource.toLowerCase()}::${service.toLowerCase()}`;

    if (seen.has(dedupKey)) {
      continue;
    }
    seen.add(dedupKey);

    const rawSev = String(
      item.severity || item.risk_level || item.priority || ""
    ).toUpperCase();

    let weight = 0;
    if (rawSev === "CRITICAL") weight = 4;
    else if (rawSev === "HIGH") weight = 3;
    else if (rawSev === "MEDIUM") weight = 2;
    else if (rawSev === "LOW") weight = 1;

    unique.push({
      ...item,
      _weight: weight,
      _severity: rawSev || "INFO",
      _title: title || "Security Recommendation",
      _description:
        item.recommendation ||
        item.recommended_action ||
        item.description ||
        item.business_impact ||
        "Review finding details and execute remediation guidance.",
      _resource: resource || null,
      _service: service || null,
      _impact: item.business_impact || item.reason || null,
    });
  }

  // Deterministic sorting: Highest severity first, then title alphabetically
  unique.sort((a, b) => b._weight - a._weight || a._title.localeCompare(b._title));

  return unique.slice(0, 4);
}

function Dashboard() {
  const navigate = useNavigate();

  const [dashboard, setDashboard] = useState(null);
  const [history, setHistory] = useState([]);
  const [findings, setFindings] = useState([]);
  const [accounts, setAccounts] = useState(null);
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [loading, setLoading] = useState(true);
  const [dashboardError, setDashboardError] = useState(false);
  const [trendRange, setTrendRange] = useState(30);
  const [showAccountManager, setShowAccountManager] = useState(false);

  const loadingRef = useRef(false);

  const loadDashboard = useCallback(async () => {
    if (loadingRef.current) return;

    loadingRef.current = true;

    try {
      setDashboardError(false);

      const dashboardResponse = await api.get("/dashboard/");
      const historyResponse = await api.get("/cloud/history");
      const accountsResponse = await api.get("/aws/accounts");

      const historyData = normalizeHistory(historyResponse.data);

      const accountData = Array.isArray(accountsResponse.data?.accounts)
        ? accountsResponse.data.accounts
        : [];

      let latestScan = historyData[0];

      if (
        latestScan &&
        (!getScanFindings(latestScan) || getScanFindings(latestScan).length === 0) &&
        (latestScan._id || latestScan.id)
      ) {
        try {
          const scanId = latestScan._id || latestScan.id;
          const detailRes = await api.get(`/cloud/history/${scanId}`);
          const detailedScan =
            detailRes.data?.scan || detailRes.data?.data || detailRes.data;
          if (detailedScan) {
            latestScan = { ...latestScan, ...detailedScan };
            historyData[0] = latestScan;
          }
        } catch (detailErr) {
          console.warn("Could not load full scan details for dashboard:", detailErr);
        }
      }

      setDashboard(dashboardResponse.data);
      setHistory(historyData);
      setFindings(getScanFindings(latestScan) || []);
      setAiAnalysis(latestScan?.gemini_analysis || null);
      setAccounts(accountData);

      window.dispatchEvent(new Event("aws-account-status-updated"));
    } catch (error) {
      console.error("Dashboard Error:", error);
      setDashboardError(true);
    } finally {
      loadingRef.current = false;
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const latestScan = history[0];

  const latestScanTimestamp = getScanTimestamp(latestScan);

  const hasScanData = history.length > 0;

  const trendData = useMemo(
    () => getFindingsTrend(history, trendRange),
    [history, trendRange]
  );

  const resourceData = useMemo(
    () => getResourceCounts(dashboard, latestScan),
    [dashboard, latestScan]
  );

  const recommendations = useMemo(
    () => getUniqueRecommendations(aiAnalysis),
    [aiAnalysis]
  );

  const connectedAccount = Array.isArray(accounts) ? accounts[0] : null;

  // Only show real metric values when an account is connected AND scan data exists
  const hasAccountAndScan = connectedAccount != null && hasScanData;

  const totalFindings = hasAccountAndScan
    ? dashboard?.total_findings ?? dashboard?.findings_count ?? findings.length
    : "—";

  const criticalFindingsCount = hasAccountAndScan
    ? dashboard?.critical_findings ??
      findings.filter((f) => {
        const s = String(f?.severity || "").toUpperCase();
        return s === "CRITICAL" || s === "HIGH";
      }).length
    : 0;

  const discoveredResources = hasAccountAndScan
    ? dashboard?.total_resources ??
      dashboard?.protected_resources ??
      resourceData.reduce((acc, curr) => acc + curr.value, 0)
    : "—";

  const discoveredServicesCount = resourceData.length;

  const riskScore = hasAccountAndScan
    ? latestScan?.risk_score ??
      dashboard?.latest_risk_score ??
      dashboard?.risk_score ??
      null
    : null;

  const securityLevel = hasAccountAndScan
    ? (
        latestScan?.security_level ??
        dashboard?.latest_scan?.security_level ??
        dashboard?.security_level ??
        (riskScore != null
          ? riskScore >= 95
            ? "Excellent"
            : riskScore >= 75
            ? "Good"
            : riskScore >= 50
            ? "Medium"
            : riskScore >= 25
            ? "High"
            : "Critical"
          : "—")
      )
    : "—";

  const scanCoverage = hasAccountAndScan
    ? latestScan?.coverage || "COMPLETE"
    : "—";

  const failedRegionsCount = Array.isArray(latestScan?.failed_regions)
    ? latestScan.failed_regions.length
    : 0;

  // Severity counts breakdown for the findings overview summary
  const severityBreakdown = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    if (!Array.isArray(findings)) return counts;
    findings.forEach((f) => {
      const s = String(f?.severity || "").toUpperCase();
      if (Object.hasOwn(counts, s)) {
        counts[s] += 1;
      }
    });
    return counts;
  }, [findings]);

  // Map of findings count by service key
  const serviceFindingsMap = useMemo(() => {
    const map = {};
    if (!Array.isArray(findings)) return map;
    findings.forEach((f) => {
      const s = getService(f).toLowerCase();
      map[s] = (map[s] || 0) + 1;
    });
    return map;
  }, [findings]);

  // Loading Skeleton State
  if (loading) {
    return <DashboardSkeleton />;
  }

  // API Error State
  if (dashboardError && !dashboard) {
    return (
      <div className="dashboard-error-state" role="alert">
        <div className="error-state-mark">
          <AlertTriangle size={24} aria-hidden="true" />
        </div>

        <h2>Security operations data is unavailable</h2>

        <p>
          We could not load cloud security telemetry from the API service.
          Please verify backend connectivity and try again.
        </p>

        <button
          type="button"
          className="ops-retry-button"
          onClick={loadDashboard}
        >
          <RefreshCw size={14} aria-hidden="true" />
          <span>Retry connection</span>
        </button>
      </div>
    );
  }

  return (
    <div className="ops-dashboard">
      {/* 1. COMPACT PAGE HEADER & ACTIONS */}
      <EnterpriseHeader
        onRefresh={loadDashboard}
        awsConnected={accounts === null ? null : accounts.length > 0}
        lastScan={
          latestScanTimestamp
            ? formatFullDateTime(latestScanTimestamp)
            : "Never"
        }
        lastScanStatus={
          latestScan?.coverage === "PARTIAL"
            ? "partial"
            : latestScan?.status || (latestScan ? "completed" : "empty")
        }
      />

      {/* 2. AWS CONNECTED ACCOUNT SUMMARY CONTEXT */}
      <section
        className="ops-aws-panel"
        aria-label="Connected AWS account and scan context"
      >
        <div className="ops-aws-mark" aria-hidden="true">
          <Cloud size={18} />
        </div>

        <div className="ops-aws-copy">
          <div className="ops-aws-header-line">
            <span className="ops-eyebrow">AWS ENVIRONMENT</span>
            <div
              className={`ops-connection-state ${
                connectedAccount
                  ? "is-connected"
                  : accounts === null
                  ? "is-pending"
                  : "is-disconnected"
              }`}
            >
              <span className="ops-state-dot" aria-hidden="true" />
              <span>
                {accounts === null
                  ? "Checking"
                  : connectedAccount
                  ? "Connected"
                  : "Disconnected"}
              </span>
            </div>
          </div>

          <strong>
            {accounts === null
              ? "Checking AWS connection..."
              : connectedAccount
              ? connectedAccount.account_name || "AWS Production Account"
              : "No AWS account connected"}
          </strong>

          <span className="ops-aws-subtext">
            {connectedAccount
              ? "Automated multi-region cloud security & posture monitoring active"
              : "Connect an AWS environment with read-only IAM scanner credentials to start detection."}
          </span>
        </div>

        {connectedAccount && (
          <div className="ops-account-meta">
            <div className="ops-meta-item">
              <span className="ops-meta-label">Account ID</span>
              <strong className="ops-meta-val mono">
                {maskAccountId(connectedAccount.aws_account_id)}
              </strong>
            </div>

            <div className="ops-meta-item">
              <span className="ops-meta-label">Region</span>
              <strong className="ops-meta-val">
                {connectedAccount.region || "—"}
              </strong>
            </div>

            <div className="ops-meta-item">
              <span className="ops-meta-label">Last scan</span>
              <strong
                className="ops-meta-val"
                title={
                  latestScanTimestamp
                    ? formatFullDateTime(latestScanTimestamp)
                    : ""
                }
              >
                {latestScanTimestamp ? formatAge(latestScanTimestamp) : "None"}
              </strong>
            </div>

            {latestScan?.coverage && (
              <div className="ops-meta-item">
                <span className="ops-meta-label">Coverage</span>
                <strong
                  className={`ops-meta-val ops-coverage-${latestScan.coverage.toLowerCase()}`}
                >
                  {latestScan.coverage}
                  {failedRegionsCount > 0
                    ? ` (${failedRegionsCount} partial)`
                    : ""}
                </strong>
              </div>
            )}
          </div>
        )}

        <div className="ops-aws-actions">
          <button
            type="button"
            className="ops-outline-button"
            onClick={() =>
              connectedAccount
                ? setShowAccountManager((shown) => !shown)
                : navigate("/connect-aws")
            }
          >
            {connectedAccount
              ? showAccountManager
                ? "Close Account Manager"
                : "Manage Accounts"
              : "Connect AWS Account"}
          </button>
        </div>
      </section>

      {/* INLINE ACCOUNT MANAGER DRAWER */}
      {showAccountManager && (
        <div className="ops-account-manager-panel">
          <AWSAccountCard
            accounts={accounts || []}
            onRefresh={loadDashboard}
          />
        </div>
      )}

      {/* 3. FOUR HIGH-VALUE KPI CARDS */}
      <section
        className="ops-metrics"
        aria-label="Key cloud security metrics"
      >
        {/* Card A: Security Posture */}
        <MetricCard
          icon={Gauge}
          title="Security Posture"
          value={hasAccountAndScan ? securityLevel : "—"}
          suffix={
            hasAccountAndScan && riskScore != null
              ? ` (${Math.round(riskScore)}/100 score)`
              : ""
          }
          note={
            !connectedAccount
              ? "Connect AWS to begin assessment"
              : hasScanData
              ? "Evaluated against CIS AWS Foundations"
              : "Run a scan to evaluate posture"
          }
          color={
            !hasAccountAndScan
              ? "neutral"
              : securityLevel === "Excellent" || securityLevel === "Good"
              ? "emerald"
              : securityLevel === "Medium" || securityLevel === "Needs Improvement"
              ? "amber"
              : "critical"
          }
          to="/findings"
          ariaLabel={`Security Posture: ${securityLevel}. Click to review findings.`}
        />

        {/* Card B: Active Findings */}
        <MetricCard
          icon={ShieldAlert}
          title="Active Findings"
          value={hasAccountAndScan ? totalFindings : "—"}
          note={
            !connectedAccount
              ? "Connect AWS to begin"
              : hasScanData
              ? criticalFindingsCount > 0
                ? `${criticalFindingsCount} Critical / High priority`
                : "0 critical or high priority"
              : "Run a scan to detect findings"
          }
          color={
            !hasAccountAndScan
              ? "neutral"
              : criticalFindingsCount > 0
              ? "critical"
              : totalFindings > 0
              ? "amber"
              : "emerald"
          }
          to="/findings"
          ariaLabel={`Active Findings: ${totalFindings}. Click to open findings workspace.`}
        />

        {/* Card C: Discovered Resources */}
        <MetricCard
          icon={Boxes}
          title="Discovered Resources"
          value={hasAccountAndScan ? discoveredResources : "—"}
          note={
            !connectedAccount
              ? "Connect AWS to begin"
              : hasScanData
              ? discoveredServicesCount > 0
                ? `Across ${discoveredServicesCount} AWS services`
                : "Discovered in AWS inventory"
              : "Run a scan to discover inventory"
          }
          color="emerald"
          to="/ec2-instances"
          ariaLabel={`Discovered Resources: ${discoveredResources}. Click to view inventory.`}
        />

        {/* Card D: Scan Coverage */}
        <MetricCard
          icon={Radar}
          title="Scan Coverage"
          value={hasAccountAndScan ? scanCoverage : "—"}
          suffix={
            hasAccountAndScan && failedRegionsCount > 0 ? ` (${failedRegionsCount} partial)` : ""
          }
          note={
            !connectedAccount
              ? "Connect AWS to begin"
              : hasScanData
              ? failedRegionsCount > 0
                ? `${failedRegionsCount} incomplete regions`
                : latestScanTimestamp
                ? `Last scan ${formatAge(latestScanTimestamp)}`
                : "All monitored regions verified"
              : "No scans completed yet"
          }
          color={
            !hasAccountAndScan
              ? "neutral"
              : scanCoverage === "COMPLETE"
              ? "emerald"
              : scanCoverage === "PARTIAL"
              ? "amber"
              : "critical"
          }
          to="/history"
          ariaLabel={`Scan Coverage: ${scanCoverage}. Click to view cloud scan history.`}
        />
      </section>

      {/* 4. SECURITY FINDINGS OVERVIEW & AWS RESOURCE INVENTORY */}
      <section
        className="ops-chart-grid"
        aria-label="Security analytics and resource inventory"
      >
        {/* FINDINGS TREND & SEVERITY DISTRIBUTION */}
        <article className="ops-panel ops-chart-panel">
          <div className="ops-panel-heading">
            <div>
              <span className="ops-eyebrow">RISK TELEMETRY</span>
              <h2>Security findings overview</h2>
            </div>

            <div className="ops-heading-actions">
              <label className="ops-range-control">
                <span className="visually-hidden">Trend period</span>
                <select
                  value={trendRange}
                  onChange={(event) =>
                    setTrendRange(Number(event.target.value))
                  }
                  aria-label="Select findings trend timeframe"
                >
                  <option value={7}>Last 7 days</option>
                  <option value={30}>Last 30 days</option>
                  <option value={90}>Last 90 days</option>
                </select>
              </label>
            </div>
          </div>

          {/* REAL SEVERITY COUNTS SUMMARY CHIPS */}
          <div className="ops-severity-chips">
            <span className="ops-sev-chip is-critical">
              <span className="ops-chip-dot" />
              Critical: <strong>{hasAccountAndScan ? severityBreakdown.CRITICAL : "—"}</strong>
            </span>
            <span className="ops-sev-chip is-high">
              <span className="ops-chip-dot" />
              High: <strong>{hasAccountAndScan ? severityBreakdown.HIGH : "—"}</strong>
            </span>
            <span className="ops-sev-chip is-medium">
              <span className="ops-chip-dot" />
              Medium: <strong>{hasAccountAndScan ? severityBreakdown.MEDIUM : "—"}</strong>
            </span>
            <span className="ops-sev-chip is-low">
              <span className="ops-chip-dot" />
              Low: <strong>{hasAccountAndScan ? severityBreakdown.LOW : "—"}</strong>
            </span>
          </div>

          {/* Defect B: Truthful handling of sparse and multi-point historical data */}
          {trendData.length >= 2 ? (
            <div className="ops-chart-canvas">
              <ResponsiveContainer width="100%" height={210}>
                <LineChart
                  data={trendData}
                  margin={{
                    top: 10,
                    right: 14,
                    bottom: 0,
                    left: -20,
                  }}
                >
                  <CartesianGrid
                    stroke="#1E2734"
                    strokeDasharray="3 5"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="date"
                    tick={{ fill: "#9ca3af", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: "#9ca3af", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      background: "#151D27",
                      border: "1px solid #2B3745",
                      borderRadius: 8,
                      color: "#f3f4f6",
                      fontSize: 12,
                    }}
                  />
                  {SEVERITY_SERIES.map((item) => (
                    <Line
                      key={item.key}
                      type="monotone"
                      dataKey={item.key}
                      name={item.label}
                      stroke={item.color}
                      strokeWidth={2}
                      dot={{ r: 3, fill: item.color }}
                      activeDot={{ r: 5 }}
                    />
                  ))}
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : trendData.length === 1 ? (
            <div className="ops-single-observation-card">
              <div className="ops-obs-header">
                <Activity size={18} aria-hidden="true" />
                <strong>Baseline Established &bull; {trendData[0].date}</strong>
              </div>
              <p>
                One scan observation was recorded in this timeframe with{" "}
                <strong>{totalFindings}</strong> active findings (
                <span style={{ color: "#ef4444" }}>{trendData[0].CRITICAL} Critical</span>,{" "}
                <span style={{ color: "#f97316" }}>{trendData[0].HIGH} High</span>,{" "}
                <span style={{ color: "#f59e0b" }}>{trendData[0].MEDIUM} Medium</span>,{" "}
                <span style={{ color: "#10b981" }}>{trendData[0].LOW} Low</span>).
              </p>
              <div className="ops-obs-note">
                <span className="ops-obs-pill">Single Observation</span>
                <span>
                  A multi-point timeline trend requires at least two scans on different dates. Run regular scans to track risk trajectory.
                </span>
              </div>
            </div>
          ) : (
            <EmptyChart
              message={
                !connectedAccount
                  ? "Connect an AWS account and run a scan to record findings trends."
                  : hasScanData
                  ? `No scan history found within the selected ${trendRange}-day window. Adjust the timeframe or start a new scan.`
                  : "No scans recorded yet. Run a scan to establish a security baseline."
              }
            />
          )}
        </article>

        {/* AWS RESOURCE INVENTORY & SERVICE OVERVIEW */}
        <article className="ops-panel ops-inventory-panel">
          <div className="ops-panel-heading">
            <div>
              <span className="ops-eyebrow">AWS INVENTORY</span>
              <h2>Resource security posture</h2>
            </div>

            <Link to="/ec2-instances" className="ops-text-link">
              <span>All inventory</span>
              <ArrowRight size={13} aria-hidden="true" />
            </Link>
          </div>

          <div className="ops-service-list" role="list">
            {SUPPORTED_SERVICES.map((svc) => {
              const SvcIcon = svc.icon;
              const svcResource = resourceData.find(
                (r) =>
                  r.name.toLowerCase() === svc.key ||
                  r.key?.toLowerCase() === svc.key
              );
              const count = svcResource ? svcResource.value : 0;
              const findingsCount = serviceFindingsMap[svc.key] || 0;

              return (
                <Link
                  key={svc.key}
                  to={svc.path}
                  className="ops-service-item"
                  role="listitem"
                >
                  <div className="ops-svc-icon-box" aria-hidden="true">
                    <SvcIcon size={16} />
                  </div>

                  <div className="ops-svc-info">
                    <strong>{svc.label}</strong>
                    <span>{svc.desc}</span>
                  </div>

                  <div className="ops-svc-metrics">
                    <span className="ops-svc-res-count">
                      <strong>{hasAccountAndScan ? count : "—"}</strong>{" "}
                      resources
                    </span>

                    {hasAccountAndScan && findingsCount > 0 ? (
                      <span className="ops-svc-findings-badge is-risk">
                        {findingsCount} findings
                      </span>
                    ) : hasAccountAndScan ? (
                      <span className="ops-svc-findings-badge is-clean">
                        Clean
                      </span>
                    ) : (
                      <span className="ops-svc-findings-badge is-neutral">
                        Unscanned
                      </span>
                    )}
                  </div>

                  <span className="ops-svc-arrow" aria-hidden="true">
                    <ArrowRight size={13} />
                  </span>
                </Link>
              );
            })}
          </div>
        </article>
      </section>

      {/* 5. RECENT FINDINGS & CONSOLIDATED AI RECOMMENDATIONS */}
      <section
        className="ops-detail-grid"
        aria-label="Recent findings and actionable recommendations"
      >
        {/* RECENT SECURITY FINDINGS TABLE */}
        <article className="ops-panel ops-findings-panel">
          <div className="ops-panel-heading">
            <div>
              <span className="ops-eyebrow">ACTIVE FINDINGS</span>
              <h2>Recent security findings</h2>
            </div>

            <Link className="ops-text-link" to="/findings">
              <span>View all findings</span>
              <ArrowRight size={13} aria-hidden="true" />
            </Link>
          </div>

          {findings.length ? (
            <div className="ops-table-scroll">
              <table
                className="ops-findings-table"
                aria-label="Recent security findings table"
              >
                <thead>
                  <tr>
                    <th scope="col">Severity</th>
                    <th scope="col">Finding</th>
                    <th scope="col">Affected Resource</th>
                    <th scope="col">Service</th>
                    <th scope="col">Detected</th>
                    <th scope="col">Action</th>
                  </tr>
                </thead>

                <tbody>
                  {findings.slice(0, 6).map((finding, index) => {
                    const severity = String(
                      finding?.severity || "UNKNOWN"
                    ).toUpperCase();

                    const findingTitle =
                      finding?.issue ||
                      finding?.title ||
                      finding?.name ||
                      "Security finding";

                    const resourceName = getResource(finding);

                    const detectedTime =
                      finding?.detected_at ||
                      finding?.created_at ||
                      latestScanTimestamp;

                    return (
                      <tr
                        key={
                          finding?.finding_id ||
                          finding?._id ||
                          `${resourceName}-${index}`
                        }
                      >
                        <td>
                          <span
                            className={`ops-severity is-${severity.toLowerCase()}`}
                          >
                            {severity}
                          </span>
                        </td>

                        <td className="ops-finding-title" title={findingTitle}>
                          {findingTitle}
                        </td>

                        <td className="ops-mono" title={resourceName}>
                          <code>{resourceName}</code>
                        </td>

                        <td>
                          <span className="ops-service-pill">
                            {getService(finding)}
                          </span>
                        </td>

                        <td
                          title={
                            detectedTime
                              ? formatFullDateTime(detectedTime)
                              : ""
                          }
                        >
                          {formatAge(detectedTime)}
                        </td>

                        <td>
                          <Link
                            to="/findings"
                            className="ops-row-action"
                            aria-label={`Review finding ${findingTitle}`}
                          >
                            <span>Review</span>
                            <ArrowRight size={12} aria-hidden="true" />
                          </Link>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="ops-empty-inline">
              <CheckCircle2 size={18} aria-hidden="true" />
              <span>
                {hasScanData
                  ? "No security findings were detected in the latest scan."
                  : connectedAccount
                  ? "Run a security scan to discover active findings."
                  : "Connect an AWS account to start detecting security findings."}
              </span>
            </div>
          )}
        </article>

        {/* DEDUPLICATED AI SECURITY INSIGHTS */}
        <article className="ops-panel ops-insights-panel">
          <div className="ops-panel-heading">
            <div>
              <span className="ops-eyebrow">AI SECURITY INTELLIGENCE</span>
              <h2>
                <Bot size={16} aria-hidden="true" /> AI recommendations
              </h2>
            </div>

            <span className="ops-ai-mark" aria-label="Gemini AI Powered">
              AI Powered
            </span>
          </div>

          {recommendations.length ? (
            <ul
              className="ops-recommendations"
              aria-label="Prioritized AI recommendations list"
            >
              {recommendations.map((item, index) => (
                <li
                  key={
                    item.id ||
                    item.finding_id ||
                    `${item._title}-${index}`
                  }
                  className="ops-rec-card"
                >
                  <div className="ops-rec-header">
                    <span
                      className={`ops-rec-badge is-${item._severity.toLowerCase()}`}
                    >
                      {item._severity}
                    </span>

                    {item._service && (
                      <span className="ops-rec-service">{item._service}</span>
                    )}

                    <Link
                      to="/findings"
                      className="ops-rec-link"
                      aria-label={`Review finding ${item._title}`}
                    >
                      <span>Review</span>
                      <ArrowRight size={12} aria-hidden="true" />
                    </Link>
                  </div>

                  <strong className="ops-rec-title">{item._title}</strong>

                  <p className="ops-rec-desc">{item._description}</p>

                  {item._resource && (
                    <div className="ops-rec-resource-row">
                      <span className="ops-rec-target-label">Target:</span>
                      <code className="ops-rec-target">{item._resource}</code>
                    </div>
                  )}

                  {item._impact && (
                    <div className="ops-rec-impact-row">
                      <span className="ops-rec-impact-label">Impact:</span>
                      <span className="ops-rec-impact-text">{item._impact}</span>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <div className="ops-empty-insights">
              <Bot size={22} aria-hidden="true" />
              <p>
                {hasScanData
                  ? "No AI recommendations returned for the current scan. AI insights will appear after an AWS scan completes with Gemini security analysis."
                  : "AI recommendations will appear after your first cloud security scan."}
              </p>
            </div>
          )}
        </article>
      </section>

      {/* 6. QUICK ACTIONS PANEL */}
      <section
        className="ops-panel ops-quick-panel"
        aria-label="Workspace quick actions"
      >
        <div className="ops-panel-heading">
          <div>
            <span className="ops-eyebrow">WORKSPACE ACTIONS</span>
            <h2>Security shortcuts</h2>
          </div>
        </div>

        <QuickActions onRefresh={loadDashboard} />
      </section>

      <AIChatWidget />
    </div>
  );
}

/**
 * Accessible KPI Metric Card with keyboard navigation and non-clipping flex layout
 */
function MetricCard({
  icon: Icon,
  title,
  value,
  suffix = "",
  note,
  color,
  to,
  ariaLabel,
}) {
  const navigate = useNavigate();

  const handleKeyDown = (e) => {
    if (to && (e.key === "Enter" || e.key === " ")) {
      e.preventDefault();
      navigate(to);
    }
  };

  return (
    <article
      className={`ops-metric-card is-${color} ${to ? "is-clickable" : ""}`}
      tabIndex={to ? 0 : undefined}
      role={to ? "link" : undefined}
      aria-label={ariaLabel || `${title}: ${value} ${suffix}`}
      onClick={to ? () => navigate(to) : undefined}
      onKeyDown={handleKeyDown}
    >
      <div className="ops-metric-heading">
        <span>{title}</span>
        <Icon size={17} aria-hidden="true" />
      </div>

      <div className="ops-metric-value">
        {value}
        {suffix && <small>{suffix}</small>}
      </div>

      <div className="ops-metric-footer">
        <span className="ops-metric-note">{note}</span>
        {to && (
          <span className="ops-metric-link-icon" aria-hidden="true">
            <ArrowRight size={13} />
          </span>
        )}
      </div>
    </article>
  );
}

function EmptyChart({ message }) {
  return (
    <div className="ops-empty-chart">
      <Activity size={18} aria-hidden="true" />
      <span>{message}</span>
    </div>
  );
}

/**
 * Professional SaaS Skeleton state while data loads
 */
function DashboardSkeleton() {
  return (
    <div
      className="ops-dashboard is-loading"
      role="status"
      aria-live="polite"
      aria-label="Loading security operations overview..."
    >
      <div className="ops-skeleton-header" />
      <div className="ops-skeleton-aws" />
      <div className="ops-skeleton-kpis">
        <div className="ops-skeleton-card" />
        <div className="ops-skeleton-card" />
        <div className="ops-skeleton-card" />
        <div className="ops-skeleton-card" />
      </div>
      <div className="ops-skeleton-charts">
        <div className="ops-skeleton-panel" />
        <div className="ops-skeleton-panel" />
      </div>
    </div>
  );
}

export default Dashboard;