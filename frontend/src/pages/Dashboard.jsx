import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Boxes,
  Bot,
  CheckCircle2,
  Clock,
  Cloud,
  Database,
  Gauge,
  HardDrive,
  Layers,
  Minus,
  Radar,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  TrendingDown,
  TrendingUp,
  Users,
} from "lucide-react";
import {
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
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
import LiveScanPipeline from "../components/LiveScanPipeline";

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
    scan?.scan_started_at ??
    scan?.scan_time ??
    scan?.created_at ??
    scan?.timestamp ??
    null
  );
}

/**
 * Safely parse UTC or ISO timestamps without timezone drift.
 * Backend stores dates in UTC. We ensure the ISO string is treated as UTC
 * so browser formatting displays in the user's actual local timezone.
 */
function parseTimestamp(value) {
  if (!value) return null;
  if (value instanceof Date) {
    return Number.isFinite(value.getTime()) ? value : null;
  }
  if (typeof value === "number") {
    // 10 digits = seconds epoch; 13 digits = ms epoch
    const ms = value < 10000000000 ? value * 1000 : value;
    const date = new Date(ms);
    return Number.isFinite(date.getTime()) ? date : null;
  }
  const str = String(value).trim();
  if (
    !str ||
    str.toLowerCase() === "unknown" ||
    str.toLowerCase() === "none" ||
    str.toLowerCase() === "null" ||
    str.toLowerCase() === "undefined"
  ) {
    return null;
  }

  // If numeric string timestamp (epoch in s or ms), parse directly
  if (/^\d{10,13}$/.test(str)) {
    const num = Number(str);
    const ms = str.length === 10 ? num * 1000 : num;
    const date = new Date(ms);
    return Number.isFinite(date.getTime()) ? date : null;
  }

  // Normalize space to T for ISO format (e.g. "2026-10-22 16:30:00" -> "2026-10-22T16:30:00")
  let normalized = str.includes(" ") && !str.includes("T") ? str.replace(" ", "T") : str;

  // If no timezone offset is present (neither Z nor +/-HH:MM), treat as UTC because backend saves UTC
  const hasTimezone = normalized.endsWith("Z") || /[+-]\d{2}(:?\d{2})?$/.test(normalized);
  if (!hasTimezone) {
    normalized = `${normalized}Z`;
  }

  const date = new Date(normalized);
  if (Number.isFinite(date.getTime())) {
    return date;
  }

  const fallback = new Date(str);
  return Number.isFinite(fallback.getTime()) ? fallback : null;
}

function formatAge(value) {
  const date = parseTimestamp(value);
  if (!date) return "Unavailable";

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
  if (!date) return "Unavailable";
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/**
 * Extracts real severity counts from either severity_summary or findings list.
 */
function getScanSeverityCounts(scan) {
  const summary = scan?.severity_summary || scan?.finding_summary?.severity;
  if (summary && typeof summary === "object") {
    return {
      CRITICAL: Number(summary.CRITICAL || summary.critical || 0),
      HIGH: Number(summary.HIGH || summary.high || 0),
      MEDIUM: Number(summary.MEDIUM || summary.medium || 0),
      LOW: Number(summary.LOW || summary.low || 0),
    };
  }

  const findings = getScanFindings(scan);
  if (Array.isArray(findings)) {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    findings.forEach((finding) => {
      const severity = String(finding?.severity || "").toUpperCase();
      if (Object.hasOwn(counts, severity)) {
        counts[severity] += 1;
      }
    });
    return counts;
  }

  return null;
}

function getFindingsTrend(history, days) {
  const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;

  return history
    .map((scan) => {
      const rawTimestamp = getScanTimestamp(scan);
      const dateObj = parseTimestamp(rawTimestamp);
      const time = dateObj ? dateObj.getTime() : NaN;
      const counts = getScanSeverityCounts(scan);

      if (
        !Number.isFinite(time) ||
        time < cutoff ||
        time > Date.now() ||
        !counts
      ) {
        return null;
      }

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
  const [compliance, setCompliance] = useState(null);
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [loading, setLoading] = useState(true);
  const [dashboardError, setDashboardError] = useState(false);
  const [trendRange, setTrendRange] = useState(30);
  const [showAccountManager, setShowAccountManager] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);

  const loadingRef = useRef(false);

  const loadDashboard = useCallback(async () => {
    if (loadingRef.current) return;

    loadingRef.current = true;

    try {
      setDashboardError(false);

      const [
        dashboardRes,
        historyRes,
        accountsRes,
        complianceRes,
        findingsRes,
      ] = await Promise.allSettled([
        api.get("/dashboard/"),
        api.get("/cloud/history"),
        api.get("/aws/accounts"),
        api.get("/compliance/"),
        api.get("/findings?status=OPEN"),
      ]);

      const dashboardData =
        dashboardRes.status === "fulfilled" ? dashboardRes.value?.data : null;

      let historyData =
        historyRes.status === "fulfilled"
          ? normalizeHistory(historyRes.value?.data)
          : [];

      // If /cloud/history is empty or failed, use real recent_scans from /dashboard/
      if (
        historyData.length === 0 &&
        Array.isArray(dashboardData?.recent_scans) &&
        dashboardData.recent_scans.length > 0
      ) {
        historyData = dashboardData.recent_scans;
      } else if (
        historyData.length === 0 &&
        dashboardData?.latest_scan
      ) {
        historyData = [dashboardData.latest_scan];
      }

      const accountData =
        accountsRes.status === "fulfilled" &&
        Array.isArray(accountsRes.value?.data?.accounts)
          ? accountsRes.value.data.accounts
          : [];

      const complianceData =
        complianceRes.status === "fulfilled"
          ? complianceRes.value?.data?.compliance || complianceRes.value?.data
          : null;

      let latestScan = historyData[0] || null;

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
          if (detailedScan && typeof detailedScan === "object") {
            latestScan = { ...latestScan, ...detailedScan };
            historyData[0] = latestScan;
          }
        } catch (detailErr) {
          console.warn("Could not load full scan details for dashboard:", detailErr);
        }
      }

      // Prioritize scan findings; if empty, use active open findings from /findings
      let resolvedFindings = getScanFindings(latestScan) || [];
      if (
        resolvedFindings.length === 0 &&
        findingsRes.status === "fulfilled" &&
        Array.isArray(findingsRes.value?.data?.findings)
      ) {
        resolvedFindings = findingsRes.value.data.findings;
      }

      // If all core sources failed, trigger error screen
      if (!dashboardData && historyData.length === 0 && accountsRes.status === "rejected") {
        setDashboardError(true);
      } else {
        setDashboard(dashboardData);
        setHistory(historyData);
        setFindings(resolvedFindings);
        setAiAnalysis(latestScan?.gemini_analysis || null);
        setAccounts(accountData);
        setCompliance(complianceData);
        setLastUpdated(new Date());
      }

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

  // Verified completed scans filter for truthful historical comparisons
  const completedScans = useMemo(() => {
    return history.filter(
      (s) => String(s?.status || "").toLowerCase() === "completed"
    );
  }, [history]);

  const latestScan = history[0] || null;
  const latestCompletedScan = completedScans[0] || null;
  const previousCompletedScan = completedScans[1] || null;

  const latestScanTimestamp = getScanTimestamp(latestScan);
  const latestSuccessfulTimestamp = getScanTimestamp(latestCompletedScan);

  const hasCompletedScan =
    latestCompletedScan != null ||
    (dashboard?.latest_scan &&
      String(dashboard.latest_scan.status || "").toLowerCase() === "completed");
  const hasScanData =
    history.length > 0 || (dashboard?.total_scans != null && dashboard.total_scans > 0);

  const trendData = useMemo(
    () => getFindingsTrend(history, trendRange),
    [history, trendRange]
  );

  const resourceData = useMemo(
    () => getResourceCounts(dashboard, latestCompletedScan || latestScan),
    [dashboard, latestCompletedScan, latestScan]
  );

  const recommendations = useMemo(
    () => getUniqueRecommendations(aiAnalysis),
    [aiAnalysis]
  );

  const connectedAccount = Array.isArray(accounts) && accounts.length > 0 ? accounts[0] : null;

  // Real metric values are bound when an AWS account is connected AND scan history exists
  const hasAccountAndScan = connectedAccount != null && hasScanData;

  const totalFindings = hasAccountAndScan && hasCompletedScan
    ? dashboard?.total_findings ??
      (Array.isArray(findings) ? findings.length : 0)
    : "Not yet assessed";

  const criticalFindingsCount = hasAccountAndScan && hasCompletedScan
    ? dashboard?.critical_findings ??
      (Array.isArray(findings)
        ? findings.filter((f) => {
            const s = String(f?.severity || "").toUpperCase();
            return s === "CRITICAL" || s === "HIGH";
          }).length
        : 0)
    : 0;

  const discoveredResources = hasAccountAndScan && hasCompletedScan
    ? dashboard?.total_resources ??
      dashboard?.protected_resources ??
      resourceData.reduce((acc, curr) => acc + curr.value, 0)
    : "Not yet assessed";

  const discoveredServicesCount = resourceData.length;

  const riskScore = hasAccountAndScan && hasCompletedScan
    ? latestCompletedScan?.posture_score ??
      latestCompletedScan?.risk_score ??
      dashboard?.latest_posture_score ??
      dashboard?.latest_risk_score ??
      null
    : null;

  const securityLevel = hasAccountAndScan && hasCompletedScan
    ? (
        latestCompletedScan?.security_level ??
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
          : "Unavailable")
      )
    : "Not yet assessed";

  const scanCoverage = hasAccountAndScan && latestScan
    ? latestScan.coverage ||
      (String(latestScan.status || "").toLowerCase() === "completed"
        ? "COMPLETE"
        : "UNAVAILABLE")
    : "Not yet assessed";

  const failedRegionsCount = Array.isArray(latestScan?.failed_regions)
    ? latestScan.failed_regions.length
    : 0;

  // Accurate coverage progress calculation based strictly on real searched & failed regions
  const coverageProgressPercent = useMemo(() => {
    if (!hasAccountAndScan || !latestScan) return null;
    if (scanCoverage === "COMPLETE") return 100;

    const searched = Array.isArray(latestScan?.regions_searched)
      ? latestScan.regions_searched.length
      : 0;
    const failed = Array.isArray(latestScan?.failed_regions)
      ? latestScan.failed_regions.length
      : 0;

    if (searched > 0 && failed <= searched) {
      return Math.round(((searched - failed) / searched) * 100);
    }
    return null;
  }, [hasAccountAndScan, latestScan, scanCoverage]);

  // Severity counts breakdown from verified backend severity_distribution or scan findings
  const severityBreakdown = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    if (!hasAccountAndScan || !hasCompletedScan) return counts;

    if (
      dashboard?.severity_distribution &&
      typeof dashboard.severity_distribution === "object"
    ) {
      counts.CRITICAL = Number(dashboard.severity_distribution.CRITICAL || 0);
      counts.HIGH = Number(dashboard.severity_distribution.HIGH || 0);
      counts.MEDIUM = Number(dashboard.severity_distribution.MEDIUM || 0);
      counts.LOW = Number(dashboard.severity_distribution.LOW || 0);
      return counts;
    }

    if (Array.isArray(findings)) {
      findings.forEach((f) => {
        const s = String(f?.severity || "").toUpperCase();
        if (Object.hasOwn(counts, s)) {
          counts[s] += 1;
        }
      });
    }
    return counts;
  }, [hasAccountAndScan, hasCompletedScan, dashboard, findings]);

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

  // Score comparison strictly between verified completed scans
  const currentScore = riskScore != null ? Number(riskScore) : null;
  const previousScore =
    previousCompletedScan?.posture_score != null
      ? Number(previousCompletedScan.posture_score)
      : previousCompletedScan?.risk_score != null
      ? Number(previousCompletedScan.risk_score)
      : null;

  const scoreDelta =
    hasAccountAndScan && currentScore != null && previousScore != null
      ? Math.round(currentScore - previousScore)
      : null;

  // CIS Benchmark Compliance Score from backend compliance engine or dashboard calculation
  const complianceScore = useMemo(() => {
    if (!hasAccountAndScan || !hasCompletedScan) return null;
    if (compliance?.compliance_score != null) {
      return Math.round(Number(compliance.compliance_score));
    }
    if (dashboard?.compliance_score != null) {
      return Math.round(Number(dashboard.compliance_score));
    }
    if (riskScore != null) {
      return Math.min(100, Math.max(0, Math.round(Number(riskScore))));
    }
    return null;
  }, [hasAccountAndScan, hasCompletedScan, compliance, dashboard, riskScore]);

  // Real evaluated frameworks status breakdown (CIS, NIST, PCI) from backend compliance evaluation
  const frameworks = useMemo(() => {
    if (!compliance?.frameworks || typeof compliance.frameworks !== "object") {
      return null;
    }
    return {
      cis: compliance.frameworks.CIS_AWS_Benchmark || compliance.frameworks.cis || null,
      nist: compliance.frameworks.NIST_CSF || compliance.frameworks.nist || null,
      pci: compliance.frameworks.PCI_DSS || compliance.frameworks.pci || null,
    };
  }, [compliance]);

  // Donut chart slices for active findings severity distribution
  const pieData = useMemo(() => {
    const data = [
      { name: "Critical", key: "CRITICAL", value: severityBreakdown.CRITICAL, color: "#ef4444" },
      { name: "High", key: "HIGH", value: severityBreakdown.HIGH, color: "#f97316" },
      { name: "Medium", key: "MEDIUM", value: severityBreakdown.MEDIUM, color: "#f59e0b" },
      { name: "Low", key: "LOW", value: severityBreakdown.LOW, color: "#10b981" },
    ];
    return data.filter((d) => d.value > 0);
  }, [severityBreakdown]);

  // Deterministically ranked top resources by risk from active findings
  const topRiskyResources = useMemo(() => {
    if (!Array.isArray(findings) || findings.length === 0) return [];

    const map = new Map();
    const severityRank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };

    for (const f of findings) {
      const resId = getResource(f);
      if (!resId || resId === "—") continue;

      const sev = String(f?.severity || "UNKNOWN").toUpperCase();
      const rank = severityRank[sev] ?? 0;
      const svc = getService(f);

      if (!map.has(resId)) {
        map.set(resId, {
          resource: resId,
          service: svc,
          maxSeverity: sev,
          maxRank: rank,
          count: 1,
          latestFinding: f?.issue || f?.title || f?.name || "Security finding",
        });
      } else {
        const entry = map.get(resId);
        entry.count += 1;
        if (rank > entry.maxRank) {
          entry.maxRank = rank;
          entry.maxSeverity = sev;
          entry.latestFinding = f?.issue || f?.title || f?.name || entry.latestFinding;
        }
      }
    }

    return Array.from(map.values())
      .sort((a, b) => b.maxRank - a.maxRank || b.count - a.count)
      .slice(0, 5);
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
          latestSuccessfulTimestamp
            ? formatFullDateTime(latestSuccessfulTimestamp)
            : latestScanTimestamp
            ? formatFullDateTime(latestScanTimestamp)
            : "Never"
        }
        lastScanStatus={
          latestScan?.coverage === "PARTIAL"
            ? "partial"
            : latestScan?.status || (latestScan ? "completed" : "empty")
        }
        awsRegion={connectedAccount?.region}
        accountName={connectedAccount?.account_name}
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
              ? connectedAccount.account_name ||
                connectedAccount.account_id ||
                connectedAccount.aws_account_id ||
                "AWS Connected Account"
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
                  latestSuccessfulTimestamp
                    ? formatFullDateTime(latestSuccessfulTimestamp)
                    : latestScanTimestamp
                    ? formatFullDateTime(latestScanTimestamp)
                    : ""
                }
              >
                {latestSuccessfulTimestamp
                  ? formatAge(latestSuccessfulTimestamp)
                  : latestScanTimestamp
                  ? `Failed (${formatAge(latestScanTimestamp)})`
                  : "None"}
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

            {lastUpdated && (
              <div className="ops-meta-item">
                <span className="ops-meta-label">Telemetry sync</span>
                <strong
                  className="ops-meta-val ops-telemetry-synced"
                  title={`Last API sync: ${formatFullDateTime(lastUpdated)}`}
                >
                  {lastUpdated.toLocaleTimeString(undefined, {
                    hour: "2-digit",
                    minute: "2-digit",
                    second: "2-digit",
                  })}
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

      {/* 2.5 LIVE SECURITY SCAN PIPELINE VISUALIZATION */}
      <LiveScanPipeline
        account={connectedAccount}
        latestScan={latestScan}
        onScanCompleted={loadDashboard}
      />

      {/* 3. FOUR HIGH-VALUE KPI CARDS */}
      <section
        className="ops-metrics"
        aria-label="Key cloud security metrics"
      >
        {/* Card A: Security Posture */}
        <EnhancedMetricCard
          icon={Gauge}
          title="Security Posture"
          value={hasAccountAndScan ? (riskScore != null ? Math.round(riskScore) : securityLevel) : "—"}
          suffix={hasAccountAndScan && riskScore != null ? "/100" : ""}
          statusBadge={hasAccountAndScan ? securityLevel : "Awaiting scan"}
          statusBadgeColor={
            !hasAccountAndScan
              ? "neutral"
              : securityLevel === "Excellent" || securityLevel === "Good"
              ? "emerald"
              : securityLevel === "Medium" || securityLevel === "Needs Improvement"
              ? "amber"
              : "critical"
          }
          progressPercent={hasAccountAndScan && riskScore != null ? Math.min(100, Math.max(0, riskScore)) : null}
          progressColor={
            !hasAccountAndScan
              ? "neutral"
              : riskScore >= 75
              ? "emerald"
              : riskScore >= 50
              ? "amber"
              : "critical"
          }
          delta={scoreDelta}
          deltaText={
            scoreDelta !== null
              ? `${scoreDelta > 0 ? `+${scoreDelta}` : scoreDelta} pts vs prior scan`
              : hasScanData
              ? "Baseline established"
              : "Initial assessment"
          }
          deltaType={
            scoreDelta === null
              ? "neutral"
              : scoreDelta > 0
              ? "positive"
              : scoreDelta < 0
              ? "negative"
              : "neutral"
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
              : securityLevel === "Medium"
              ? "amber"
              : "critical"
          }
          to="/findings"
          ariaLabel={`Security Posture: ${riskScore != null ? Math.round(riskScore) : securityLevel}. Click to review findings.`}
        />

        {/* Card B: Active Findings */}
        <EnhancedMetricCard
          icon={ShieldAlert}
          title="Active Findings"
          value={hasAccountAndScan ? totalFindings : "—"}
          statusBadge={
            !hasAccountAndScan
              ? "Unscanned"
              : criticalFindingsCount > 0
              ? `${criticalFindingsCount} Critical / High`
              : totalFindings === 0
              ? "All Clear"
              : "Monitored"
          }
          statusBadgeColor={
            !hasAccountAndScan
              ? "neutral"
              : criticalFindingsCount > 0
              ? "critical"
              : totalFindings > 0
              ? "amber"
              : "emerald"
          }
          segmentedData={
            hasAccountAndScan && typeof totalFindings === "number" && totalFindings > 0
              ? [
                  { key: "crit", count: severityBreakdown.CRITICAL, color: "#ef4444" },
                  { key: "high", count: severityBreakdown.HIGH, color: "#f97316" },
                  { key: "med", count: severityBreakdown.MEDIUM, color: "#f59e0b" },
                  { key: "low", count: severityBreakdown.LOW, color: "#10b981" },
                ]
              : null
          }
          miniCounters={
            hasAccountAndScan
              ? [
                  { label: "Crit", value: severityBreakdown.CRITICAL, color: "critical" },
                  { label: "High", value: severityBreakdown.HIGH, color: "high" },
                  { label: "Med", value: severityBreakdown.MEDIUM, color: "medium" },
                  { label: "Low", value: severityBreakdown.LOW, color: "low" },
                ]
              : null
          }
          note={
            !connectedAccount
              ? "Connect AWS to begin"
              : hasScanData
              ? criticalFindingsCount > 0
                ? `${criticalFindingsCount} high-priority issues require review`
                : "0 critical or high priority findings"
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
        <EnhancedMetricCard
          icon={Boxes}
          title="Discovered Resources"
          value={hasAccountAndScan ? discoveredResources : "—"}
          statusBadge={
            hasAccountAndScan
              ? `${discoveredServicesCount} Services Monitored`
              : "Inventory Pending"
          }
          statusBadgeColor={hasAccountAndScan ? "emerald" : "neutral"}
          serviceChips={
            hasAccountAndScan && resourceData.length > 0
              ? [
                  { label: "EC2", count: resourceData.find((r) => r.key === "ec2" || r.name === "EC2")?.value ?? 0 },
                  { label: "S3", count: resourceData.find((r) => r.key === "s3" || r.name === "S3")?.value ?? 0 },
                  { label: "IAM", count: resourceData.find((r) => r.key === "iam" || r.name === "IAM")?.value ?? 0 },
                  { label: "RDS", count: resourceData.find((r) => r.key === "rds" || r.name === "RDS")?.value ?? 0 },
                  { label: "VPC", count: resourceData.find((r) => r.key === "vpc" || r.name === "VPC")?.value ?? 0 },
                ]
              : null
          }
          note={
            !connectedAccount
              ? "Connect AWS to begin"
              : hasScanData
              ? `Continuous inventory across ${discoveredServicesCount || 5} AWS services`
              : "Run a scan to discover inventory"
          }
          color="emerald"
          to="/ec2-instances"
          ariaLabel={`Discovered Resources: ${discoveredResources}. Click to view inventory.`}
        />

        {/* Card D: Scan Coverage */}
        <EnhancedMetricCard
          icon={Radar}
          title="Scan Coverage"
          value={hasAccountAndScan ? scanCoverage : "—"}
          statusBadge={
            !hasAccountAndScan
              ? "No Scans"
              : failedRegionsCount > 0
              ? `${failedRegionsCount} Partial Regions`
              : scanCoverage === "COMPLETE"
              ? "Full Scope"
              : scanCoverage
          }
          statusBadgeColor={
            !hasAccountAndScan
              ? "neutral"
              : scanCoverage === "COMPLETE"
              ? "emerald"
              : "amber"
          }
          progressPercent={
            hasAccountAndScan
              ? scanCoverage === "COMPLETE"
                ? 100
                : coverageProgressPercent
              : null
          }
          progressColor={
            !hasAccountAndScan
              ? "neutral"
              : scanCoverage === "COMPLETE"
              ? "emerald"
              : "amber"
          }
          metaLine={
            latestSuccessfulTimestamp ? (
              <span className="kpi-metalink">
                <Clock size={11} aria-hidden="true" />
                <span>Last successful scan: {formatAge(latestSuccessfulTimestamp)}</span>
              </span>
            ) : latestScanTimestamp ? (
              <span className="kpi-metalink">
                <Clock size={11} aria-hidden="true" />
                <span>Last scan: {formatAge(latestScanTimestamp)}</span>
              </span>
            ) : null
          }
          note={
            !connectedAccount
              ? "Connect AWS to begin"
              : hasScanData
              ? failedRegionsCount > 0
                ? `${failedRegionsCount} incomplete regions during audit`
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

      {/* 4. SECURITY FINDINGS OVERVIEW & RISK DISTRIBUTION */}
      <section
        className="ops-chart-grid"
        aria-label="Security telemetry and risk distribution"
      >
        {/* FINDINGS TREND & SEVERITY DISTRIBUTION */}
        <article className="ops-panel ops-chart-panel">
          <div className="ops-panel-heading">
            <div>
              <span className="ops-eyebrow">RISK TELEMETRY</span>
              <h2>Security findings trend</h2>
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
                  <Tooltip content={<CustomChartTooltip />} />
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

        {/* RISK DISTRIBUTION & COMPLIANCE POSTURE */}
        <article className="ops-panel ops-risk-dist-panel">
          <div className="ops-panel-heading">
            <div>
              <span className="ops-eyebrow">POSTURE &amp; DISTRIBUTION</span>
              <h2>Risk severity &amp; compliance</h2>
            </div>

            <Link to="/findings" className="ops-text-link">
              <span>Findings hub</span>
              <ArrowRight size={13} aria-hidden="true" />
            </Link>
          </div>

          <div className="ops-risk-dist-body">
            {/* DONUT CHART */}
            <div className="ops-donut-wrap">
              <div className="ops-donut-chart-box">
                {pieData.length > 0 ? (
                  <ResponsiveContainer width={150} height={150}>
                    <PieChart>
                      <Pie
                        data={pieData}
                        dataKey="value"
                        innerRadius={46}
                        outerRadius={68}
                        paddingAngle={3}
                        stroke="transparent"
                      >
                        {pieData.map((entry) => (
                          <Cell key={entry.key} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip content={<CustomPieTooltip />} />
                    </PieChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="ops-donut-empty">
                    <ShieldCheck size={36} aria-hidden="true" />
                  </div>
                )}
                <div className="ops-donut-center-label">
                  <strong>{hasAccountAndScan ? totalFindings : "—"}</strong>
                  <span>{hasAccountAndScan && totalFindings === 1 ? "Finding" : "Findings"}</span>
                </div>
              </div>

              {/* SEVERITY LEGEND */}
              <div className="ops-donut-legend">
                {SEVERITY_SERIES.map((sev) => {
                  const count = hasAccountAndScan ? severityBreakdown[sev.key] : 0;
                  const pct =
                    hasAccountAndScan && totalFindings > 0 && typeof totalFindings === "number"
                      ? Math.round((count / totalFindings) * 100)
                      : 0;

                  return (
                    <div key={sev.key} className="ops-donut-legend-item">
                      <span
                        className="ops-legend-dot"
                        style={{ backgroundColor: sev.color }}
                        aria-hidden="true"
                      />
                      <span className="ops-legend-name">{sev.label}</span>
                      <span className="ops-legend-count">
                        <strong>{hasAccountAndScan ? count : "—"}</strong>
                        {hasAccountAndScan && totalFindings > 0 && (
                          <span className="ops-legend-pct">({pct}%)</span>
                        )}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* CIS COMPLIANCE POSTURE BLOCK */}
            <div className="ops-compliance-block">
              <div className="ops-compliance-header">
                <div className="ops-compliance-title">
                  <ShieldCheck size={15} aria-hidden="true" />
                  <span>CIS AWS Foundations Benchmark</span>
                </div>
                <span className="ops-compliance-badge">
                  {complianceScore != null ? `${complianceScore}%` : "—"}
                </span>
              </div>

              <div className="ops-compliance-track" aria-hidden="true">
                <div
                  className={`ops-compliance-fill ${
                    complianceScore == null
                      ? "is-neutral"
                      : complianceScore >= 80
                      ? "is-good"
                      : complianceScore >= 50
                      ? "is-medium"
                      : "is-critical"
                  }`}
                  style={{
                    width: `${
                      complianceScore != null
                        ? Math.min(100, Math.max(0, complianceScore))
                        : 0
                    }%`,
                  }}
                />
              </div>

              {/* Real framework status breakdown from backend compliance engine */}
              {frameworks && (
                <div className="ops-framework-mini-pills">
                  {frameworks.cis && (
                    <span className="ops-framework-pill">
                      CIS:{" "}
                      <strong>
                        {frameworks.cis.score != null
                          ? `${Math.round(frameworks.cis.score)}%`
                          : "Assessed"}
                      </strong>
                      <span
                        className={`ops-fw-status is-${String(
                          frameworks.cis.status || ""
                        ).toLowerCase()}`}
                      >
                        {frameworks.cis.status || "Evaluated"}
                      </span>
                    </span>
                  )}
                  {frameworks.nist && (
                    <span className="ops-framework-pill">
                      NIST:{" "}
                      <strong>
                        {frameworks.nist.score != null
                          ? `${Math.round(frameworks.nist.score)}%`
                          : "Assessed"}
                      </strong>
                      <span
                        className={`ops-fw-status is-${String(
                          frameworks.nist.status || ""
                        ).toLowerCase()}`}
                      >
                        {frameworks.nist.status || "Evaluated"}
                      </span>
                    </span>
                  )}
                  {frameworks.pci && (
                    <span className="ops-framework-pill">
                      PCI:{" "}
                      <strong>
                        {frameworks.pci.score != null
                          ? `${Math.round(frameworks.pci.score)}%`
                          : "Assessed"}
                      </strong>
                      <span
                        className={`ops-fw-status is-${String(
                          frameworks.pci.status || ""
                        ).toLowerCase()}`}
                      >
                        {frameworks.pci.status || "Evaluated"}
                      </span>
                    </span>
                  )}
                </div>
              )}

              <div className="ops-compliance-meta">
                <span>
                  {hasAccountAndScan && hasCompletedScan
                    ? complianceScore >= 80
                      ? "High compliance adherence across scanned accounts."
                      : "Remediation recommended to improve CIS benchmark posture."
                    : "Connect AWS account and execute scan to benchmark compliance."}
                </span>
              </div>
            </div>
          </div>
        </article>
      </section>

      {/* 5. INVENTORY & TOP RISKY RESOURCES */}
      <section
        className="ops-inventory-grid"
        aria-label="AWS resource inventory and high risk assets"
      >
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

        {/* TOP RESOURCES BY RISK */}
        <article className="ops-panel ops-top-resources-panel">
          <div className="ops-panel-heading">
            <div>
              <span className="ops-eyebrow">PRIORITY ASSETS</span>
              <h2>Top resources by risk</h2>
            </div>

            <Link to="/findings" className="ops-text-link">
              <span>Findings workspace</span>
              <ArrowRight size={13} aria-hidden="true" />
            </Link>
          </div>

          {topRiskyResources.length > 0 ? (
            <div className="ops-top-res-list" role="list">
              {topRiskyResources.map((res) => (
                <div key={res.resource} className="ops-top-res-item" role="listitem">
                  <div className="ops-top-res-main">
                    <div className="ops-top-res-header">
                      <span className="ops-service-pill">{res.service}</span>
                      <code className="ops-top-res-id" title={res.resource}>
                        {res.resource}
                      </code>
                    </div>
                    <span className="ops-top-res-snippet" title={res.latestFinding}>
                      {res.latestFinding}
                    </span>
                  </div>

                  <div className="ops-top-res-badges">
                    <span
                      className={`ops-severity is-${res.maxSeverity.toLowerCase()}`}
                    >
                      {res.maxSeverity}
                    </span>
                    <span className="ops-top-res-count">
                      {res.count} {res.count === 1 ? "finding" : "findings"}
                    </span>
                    <Link
                      to="/findings"
                      className="ops-top-res-link"
                      aria-label={`Inspect findings for resource ${res.resource}`}
                    >
                      <ArrowRight size={13} aria-hidden="true" />
                    </Link>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="ops-empty-inline">
              <CheckCircle2 size={18} aria-hidden="true" />
              <span>
                {hasScanData
                  ? "No high-risk resources detected in the latest scan."
                  : connectedAccount
                  ? "Run a scan to analyze resource security risks."
                  : "Connect an AWS account to begin resource risk detection."}
              </span>
            </div>
          )}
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
                {hasAccountAndScan && hasCompletedScan
                  ? "0 active findings detected."
                  : connectedAccount
                  ? "Run a security scan to discover active findings."
                  : "Connect an AWS account to start detecting security findings."}
              </span>
            </div>
          )}
        </article>

        {/* DEDUPLICATED AI SECURITY INSIGHTS & REMEDIATION */}
        <article className="ops-panel ops-insights-panel">
          <div className="ops-panel-heading">
            <div>
              <span className="ops-eyebrow">AI SECURITY INTELLIGENCE</span>
              <h2>
                <Bot size={16} aria-hidden="true" /> Priority remediations
              </h2>
            </div>

            <div className="ops-heading-actions">
              <span className="ops-ai-mark" aria-label="Gemini AI Powered">
                AI Powered
              </span>
              <Link className="ops-text-link" to="/remediation">
                <span>Remediation hub</span>
                <ArrowRight size={13} aria-hidden="true" />
              </Link>
            </div>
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
                      to="/remediation"
                      className="ops-rec-link"
                      aria-label={`Remediate finding ${item._title}`}
                    >
                      <span>Remediate</span>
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
                  ? "No priority remediations pending for the current scan. AI insights will appear after an AWS scan completes with Gemini security analysis."
                  : "AI remediation guidance will appear after your first cloud security scan."}
              </p>
            </div>
          )}
        </article>
      </section>

      {/* 6. RECENT CLOUD SCAN AUDIT & HISTORY */}
      <section
        className="ops-panel ops-scans-panel"
        aria-label="Recent cloud scan audit history"
      >
        <div className="ops-panel-heading">
          <div>
            <span className="ops-eyebrow">AUDIT &amp; EXECUTION HISTORY</span>
            <h2>Recent cloud scans</h2>
          </div>

          <Link className="ops-text-link" to="/history">
            <span>View all scan history</span>
            <ArrowRight size={13} aria-hidden="true" />
          </Link>
        </div>

        {history.length ? (
          <div className="ops-table-scroll">
            <table
              className="ops-findings-table ops-scans-table"
              aria-label="Recent cloud security scans"
            >
              <thead>
                <tr>
                  <th scope="col">Execution Time</th>
                  <th scope="col">Status</th>
                  <th scope="col">Posture Score</th>
                  <th scope="col">Findings Detected</th>
                  <th scope="col">Coverage</th>
                  <th scope="col">AWS Account</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {history.slice(0, 5).map((scan, index) => {
                  const scanTimestamp = getScanTimestamp(scan);
                  const scanId = scan._id || scan.id || `scan-${index}`;
                  const status = String(scan.status || "completed").toLowerCase();
                  const score =
                    scan.posture_score != null
                      ? Math.round(Number(scan.posture_score))
                      : scan.risk_score != null
                      ? Math.round(Number(scan.risk_score))
                      : null;
                  const findingsList = getScanFindings(scan) || [];
                  const critCount = findingsList.filter((f) => {
                    const s = String(f?.severity || "").toUpperCase();
                    return s === "CRITICAL" || s === "HIGH";
                  }).length;
                  const cov = scan.coverage || (scan.failed_regions?.length ? "PARTIAL" : "COMPLETE");

                  return (
                    <tr key={scanId}>
                      <td
                        className="ops-scan-time-cell"
                        title={scanTimestamp ? formatFullDateTime(scanTimestamp) : ""}
                      >
                        <strong>{scanTimestamp ? formatAge(scanTimestamp) : "—"}</strong>
                        {scanTimestamp && (
                          <span className="ops-cell-sub">
                            {formatFullDateTime(scanTimestamp)}
                          </span>
                        )}
                      </td>

                      <td>
                        <span className={`ops-status-badge is-${status}`}>
                          <span className="ops-status-dot" aria-hidden="true" />
                          <span>
                            {status === "completed"
                              ? "Completed"
                              : status === "running"
                              ? "Running"
                              : status === "failed"
                              ? "Failed"
                              : status}
                          </span>
                        </span>
                      </td>

                      <td>
                        {score != null ? (
                          <div className="ops-score-pill-wrap">
                            <span
                              className={`ops-score-pill ${
                                score >= 80
                                  ? "is-good"
                                  : score >= 50
                                  ? "is-medium"
                                  : "is-critical"
                              }`}
                            >
                              {score}/100
                            </span>
                            <span className="ops-score-level">
                              {scan.security_level || (score >= 80 ? "Good" : score >= 50 ? "Medium" : "Critical")}
                            </span>
                          </div>
                        ) : (
                          <span className="ops-cell-muted">—</span>
                        )}
                      </td>

                      <td>
                        <div className="ops-findings-cell">
                          <strong>{findingsList.length}</strong>
                          {critCount > 0 ? (
                            <span className="ops-crit-tag">
                              ({critCount} Critical/High)
                            </span>
                          ) : (
                            <span className="ops-clean-tag">(0 critical)</span>
                          )}
                        </div>
                      </td>

                      <td>
                        <span
                          className={`ops-coverage-pill is-${cov.toLowerCase()}`}
                        >
                          {cov}
                        </span>
                      </td>

                      <td className="ops-mono">
                        <code>
                          {maskAccountId(scan.account_id || connectedAccount?.aws_account_id)}
                        </code>
                      </td>

                      <td>
                        <Link
                          to="/history"
                          className="ops-row-action"
                          aria-label={`Inspect scan ${scanId}`}
                        >
                          <span>Inspect</span>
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
              {connectedAccount
                ? "No scan history available."
                : "Connect an AWS account to begin scanning and building execution history."}
            </span>
          </div>
        )}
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
 * Custom high-clarity dark tooltip for Recharts LineChart
 */
function CustomChartTooltip({ active, payload, label }) {
  if (!active || !payload || !payload.length) return null;
  return (
    <div className="ops-chart-tooltip">
      <div className="ops-tooltip-title">{label}</div>
      <div className="ops-tooltip-items">
        {payload.map((entry) => (
          <div key={entry.dataKey} className="ops-tooltip-row">
            <span
              className="ops-tooltip-dot"
              style={{ backgroundColor: entry.color }}
            />
            <span className="ops-tooltip-label">{entry.name}:</span>
            <strong className="ops-tooltip-val">{entry.value}</strong>
          </div>
        ))}
      </div>
    </div>
  );
}

/**
 * Custom high-clarity dark tooltip for Recharts PieChart (Severity Distribution)
 */
function CustomPieTooltip({ active, payload }) {
  if (!active || !payload || !payload.length) return null;
  const entry = payload[0];
  return (
    <div className="ops-chart-tooltip">
      <div className="ops-tooltip-title">{entry.name} Severity</div>
      <div className="ops-tooltip-row">
        <span
          className="ops-tooltip-dot"
          style={{ backgroundColor: entry.payload.color }}
        />
        <span className="ops-tooltip-label">Active findings:</span>
        <strong className="ops-tooltip-val">{entry.value}</strong>
      </div>
    </div>
  );
}

/**
 * Enhanced Enterprise Cybersecurity KPI Metric Card
 * Supports progress indicators, status badges, previous scan comparison,
 * segmented severity distribution bars, and real service breakdown chips.
 */
function EnhancedMetricCard({
  icon: Icon,
  title,
  value,
  suffix = "",
  statusBadge = null,
  statusBadgeColor = "neutral",
  progressPercent = null,
  progressColor = "emerald",
  delta = null,
  deltaText = "",
  deltaType = "neutral",
  segmentedData = null,
  miniCounters = null,
  serviceChips = null,
  metaLine = null,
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
      <div className="ops-metric-header">
        <span className="ops-metric-eyebrow">{title}</span>
        <div className={`ops-metric-icon-box is-${color}`} aria-hidden="true">
          <Icon size={16} />
        </div>
      </div>

      <div className="ops-metric-value-wrap">
        <span className="ops-metric-main-val">{value}</span>
        {suffix && <span className="ops-metric-suffix">{suffix}</span>}
        {statusBadge && (
          <span className={`kpi-status-badge is-${statusBadgeColor}`}>
            {statusBadge}
          </span>
        )}
      </div>

      {/* Progress Bar Track if applicable */}
      {progressPercent !== null && (
        <div className="kpi-progress-track" aria-hidden="true">
          <div
            className={`kpi-progress-fill is-${progressColor}`}
            style={{ width: `${Math.min(100, Math.max(0, progressPercent))}%` }}
          />
        </div>
      )}

      {/* Comparison Delta vs Previous Scan */}
      {deltaText && (
        <div className={`kpi-delta is-${deltaType}`}>
          {deltaType === "positive" ? (
            <TrendingUp size={11} aria-hidden="true" />
          ) : deltaType === "negative" ? (
            <TrendingDown size={11} aria-hidden="true" />
          ) : (
            <Minus size={11} aria-hidden="true" />
          )}
          <span>{deltaText}</span>
        </div>
      )}

      {/* Proportional Segmented Severity Bar */}
      {segmentedData && (
        <div className="kpi-segmented-bar" aria-hidden="true">
          {segmentedData.map((seg) => {
            const total = segmentedData.reduce((acc, curr) => acc + curr.count, 0) || 1;
            const pct = (seg.count / total) * 100;
            if (pct <= 0) return null;
            return (
              <span
                key={seg.key}
                className={`kpi-seg-${seg.key}`}
                style={{ width: `${pct}%`, backgroundColor: seg.color }}
                title={`${seg.key.toUpperCase()}: ${seg.count}`}
              />
            );
          })}
        </div>
      )}

      {/* Mini Severity Breakdown Chips */}
      {miniCounters && (
        <div className="kpi-sev-mini-row">
          {miniCounters.map((mc) => (
            <span key={mc.label} className="kpi-sev-mini-chip">
              <span className={`kpi-mini-dot is-${mc.color}`} aria-hidden="true" />
              <span>{mc.label}:</span>
              <strong>{mc.value}</strong>
            </span>
          ))}
        </div>
      )}

      {/* Supported Services Breakdown Chips */}
      {serviceChips && (
        <div className="kpi-service-mini-grid">
          {serviceChips.map((sc) => (
            <span key={sc.label} className="kpi-service-mini-chip">
              <span>{sc.label}</span>
              <strong>{sc.count}</strong>
            </span>
          ))}
        </div>
      )}

      {/* Metadata Line */}
      {metaLine && <div className="kpi-meta-row">{metaLine}</div>}

      <div className="ops-metric-footer">
        <span className="ops-metric-note-dot" aria-hidden="true" />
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
      aria-label="Loading dashboard data…"
    >
      <p className="visually-hidden">Loading dashboard data…</p>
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