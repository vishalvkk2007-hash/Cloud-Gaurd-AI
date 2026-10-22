import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Server,
  RefreshCw,
  Search,
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Shield,
  Activity,
  CheckCircle2,
  AlertCircle,
  HelpCircle,
  Clock,
  Layers,
  Network,
  Play,
  Square,
  RotateCw,
  X,
  Lock,
  Globe,
} from "lucide-react";
import {
  getAWSAccounts,
  getEC2Instances,
  getEC2Regions,
  controlEC2Instance,
  previewBulkEC2Action,
  executeBulkEC2Action,
} from "../services/awsService";
import "./EC2Instances.css";

const STANDARD_AWS_REGIONS = [
  { id: "all", name: "All Regions (Multi-Region Discovery)" },
  { id: "ap-south-1", name: "Asia Pacific (Mumbai) - ap-south-1" },
  { id: "us-east-1", name: "US East (N. Virginia) - us-east-1" },
  { id: "us-east-2", name: "US East (Ohio) - us-east-2" },
  { id: "us-west-1", name: "US West (N. California) - us-west-1" },
  { id: "us-west-2", name: "US West (Oregon) - us-west-2" },
  { id: "eu-west-1", name: "Europe (Ireland) - eu-west-1" },
  { id: "eu-central-1", name: "Europe (Frankfurt) - eu-central-1" },
  { id: "ap-southeast-1", name: "Asia Pacific (Singapore) - ap-southeast-1" },
  { id: "ap-northeast-1", name: "Asia Pacific (Tokyo) - ap-northeast-1" },
  { id: "sa-east-1", name: "South America (São Paulo) - sa-east-1" },
];

export default function EC2Instances() {
  const accountSelectId = useId();
  const regionSelectId = useId();
  const searchInputId = useId();
  const stateFilterId = useId();
  const confirmCheckId = useId();

  // Accounts state
  const [accounts, setAccounts] = useState([]);
  const [accountsLoading, setAccountsLoading] = useState(true);
  const [selectedAccountId, setSelectedAccountId] = useState("");

  // Regions state (dynamically fetched per customer account with standard fallback)
  const [availableRegions, setAvailableRegions] = useState(STANDARD_AWS_REGIONS);

  // Inventory state
  const [selectedRegion, setSelectedRegion] = useState("us-east-1");
  const [instances, setInstances] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [regionalScopeNotice, setRegionalScopeNotice] = useState("");
  const [regionalFailures, setRegionalFailures] = useState([]);
  const [coverage, setCoverage] = useState("COMPLETE");
  const [lastRefreshed, setLastRefreshed] = useState(null);

  // Pagination state
  const [nextToken, setNextToken] = useState(null);
  const [previousTokens, setPreviousTokens] = useState([]);
  const [currentToken, setCurrentToken] = useState(null);
  const [pageSize, setPageSize] = useState(20);

  // Search & filter
  const [searchTerm, setSearchTerm] = useState("");
  const [stateFilter, setStateFilter] = useState("all");

  // Action / Mutation Modal state
  const [actionModal, setActionModal] = useState({
    isOpen: false,
    instance: null,
    action: null, // "start" | "stop" | "reboot"
  });
  const [actionConfirmed, setActionConfirmed] = useState(false);
  const [actionExecuting, setActionExecuting] = useState(false);
  const [actionFeedback, setActionFeedback] = useState(null); // { type: 'success'|'error', message: '' }

  // Bulk Action Modal state (Start All / Stop All)
  const [bulkModal, setBulkModal] = useState({
    isOpen: false,
    action: null, // "start" | "stop"
    allRegions: false,
    previewLoading: false,
    previewData: null,
    previewError: null,
    executing: false,
    confirmed: false,
    allRegionsConfirmed: false,
    executionResult: null,
  });

  // Double-invocation & duplicate click prevention ref
  const isExecutingRef = useRef(false);

  // Stale request guard ref
  const latestRequestIdRef = useRef(0);

  // Transitional instance polling (bounded, read-only)
  const [transitionalPolling, setTransitionalPolling] = useState(false);
  const [pollAttempt, setPollAttempt] = useState(0);
  const transitionalPollCountRef = useRef(0);
  const transitionalPollTimeoutRef = useRef(null);
  const MAX_TRANSITIONAL_POLLS = 6;
  const TRANSITIONAL_POLL_INTERVAL_MS = 8000;

  // ============================================================
  // LOAD CONNECTED ACCOUNTS
  // ============================================================
  useEffect(() => {
    let isMounted = true;

    async function loadAccounts() {
      try {
        setAccountsLoading(true);
        const data = await getAWSAccounts();
        const accList = Array.isArray(data) ? data : [];

        if (!isMounted) return;
        setAccounts(accList);

        if (accList.length > 0) {
          const first = accList[0];
          const accId = first._id || first.aws_account_id || first.account;
          setSelectedAccountId(accId);
          setSelectedRegion(first.region || "ap-south-1");
        }
      } catch (err) {
        if (!isMounted) return;
        setError(
          err?.response?.data?.detail ||
            err?.message ||
            "Failed to load connected AWS accounts. Ensure your session is valid."
        );
      } finally {
        if (isMounted) {
          setAccountsLoading(false);
        }
      }
    }

    loadAccounts();

    return () => {
      isMounted = false;
    };
  }, []);

  // Currently selected account metadata
  const currentAccount = useMemo(() => {
    return (
      accounts.find(
        (a) =>
          String(a._id) === String(selectedAccountId) ||
          String(a.aws_account_id) === String(selectedAccountId) ||
          String(a.account) === String(selectedAccountId)
      ) || null
    );
  }, [accounts, selectedAccountId]);

  // Load available / enabled AWS regions for selected account dynamically
  useEffect(() => {
    let isCancelled = false;

    async function loadAccountRegions() {
      if (!selectedAccountId) return;
      try {
        const data = await getEC2Regions(selectedAccountId);
        if (isCancelled) return;
        if (Array.isArray(data?.regions) && data.regions.length > 0) {
          const formatted = [
            { id: "all", name: "All Regions (Multi-Region Discovery)" },
            ...data.regions.map((r) => ({
              id: r.id,
              name: r.name || r.id,
            })),
          ];
          setAvailableRegions(formatted);
        }
      } catch {
        // Fallback to standard maintained regions if discovery is unavailable or unpermitted
        if (!isCancelled) {
          setAvailableRegions(STANDARD_AWS_REGIONS);
        }
      }
    }

    loadAccountRegions();
    return () => {
      isCancelled = true;
    };
  }, [selectedAccountId]);

  // ============================================================
  // FETCH EC2 INVENTORY (RACE-CONDITION SAFE)
  // ============================================================
  const fetchInventory = useCallback(
    async (targetToken = null) => {
      if (!selectedAccountId) return;

      const targetAccountId = selectedAccountId;
      const requestId = ++latestRequestIdRef.current;
      setLoading(true);
      setError(null);

      try {
        const params = {
          region: selectedRegion,
          max_results: pageSize,
        };
        if (targetToken) {
          params.next_token = targetToken;
        }

        const data = await getEC2Instances(targetAccountId, params);

        if (
          requestId !== latestRequestIdRef.current ||
          targetAccountId !== selectedAccountId
        ) {
          return;
        }

        setInstances(Array.isArray(data.instances) ? data.instances : []);
        setTotalCount(data.total_count ?? (data.instances?.length || 0));
        setNextToken(data.next_token || null);
        setRegionalScopeNotice(data.regional_scope || "");
        setRegionalFailures(Array.isArray(data.regional_failures) ? data.regional_failures : []);
        setCoverage(data.coverage || "COMPLETE");
        setLastRefreshed(data.retrieved_at ? new Date(data.retrieved_at) : new Date());
      } catch (err) {
        if (
          requestId !== latestRequestIdRef.current ||
          targetAccountId !== selectedAccountId
        ) {
          return;
        }

        const status = err?.response?.status;
        const detail = err?.response?.data?.message || err?.response?.data?.detail;

        if (status === 403) {
          setError(
            detail ||
              "AWS Access Denied: The IAM role lacks ec2:DescribeInstances permission for this region."
          );
        } else if (status === 404) {
          setError(
            "Connected AWS Account not found or belongs to another organization."
          );
        } else if (status === 429) {
          setError(
            "AWS API rate limit exceeded. Please wait a moment and try refreshing."
          );
        } else {
          setError(
            detail ||
              err?.message ||
              "Failed to communicate with AWS EC2 service. Verify network connectivity."
          );
        }
        setInstances([]);
        setTotalCount(0);
        setNextToken(null);
      } finally {
        if (requestId === latestRequestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [selectedAccountId, selectedRegion, pageSize]
  );

  // Trigger fetch when account, region, or page size changes
  useEffect(() => {
    if (!selectedAccountId) return;
    if (transitionalPollTimeoutRef.current) {
      clearTimeout(transitionalPollTimeoutRef.current);
      transitionalPollTimeoutRef.current = null;
    }
    transitionalPollCountRef.current = 0;
    setPollAttempt(0);
    setTransitionalPolling(false);
    setCurrentToken(null);
    setPreviousTokens([]);
    fetchInventory(null);
  }, [selectedAccountId, selectedRegion, pageSize, fetchInventory]);

  // Handle Account Change
  const handleAccountChange = (e) => {
    const newId = e.target.value;
    setSelectedAccountId(newId);

    // Invalidate in-flight requests from the previous account
    latestRequestIdRef.current += 1;

    // Reset transitional polling timer, counter, and attempt state
    if (transitionalPollTimeoutRef.current) {
      clearTimeout(transitionalPollTimeoutRef.current);
      transitionalPollTimeoutRef.current = null;
    }
    transitionalPollCountRef.current = 0;
    setPollAttempt(0);
    setTransitionalPolling(false);

    // Prevent stale responses and clear previous account inventory immediately
    setInstances([]);
    setTotalCount(0);
    setNextToken(null);
    setCurrentToken(null);
    setPreviousTokens([]);
    setError(null);

    const targetAcc = accounts.find(
      (a) =>
        String(a._id) === String(newId) ||
        String(a.aws_account_id) === String(newId) ||
        String(a.account) === String(newId)
    );
    if (targetAcc?.region) {
      setSelectedRegion(targetAcc.region);
    }
  };

  // Pagination Handlers
  const handleNextPage = () => {
    if (!nextToken) return;
    setPreviousTokens((prev) => [...prev, currentToken]);
    setCurrentToken(nextToken);
    fetchInventory(nextToken);
  };

  const handlePrevPage = () => {
    if (previousTokens.length === 0) return;
    const newPrevTokens = [...previousTokens];
    const prevT = newPrevTokens.pop();
    setPreviousTokens(newPrevTokens);
    setCurrentToken(prevT);
    fetchInventory(prevT);
  };

  // Bounded read-only polling for transitional instances (e.g. "stopping", "pending")
  useEffect(() => {
    const hasTransitional = instances.some((inst) => {
      const s = (inst.state || "").toLowerCase();
      return s === "stopping" || s === "pending";
    });

    if (!hasTransitional) {
      if (transitionalPollTimeoutRef.current) {
        clearTimeout(transitionalPollTimeoutRef.current);
        transitionalPollTimeoutRef.current = null;
      }
      transitionalPollCountRef.current = 0;
      setPollAttempt(0);
      setTransitionalPolling(false);
      return;
    }

    if (transitionalPollCountRef.current >= MAX_TRANSITIONAL_POLLS) {
      setTransitionalPolling(false);
      return;
    }

    setTransitionalPolling(true);

    transitionalPollTimeoutRef.current = setTimeout(() => {
      if (!selectedAccountId) return;
      const nextCount = transitionalPollCountRef.current + 1;
      transitionalPollCountRef.current = nextCount;
      setPollAttempt(nextCount);
      // Read-only inventory refresh - never retries or resends mutation
      fetchInventory(currentToken);
    }, TRANSITIONAL_POLL_INTERVAL_MS);

    return () => {
      if (transitionalPollTimeoutRef.current) {
        clearTimeout(transitionalPollTimeoutRef.current);
      }
    };
  }, [instances, selectedAccountId, currentToken, fetchInventory]);

  // ============================================================
  // ACTION MODAL & EXECUTION (PHASE 2C)
  // ============================================================
  const openActionModal = (instance, action) => {
    if (actionExecuting || isExecutingRef.current) return;
    setActionModal({
      isOpen: true,
      instance,
      action,
    });
    setActionConfirmed(false);
  };

  const closeActionModal = () => {
    if (actionExecuting || isExecutingRef.current) return;
    setActionModal({
      isOpen: false,
      instance: null,
      action: null,
    });
    setActionConfirmed(false);
  };

  const handleExecuteAction = async () => {
    if (
      !actionModal.instance ||
      !actionModal.action ||
      !actionConfirmed ||
      actionExecuting ||
      isExecutingRef.current
    ) {
      return;
    }

    isExecutingRef.current = true;
    setActionExecuting(true);
    setActionFeedback(null);

    const inst = actionModal.instance;
    const action = actionModal.action;
    const region = inst.region || selectedRegion;

    try {
      const res = await controlEC2Instance(selectedAccountId, inst.instance_id, {
        action,
        region,
        confirmed: true,
      });

      setActionFeedback({
        type: "success",
        message:
          res.message ||
          `Successfully initiated ${action.toUpperCase()} on instance ${inst.instance_id}.`,
      });

      closeActionModal();

      // Reset poll counter so bounded read-only refresh monitors state until terminal
      transitionalPollCountRef.current = 0;
      setPollAttempt(0);

      // Refresh inventory to display updated state
      fetchInventory(currentToken);
    } catch (err) {
      const detail =
        err?.response?.data?.message ||
        err?.response?.data?.detail ||
        err?.message ||
        `Failed to execute ${action} on instance ${inst.instance_id}.`;

      setActionFeedback({
        type: "error",
        message: detail,
      });
    } finally {
      isExecutingRef.current = false;
      setActionExecuting(false);
    }
  };

  // ============================================================
  // BULK ACTIONS: PREVIEW & EXECUTION HANDLERS
  // ============================================================
  const loadBulkPreview = async (action, allRegionsFlag) => {
    try {
      setBulkModal((prev) => ({
        ...prev,
        previewLoading: true,
        previewError: null,
        confirmed: false,
        allRegionsConfirmed: false,
      }));
      const data = await previewBulkEC2Action(selectedAccountId, {
        action,
        region: selectedRegion,
        all_regions: allRegionsFlag,
      });
      setBulkModal((prev) => ({
        ...prev,
        previewLoading: false,
        previewData: data,
        previewError: null,
      }));
    } catch (err) {
      const detail =
        err?.response?.data?.message ||
        err?.response?.data?.detail ||
        err?.message ||
        "Failed to load bulk action preview.";
      setBulkModal((prev) => ({
        ...prev,
        previewLoading: false,
        previewError: detail,
      }));
    }
  };

  const handleOpenBulkModal = async (action) => {
    if (actionExecuting || bulkModal.executing || isExecutingRef.current || !selectedAccountId) return;
    const initialAllRegions = selectedRegion === "all";
    setBulkModal({
      isOpen: true,
      action,
      allRegions: initialAllRegions,
      previewLoading: true,
      previewData: null,
      previewError: null,
      executing: false,
      confirmed: false,
      allRegionsConfirmed: false,
      executionResult: null,
    });
    await loadBulkPreview(action, initialAllRegions);
  };

  const handleToggleAllRegions = async (e) => {
    const checked = e.target.checked;
    setBulkModal((prev) => ({
      ...prev,
      allRegions: checked,
      allRegionsConfirmed: false,
      confirmed: false,
    }));
    await loadBulkPreview(bulkModal.action, checked);
  };

  const closeBulkModal = () => {
    if (bulkModal.executing) return;
    setBulkModal({
      isOpen: false,
      action: null,
      allRegions: false,
      previewLoading: false,
      previewData: null,
      previewError: null,
      executing: false,
      confirmed: false,
      allRegionsConfirmed: false,
      executionResult: null,
    });
  };

  const handleExecuteBulkAction = async () => {
    if (
      !bulkModal.action ||
      !bulkModal.confirmed ||
      (bulkModal.allRegions && !bulkModal.allRegionsConfirmed) ||
      bulkModal.executing ||
      !bulkModal.previewData ||
      bulkModal.previewData.target_count === 0
    ) {
      return;
    }

    setBulkModal((prev) => ({ ...prev, executing: true }));

    try {
      const targetIds = bulkModal.previewData.targets.map((t) => t.instance_id);
      const res = await executeBulkEC2Action(selectedAccountId, {
        action: bulkModal.action,
        region: selectedRegion,
        all_regions: bulkModal.allRegions,
        confirmed: true,
        all_regions_confirmed: bulkModal.allRegionsConfirmed,
        target_instance_ids: targetIds,
        preview_token: bulkModal.previewData.preview_token,
      });

      setBulkModal((prev) => ({
        ...prev,
        executing: false,
        executionResult: res,
      }));

      setActionFeedback({
        type: res.status === "failed" ? "error" : "success",
        message:
          res.message ||
          `Bulk ${bulkModal.action.toUpperCase()} completed: ${res.succeeded_count} succeeded, ${res.failed_count} failed.`,
      });

      // Reset poll counter so bounded read-only refresh monitors state until terminal
      transitionalPollCountRef.current = 0;
      setPollAttempt(0);
      fetchInventory(currentToken);
    } catch (err) {
      const detail =
        err?.response?.data?.message ||
        err?.response?.data?.detail ||
        err?.message ||
        `Bulk execution failed for ${bulkModal.action}.`;
      setBulkModal((prev) => ({
        ...prev,
        executing: false,
        previewError: detail,
      }));
    }
  };

  // Local Filtered Instances
  const filteredInstances = useMemo(() => {
    return instances.filter((inst) => {
      const name = (inst.name || "").toLowerCase();
      const id = (inst.instance_id || "").toLowerCase();
      const privateIp = (inst.private_ip || "").toLowerCase();
      const publicIp = (inst.public_ip || "").toLowerCase();
      const type = (inst.instance_type || "").toLowerCase();
      const search = searchTerm.trim().toLowerCase();

      const matchesSearch =
        !search ||
        name.includes(search) ||
        id.includes(search) ||
        privateIp.includes(search) ||
        publicIp.includes(search) ||
        type.includes(search);

      const matchesState =
        stateFilter === "all" ||
        (inst.state || "").toLowerCase() === stateFilter.toLowerCase();

      return matchesSearch && matchesState;
    });
  }, [instances, searchTerm, stateFilter]);

  // Stats calculation
  const stats = useMemo(() => {
    let running = 0;
    let stopped = 0;
    let other = 0;

    instances.forEach((inst) => {
      const s = (inst.state || "").toLowerCase();
      if (s === "running") running++;
      else if (s === "stopped") stopped++;
      else other++;
    });

    return {
      total: instances.length,
      running,
      stopped,
      other,
    };
  }, [instances]);

  // State Badge Helper
  const renderStateBadge = (state) => {
    const s = (state || "unknown").toLowerCase();
    let badgeClass = "badge-neutral";
    let icon = <HelpCircle size={13} />;

    if (s === "running") {
      badgeClass = "badge-running";
      icon = <CheckCircle2 size={13} />;
    } else if (s === "stopped") {
      badgeClass = "badge-stopped";
      icon = <AlertCircle size={13} />;
    } else if (s === "pending" || s === "stopping") {
      badgeClass = "badge-transitional";
      icon = <Clock size={13} />;
    } else if (s === "terminated") {
      badgeClass = "badge-terminated";
      icon = <AlertTriangle size={13} />;
    }

    return (
      <span className={`ec2-state-badge ${badgeClass}`}>
        {icon}
        <span>{s.toUpperCase()}</span>
      </span>
    );
  };

  // ============================================================
  // RENDER UI
  // ============================================================
  return (
    <div className="ec2-inventory-page" role="main">
      {/* Page Header */}
      <header className="ec2-header">
        <div className="ec2-header-left">
          <div className="ec2-kicker">
            <Shield size={12} />
            <span>AWS CLOUD INFRASTRUCTURE MANAGEMENT</span>
          </div>
          <h1>EC2 Instances & Resource Controls</h1>
          <p>
            Secure, audited resource management with real-time posture
            inspection, Start, Stop, and Reboot controls for connected AWS accounts.
          </p>
        </div>

        <div className="ec2-header-actions">
          <div className="read-only-pill" title="Owner/Admin authorization enforced for mutations">
            <Lock size={12} />
            <span>Secure Role-Gated Controls</span>
          </div>

          <button
            type="button"
            className="ec2-bulk-btn bulk-start-btn"
            onClick={() => handleOpenBulkModal("start")}
            disabled={loading || accountsLoading || !selectedAccountId || actionExecuting || bulkModal.isOpen}
            title={`Preview and start all stopped EC2 instances in ${selectedRegion === "all" ? "all regions" : selectedRegion}`}
          >
            <Play size={13} fill="currentColor" />
            <span>Start All Stopped</span>
            {stats.stopped > 0 && <span className="bulk-badge-count count-stopped">{stats.stopped}</span>}
          </button>

          <button
            type="button"
            className="ec2-bulk-btn bulk-stop-btn"
            onClick={() => handleOpenBulkModal("stop")}
            disabled={loading || accountsLoading || !selectedAccountId || actionExecuting || bulkModal.isOpen}
            title={`Preview and stop all running EC2 instances in ${selectedRegion === "all" ? "all regions" : selectedRegion}`}
          >
            <Square size={13} fill="currentColor" />
            <span>Stop All Running</span>
            {stats.running > 0 && <span className="bulk-badge-count count-running">{stats.running}</span>}
          </button>

          <button
            type="button"
            className="ec2-refresh-btn"
            onClick={() => fetchInventory(currentToken)}
            disabled={loading || accountsLoading || !selectedAccountId}
            aria-label="Refresh EC2 Inventory"
          >
            <RefreshCw size={15} className={loading ? "spin" : ""} />
            <span>{loading ? "Refreshing..." : "Refresh"}</span>
          </button>
        </div>
      </header>

      {/* Account & Region Selector Bar */}
      <section className="ec2-controls-card" aria-label="Inventory Controls">
        <div className="ec2-control-group">
          <label htmlFor={accountSelectId} className="control-label">
            Connected AWS Account
          </label>
          <div className="select-wrapper">
            <select
              id={accountSelectId}
              value={selectedAccountId}
              onChange={handleAccountChange}
              disabled={accountsLoading || accounts.length === 0}
              className="ec2-select"
            >
              {accounts.length === 0 && (
                <option value="">No connected accounts found</option>
              )}
              {accounts.map((acc) => {
                const id = acc._id || acc.aws_account_id || acc.account;
                const name =
                  acc.account_name || acc.account || "AWS Account";
                const num = acc.aws_account_id || acc.account || "";
                return (
                  <option key={id} value={id}>
                    {name} {num ? `(${num})` : ""}
                  </option>
                );
              })}
            </select>
          </div>
        </div>

        <div className="ec2-control-group">
          <label htmlFor={regionSelectId} className="control-label">
            AWS Region
          </label>
          <div className="select-wrapper">
            <select
              id={regionSelectId}
              value={selectedRegion}
              onChange={(e) => setSelectedRegion(e.target.value)}
              disabled={loading || !selectedAccountId}
              className="ec2-select"
            >
              {availableRegions.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="ec2-control-group search-group">
          <label htmlFor={searchInputId} className="control-label">
            Filter Instances
          </label>
          <div className="ec2-search-input-wrap">
            <Search size={14} className="search-icon" />
            <input
              id={searchInputId}
              type="text"
              placeholder="Search by name, instance ID, IP..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="ec2-input"
            />
          </div>
        </div>

        <div className="ec2-control-group state-group">
          <label htmlFor={stateFilterId} className="control-label">
            State
          </label>
          <div className="select-wrapper">
            <select
              id={stateFilterId}
              value={stateFilter}
              onChange={(e) => setStateFilter(e.target.value)}
              className="ec2-select"
            >
              <option value="all">All States</option>
              <option value="running">Running</option>
              <option value="stopped">Stopped</option>
              <option value="pending">Pending</option>
              <option value="stopping">Stopping</option>
              <option value="terminated">Terminated</option>
            </select>
          </div>
        </div>
      </section>

      {/* Scope Notice Banner */}
      {regionalScopeNotice && !error && (
        <div className="ec2-scope-banner" role="note">
          <Layers size={15} />
          <span>{regionalScopeNotice}</span>
          {lastRefreshed && (
            <span className="last-refreshed">
              • Updated: {lastRefreshed.toLocaleTimeString()}
            </span>
          )}
          {transitionalPolling && (
            <span
              className="transitional-poll-status"
              style={{
                marginLeft: "10px",
                padding: "2px 8px",
                borderRadius: "6px",
                background: "rgba(251, 191, 36, 0.15)",
                color: "var(--accent-amber)",
                fontSize: "11px",
                fontWeight: "700",
                display: "inline-flex",
                alignItems: "center",
                gap: "5px",
              }}
            >
              <Clock size={12} />
              Monitoring transition ({pollAttempt}/{MAX_TRANSITIONAL_POLLS})...
            </span>
          )}
        </div>
      )}

      {/* Partial Regional Failure Notice */}
      {regionalFailures.length > 0 && !error && (
        <div
          className="ec2-scope-banner"
          role="alert"
          style={{
            background: "rgba(234, 179, 8, 0.12)",
            borderColor: "rgba(234, 179, 8, 0.35)",
            color: "#eab308",
          }}
        >
          <AlertTriangle size={15} style={{ flexShrink: 0 }} />
          <span>
            <strong>Partial Regional Discovery:</strong> Discovery succeeded in some regions, but encountered errors in {regionalFailures.length} region(s):{" "}
            {regionalFailures.map((f) => `${f.region} (${f.code || "Error"})`).join(", ")}.
          </span>
        </div>
      )}

      {/* Disconnected Account Alert Banner */}
      {currentAccount?.status === "disconnected" && (
        <div
          className="ec2-error-banner"
          role="alert"
          style={{ borderColor: "rgba(239, 68, 68, 0.4)" }}
        >
          <div className="error-icon-box">
            <AlertTriangle size={18} />
          </div>
          <div className="error-content">
            <h4>AWS Account Disconnected</h4>
            <p>
              Account "{currentAccount?.account_name || selectedAccountId}" is disconnected. Please reconnect or verify the account to query real-time AWS inventory.
            </p>
          </div>
          <Link
            to="/connect-aws"
            className="ec2-cta-btn"
            style={{ padding: "6px 14px", fontSize: "13px" }}
          >
            Reconnect Account
          </Link>
        </div>
      )}

      {/* Action Execution Feedback Alert */}
      {actionFeedback && (
        <div
          className={`ec2-feedback-banner ${
            actionFeedback.type === "success" ? "feedback-success" : "feedback-error"
          }`}
          role="status"
        >
          {actionFeedback.type === "success" ? (
            <CheckCircle2 size={18} className="feedback-icon" />
          ) : (
            <AlertTriangle size={18} className="feedback-icon" />
          )}
          <div className="feedback-content">
            <p>{actionFeedback.message}</p>
          </div>
          <button
            type="button"
            className="feedback-dismiss-btn"
            onClick={() => setActionFeedback(null)}
            aria-label="Dismiss feedback"
          >
            <X size={15} />
          </button>
        </div>
      )}

      {/* Error State Banner */}
      {error && (
        <div className="ec2-error-banner" role="alert">
          <div className="error-icon-box">
            <AlertTriangle size={18} />
          </div>
          <div className="error-content">
            <h4>Failed to Load EC2 Inventory</h4>
            <p>{error}</p>
          </div>
          <button
            type="button"
            className="error-retry-btn"
            onClick={() => fetchInventory(currentToken)}
          >
            Retry
          </button>
        </div>
      )}

      {/* Stats Summary Cards */}
      <section className="ec2-stats-grid" aria-label="Instance Statistics">
        <div className="ec2-stat-card total">
          <div className="stat-icon-wrapper">
            <Server size={20} />
          </div>
          <div className="stat-info">
            <span className="stat-label">Total Discovered</span>
            <span className="stat-value">{totalCount}</span>
          </div>
        </div>

        <div className="ec2-stat-card running">
          <div className="stat-icon-wrapper">
            <Activity size={20} />
          </div>
          <div className="stat-info">
            <span className="stat-label">Running Instances</span>
            <span className="stat-value">{stats.running}</span>
          </div>
        </div>

        <div className="ec2-stat-card stopped">
          <div className="stat-icon-wrapper">
            <AlertCircle size={20} />
          </div>
          <div className="stat-info">
            <span className="stat-label">Stopped</span>
            <span className="stat-value">{stats.stopped}</span>
          </div>
        </div>

        <div className="ec2-stat-card region">
          <div className="stat-icon-wrapper">
            <Network size={20} />
          </div>
          <div className="stat-info">
            <span className="stat-label">Active Region</span>
            <span className="stat-value text-region">{selectedRegion}</span>
          </div>
        </div>
      </section>

      {/* Main Table / Content Section */}
      <section className="ec2-table-card" aria-label="EC2 Instance List">
        {loading ? (
          <div className="ec2-loading-state" role="status">
            <RefreshCw size={28} className="spin" />
            <p>Querying AWS EC2 DescribeInstances in {selectedRegion}...</p>
            <span className="loading-sub">
              Fetching authorized instance details via STS assumed role
            </span>
          </div>
        ) : accounts.length === 0 && !accountsLoading ? (
          <div className="ec2-empty-state">
            <Server size={42} className="empty-icon" />
            <h3>No Connected AWS Accounts</h3>
            <p>
              Connect an AWS IAM Role first to view real-time resource inventory
              and execute authorized controls.
            </p>
            <Link to="/connect-aws" className="ec2-cta-btn">
              Connect AWS Account
            </Link>
          </div>
        ) : filteredInstances.length === 0 ? (
          <div className="ec2-empty-state">
            <Server size={42} className="empty-icon" />
            <h3>No EC2 Instances Found</h3>
            <p>
              {searchTerm || stateFilter !== "all"
                ? "No instances match your search or state filter."
                : `No EC2 instances exist in account "${
                    currentAccount?.account_name || selectedAccountId
                  }" within region "${selectedRegion}".`}
            </p>
            {(searchTerm || stateFilter !== "all") && (
              <button
                type="button"
                className="reset-filters-btn"
                onClick={() => {
                  setSearchTerm("");
                  setStateFilter("all");
                }}
              >
                Clear Filters
              </button>
            )}
          </div>
        ) : (
          <div className="table-responsive">
            <table className="ec2-table">
              <thead>
                <tr>
                  <th>Instance Name & ID</th>
                  <th>State</th>
                  <th>Type</th>
                  <th>Region / AZ</th>
                  <th>Private IP</th>
                  <th>Public IP</th>
                  <th>VPC & Subnet</th>
                  <th>Launch Time</th>
                  <th className="th-actions">Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredInstances.map((inst) => {
                  const hasName = Boolean(inst.name);
                  const state = (inst.state || "").toLowerCase();
                  const isRunning = state === "running";
                  const isStopped = state === "stopped";
                  const isTransitional = state === "pending" || state === "stopping";

                  return (
                    <tr key={inst.instance_id}>
                      <td className="cell-instance-identity">
                        <div className="identity-wrap">
                          <span
                            className={
                              hasName ? "instance-name" : "instance-name-missing"
                            }
                            title={hasName ? inst.name : "No Name tag assigned"}
                          >
                            {hasName ? inst.name : "unnamed-instance"}
                          </span>
                          <span className="instance-id-badge" title="AWS Instance ID">
                            {inst.instance_id}
                          </span>
                        </div>
                      </td>

                      <td className="cell-state">
                        {renderStateBadge(inst.state)}
                      </td>

                      <td className="cell-type">
                        <span className="type-badge">{inst.instance_type}</span>
                      </td>

                      <td className="cell-location">
                        <div className="location-wrap">
                          <span className="region-name">{inst.region}</span>
                          <span className="az-tag">
                            {inst.availability_zone || "-"}
                          </span>
                        </div>
                      </td>

                      <td className="cell-ip">
                        <code>{inst.private_ip || "-"}</code>
                      </td>

                      <td className="cell-ip">
                        {inst.public_ip ? (
                          <code className="public-ip-code">{inst.public_ip}</code>
                        ) : (
                          <span className="none-muted">None</span>
                        )}
                      </td>

                      <td className="cell-network">
                        <div className="network-wrap">
                          <span className="network-id" title="VPC ID">
                            {inst.vpc_id || "-"}
                          </span>
                          <span className="subnet-id" title="Subnet ID">
                            {inst.subnet_id || "-"}
                          </span>
                        </div>
                      </td>

                      <td className="cell-time">
                        <span className="time-text">
                          {inst.launch_time
                            ? new Date(inst.launch_time).toLocaleDateString(
                                undefined,
                                {
                                  month: "short",
                                  day: "numeric",
                                  year: "numeric",
                                  hour: "2-digit",
                                  minute: "2-digit",
                                }
                              )
                            : "-"}
                        </span>
                      </td>

                      {/* Mutation Control Actions */}
                      <td className="cell-actions">
                        <div className="instance-actions-btn-group">
                          {isStopped && (
                            <button
                              type="button"
                              className="action-btn btn-start"
                              onClick={() => openActionModal(inst, "start")}
                              disabled={actionExecuting}
                              title="Start EC2 Instance"
                              aria-label={`Start instance ${inst.instance_id}`}
                            >
                              <Play size={13} />
                              <span>Start</span>
                            </button>
                          )}

                          {isRunning && (
                            <>
                              <button
                                type="button"
                                className="action-btn btn-stop"
                                onClick={() => openActionModal(inst, "stop")}
                                disabled={actionExecuting}
                                title="Stop EC2 Instance"
                                aria-label={`Stop instance ${inst.instance_id}`}
                              >
                                <Square size={13} />
                                <span>Stop</span>
                              </button>
                              <button
                                type="button"
                                className="action-btn btn-reboot"
                                onClick={() => openActionModal(inst, "reboot")}
                                disabled={actionExecuting}
                                title="Reboot EC2 Instance"
                                aria-label={`Reboot instance ${inst.instance_id}`}
                              >
                                <RotateCw size={13} />
                                <span>Reboot</span>
                              </button>
                            </>
                          )}

                          {isTransitional && (
                            <span className="action-disabled-tag">
                              In Transition...
                            </span>
                          )}

                          {!isRunning && !isStopped && !isTransitional && (
                            <span className="action-disabled-tag">N/A</span>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Footer */}
        <div className="ec2-pagination-bar">
          <div className="pagination-info">
            <span>
              Showing <strong>{filteredInstances.length}</strong> of{" "}
              <strong>{totalCount}</strong> instances
            </span>
          </div>

          <div className="pagination-controls">
            <div className="page-size-selector">
              <label htmlFor="ec2-page-size-select">Per page:</label>
              <select
                id="ec2-page-size-select"
                value={pageSize}
                onChange={(e) => setPageSize(Number(e.target.value))}
                className="page-size-dropdown"
                disabled={loading}
              >
                <option value={10}>10</option>
                <option value={20}>20</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
              </select>
            </div>

            <button
              type="button"
              className="page-nav-btn"
              onClick={handlePrevPage}
              disabled={previousTokens.length === 0 || loading}
              aria-label="Previous Page"
            >
              <ChevronLeft size={16} />
              <span>Previous</span>
            </button>

            <button
              type="button"
              className="page-nav-btn"
              onClick={handleNextPage}
              disabled={!nextToken || loading}
              aria-label="Next Page"
            >
              <span>Next</span>
              <ChevronRight size={16} />
            </button>
          </div>
        </div>
      </section>

      {/* Explicit Confirmation Dialog Modal */}
      {actionModal.isOpen && actionModal.instance && (
        <div className="ec2-modal-overlay" role="dialog" aria-modal="true">
          <div className="ec2-modal-card">
            <div className="ec2-modal-header">
              <div className="modal-title-wrap">
                <AlertTriangle
                  size={20}
                  className={
                    actionModal.action === "stop"
                      ? "text-amber"
                      : actionModal.action === "start"
                      ? "text-emerald"
                      : "text-sky"
                  }
                />
                <h3>Confirm EC2 {actionModal.action?.toUpperCase()} Action</h3>
              </div>
              <button
                type="button"
                className="modal-close-btn"
                onClick={closeActionModal}
                disabled={actionExecuting}
                aria-label="Close dialog"
              >
                <X size={18} />
              </button>
            </div>

            <div className="ec2-modal-body">
              <p className="modal-description">
                You are about to execute an audited <strong>{actionModal.action?.toUpperCase()}</strong> action on the target AWS resource.
              </p>

              <div className="modal-context-box">
                <div className="context-row">
                  <span className="context-label">Instance Name:</span>
                  <span className="context-value">
                    {actionModal.instance.name || "unnamed-instance"}
                  </span>
                </div>
                <div className="context-row">
                  <span className="context-label">Instance ID:</span>
                  <span className="context-value mono">
                    {actionModal.instance.instance_id}
                  </span>
                </div>
                <div className="context-row">
                  <span className="context-label">AWS Account:</span>
                  <span className="context-value">
                    {currentAccount?.account_name || selectedAccountId} (
                    {currentAccount?.aws_account_id || currentAccount?.account || "-"}
                    )
                  </span>
                </div>
                <div className="context-row">
                  <span className="context-label">Region:</span>
                  <span className="context-value mono">
                    {actionModal.instance.region || selectedRegion}
                  </span>
                </div>
                <div className="context-row">
                  <span className="context-label">Current State:</span>
                  <span className="context-value">
                    {renderStateBadge(actionModal.instance.state)}
                  </span>
                </div>
              </div>

              <div className="modal-safety-notice">
                <Shield size={16} />
                <span>
                  This action requires Owner/Admin permissions and will be recorded in the tamper-evident audit log with actor identity and outcome verification.
                </span>
              </div>

              <div className="modal-confirm-checkbox-wrap">
                <input
                  id={confirmCheckId}
                  type="checkbox"
                  checked={actionConfirmed}
                  onChange={(e) => setActionConfirmed(e.target.checked)}
                  disabled={actionExecuting}
                  className="modal-checkbox"
                />
                <label htmlFor={confirmCheckId} className="modal-checkbox-label">
                  I confirm that I want to <strong>{actionModal.action}</strong> instance{" "}
                  <code>{actionModal.instance.instance_id}</code> in{" "}
                  <code>{actionModal.instance.region || selectedRegion}</code>.
                </label>
              </div>
            </div>

            <div className="ec2-modal-footer">
              <button
                type="button"
                className="modal-btn-cancel"
                onClick={closeActionModal}
                disabled={actionExecuting}
              >
                Cancel
              </button>
              <button
                type="button"
                className={`modal-btn-execute ${
                  actionModal.action === "stop"
                    ? "btn-modal-stop"
                    : actionModal.action === "start"
                    ? "btn-modal-start"
                    : "btn-modal-reboot"
                }`}
                onClick={handleExecuteAction}
                disabled={!actionConfirmed || actionExecuting}
              >
                {actionExecuting ? (
                  <>
                    <RefreshCw size={14} className="spin" />
                    <span>Executing...</span>
                  </>
                ) : (
                  <span>
                    Execute {actionModal.action?.toUpperCase()}
                  </span>
                )}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* BULK ACTION PREVIEW & EXECUTION MODAL                    */}
      {/* ======================================================== */}
      {bulkModal.isOpen && (
        <div className="ec2-modal-backdrop" onClick={closeBulkModal}>
          <div
            className="ec2-modal-card bulk-modal-card"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-modal="true"
            aria-labelledby="bulk-modal-title"
          >
            <div className="ec2-modal-header">
              <div className="modal-title-wrap">
                <span className={`modal-badge ${bulkModal.action === "start" ? "badge-running" : "badge-stopped"}`}>
                  {bulkModal.action === "start" ? <Play size={13} fill="currentColor" /> : <Square size={13} fill="currentColor" />}
                  <span>{bulkModal.action?.toUpperCase()} ALL INSTANCES</span>
                </span>
                <h3 id="bulk-modal-title">
                  {bulkModal.action === "start" ? "Start All Stopped EC2 Instances" : "Stop All Running EC2 Instances"}
                </h3>
              </div>
              <button
                type="button"
                className="modal-close-btn"
                onClick={closeBulkModal}
                disabled={bulkModal.executing}
                aria-label="Close modal"
              >
                <X size={16} />
              </button>
            </div>

            <div className="ec2-modal-body bulk-modal-body">
              {/* Scope & Mode Bar */}
              <div className="bulk-scope-bar">
                <div className="scope-item">
                  <span className="scope-label">Account:</span>
                  <strong>{currentAccount?.account_name || selectedAccountId}</strong>
                  <span className="scope-sub">({currentAccount?.aws_account_id || selectedAccountId})</span>
                </div>
                <div className="scope-item">
                  <span className="scope-label">Target Region:</span>
                  <strong>
                    {bulkModal.allRegions
                      ? "All Discovered Regions (Multi-Region)"
                      : selectedRegion === "all"
                      ? "All Discovered Regions"
                      : selectedRegion}
                  </strong>
                </div>
                <div className="scope-toggle-item">
                  <label className="all-regions-toggle-label">
                    <input
                      type="checkbox"
                      checked={bulkModal.allRegions}
                      onChange={handleToggleAllRegions}
                      disabled={bulkModal.executing || !!bulkModal.executionResult}
                    />
                    <Globe size={13} />
                    <span>All Regions Mode</span>
                  </label>
                </div>
              </div>

              {/* Inaccessible regions banner */}
              {bulkModal.previewData?.inaccessible_regions?.length > 0 && (
                <div className="bulk-warning-banner" role="alert">
                  <AlertTriangle size={15} />
                  <div>
                    <strong>Inaccessible Regions Detected:</strong>{" "}
                    {bulkModal.previewData.inaccessible_regions.map((r) => `${r.region} (${r.code})`).join(", ")}. These regions will be skipped.
                  </div>
                </div>
              )}

              {/* All Regions Multi-Region Notice */}
              {bulkModal.allRegions && (
                <div className="bulk-multi-region-banner" role="alert">
                  <Globe size={15} />
                  <div>
                    <strong>Multi-Region Scope Enabled:</strong> This will discover and evaluate eligible instances across all enabled AWS regions in your account. A separate explicit confirmation is required before execution.
                  </div>
                </div>
              )}

              {/* Loading Preview */}
              {bulkModal.previewLoading && (
                <div className="bulk-loading-preview">
                  <RefreshCw size={24} className="spin" />
                  <p>Discovering instances and generating pre-state verification...</p>
                </div>
              )}

              {/* Error Loading Preview */}
              {bulkModal.previewError && (
                <div className="ec2-error-banner" role="alert">
                  <AlertTriangle size={18} />
                  <div className="error-content">
                    <h4>Preview Failed</h4>
                    <p>{bulkModal.previewError}</p>
                  </div>
                  <button
                    type="button"
                    className="error-retry-btn"
                    onClick={() => loadBulkPreview(bulkModal.action, bulkModal.allRegions)}
                  >
                    Retry Preview
                  </button>
                </div>
              )}

              {/* Preview Content */}
              {!bulkModal.previewLoading && !bulkModal.previewError && !bulkModal.executionResult && bulkModal.previewData && (
                <>
                  {/* Summary Metric Chips */}
                  <div className="bulk-preview-summary-grid">
                    <div className="bulk-summary-chip target-chip">
                      <span className="chip-label">Eligible Targets</span>
                      <span className="chip-value">{bulkModal.previewData.target_count}</span>
                    </div>
                    <div className="bulk-summary-chip skipped-chip">
                      <span className="chip-label">Skipped (Ineligible)</span>
                      <span className="chip-value">{bulkModal.previewData.skipped_count}</span>
                    </div>
                    <div className="bulk-summary-chip limit-chip">
                      <span className="chip-label">Batch Limit</span>
                      <span className="chip-value">{bulkModal.previewData.batch_limit}</span>
                    </div>
                  </div>

                  {bulkModal.previewData.batch_limit_exceeded && (
                    <div className="bulk-warning-banner" role="note">
                      <AlertTriangle size={14} />
                      <span>
                        Target count exceeded safe batch limit ({bulkModal.previewData.batch_limit}). Mutations will be bounded to the first {bulkModal.previewData.batch_limit} instances.
                      </span>
                    </div>
                  )}

                  {/* Targets Table / List */}
                  <div className="bulk-section-header">
                    <h4>Target Instances ({bulkModal.previewData.target_count})</h4>
                    <span className="section-sub">
                      These instances will be transitioned to {bulkModal.action === "start" ? "running" : "stopped"}.
                    </span>
                  </div>

                  {bulkModal.previewData.target_count === 0 ? (
                    <div className="bulk-empty-preview">
                      <CheckCircle2 size={24} />
                      <p>
                        No eligible {bulkModal.action}able instances found in this scope. All instances are already in the target state or are in an ineligible/transitional state.
                      </p>
                    </div>
                  ) : (
                    <div className="bulk-table-container">
                      <table className="bulk-preview-table">
                        <thead>
                          <tr>
                            <th>Instance ID</th>
                            <th>Name</th>
                            <th>Region</th>
                            <th>Current State</th>
                            <th>Target State</th>
                          </tr>
                        </thead>
                        <tbody>
                          {bulkModal.previewData.targets.map((t) => (
                            <tr key={`${t.region}-${t.instance_id}`}>
                              <td><code>{t.instance_id}</code></td>
                              <td><strong>{t.name}</strong></td>
                              <td><span className="region-tag">{t.region}</span></td>
                              <td>{renderStateBadge(t.current_state)}</td>
                              <td>
                                <span className={`ec2-state-badge ${bulkModal.action === "start" ? "badge-running" : "badge-stopped"}`}>
                                  {bulkModal.action === "start" ? <CheckCircle2 size={12} /> : <AlertCircle size={12} />}
                                  <span>{bulkModal.action === "start" ? "RUNNING" : "STOPPED"}</span>
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {/* Skipped Table / List */}
                  {bulkModal.previewData.skipped_count > 0 && (
                    <details className="bulk-skipped-details">
                      <summary>
                        <span>Skipped Ineligible Instances ({bulkModal.previewData.skipped_count})</span>
                      </summary>
                      <div className="bulk-table-container" style={{ marginTop: "10px" }}>
                        <table className="bulk-preview-table">
                          <thead>
                            <tr>
                              <th>Instance ID</th>
                              <th>Name</th>
                              <th>Region</th>
                              <th>Current State</th>
                              <th>Reason Skipped</th>
                            </tr>
                          </thead>
                          <tbody>
                            {bulkModal.previewData.skipped.map((s, idx) => (
                              <tr key={`${s.instance_id}-${idx}`}>
                                <td><code>{s.instance_id}</code></td>
                                <td>{s.name}</td>
                                <td><span className="region-tag">{s.region}</span></td>
                                <td>{renderStateBadge(s.current_state)}</td>
                                <td className="skipped-reason-cell">{s.reason}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </details>
                  )}

                  {/* Confirmation Checks */}
                  {bulkModal.previewData.target_count > 0 && (
                    <div className="bulk-confirmations-box">
                      {bulkModal.allRegions && (
                        <label className="bulk-confirm-checkbox all-regions-confirm">
                          <input
                            type="checkbox"
                            checked={bulkModal.allRegionsConfirmed}
                            onChange={(e) =>
                              setBulkModal((prev) => ({ ...prev, allRegionsConfirmed: e.target.checked }))
                            }
                            disabled={bulkModal.executing}
                          />
                          <span>
                            <strong>Multi-Region Confirmation:</strong> I explicitly authorize mutating instances across all discovered regions in AWS account <code>{currentAccount?.aws_account_id || selectedAccountId}</code>.
                          </span>
                        </label>
                      )}

                      <label className="bulk-confirm-checkbox">
                        <input
                          type="checkbox"
                          checked={bulkModal.confirmed}
                          onChange={(e) =>
                            setBulkModal((prev) => ({ ...prev, confirmed: e.target.checked }))
                          }
                          disabled={bulkModal.executing}
                        />
                        <span>
                          I confirm that I want to <strong>{bulkModal.action?.toUpperCase()}</strong> these{" "}
                          <strong>{bulkModal.previewData.target_count}</strong> instance(s). Bounded concurrency and per-instance state verification will be enforced.
                        </span>
                      </label>
                    </div>
                  )}
                </>
              )}

              {/* Execution Progress & Results Display */}
              {bulkModal.executionResult && (
                <div className="bulk-results-view">
                  <div className={`bulk-result-banner banner-${bulkModal.executionResult.status}`}>
                    {bulkModal.executionResult.status === "success" && <CheckCircle2 size={24} />}
                    {bulkModal.executionResult.status === "partial_success" && <AlertTriangle size={24} />}
                    {bulkModal.executionResult.status === "failed" && <AlertCircle size={24} />}
                    <div>
                      <h4>
                        {bulkModal.executionResult.status === "success" && "Bulk Action Completed Successfully"}
                        {bulkModal.executionResult.status === "partial_success" && "Bulk Action Completed with Partial Failures"}
                        {bulkModal.executionResult.status === "failed" && "Bulk Action Failed"}
                      </h4>
                      <p>{bulkModal.executionResult.message}</p>
                    </div>
                  </div>

                  <div className="bulk-results-breakdown">
                    <div className="bulk-table-container">
                      <table className="bulk-preview-table">
                        <thead>
                          <tr>
                            <th>Instance ID</th>
                            <th>Name</th>
                            <th>Region</th>
                            <th>Outcome</th>
                            <th>State Transition</th>
                            <th>Error Details</th>
                          </tr>
                        </thead>
                        <tbody>
                          {bulkModal.executionResult.results?.map((r) => (
                            <tr key={`${r.region}-${r.instance_id}`}>
                              <td><code>{r.instance_id}</code></td>
                              <td><strong>{r.name}</strong></td>
                              <td><span className="region-tag">{r.region}</span></td>
                              <td>
                                <span className={`result-pill pill-${r.status}`}>
                                  {r.status.toUpperCase()}
                                </span>
                              </td>
                              <td>
                                {r.previous_state} → <strong>{r.current_state}</strong>
                              </td>
                              <td className="result-error-cell">{r.error || "None"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}
            </div>

            <div className="ec2-modal-footer">
              <button
                type="button"
                className="modal-btn-cancel"
                onClick={closeBulkModal}
                disabled={bulkModal.executing}
              >
                {bulkModal.executionResult ? "Close" : "Cancel"}
              </button>

              {!bulkModal.executionResult && (
                <button
                  type="button"
                  className={`modal-btn-execute ${
                    bulkModal.action === "start" ? "btn-modal-start" : "btn-modal-stop"
                  }`}
                  onClick={handleExecuteBulkAction}
                  disabled={
                    bulkModal.previewLoading ||
                    !bulkModal.previewData ||
                    bulkModal.previewData.target_count === 0 ||
                    !bulkModal.confirmed ||
                    (bulkModal.allRegions && !bulkModal.allRegionsConfirmed) ||
                    bulkModal.executing
                  }
                >
                  {bulkModal.executing ? (
                    <>
                      <RefreshCw size={14} className="spin" />
                      <span>Executing with bounded concurrency...</span>
                    </>
                  ) : (
                    <>
                      {bulkModal.action === "start" ? <Play size={13} fill="currentColor" /> : <Square size={13} fill="currentColor" />}
                      <span>
                        {bulkModal.action === "start" ? "Start" : "Stop"}{" "}
                        {bulkModal.previewData?.target_count ? `${bulkModal.previewData.target_count} Instances` : "Instances"}
                      </span>
                    </>
                  )}
                </button>
              )}

              {bulkModal.executionResult && (
                <button
                  type="button"
                  className="modal-btn-execute btn-modal-done"
                  onClick={() => {
                    closeBulkModal();
                    fetchInventory(currentToken);
                  }}
                >
                  <span>Done & Refresh Inventory</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
