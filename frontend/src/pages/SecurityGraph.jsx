import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  CircleDot,
  Cloud,
  Copy,
  Database,
  ExternalLink,
  Eye,
  GitBranch,
  Info,
  KeyRound,
  Layers3,
  Maximize2,
  Minus,
  Network,
  Plus,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Target,
  User,
  Users,
  X,
  Zap,
} from "lucide-react";

import api from "../services/api";

import {
  LAYER_DEFINITIONS,
  NODE_WIDTH,
  NODE_HEIGHT,
  RELATIONSHIP_COLORS,
  buildGraphLayout,
  compact,
  computeEdgePath,
  extractAccountId,
  filterGraphData,
  fitToViewport,
  formatDate,
  getArray,
  getEdgeSource,
  getEdgeTarget,
  getEdgeType,
  getEvidence,
  getNodeId,
  getNodeName,
  getNodeService,
  getNodeType,
  getRelationshipColor,
  getSeverity,
  getSeverityClass,
  isFindingNode,
  isVerifiedEdge,
  isVpcSubnetRelated,
  number,
  text,
  upper,
} from "./graphLayout.js";

import "./SecurityGraph.css";
import AttackSimulationPanel from "../components/AttackSimulationPanel";

// ============================================================
// CONSTANTS & ICONS
// ============================================================

const GRAPH_API = "/security-graph";

const NODE_ICONS = {
  INTERNET: Cloud,
  PUBLIC_INTERNET: Cloud,
  AWS_ACCOUNT: Shield,
  EC2: Server,
  EC2_INSTANCE: Server,
  SECURITY_GROUP: ShieldCheck,
  EC2_SECURITY_GROUP: ShieldCheck,
  IAM_ROLE: KeyRound,
  IAM_POLICY: KeyRound,
  IAM_USER: User,
  IAM_USER_POLICY: KeyRound,
  LAMBDA: Zap,
  LAMBDA_FUNCTION: Zap,
  RDS: Database,
  RDS_DATABASE: Database,
  VPC: Network,
  SUBNET: Network,
  INTERNET_GATEWAY: Cloud,
  ROUTE_TABLE: Network,
  FINDING: AlertTriangle,
  RESOURCE: Layers3,
};

function getNodeIcon(type) {
  return NODE_ICONS[type] || Layers3;
}


// ============================================================
// COMPONENT
// ============================================================

function SecurityGraph() {
  // ----------------------------------------------------------
  // DATA
  // ----------------------------------------------------------

  const [graph, setGraph] =
    useState(null);

  const [summary, setSummary] =
    useState(null);

  const [attackPaths, setAttackPaths] =
    useState([]);

  const [analysis, setAnalysis] =
    useState(null);

  const [accountId, setAccountId] =
    useState("");

  const [correlation, setCorrelation] =
    useState(null);

  const [correlationLoading, setCorrelationLoading] =
    useState(false);

  const [correlationError, setCorrelationError] =
    useState("");

  const correlationRequestRef =
    useRef(0);

  // ----------------------------------------------------------
  // UI
  // ----------------------------------------------------------

  const [loading, setLoading] =
    useState(true);

  const [refreshing, setRefreshing] =
    useState(false);

  const [error, setError] =
    useState("");

  const [activeTab, setActiveTab] =
    useState("overview");

  const [searchQuery, setSearchQuery] =
    useState("");

  const [serviceFilter, setServiceFilter] =
    useState("ALL");

  const [accountFilter, setAccountFilter] =
    useState("ALL");

  const [regionFilter, setRegionFilter] =
    useState("ALL");

  const [severityFilter, setSeverityFilter] =
    useState("ALL");

  const [showFindings, setShowFindings] =
    useState(false);

  const [verifiedOnly, setVerifiedOnly] =
    useState(true);

  const [selectedAttackPathIndex, setSelectedAttackPathIndex] =
    useState(0);

  const [selectedNode, setSelectedNode] =
    useState(null);

  const [selectedEdge, setSelectedEdge] =
    useState(null);

  const [zoom, setZoom] =
    useState(0.85);

  const [pan, setPan] =
    useState({
      x: 0,
      y: 0,
    });

  const [isDraggingState, setIsDraggingState] =
    useState(false);

  const canvasRef =
    useRef(null);

  const isDraggingRef =
    useRef(false);

  const dragStartRef =
    useRef({ x: 0, y: 0 });

  // ----------------------------------------------------------
  // LOAD GRAPH
  // ----------------------------------------------------------

  const loadGraph =
    useCallback(
      async (
        silent = false
      ) => {
        if (!silent) {
          setLoading(true);
        }

        setRefreshing(true);
        setError("");

        try {
          const [
            graphResponse,
            attackResponse,
            summaryResponse,
          ] =
            await Promise.all([
              api.get(
                `${GRAPH_API}/`
              ),

              api.get(
                `${GRAPH_API}/attack-paths`
              ),

              api.get(
                `${GRAPH_API}/summary`
              ),
            ]);

          const graphData =
            graphResponse?.data?.graph ||
            graphResponse?.data ||
            {};

          const attackData =
            attackResponse?.data ||
            {};

          const summaryData =
            summaryResponse?.data ||
            {};

          // --------------------------------------------------
          // GRAPH
          // --------------------------------------------------

          setGraph(
            graphData
          );

          // --------------------------------------------------
          // SUMMARY
          //
          // IMPORTANT:
          // Backend summary is authoritative for security
          // indicators.
          // --------------------------------------------------

          setSummary(
            summaryData?.summary ||
              {}
          );

          // --------------------------------------------------
          // ATTACK PATHS
          // --------------------------------------------------

          setAttackPaths(
            Array.isArray(
              attackData?.attack_paths
            )
              ? attackData.attack_paths
              : []
          );

          // --------------------------------------------------
          // ANALYSIS
          // --------------------------------------------------

          setAnalysis(
            attackData?.analysis ||
              graphData?.analysis ||
              summaryData?.analysis ||
              null
          );

          // Resolve the CloudGuardAI account identity used by the
          // correlation API. Never guess across tenants/accounts.
          let resolvedAccountId = extractAccountId(
            graphData,
            summaryData,
            graphData?.account,
            summaryData?.account,
            graphData?.metadata,
            summaryData?.metadata
          );

          // The persisted graph uses account_id for the REAL AWS account
          // number. Correlation needs CloudGuardAI's internal account ID.
          // Resolve it through the tenant-scoped /aws/accounts endpoint.
          const resolvedLooksLikeAwsId = /^\d{12}$/.test(
            text(resolvedAccountId)
          );

          // If the graph only exposes the real AWS account number, it is
          // still a valid correlation identifier. The backend resolves it
          // tenant-safely via get_account_by_aws_id(). Only perform the
          // account-list lookup when no usable identifier is available.
          if (!resolvedAccountId) {
            try {
              const accountsResponse =
                await api.get("/aws/accounts");

              const accounts =
                Array.isArray(accountsResponse?.data)
                  ? accountsResponse.data
                  : Array.isArray(accountsResponse?.data?.accounts)
                    ? accountsResponse.data.accounts
                    : [];

              const graphAwsAccountId = text(
                graphData?.aws_account_id ||
                  graphData?.awsAccountId ||
                  summaryData?.aws_account_id ||
                  summaryData?.awsAccountId
              );

              const matchingAccount =
                graphAwsAccountId
                  ? accounts.find((account) => {
                      const awsId = text(
                        account?.aws_account_id ||
                          account?.awsAccountId ||
                          account?.aws_id
                      );

                      return (
                        awsId &&
                        graphAwsAccountId === awsId
                      );
                    })
                  : null;

              resolvedAccountId = text(
                matchingAccount?._id ||
                  matchingAccount?.id ||
                  matchingAccount?.account_id
              );
            } catch (accountError) {
              console.warn(
                "Unable to resolve AWS account for security correlation:",
                accountError
              );
            }
          }

          setAccountId(resolvedAccountId);
          setCorrelation(null);
          setCorrelationError("");
        } catch (err) {
          console.error(
            "Security graph loading error:",
            err
          );

          const status =
            err?.response?.status;

          if (status === 401) {
            setError(
              "Your session has expired. Please sign in again."
            );
          } else if (
            status === 403
          ) {
            setError(
              "You do not have permission to view this security graph."
            );
          } else {
            setError(
              err?.response?.data
                ?.detail ||
                "Unable to load the security graph."
            );
          }
        } finally {
          setLoading(false);
          setRefreshing(false);
        }
      },
      []
    );

  // ----------------------------------------------------------
  // INITIAL LOAD
  // ----------------------------------------------------------

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  // ============================================================
  // NORMALIZED GRAPH DATA
  // ============================================================

  const rawNodes =
    useMemo(
      () =>
        getArray(
          graph?.nodes
        ),
      [graph]
    );

  const rawEdges =
    useMemo(
      () =>
        getArray(
          graph?.relationships ||
            graph?.edges
        ),
      [graph]
    );

  // ============================================================
  // FILTER OPTIONS (SERVICES, ACCOUNTS, REGIONS)
  // ============================================================

  const services = useMemo(() => {
    const set = new Set();
    rawNodes.forEach((node) => {
      const service = getNodeService(node);
      if (service) set.add(service);
    });
    return ["ALL", ...Array.from(set).sort()];
  }, [rawNodes]);

  const accounts = useMemo(() => {
    const set = new Set();
    rawNodes.forEach((node) => {
      const acc = text(
        node?.account_id ||
          node?.accountId ||
          node?.aws_account_id ||
          node?.awsAccountId
      );
      if (acc) set.add(acc);
    });
    return ["ALL", ...Array.from(set).sort()];
  }, [rawNodes]);

  const regions = useMemo(() => {
    const set = new Set();
    rawNodes.forEach((node) => {
      const reg = text(node?.region || node?.metadata?.region);
      if (reg) set.add(reg);
    });
    return ["ALL", ...Array.from(set).sort()];
  }, [rawNodes]);

  const severities = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"];

  // ============================================================
  // COUNTS PER INVESTIGATION VIEW
  // ============================================================

  const overviewCount = useMemo(() => {
    return rawNodes.filter((n) => !isFindingNode(n)).length;
  }, [rawNodes]);

  const vpcSubnetCount = useMemo(() => {
    return rawNodes.filter((n) => isVpcSubnetRelated(n, rawEdges)).length;
  }, [rawNodes, rawEdges]);

  const selectedAttackPath = useMemo(() => {
    if (!attackPaths || attackPaths.length === 0) return null;
    return attackPaths[selectedAttackPathIndex] || attackPaths[0];
  }, [attackPaths, selectedAttackPathIndex]);

  // ============================================================
  // FILTERED GRAPH & DAG LAYOUT
  // ============================================================

  const filteredGraph = useMemo(() => {
    return filterGraphData({
      nodes: rawNodes,
      edges: rawEdges,
      mode: activeTab,
      searchQuery,
      serviceFilter,
      accountFilter,
      regionFilter,
      severityFilter,
      showFindings:
        activeTab === "full-graph"
          ? showFindings
          : activeTab === "overview"
            ? showFindings
            : true,
      verifiedOnly,
      selectedAttackPath,
    });
  }, [
    rawNodes,
    rawEdges,
    activeTab,
    searchQuery,
    serviceFilter,
    accountFilter,
    regionFilter,
    severityFilter,
    showFindings,
    verifiedOnly,
    selectedAttackPath,
  ]);

  const layout = useMemo(
    () => buildGraphLayout(filteredGraph.nodes, filteredGraph.edges),
    [filteredGraph.nodes, filteredGraph.edges]
  );

  const attackPathNodeIds = filteredGraph.attackPathNodeIds;
  const attackPathEdgeKeys = filteredGraph.attackPathEdgeKeys;

  // ============================================================
  // GRAPH STATISTICS
  // ============================================================

  const graphNodeCount =
    number(
      summary?.node_count,
      rawNodes.length
    );

  const graphEdgeCount =
    number(
      summary?.edge_count,
      rawEdges.length
    );

  const findingCount =
    number(
      summary?.finding_count,
      rawNodes.filter(
        isFindingNode
      ).length
    );

  // ----------------------------------------------------------
  // IMPORTANT:
  // These come directly from backend summary.
  // ----------------------------------------------------------

  const internetExposed =
    number(
      summary?.internet_exposed_nodes,
      0
    );

  const privilegeRisk =
    number(
      summary?.privilege_escalation_nodes,
      0
    );

  const lateralMovement =
    number(
      summary?.lateral_movement_nodes,
      0
    );

  const backendAttackPathCount =
    number(
      summary?.attack_path_count,
      attackPaths.length
    );

  const verifiedRelationshipCount =
    number(
      analysis?.relationships?.verified_edge_count,
      graph?.relationship_count ??
        rawEdges.filter(
          isVerifiedEdge
        ).length
    );

  // ============================================================
  // DISCOVERY STATE
  // ============================================================

  const discoveryComplete =
    analysis?.discovery
      ?.complete ??
    analysis?.discovery_complete ??
    graph?.discovery
      ?.complete ??
    true;

  const graphSource =
    text(
      analysis?.graph_source ||
        graph?.graph_source ||
        "scan_level_security_graph"
    );

  const graphSchemaVersion =
    text(
      analysis
        ?.scan_graph_schema_version ||
        graph
          ?.graph_schema_version ||
        "2.0"
    );

  const engineVersion =
    text(
      analysis
        ?.graph_engine_version ||
        graph?.graph_engine_version ||
        "2.2"
    );

  const deterministic =
    analysis?.deterministic !==
      false;

  const verifiedEdgesOnly =
    analysis
      ?.verified_edges_only !==
      false;

  // ============================================================
  // VIEWPORT FITTING & PAN/ZOOM HANDLERS
  // ============================================================

  const resetView = useCallback(() => {
    if (canvasRef.current) {
      const rect = canvasRef.current.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        const fitted = fitToViewport(rect.width, rect.height, layout, {
          initialView: true,
          minZoom: 0.72,
        });
        setZoom(fitted.zoom);
        setPan(fitted.pan);
        setSelectedNode(null);
        setSelectedEdge(null);
        return;
      }
    }
    setZoom(0.85);
    setPan({ x: 0, y: 0 });
    setSelectedNode(null);
    setSelectedEdge(null);
  }, [layout]);

  // Recalculate viewport fit when layout changes or graph is first loaded
  useEffect(() => {
    if (!canvasRef.current || !layout || layout.nodes.length === 0) return;
    const rect = canvasRef.current.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      const fitted = fitToViewport(rect.width, rect.height, layout, {
        initialView: true,
        minZoom: 0.72,
      });
      setZoom(fitted.zoom);
      setPan(fitted.pan);
    }
  }, [layout]);

  // Handle wheel zoom smoothly without scrolling the outer page
  useEffect(() => {
    const container = canvasRef.current;
    if (!container) return;

    const onWheelZoom = (e) => {
      e.preventDefault();
      const step = e.deltaY < 0 ? 0.08 : -0.08;
      setZoom((prev) =>
        Math.max(0.25, Math.min(1.8, Number((prev + step).toFixed(2))))
      );
    };

    container.addEventListener("wheel", onWheelZoom, { passive: false });
    return () => {
      container.removeEventListener("wheel", onWheelZoom);
    };
  }, []);

  const handleCanvasMouseDown = (e) => {
    if (
      e.target.closest(".graph-node") ||
      e.target.closest(".graph-canvas-controls") ||
      e.target.closest("button")
    ) {
      return;
    }
    isDraggingRef.current = true;
    setIsDraggingState(true);
    dragStartRef.current = {
      x: e.clientX - pan.x,
      y: e.clientY - pan.y,
    };
  };

  const handleCanvasMouseMove = (e) => {
    if (!isDraggingRef.current) return;
    setPan({
      x: Math.round(e.clientX - dragStartRef.current.x),
      y: Math.round(e.clientY - dragStartRef.current.y),
    });
  };

  const handleCanvasMouseUp = () => {
    isDraggingRef.current = false;
    setIsDraggingState(false);
  };

  // ============================================================
  // NODE CLICK
  // ============================================================

  const loadResourceCorrelation =
    useCallback(
      async (node, overrideAccountId = "") => {
        const resourceId =
          getNodeId(node);

        const requestAccountId =
          text(overrideAccountId) ||
          text(accountId) ||
          text(node?.account_id) ||
          text(graph?.account_id) ||
          text(summary?.account_id);

        if (!resourceId) {
          setCorrelation(null);
          setCorrelationError(
            "This graph node does not have a resource identifier."
          );
          return;
        }

        const nodeType = getNodeType(node);
        const isInternetNode =
          nodeType === "INTERNET" || nodeType === "PUBLIC_INTERNET";

        // AWS_ACCOUNT root node is a container anchor without findings
        if (nodeType === "AWS_ACCOUNT") {
          setCorrelation({
            status: "topology_only",
            correlation: {
              mode: "TOPOLOGY_ONLY",
              remediation_available: false,
            },
            findings: {
              total: 0,
              active: 0,
              highest_severity: "NONE",
              risk_flags: {
                internet_exposed: false,
                privilege_escalation: false,
                lateral_movement: false,
              },
              items: [],
            },
            remediations: {
              active_proposals: 0,
              items: [],
            },
            graph: {
              verified_related_edge_count: 0,
            },
          });
          setCorrelationLoading(false);
          setCorrelationError("");
          return;
        }

        if (!requestAccountId) {
          setCorrelation(null);
          setCorrelationError(
            "Account context is unavailable for this AWS resource."
          );
          return;
        }

        const requestId =
          correlationRequestRef.current + 1;

        correlationRequestRef.current =
          requestId;

        setCorrelationLoading(true);
        setCorrelationError("");
        setCorrelation(null);

        try {
          const response =
            await api.get(
              `/security-correlation/resource/${encodeURIComponent(resourceId)}`,
              {
                params: {
                  account_id: requestAccountId,
                },
              }
            );

          if (
            correlationRequestRef.current ===
            requestId
          ) {
            setCorrelation(
              response?.data || null
            );
          }
        } catch (err) {
          console.error(
            "Security resource correlation error:",
            err
          );

          if (
            correlationRequestRef.current ===
            requestId
          ) {
            setCorrelationError(
              err?.response?.data?.detail ||
                "Unable to load resource security context."
            );
          }
        } finally {
          if (
            correlationRequestRef.current ===
            requestId
          ) {
            setCorrelationLoading(false);
          }
        }
      },
      [accountId]
    );

  const handleNodeClick =
    (node) => {
      setSelectedNode(
        node
      );

      setSelectedEdge(
        null
      );

      // Prefer the account identity attached to the selected graph node.
      // This prevents cross-account ambiguity when a tenant has multiple
      // AWS accounts represented in one graph.
      const nodeAccountId =
        extractAccountId(node);

      loadResourceCorrelation(
        node,
        nodeAccountId
      );
    };

  // ============================================================
  // EDGE CLICK
  // ============================================================

  const handleEdgeClick =
    (edge) => {
      setSelectedEdge(
        edge
      );

      setSelectedNode(
        null
      );
    };

  // ============================================================
  // NODE CONNECTION COUNT
  // ============================================================

  const connectionCount =
    (nodeId) => {
      return rawEdges.filter(
        (edge) =>
          getEdgeSource(edge) ===
            nodeId ||
          getEdgeTarget(edge) ===
            nodeId
      ).length;
    };

  // ============================================================
  // SELECTED NODE EDGES
  // ============================================================

  const selectedNodeEdges =
    useMemo(() => {
      if (!selectedNode) {
        return [];
      }

      const nodeId =
        getNodeId(
          selectedNode
        );

      return rawEdges.filter(
        (edge) =>
          getEdgeSource(edge) ===
            nodeId ||
          getEdgeTarget(edge) ===
            nodeId
      );
    }, [
      selectedNode,
      rawEdges,
    ]);

  // ============================================================
  // ATTACK PATH EMPTY STATE
  // ============================================================

  const attackPathEmpty =
    attackPaths.length === 0;

  // ============================================================
  // RENDER
  // ============================================================

  return (
    <div className="security-graph-page">

      {/* ======================================================
          PAGE HEADER
          ====================================================== */}

      <section className="security-graph-header">

        <div className="security-graph-title-wrap">

          <div className="security-graph-title-icon">
            <GitBranch size={28} />
          </div>

          <div>
            <div className="eyebrow">
              CLOUD SECURITY INTELLIGENCE
            </div>

            <h1>
              Security Graph
            </h1>

            <p>
              Evidence-backed AWS security topology
              and relationship intelligence.
            </p>
          </div>

        </div>


        <div className="security-graph-header-actions">

          <div
            className={`discovery-badge ${
              discoveryComplete
                ? "complete"
                : "warning"
            }`}
          >
            {discoveryComplete ? (
              <CheckCircle2
                size={15}
              />
            ) : (
              <AlertTriangle
                size={15}
              />
            )}

            <span>
              {discoveryComplete
                ? "Discovery Complete"
                : "Discovery Incomplete"}
            </span>
          </div>


          <button
            type="button"
            className="graph-refresh-btn"
            onClick={() =>
              loadGraph(true)
            }
            disabled={refreshing}
          >
            <RefreshCw
              size={16}
              className={
                refreshing
                  ? "spin"
                  : ""
              }
            />

            <span>
              {refreshing
                ? "Refreshing"
                : "Refresh"}
            </span>
          </button>

        </div>

      </section>


      {/* ======================================================
          ERROR
          ====================================================== */}

      {error && (
        <div className="graph-error">

          <AlertTriangle size={19} />

          <div>
            <strong>
              Security graph unavailable
            </strong>

            <span>
              {error}
            </span>
          </div>

          <button
            type="button"
            onClick={() =>
              loadGraph()
            }
          >
            Retry
          </button>

        </div>
      )}


      {/* ======================================================
          KPI CARDS
          ====================================================== */}

      <section className="graph-kpi-grid">

        <KpiCard
          label="GRAPH NODES"
          value={graphNodeCount}
          description="Resources + findings"
          icon={
            <Layers3 size={18} />
          }
          variant="neutral"
        />

        <KpiCard
          label="VERIFIED RELATIONSHIPS"
          value={
            verifiedRelationshipCount
          }
          description="Evidence-backed edges"
          icon={
            <GitBranch size={18} />
          }
          variant="blue"
        />

        <KpiCard
          label="INTERNET EXPOSED"
          value={internetExposed}
          description="Public exposure indicators"
          icon={
            <Cloud size={18} />
          }
          variant="orange"
        />

        <KpiCard
          label="PRIVILEGE RISK"
          value={privilegeRisk}
          description="Privilege escalation indicators"
          icon={
            <ShieldAlert size={18} />
          }
          variant="red"
        />

        <KpiCard
          label="ATTACK PATHS"
          value={backendAttackPathCount}
          description="Verified attack chains"
          icon={
            <Target size={18} />
          }
          variant="purple"
        />

      </section>


      {/* ======================================================
          TABS + FILTERS
          ====================================================== */}

      <section className="graph-toolbar">

        <div className="graph-tabs">

          <button
            type="button"
            className={activeTab === "overview" ? "active" : ""}
            onClick={() => setActiveTab("overview")}
            title="Readable high-level resource topology"
          >
            <Layers3 size={15} />
            Overview
            <span className="tab-count">{overviewCount}</span>
          </button>

          <button
            type="button"
            className={activeTab === "attack-paths" ? "active" : ""}
            onClick={() => setActiveTab("attack-paths")}
            title="Evidence-backed attack paths with step highlighting"
          >
            <ShieldAlert size={15} />
            Attack Paths
            <span className="tab-count">{backendAttackPathCount}</span>
          </button>

          <button
            type="button"
            className={activeTab === "resource-map" ? "active" : ""}
            onClick={() => setActiveTab("resource-map")}
            title="Group resources only where VPC/subnet relationships are verified"
          >
            <Network size={15} />
            Resource Map
            <span className="tab-count">{vpcSubnetCount}</span>
          </button>

          <button
            type="button"
            className={activeTab === "full-graph" ? "active" : ""}
            onClick={() => {
              setActiveTab("full-graph");
              setShowFindings(true);
            }}
            title="Complete available topology with multi-dimensional filters"
          >
            <GitBranch size={15} />
            Full Graph
            <span className="tab-count">{rawNodes.length}</span>
          </button>

          <button
            type="button"
            className={activeTab === "attack-simulation" ? "active" : ""}
            onClick={() => setActiveTab("attack-simulation")}
            title="Breach simulation and safe remediation planning"
          >
            <Zap size={15} />
            Simulation & Planning
          </button>

        </div>


        {activeTab === "full-graph" && (
          <div className="graph-filters">
            <div className="graph-search-wrap">
              <Search size={14} className="graph-search-icon" />
              <input
                type="text"
                className="graph-search-input"
                placeholder="Search resource name, ID, ARN..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              {searchQuery && (
                <button
                  type="button"
                  className="graph-search-clear"
                  onClick={() => setSearchQuery("")}
                >
                  <X size={13} />
                </button>
              )}
            </div>

            <label className="service-select-wrap">
              <span>Service</span>
              <select
                value={serviceFilter}
                onChange={(e) => setServiceFilter(e.target.value)}
              >
                {services.map((svc) => (
                  <option key={svc} value={svc}>
                    {svc === "ALL" ? "All Services" : svc}
                  </option>
                ))}
              </select>
            </label>

            {accounts.length > 2 && (
              <label className="filter-select-wrap">
                <span>Account</span>
                <select
                  value={accountFilter}
                  onChange={(e) => setAccountFilter(e.target.value)}
                >
                  {accounts.map((acc) => (
                    <option key={acc} value={acc}>
                      {acc === "ALL" ? "All Accounts" : compact(acc, 14)}
                    </option>
                  ))}
                </select>
              </label>
            )}

            {regions.length > 2 && (
              <label className="filter-select-wrap">
                <span>Region</span>
                <select
                  value={regionFilter}
                  onChange={(e) => setRegionFilter(e.target.value)}
                >
                  {regions.map((reg) => (
                    <option key={reg} value={reg}>
                      {reg === "ALL" ? "All Regions" : reg}
                    </option>
                  ))}
                </select>
              </label>
            )}

            <label className="filter-select-wrap">
              <span>Severity</span>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
              >
                {severities.map((sev) => (
                  <option key={sev} value={sev}>
                    {sev === "ALL" ? "All Severities" : sev}
                  </option>
                ))}
              </select>
            </label>

            <label className="filter-check">
              <input
                type="checkbox"
                checked={showFindings}
                onChange={(e) => setShowFindings(e.target.checked)}
              />
              <span>Findings</span>
            </label>

            <label className="filter-check">
              <input
                type="checkbox"
                checked={verifiedOnly}
                onChange={(e) => setVerifiedOnly(e.target.checked)}
              />
              <span>Verified only</span>
            </label>

            {(searchQuery ||
              serviceFilter !== "ALL" ||
              accountFilter !== "ALL" ||
              regionFilter !== "ALL" ||
              severityFilter !== "ALL") && (
              <button
                type="button"
                className="filter-reset-btn"
                onClick={() => {
                  setSearchQuery("");
                  setServiceFilter("ALL");
                  setAccountFilter("ALL");
                  setRegionFilter("ALL");
                  setSeverityFilter("ALL");
                }}
              >
                Reset
              </button>
            )}
          </div>
        )}

        {activeTab === "overview" && (
          <div className="graph-filters">
            <label className="service-select-wrap">
              <span>Service</span>
              <select
                value={serviceFilter}
                onChange={(e) => setServiceFilter(e.target.value)}
              >
                {services.map((svc) => (
                  <option key={svc} value={svc}>
                    {svc === "ALL" ? "All Services" : svc}
                  </option>
                ))}
              </select>
            </label>

            <label className="filter-check">
              <input
                type="checkbox"
                checked={showFindings}
                onChange={(e) => setShowFindings(e.target.checked)}
              />
              <span>Findings</span>
            </label>

            <label className="filter-check">
              <input
                type="checkbox"
                checked={verifiedOnly}
                onChange={(e) => setVerifiedOnly(e.target.checked)}
              />
              <span>Verified only</span>
            </label>
          </div>
        )}

        {activeTab === "resource-map" && (
          <div className="graph-filters">
            <label className="service-select-wrap">
              <span>Service</span>
              <select
                value={serviceFilter}
                onChange={(e) => setServiceFilter(e.target.value)}
              >
                {services.map((svc) => (
                  <option key={svc} value={svc}>
                    {svc === "ALL" ? "All Services" : svc}
                  </option>
                ))}
              </select>
            </label>

            {accounts.length > 2 && (
              <label className="filter-select-wrap">
                <span>Account</span>
                <select
                  value={accountFilter}
                  onChange={(e) => setAccountFilter(e.target.value)}
                >
                  {accounts.map((acc) => (
                    <option key={acc} value={acc}>
                      {acc === "ALL" ? "All Accounts" : compact(acc, 14)}
                    </option>
                  ))}
                </select>
              </label>
            )}

            <label className="filter-check">
              <input
                type="checkbox"
                checked={verifiedOnly}
                onChange={(e) => setVerifiedOnly(e.target.checked)}
              />
              <span>Verified only</span>
            </label>
          </div>
        )}

      </section>


      {/* ======================================================
          LOADING & WORKSPACE
          ====================================================== */}

      {loading ? (
        <GraphLoading />
      ) : (
        <>
          {activeTab === "attack-paths" && (
            <div className="attack-path-hud">
              <div className="attack-path-hud-top">
                <div className="attack-path-hud-selector">
                  <ShieldAlert size={16} color="#fb7185" />
                  <strong>Verified Attack Paths:</strong>
                  {attackPaths.length > 0 ? (
                    <select
                      value={selectedAttackPathIndex}
                      onChange={(e) =>
                        setSelectedAttackPathIndex(Number(e.target.value))
                      }
                    >
                      {attackPaths.map((path, idx) => (
                        <option key={idx} value={idx}>
                          Path #{idx + 1}: {path.title || path.name || `Chain with ${path.nodes?.length || 0} steps`}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <span>No attack paths detected</span>
                  )}
                </div>
                {selectedAttackPath && (
                  <span className="attack-step-badge">
                    {selectedAttackPath.nodes?.length || 0} steps
                  </span>
                )}
              </div>

              {selectedAttackPath?.description && (
                <p className="attack-path-desc">{selectedAttackPath.description}</p>
              )}

              {selectedAttackPath?.nodes && selectedAttackPath.nodes.length > 0 && (
                <div className="attack-path-stepper">
                  {selectedAttackPath.nodes.map((stepNodeId, idx) => {
                    const stepNode = rawNodes.find(
                      (n) => getNodeId(n) === stepNodeId
                    );
                    const isSelected =
                      selectedNode && getNodeId(selectedNode) === stepNodeId;
                    return (
                      <div key={stepNodeId} className="stepper-step">
                        <button
                          type="button"
                          className={`stepper-node-btn ${isSelected ? "active" : ""}`}
                          onClick={() => {
                            if (stepNode) {
                              handleNodeClick(stepNode);
                            }
                          }}
                        >
                          <span className="stepper-index">{idx + 1}</span>
                          <span>{stepNode ? compact(getNodeName(stepNode), 18) : compact(stepNodeId, 18)}</span>
                        </button>
                        {idx < selectedAttackPath.nodes.length - 1 && (
                          <span className="stepper-arrow">→</span>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {activeTab === "resource-map" && (
            <div className="resource-map-hud">
              <div className="resource-map-hud-content">
                <Network size={16} />
                <span>
                  <strong>VPC / Subnet Isolation Map:</strong> Showing {layout.nodes.length} resources with verified network containment (CONTAINS, HOSTS, CONNECTED_TO).
                </span>
              </div>
            </div>
          )}

          {/* ====================================================
             MAIN GRAPH AREA
             ==================================================== */}

          <section className="graph-workspace">

          {/* ================================================
              GRAPH PANEL
              ================================================ */}

          <div className="graph-panel">

            <div className="graph-panel-header">

              <div>
                <span className="panel-eyebrow">
                  LIVE TOPOLOGY
                </span>

                <h2>
                  AWS Security Relationships
                </h2>
              </div>


              <div className="graph-source-badge">
                {graphSource}
              </div>

              <button
                type="button"
                className="graph-fullscreen-btn"
                title="Open graph fullscreen"
                onClick={() => document.querySelector(".graph-panel")?.requestFullscreen?.()}
              >
                <Maximize2 size={15} />
              </button>

            </div>


            {/* ==============================================
                LEGEND
                ============================================== */}

            <div className="graph-legend">

              <span>
                Relationships
              </span>

              <LegendItem
                label="EXPOSES"
                color={
                  RELATIONSHIP_COLORS.EXPOSES
                }
              />

              <LegendItem
                label="ASSUMES_ROLE"
                color={
                  RELATIONSHIP_COLORS.ASSUMES_ROLE
                }
              />

              <LegendItem
                label="GRANTS"
                color={
                  RELATIONSHIP_COLORS.GRANTS
                }
              />

              <LegendItem
                label="TRUSTS"
                color={
                  RELATIONSHIP_COLORS.TRUSTS
                }
              />

              <LegendItem
                label="CONNECTED_TO"
                color={
                  RELATIONSHIP_COLORS.CONNECTED_TO
                }
              />

            </div>


            {/* ==============================================
                GRAPH CANVAS
                ============================================== */}

            <div
              ref={canvasRef}
              className={`graph-canvas ${
                isDraggingState ? "is-dragging" : ""
              }`}
              onMouseDown={handleCanvasMouseDown}
              onMouseMove={handleCanvasMouseMove}
              onMouseUp={handleCanvasMouseUp}
              onMouseLeave={handleCanvasMouseUp}
            >

              <div className="graph-canvas-controls">

                <button
                  type="button"
                  title="Zoom in"
                  onClick={() =>
                    setZoom(
                      (value) =>
                        Math.min(
                          1.5,
                          value +
                            0.1
                        )
                    )
                  }
                >
                  <Plus size={15} />
                </button>

                <span>
                  {Math.round(
                    zoom * 100
                  )}
                  %
                </span>

                <button
                  type="button"
                  title="Zoom out"
                  onClick={() =>
                    setZoom(
                      (value) =>
                        Math.max(
                          0.25,
                          value -
                            0.1
                        )
                    )
                  }
                >
                  <Minus size={15} />
                </button>

                <button
                  type="button"
                  title="Reset graph"
                  onClick={
                    resetView
                  }
                >
                  <RefreshCw
                    size={15}
                  />
                </button>

              </div>


              <div
                className="graph-canvas-help"
              >
                Click nodes or
                relationships for evidence
              </div>


              {layout.nodes.length ===
              0 ? (

                <div className="graph-empty">
                  <div className="graph-empty-icon">
                    <GitBranch
                      size={25}
                    />
                  </div>

                  <h3>
                    No graph resources
                  </h3>

                  <p>
                    Run a cloud scan to
                    populate the security
                    relationship graph.
                  </p>
                </div>

              ) : (

                <div className="graph-viewport">

                  <div
                    className="graph-world"
                    style={{
                      width:
                        layout.width,
                      height:
                        layout.height,
                      transform:
                        `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
                    }}
                  >

                    {/* ========================================
                        TIER HEADERS / SWIMLANES
                        ======================================== */}

                    {layout.activeTiers?.map((tier) => {
                      const def = LAYER_DEFINITIONS[tier.tierIndex];
                      if (!def) return null;
                      return (
                        <div
                          key={`tier-${tier.tierIndex}`}
                          className="graph-tier-header"
                          style={{
                            left: tier.startX,
                            top: 14,
                            width: tier.tierWidth,
                          }}
                        >
                          <span
                            className="tier-dot"
                            style={{
                              backgroundColor: def.color,
                              color: def.color,
                            }}
                          />
                          <span className="tier-label">{def.label}</span>
                          <span className="tier-count">{tier.nodes.length}</span>
                        </div>
                      );
                    })}

                    {/* ========================================
                        EDGES
                        ======================================== */}

                    <svg
                      className="graph-edges"
                      style={{
                        position: "absolute",
                        inset: 0,
                        zIndex: 0,
                        pointerEvents: "none",
                      }}
                      width={
                        layout.width
                      }
                      height={
                        layout.height
                      }
                      viewBox={`0 0 ${layout.width} ${layout.height}`}
                    >

                      <defs>

                        <marker
                          id="arrow-default"
                          markerWidth="7"
                          markerHeight="7"
                          refX="6"
                          refY="3.5"
                          orient="auto"
                        >
                          <path
                            d="M0,0 L7,3.5 L0,7 Z"
                            fill="#94a3b8"
                          />
                        </marker>

                        {Object.entries(
                          RELATIONSHIP_COLORS
                        ).map(
                          ([
                            type,
                            color,
                          ]) => (
                            <marker
                              key={type}
                              id={`arrow-${type}`}
                              markerWidth="7"
                              markerHeight="7"
                              refX="6"
                              refY="3.5"
                              orient="auto"
                            >
                              <path
                                d="M0,0 L7,3.5 L0,7 Z"
                                fill={
                                  color
                                }
                              />
                            </marker>
                          )
                        )}

                      </defs>


                      {layout.edges.map(
                        (
                          edge,
                          index
                        ) => {

                          const source =
                            layout.positions.get(
                              getEdgeSource(
                                edge
                              )
                            );

                          const target =
                            layout.positions.get(
                              getEdgeTarget(
                                edge
                              )
                            );

                          if (
                            !source ||
                            !target
                          ) {
                            return null;
                          }

                          const type =
                            getEdgeType(
                              edge
                            );

                          const color =
                            getRelationshipColor(
                              type
                            );

                          const isSelected =
                            selectedEdge ===
                            edge;

                          const sourceId =
                            getEdgeSource(edge);
                          const targetId =
                            getEdgeTarget(edge);

                          const isPathEdge =
                            activeTab === "attack-paths" &&
                            (attackPathEdgeKeys.has(`${sourceId}->${targetId}`) ||
                              attackPathEdgeKeys.has(`${targetId}->${sourceId}`));

                          const isDimmedEdge =
                            activeTab === "attack-paths" &&
                            attackPathNodeIds.size > 0 &&
                            !isPathEdge;

                          const path =
                            computeEdgePath(
                              source,
                              target
                            );

                          return (
                            <g
                              key={
                                edge?.edge_id ||
                                edge?.id ||
                                `${sourceId}-${targetId}-${index}`
                              }
                              className={`graph-edge ${isSelected ? "selected" : ""} ${isPathEdge ? "attack-path-edge" : ""} ${isDimmedEdge ? "attack-path-dimmed" : ""}`}
                              onClick={() =>
                                handleEdgeClick(
                                  edge
                                )
                              }
                            >

                              <path
                                d={path}
                                stroke="transparent"
                                strokeWidth={14}
                                fill="none"
                                style={{ pointerEvents: "stroke" }}
                              />
                              <path
                                d={path}
                                stroke={
                                  isPathEdge ? "#fb7185" : color
                                }
                                strokeWidth={
                                  isPathEdge
                                    ? 3.5
                                    : isSelected
                                      ? 3
                                      : 1.4
                                }
                                fill="none"
                                opacity={
                                  isDimmedEdge
                                    ? 0.12
                                    : isPathEdge
                                      ? 1
                                      : isSelected
                                        ? 1
                                        : 0.72
                                }
                                markerEnd={isPathEdge ? "url(#arrow-EXPOSES)" : `url(#arrow-${type})`}
                              />

                            </g>
                          );
                        }
                      )}

                    </svg>


                    {/* ========================================
                        NODES
                        ======================================== */}

                    {layout.nodes.map(
                      (node) => {

                        const nodeId =
                          getNodeId(
                            node
                          );

                        const position =
                          layout.positions.get(
                            nodeId
                          );

                        if (
                          !position
                        ) {
                          return null;
                        }

                        const type =
                          getNodeType(
                            node
                          );

                        const Icon =
                          getNodeIcon(
                            type
                          );

                        const severity =
                          getSeverity(
                            node
                          );

                        const selected =
                          selectedNode &&
                          getNodeId(
                            selectedNode
                          ) ===
                            nodeId;

                        const links =
                          connectionCount(
                            nodeId
                          );

                        const isPathNode =
                          activeTab === "attack-paths" &&
                          attackPathNodeIds.has(nodeId);

                        const isDimmedNode =
                          activeTab === "attack-paths" &&
                          attackPathNodeIds.size > 0 &&
                          !isPathNode;

                        const pathStepIndex =
                          isPathNode && selectedAttackPath?.nodes
                            ? selectedAttackPath.nodes.indexOf(nodeId) + 1
                            : null;

                        return (
                          <button
                            type="button"
                            key={
                              nodeId
                            }
                            className={`graph-node ${
                              selected
                                ? "selected"
                                : ""
                            } ${
                              isFindingNode(
                                node
                              )
                                ? "finding-node"
                                : ""
                            } ${
                              isPathNode ? "attack-path-step" : ""
                            } ${
                              isDimmedNode ? "attack-path-dimmed" : ""
                            }`}
                            style={{
                              left: position.x,
                              top: position.y,
                              zIndex: 5,
                              position: "absolute",
                              pointerEvents: "auto",
                              cursor: "pointer",
                            }}
                            onClick={(event) => {
                              event.preventDefault();
                              event.stopPropagation();
                              handleNodeClick(node);
                            }}
                          >
                            {pathStepIndex && (
                              <span className="attack-step-badge">
                                #{pathStepIndex}
                              </span>
                            )}

                            <div className="graph-node-icon">
                              <Icon
                                size={17}
                              />
                            </div>


                            <div className="graph-node-content">

                              <strong
                                title={getNodeName(
                                  node
                                )}
                              >
                                {compact(
                                  getNodeName(
                                    node
                                  )
                                )}
                              </strong>

                              <span>
                                {type.replaceAll(
                                  "_",
                                  " "
                                )}
                              </span>

                            </div>


                            <div className="graph-node-links">
                              {links}{" "}
                              {links === 1
                                ? "link"
                                : "links"}
                            </div>


                            {severity && (
                              <span
                                className={`node-severity ${getSeverityClass(
                                  severity
                                )}`}
                              >
                                {severity}
                              </span>
                            )}

                          </button>
                        );
                      }
                    )}

                  </div>

                </div>
              )}

            </div>


            {/* ==============================================
                GRAPH FOOTER
                ============================================== */}

            <div className="graph-panel-footer">

              <span>
                Showing{" "}
                <strong>
                  {layout.nodes.length}
                </strong>{" "}
                of{" "}
                <strong>
                  {graphNodeCount}
                </strong>{" "}
                nodes
              </span>

              <span>
                <strong>
                  {layout.edges.length}
                </strong>{" "}
                verified relationships
              </span>

              <span>
                Engine{" "}
                <strong>
                  {engineVersion}
                </strong>
              </span>

            </div>

          </div>


          {/* ================================================
              DETAILS PANEL
              ================================================ */}

          <aside className="graph-details-panel">

            {selectedNode ? (

              <NodeDetails
                node={
                  selectedNode
                }
                edges={
                  selectedNodeEdges
                }
                nodes={
                  rawNodes
                }
                correlation={
                  correlation
                }
                correlationLoading={
                  correlationLoading
                }
                correlationError={
                  correlationError
                }
                onOpenFindings={() => {
                  const finding =
                    getArray(correlation?.findings?.items)
                      .find(
                        (item) =>
                          text(item?.finding_id) &&
                          !["RESOLVED", "IGNORED", "NOT_APPLICABLE"].includes(
                            upper(item?.status)
                          )
                      ) ||
                    getArray(correlation?.findings?.items)[0];

                  const findingId = text(finding?.finding_id);

                  if (findingId) {
                    window.location.assign(
                      `/findings?finding_id=${encodeURIComponent(findingId)}`
                    );
                    return;
                  }

                  window.location.assign("/findings");
                }}
                onOpenRemediation={() => {
                  const findings = getArray(
                    correlation?.findings?.items
                  );

                  const finding =
                    findings.find(
                      (item) =>
                        text(item?.finding_id) &&
                        !["RESOLVED", "IGNORED", "NOT_APPLICABLE"].includes(
                          upper(item?.status)
                        )
                    ) || findings[0];

                  const findingId = text(finding?.finding_id);

                  const params = new URLSearchParams();

                  if (findingId) {
                    params.set("finding_id", findingId);
                  }

                  const awsAccountId = text(
                    node?.aws_account_id ||
                      node?.awsAccountId ||
                      node?.account_id ||
                      node?.accountId
                  );

                  if (awsAccountId) {
                    params.set("account_id", awsAccountId);
                  }

                  const query = params.toString();

                  window.location.assign(
                    query ? `/remediation?${query}` : "/remediation"
                  );
                }}
                onSelectNode={handleNodeClick}
                onClose={() =>
                  setSelectedNode(
                    null
                  )
                }
              />

            ) : selectedEdge ? (

              <EdgeDetails
                edge={
                  selectedEdge
                }
                nodes={
                  rawNodes
                }
                onClose={() =>
                  setSelectedEdge(
                    null
                  )
                }
              />

            ) : (

              <GraphDetailsEmpty
                graphNodeCount={
                  graphNodeCount
                }
                findingCount={
                  findingCount
                }
                internetExposed={
                  internetExposed
                }
                privilegeRisk={
                  privilegeRisk
                }
                lateralMovement={
                  lateralMovement
                }
                deterministic={
                  deterministic
                }
                verifiedEdgesOnly={
                  verifiedEdgesOnly
                }
              />

            )}

          </aside>

        </section>

        {!loading && activeTab === "attack-paths" && (
          <AttackPathsPanel
            attackPaths={attackPaths}
            analysis={analysis}
            engineVersion={engineVersion}
          />
        )}

        {!loading && activeTab === "attack-simulation" && (
          <AttackSimulationPanel accountId={accountId} />
        )}
      </>
    )}


      {/* ======================================================
          FOOTER INTELLIGENCE
          ====================================================== */}

      {!loading &&
        activeTab ===
          "overview" && (

        <section className="graph-intelligence-strip">

          <div className="intelligence-item">

            <div className="intelligence-icon blue">
              <ShieldCheck
                size={18}
              />
            </div>

            <div>
              <strong>
                Evidence-backed analysis
              </strong>

              <span>
                Only verified AWS relationships
                are used for graph intelligence.
              </span>
            </div>

          </div>


          <div className="intelligence-item">

            <div className="intelligence-icon purple">
              <Bot size={18} />
            </div>

            <div>
              <strong>
                Deterministic engine
              </strong>

              <span>
                Security topology and attack-path
                decisions do not depend on AI.
              </span>
            </div>

          </div>


          <div className="intelligence-item">

            <div className="intelligence-icon green">
              <Activity
                size={18}
              />
            </div>

            <div>
              <strong>
                Graph schema {graphSchemaVersion}
              </strong>

              <span>
                Scan-level topology is used as the
                authoritative graph snapshot.
              </span>
            </div>

          </div>

        </section>
      )}

    </div>
  );
}


// ============================================================
// KPI CARD
// ============================================================

function KpiCard({
  label,
  value,
  description,
  icon,
  variant,
}) {
  return (
    <div
      className={`graph-kpi-card ${variant}`}
    >

      <div className="kpi-top">

        <span>
          {label}
        </span>

        <div className="kpi-icon">
          {icon}
        </div>

      </div>


      <strong className="kpi-value">
        {value}
      </strong>


      <span className="kpi-description">
        {description}
      </span>

    </div>
  );
}


// ============================================================
// LEGEND
// ============================================================

function LegendItem({
  label,
  color,
}) {
  return (
    <span className="legend-item">

      <span
        className="legend-dot"
        style={{
          background:
            color,
        }}
      />

      {label}

    </span>
  );
}


// ============================================================
// NODE DETAILS
// ============================================================

function NodeDetails({
  node,
  edges,
  nodes,
  correlation,
  correlationLoading,
  correlationError,
  onOpenFindings,
  onOpenRemediation,
  onSelectNode,
  onClose,
}) {
  const type =
    getNodeType(node);

  const Icon =
    getNodeIcon(type);

  const nodeId =
    getNodeId(node);

  const relatedIds =
    new Set();

  edges.forEach(
    (edge) => {
      const source =
        getEdgeSource(edge);

      const target =
        getEdgeTarget(edge);

      if (
        source === nodeId
      ) {
        relatedIds.add(
          target
        );
      }

      if (
        target === nodeId
      ) {
        relatedIds.add(
          source
        );
      }
    }
  );

  const relatedNodes =
    nodes.filter(
      (item) =>
        relatedIds.has(
          getNodeId(item)
        )
    ).slice(0, 8);

  return (
    <div className="details-content">

      <div className="details-header">

        <div className="details-title">

          <div className="details-node-icon">
            <Icon size={20} />
          </div>

          <div>
            <span>
              {type.replaceAll(
                "_",
                " "
              )}
            </span>

            <h3>
              {getNodeName(
                node
              )}
            </h3>
          </div>

        </div>


        <button
          type="button"
          className="details-close"
          onClick={
            onClose
          }
        >
          <X size={17} />
        </button>

      </div>


      <div className="evidence-badge">
        <CheckCircle2
          size={14}
        />

        Evidence-backed resource
      </div>


      <div className="details-section">

        <h4>
          Resource identity
        </h4>

        <DetailRow
          label="Resource ID"
          value={getNodeId(node)}
          mono
          canCopy
        />

        <DetailRow
          label="Service"
          value={
            type === "INTERNET" || type === "PUBLIC_INTERNET"
              ? "External Ingress"
              : getNodeService(node) || "AWS"
          }
        />

        <DetailRow
          label="Account"
          value={
            type === "INTERNET" || type === "PUBLIC_INTERNET"
              ? "External Ingress Boundary"
              : text(
                  node?.account_id ||
                    node?.accountId ||
                    node?.aws_account_id ||
                    node?.awsAccountId ||
                    "—"
                )
          }
          mono={type !== "INTERNET" && type !== "PUBLIC_INTERNET"}
          canCopy={type !== "INTERNET" && type !== "PUBLIC_INTERNET"}
        />

        <DetailRow
          label="Region"
          value={
            type === "INTERNET" || type === "PUBLIC_INTERNET"
              ? "Global / Ingress"
              : text(
                  node?.region ||
                    node?.metadata?.region ||
                    "—"
                )
          }
        />

        <DetailRow
          label="ARN"
          value={
            type === "INTERNET" || type === "PUBLIC_INTERNET"
              ? "Not Applicable (External Ingress Node)"
              : text(
                  node?.resource_arn ||
                    node?.arn ||
                    "—"
                )
          }
          mono={type !== "INTERNET" && type !== "PUBLIC_INTERNET"}
          canCopy={type !== "INTERNET" && type !== "PUBLIC_INTERNET"}
        />

      </div>


      <div className="details-section">

        <h4>
          Relationship evidence
        </h4>

        <div className="relationship-summary">

          <div>
            <strong>
              {edges.length}
            </strong>

            <span>
              Connected relationships
            </span>
          </div>

          <div>
            <strong>
              {
                edges.filter(
                  isVerifiedEdge
                ).length
              }
            </strong>

            <span>
              Verified
            </span>
          </div>

        </div>

        {edges.length > 0 && (
          <div className="details-rel-list">
            {edges.slice(0, 6).map((edge, idx) => {
              const relType = getEdgeType(edge);
              const isVerified = isVerifiedEdge(edge);
              const isOutgoing = getEdgeSource(edge) === nodeId;
              const otherId = isOutgoing ? getEdgeTarget(edge) : getEdgeSource(edge);
              const otherNode = nodes.find((n) => getNodeId(n) === otherId);
              const otherName = otherNode ? getNodeName(otherNode) : otherId;
              const evidence = getEvidence(edge);

              return (
                <div
                  key={edge?.id || edge?.edge_id || `${otherId}-${idx}`}
                  className={`rel-item-card ${isVerified ? "verified" : ""}`}
                  onClick={() => otherNode && onSelectNode(otherNode)}
                  title={otherNode ? `Inspect ${otherName}` : ""}
                >
                  <div className="rel-item-top">
                    <span
                      className="rel-badge"
                      style={{ color: getRelationshipColor(relType) }}
                    >
                      {isOutgoing ? "→" : "←"} {relType}
                    </span>
                    {isVerified && (
                      <span className="rel-verified-tag">
                        <CheckCircle2 size={11} /> Verified
                      </span>
                    )}
                  </div>
                  <strong className="rel-target-name">{compact(otherName, 26)}</strong>
                  {(evidence.port || evidence.from_port || evidence.protocol || evidence.cidr || evidence.vpc_id) && (
                    <div className="rel-evidence-meta">
                      {evidence.protocol && <span>{evidence.protocol}</span>}
                      {(evidence.port || evidence.from_port) && (
                        <span>Port {evidence.port || evidence.from_port}{evidence.to_port && evidence.to_port !== (evidence.port || evidence.from_port) ? `-${evidence.to_port}` : ""}</span>
                      )}
                      {evidence.cidr && <span>{evidence.cidr}</span>}
                      {evidence.vpc_id && <span>VPC: {compact(evidence.vpc_id, 14)}</span>}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

      </div>


      <div className="details-section">

        <div style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          marginBottom: 12,
        }}>
          <h4 style={{ margin: 0 }}>
            Security context
          </h4>

          <span style={{
            fontSize: 10,
            fontWeight: 800,
            letterSpacing: "0.06em",
            textTransform: "uppercase",
            color: "var(--accent-primary)",
          }}>
            {correlation?.is_entry_point ? "Ingress Entry" : "Correlated"}
          </span>
        </div>

        {correlationLoading ? (
          <div style={{
            padding: 14,
            border: "1px solid var(--border-subtle)",
            borderRadius: "var(--radius-sm)",
            color: "var(--text-secondary)",
            fontSize: 12,
            background: "var(--bg-surface)",
          }}>
            Loading findings and remediation context…
          </div>
        ) : correlationError ? (
          <div style={{
            padding: 14,
            border: "1px solid rgba(239, 68, 68, 0.4)",
            background: "rgba(239, 68, 68, 0.08)",
            borderRadius: "var(--radius-sm)",
            color: "#fca5a5",
            fontSize: 12,
            lineHeight: 1.5,
          }}>
            {correlationError}
          </div>
        ) : correlation ? (
          <>
            {correlation?.is_entry_point && (
              <div style={{
                padding: 12,
                marginBottom: 12,
                background: "rgba(59, 130, 246, 0.08)",
                border: "1px solid rgba(59, 130, 246, 0.3)",
                borderRadius: "var(--radius-sm)",
              }}>
                <div style={{ display: "flex", alignItems: "center", gap: 7, color: "#60a5fa", fontSize: 11, fontWeight: 800, marginBottom: 5 }}>
                  <Cloud size={15} />
                  <span>EXTERNAL INGRESS ENTRY POINT</span>
                </div>
                <p style={{ margin: 0, fontSize: 11, lineHeight: 1.5, color: "var(--text-secondary)" }}>
                  {correlation?.explanation || "PUBLIC_INTERNET is an ingress entry point, not an internal AWS resource. It anchors 0.0.0.0/0 exposure rules to AWS security groups. Direct vulnerability findings are attached to the exposed target resources."}
                </p>
              </div>
            )}

            <div className="drawer-stats-grid">
              <div className="drawer-stat-card">
                <strong>{number(correlation?.findings?.total)}</strong>
                <span>{correlation?.is_entry_point ? "Direct findings" : "Findings"}</span>
              </div>

              <div className="drawer-stat-card">
                <strong style={{ color: (number(correlation?.findings?.active) > 0 || number(correlation?.downstream_finding_count) > 0) ? "#fb7185" : "inherit" }}>
                  {correlation?.is_entry_point
                    ? number(correlation?.downstream_finding_count, 0)
                    : number(correlation?.findings?.active)}
                </strong>
                <span>{correlation?.is_entry_point ? "Downstream risk" : "Active risk"}</span>
              </div>

              <div className="drawer-stat-card">
                <strong>{number(correlation?.graph?.verified_related_edge_count, edges.length)}</strong>
                <span>Verified edges</span>
              </div>

              <div className="drawer-stat-card">
                <strong style={{ fontSize: 13, marginTop: 2, color: correlation?.findings?.highest_severity === "CRITICAL" ? "#ef4444" : correlation?.findings?.highest_severity === "HIGH" ? "#f97316" : "inherit" }}>
                  {text(correlation?.findings?.highest_severity, "NONE")}
                </strong>
                <span>Highest severity</span>
              </div>
            </div>

            <div style={{
              display: "flex",
              flexWrap: "wrap",
              gap: 6,
              marginBottom: 12,
            }}>
              {correlation?.findings?.risk_flags?.internet_exposed && (
                <span style={{ padding: "4px 8px", borderRadius: 4, background: "rgba(249, 115, 22, 0.15)", color: "#fb923c", fontSize: 10, fontWeight: 800 }}>
                  INTERNET EXPOSED
                </span>
              )}
              {correlation?.findings?.risk_flags?.privilege_escalation && (
                <span style={{ padding: "4px 8px", borderRadius: 4, background: "rgba(239, 68, 68, 0.15)", color: "#f87171", fontSize: 10, fontWeight: 800 }}>
                  PRIVILEGE RISK
                </span>
              )}
              {correlation?.findings?.risk_flags?.lateral_movement && (
                <span style={{ padding: "4px 8px", borderRadius: 4, background: "rgba(245, 158, 11, 0.15)", color: "#fbbf24", fontSize: 10, fontWeight: 800 }}>
                  LATERAL MOVEMENT
                </span>
              )}
            </div>

            {/* Exposed Downstream AWS Resources for Entry Point */}
            {getArray(correlation?.exposed_resources).length > 0 && (
              <div style={{ marginBottom: 14 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                  <span style={{ fontSize: 11, fontWeight: 800, color: "var(--text-bright)", textTransform: "uppercase", letterSpacing: "0.04em" }}>
                    Exposed AWS Resources ({correlation.exposed_resources.length})
                  </span>
                  <span style={{ fontSize: 10, color: "var(--accent-primary)", fontWeight: 700 }}>
                    VERIFIED EXPOSES
                  </span>
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                  {correlation.exposed_resources.map((res) => {
                    const targetNode = nodes.find(
                      (n) => getNodeId(n) === res.node_id || getNodeId(n).endsWith(res.resource_id)
                    );
                    return (
                      <div
                        key={res.node_id || res.resource_id}
                        style={{
                          padding: "9px 12px",
                          background: "var(--bg-surface)",
                          border: "1px solid var(--border-subtle)",
                          borderRadius: "var(--radius-sm)",
                          cursor: targetNode ? "pointer" : "default",
                          transition: "border-color 0.15s ease",
                        }}
                        onClick={() => targetNode && onSelectNode(targetNode)}
                        title={targetNode ? `Inspect ${res.resource_name || res.resource_id}` : ""}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                            <ShieldCheck size={13} style={{ color: "#60a5fa", flexShrink: 0 }} />
                            <strong style={{ fontSize: 12, color: "var(--text-bright)" }}>
                              {compact(res.resource_name || res.resource_id, 24)}
                            </strong>
                          </div>
                          <span className={`node-severity ${getSeverityClass(res.highest_severity)}`}>
                            {res.highest_severity}
                          </span>
                        </div>
                        <div style={{ display: "flex", justifyContent: "space-between", marginTop: 5, fontSize: 10, color: "var(--text-muted)" }}>
                          <span>{res.node_type} ({res.resource_id})</span>
                          <span style={{ color: res.active_findings > 0 ? "#fb7185" : "inherit", fontWeight: 700 }}>
                            {res.active_findings} active finding(s) →
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Direct findings list */}
            {getArray(correlation?.findings?.items).slice(0, 4).map((finding) => (
              <div
                key={text(finding?.finding_id || finding?.database_id)}
                className="drawer-finding-card"
              >
                <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                  <strong style={{ fontSize: 12, lineHeight: 1.35, color: "var(--text-bright)" }}>
                    {compact(finding?.issue || finding?.description || "Security finding", 28)}
                  </strong>
                  <span className={`node-severity ${getSeverityClass(finding?.severity)}`}>
                    {text(finding?.severity, "LOW")}
                  </span>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", gap: 8, marginTop: 7, fontSize: 10, color: "var(--text-muted)" }}>
                  <span>{text(finding?.finding_id, "Finding")}</span>
                  <span>{text(finding?.status, "UNKNOWN")}</span>
                </div>
              </div>
            ))}

            {/* Downstream findings on exposed resources if direct findings is 0 */}
            {getArray(correlation?.findings?.items).length === 0 &&
              getArray(correlation?.downstream_findings).length > 0 && (
                <div style={{ marginBottom: 12 }}>
                  <div style={{ fontSize: 11, fontWeight: 800, color: "var(--text-secondary)", marginBottom: 8, textTransform: "uppercase" }}>
                    Downstream Vulnerabilities on Exposed SGs ({correlation.downstream_findings.length})
                  </div>
                  {getArray(correlation.downstream_findings).slice(0, 4).map((finding) => (
                    <div
                      key={text(finding?.finding_id || finding?.database_id)}
                      className="drawer-finding-card"
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                        <strong style={{ fontSize: 12, lineHeight: 1.35, color: "var(--text-bright)" }}>
                          {compact(finding?.issue || finding?.description || "Security finding", 28)}
                        </strong>
                        <span className={`node-severity ${getSeverityClass(finding?.severity)}`}>
                          {text(finding?.severity, "LOW")}
                        </span>
                      </div>
                      <div style={{ display: "flex", justifyContent: "space-between", gap: 8, marginTop: 7, fontSize: 10, color: "var(--text-muted)" }}>
                        <span>{text(finding?.resource, "Resource")}</span>
                        <span>{text(finding?.finding_id, "Finding")}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}

            {getArray(correlation?.findings?.items).length === 0 &&
              getArray(correlation?.downstream_findings).length === 0 && (
                <div style={{ padding: 12, borderRadius: "var(--radius-sm)", background: "var(--bg-surface)", color: "var(--text-muted)", fontSize: 11, border: "1px solid var(--border-subtle)" }}>
                  {correlation?.is_entry_point
                    ? "0 direct vulnerabilities on ingress entry node. See exposed downstream security groups above for active findings."
                    : "No findings are currently correlated with this resource."}
                </div>
              )}

            {getArray(correlation?.remediations?.items).length > 0 && (
              <div style={{ marginTop: 10, padding: 11, borderRadius: "var(--radius-sm)", background: "rgba(86, 230, 181, 0.08)", border: "1px solid rgba(86, 230, 181, 0.25)", fontSize: 11, color: "var(--accent-bright)" }}>
                {number(correlation?.remediations?.active_proposals)} active remediation proposal(s) available.
              </div>
            )}

            <div style={{ display: "flex", gap: 8, marginTop: 14 }}>
              <button
                type="button"
                onClick={onOpenFindings}
                style={{
                  flex: 1,
                  border: "1px solid var(--border-default)",
                  background: "var(--bg-surface)",
                  color: "var(--text-bright)",
                  borderRadius: "var(--radius-sm)",
                  padding: "9px 10px",
                  fontSize: 11,
                  fontWeight: 800,
                  cursor: "pointer",
                }}
              >
                <ExternalLink size={13} style={{ verticalAlign: "-2px", marginRight: 5 }} />
                View Findings
              </button>
              {(correlation?.correlation?.remediation_available || correlation?.is_entry_point) && (
                <button
                  type="button"
                  onClick={onOpenRemediation}
                  style={{
                    flex: 1,
                    border: "1px solid rgba(251, 113, 133, 0.4)",
                    background: "rgba(251, 113, 133, 0.15)",
                    color: "#fca5a5",
                    borderRadius: "var(--radius-sm)",
                    padding: "9px 10px",
                    fontSize: 11,
                    fontWeight: 800,
                    cursor: "pointer",
                  }}
                >
                  <ShieldAlert size={13} style={{ verticalAlign: "-2px", marginRight: 5 }} />
                  Remediation
                </button>
              )}
            </div>
          </>
        ) : (
          <div style={{ padding: 12, borderRadius: "var(--radius-sm)", background: "var(--bg-surface)", color: "var(--text-muted)", fontSize: 11, border: "1px solid var(--border-subtle)" }}>
            Select a graph resource to load its security context.
          </div>
        )}

      </div>


      {relatedNodes.length >
        0 && (

        <div className="details-section">

          <h4>
            Related resources
          </h4>

          <div className="related-resource-list">

            {relatedNodes.map(
              (related) => (
                <button
                  type="button"
                  key={
                    getNodeId(
                      related
                    )
                  }
                  className="related-resource"
                  onClick={(event) => {
                    event.preventDefault();
                    event.stopPropagation();
                    if (onSelectNode) {
                      onSelectNode(related);
                    }
                  }}
                  title="Open resource security context"
                >

                  <CircleDot
                    size={14}
                  />

                  <div>

                    <strong>
                      {compact(
                        getNodeName(
                          related
                        )
                      )}
                    </strong>

                    <span>
                      {getNodeType(
                        related
                      ).replaceAll(
                        "_",
                        " "
                      )}
                    </span>

                  </div>

                </button>
              )
            )}

          </div>

        </div>
      )}

    </div>
  );
}


// ============================================================
// EDGE DETAILS
// ============================================================

function EdgeDetails({
  edge,
  nodes,
  onClose,
}) {
  const type =
    getEdgeType(
      edge
    );

  const sourceId =
    getEdgeSource(
      edge
    );

  const targetId =
    getEdgeTarget(
      edge
    );

  const source =
    nodes.find(
      (node) =>
        getNodeId(node) ===
        sourceId
    );

  const target =
    nodes.find(
      (node) =>
        getNodeId(node) ===
        targetId
    );

  const evidence =
    getEvidence(
      edge
    );

  const verified =
    isVerifiedEdge(
      edge
    );

  return (
    <div className="details-content">

      <div className="details-header">

        <div className="details-title">

          <div
            className="details-edge-icon"
            style={{
              color:
                getRelationshipColor(
                  type
                ),
            }}
          >
            <GitBranch
              size={21}
            />
          </div>

          <div>
            <span>
              RELATIONSHIP
            </span>

            <h3>
              {type}
            </h3>
          </div>

        </div>


        <button
          type="button"
          className="details-close"
          onClick={
            onClose
          }
        >
          <X size={17} />
        </button>

      </div>


      <div
        className={`evidence-badge ${
          verified
            ? "verified"
            : "unverified"
        }`}
      >
        {verified ? (
          <CheckCircle2
            size={14}
          />
        ) : (
          <Info size={14} />
        )}

        {verified
          ? "Verified evidence"
          : "Evidence not verified"}
      </div>


      <div className="edge-flow">

        <div className="edge-resource">

          <strong>
            {compact(
              getNodeName(
                source
              )
            )}
          </strong>

          <span>
            {getNodeType(
              source
            ).replaceAll(
              "_",
              " "
            )}
          </span>

        </div>


        <div
          className="edge-arrow"
          style={{
            color:
              getRelationshipColor(
                type
              ),
          }}
        >
          <ArrowRight
            size={22}
          />
        </div>


        <div className="edge-resource">

          <strong>
            {compact(
              getNodeName(
                target
              )
            )}
          </strong>

          <span>
            {getNodeType(
              target
            ).replaceAll(
              "_",
              " "
            )}
          </span>

        </div>

      </div>


      <div className="details-section">

        <h4>
          Evidence
        </h4>

        <DetailRow
          label="Relationship"
          value={type}
        />

        <DetailRow
          label="Verified"
          value={
            verified
              ? "Yes"
              : "No"
          }
        />

        <DetailRow
          label="Evidence source"
          value={
            text(
              evidence?.source ||
                evidence?.provider ||
                evidence?.method ||
                "AWS relationship inventory"
            )
          }
        />

        <DetailRow
          label="Confidence"
          value={
            text(
              evidence?.confidence ||
                "Verified"
            )
          }
        />

      </div>


      <div className="evidence-note">

        <ShieldCheck
          size={17}
        />

        <span>
          CloudGuardAI only treats verified
          relationship evidence as authoritative
          for security graph intelligence.
        </span>

      </div>

    </div>
  );
}


// ============================================================
// DETAIL ROW
// ============================================================

function DetailRow({
  label,
  value,
  mono = false,
  canCopy = false,
}) {
  const [copied, setCopied] = useState(false);
  const valText = text(value, "—");
  const hasValue = valText && valText !== "—";

  const handleCopy = (e) => {
    e.stopPropagation();
    if (!hasValue) return;
    navigator.clipboard?.writeText(valText);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="detail-row">
      <span>{label}</span>
      <div className="detail-row-val-wrap">
        <strong className={mono ? "mono" : ""} title={valText}>
          {valText}
        </strong>
        {canCopy && hasValue && (
          <button
            type="button"
            className="detail-copy-btn"
            title={copied ? "Copied!" : `Copy ${label}`}
            onClick={handleCopy}
          >
            {copied ? (
              <CheckCircle2 size={12} color="#56e6b5" />
            ) : (
              <Copy size={12} />
            )}
          </button>
        )}
      </div>
    </div>
  );
}


// ============================================================
// EMPTY DETAILS
// ============================================================

function GraphDetailsEmpty({
  graphNodeCount,
  findingCount,
  internetExposed,
  privilegeRisk,
  lateralMovement,
  deterministic,
  verifiedEdgesOnly,
}) {
  return (
    <div className="details-empty">

      <div className="details-empty-icon">
        <GitBranch
          size={25}
        />
      </div>

      <h3>
        Explore the security graph
      </h3>

      <p>
        Select an AWS resource or
        relationship to inspect verified
        security evidence.
      </p>


      <div className="details-stat-card">

        <div className="details-stat-icon">
          <ShieldCheck
            size={18}
          />
        </div>

        <div>
          <strong>
            Evidence-backed analysis
          </strong>

          <span>
            CloudGuardAI uses verified AWS
            relationships for graph intelligence.
          </span>
        </div>

      </div>


      <div className="details-mini-grid">

        <MiniStat
          label="Resources"
          value={
            graphNodeCount
          }
        />

        <MiniStat
          label="Findings"
          value={
            findingCount
          }
        />

        <MiniStat
          label="Exposed"
          value={
            internetExposed
          }
        />

        <MiniStat
          label="Privilege"
          value={
            privilegeRisk
          }
        />

        <MiniStat
          label="Lateral"
          value={
            lateralMovement
          }
        />

      </div>


      <div className="security-properties">

        <Property
          label="Verified edges only"
          value={
            verifiedEdgesOnly
          }
        />

        <Property
          label="Deterministic analysis"
          value={
            deterministic
          }
        />

      </div>

    </div>
  );
}


// ============================================================
// MINI STAT
// ============================================================

function MiniStat({
  label,
  value,
}) {
  return (
    <div className="mini-stat">

      <strong>
        {value}
      </strong>

      <span>
        {label}
      </span>

    </div>
  );
}


// ============================================================
// PROPERTY
// ============================================================

function Property({
  label,
  value,
}) {
  return (
    <div className="property-row">

      <span>
        {label}
      </span>

      <strong
        className={
          value
            ? "property-yes"
            : "property-no"
        }
      >
        {value
          ? "YES"
          : "NO"}
      </strong>

    </div>
  );
}


// ============================================================
// ATTACK PATHS
// ============================================================

function AttackPathsPanel({
  attackPaths,
  analysis,
  engineVersion,
}) {
  const zeroCategory = analysis?.zero_path_category || "GENUINELY_ABSENT";
  const zeroReason =
    text(analysis?.zero_path_reason) ||
    text(analysis?.analysis_state) ||
    "NO_COMPLETE_VERIFIED_ATTACK_PATH";
  const zeroExplanation =
    analysis?.zero_path_explanation ||
    "CloudGuardAI found no complete evidence-backed attack chain in the current AWS topology.";
  const breakPoint = analysis?.topology_break_point;
  const stages = analysis?.evidence_stages || {};

  const getCategoryMeta = (cat) => {
    switch (cat) {
      case "INCOMPLETE_TOPOLOGY":
        return {
          label: "Incomplete Topology Chain",
          badgeClass: "badge-topology",
          Icon: AlertTriangle,
          color: "#f59e0b",
        };
      case "MISSING_EVIDENCE":
        return {
          label: "Missing Evidence / Scan Incomplete",
          badgeClass: "badge-evidence",
          Icon: Info,
          color: "#38bdf8",
        };
      case "GENUINELY_ABSENT":
      default:
        return {
          label: "Secure Boundary Verified",
          badgeClass: "badge-secure",
          Icon: ShieldCheck,
          color: "#56e6b5",
        };
    }
  };

  const catMeta = getCategoryMeta(zeroCategory);
  const CatIcon = catMeta.Icon;

  return (
    <section className="attack-paths-panel">
      <div className="attack-paths-header">
        <div>
          <span className="panel-eyebrow">DETERMINISTIC ANALYSIS</span>
          <h2>Verified Attack Paths</h2>
          <p>
            Attack paths are only reported when CloudGuardAI can prove the required
            relationship chain from verified AWS evidence.
          </p>
        </div>

        <div className="attack-engine-badge">
          Engine {engineVersion}
        </div>
      </div>

      {attackPaths.length === 0 ? (
        <div className="zero-path-diagnostics-container">
          <div className="zero-path-hero">
            <div className={`zero-path-hero-icon ${catMeta.badgeClass}`}>
              <CatIcon size={30} />
            </div>
            <div className="zero-path-hero-content">
              <div className="zero-path-meta-row">
                <span className={`zero-path-cat-badge ${catMeta.badgeClass}`}>
                  {catMeta.label}
                </span>
                <span className="zero-path-reason-code">{zeroReason}</span>
              </div>
              <h3 className="zero-path-title">
                {zeroCategory === "INCOMPLETE_TOPOLOGY"
                  ? "Broken Attack Chain: No Path to Elevated Privileges"
                  : zeroCategory === "MISSING_EVIDENCE"
                  ? "Missing Evidence or Incomplete Discovery"
                  : "Zero Qualifying Attack Paths Detected"}
              </h3>
              <p className="zero-path-explanation-lead">{zeroExplanation}</p>
            </div>
          </div>

          {breakPoint && (
            <div className="zero-path-breakpoint-banner">
              <div className="breakpoint-icon-wrap">
                <AlertTriangle size={18} color="#f59e0b" />
              </div>
              <div className="breakpoint-body">
                <div className="breakpoint-title">
                  <strong>Topology Break-Point: Stage {breakPoint.stage} — {breakPoint.name}</strong>
                  <span className="breakpoint-tag">Chain Terminated Here</span>
                </div>
                <p className="breakpoint-desc">{breakPoint.description}</p>
              </div>
            </div>
          )}

          <div className="zero-path-stages-wrapper">
            <h4 className="stages-header-title">
              <Shield size={15} /> 5-Stage Attack Chain Verification Pipeline
            </h4>
            <div className="zero-path-stages-grid">
              {/* Stage 1 */}
              <div className={`stage-step-card ${stages?.ingress_entry_present ? "stage-pass" : "stage-fail"}`}>
                <div className="stage-step-header">
                  <span className="stage-number">Stage 1</span>
                  <span className={`stage-status-pill ${stages?.ingress_entry_present ? "pass" : "fail"}`}>
                    {stages?.ingress_entry_present ? "VERIFIED" : "ABSENT"}
                  </span>
                </div>
                <div className="stage-step-name">
                  <Cloud size={14} /> Public Ingress Entry
                </div>
                <p className="stage-step-detail">
                  {stages?.ingress_entry_present
                    ? "Verified PUBLIC_INTERNET boundary with active EXPOSES edges"
                    : "No public internet exposure detected"}
                </p>
              </div>

              {/* Stage 2 */}
              <div className={`stage-step-card ${(stages?.exposed_security_group_count || 0) > 0 ? "stage-pass" : "stage-neutral"}`}>
                <div className="stage-step-header">
                  <span className="stage-number">Stage 2</span>
                  <span className={`stage-status-pill ${(stages?.exposed_security_group_count || 0) > 0 ? "warning" : "pass"}`}>
                    {(stages?.exposed_security_group_count || 0) > 0 ? `${stages.exposed_security_group_count} EXPOSED` : "CLEAN"}
                  </span>
                </div>
                <div className="stage-step-name">
                  <ShieldCheck size={14} /> Security Groups
                </div>
                <p className="stage-step-detail">
                  {(stages?.exposed_security_group_count || 0) > 0
                    ? `${stages.exposed_security_group_count} security group(s) open to 0.0.0.0/0 ingress`
                    : "All security groups enforce bounded CIDR rules"}
                </p>
              </div>

              {/* Stage 3 */}
              <div className={`stage-step-card ${(stages?.exposed_compute_instance_count || 0) > 0 ? "stage-pass" : "stage-neutral"}`}>
                <div className="stage-step-header">
                  <span className="stage-number">Stage 3</span>
                  <span className={`stage-status-pill ${(stages?.exposed_compute_instance_count || 0) > 0 ? "warning" : "neutral"}`}>
                    {(stages?.exposed_compute_instance_count || 0) > 0 ? `${stages.exposed_compute_instance_count} ATTACHED` : "NONE"}
                  </span>
                </div>
                <div className="stage-step-name">
                  <Server size={14} /> Compute Instances
                </div>
                <p className="stage-step-detail">
                  {(stages?.exposed_compute_instance_count || 0) > 0
                    ? `${stages.exposed_compute_instance_count} EC2 instance(s) attached to exposed SGs`
                    : "No running compute instances attached to exposed SGs"}
                </p>
              </div>

              {/* Stage 4 */}
              <div className={`stage-step-card ${(stages?.compute_with_role_count || 0) > 0 ? "stage-pass" : "stage-break"}`}>
                <div className="stage-step-header">
                  <span className="stage-number">Stage 4</span>
                  <span className={`stage-status-pill ${(stages?.compute_with_role_count || 0) > 0 ? "pass" : "break"}`}>
                    {(stages?.compute_with_role_count || 0) > 0 ? `${stages.compute_with_role_count} ATTACHED` : "BROKEN CHAIN"}
                  </span>
                </div>
                <div className="stage-step-name">
                  <KeyRound size={14} /> Compute to IAM Role
                </div>
                <p className="stage-step-detail">
                  {(stages?.compute_with_role_count || 0) > 0
                    ? `${stages.compute_with_role_count} instance(s) have attached IAM Roles`
                    : "0 exposed instances have attached IAM Roles or instance profiles"}
                </p>
              </div>

              {/* Stage 5 */}
              <div className={`stage-step-card ${(stages?.privileged_identity_count || 0) > 0 ? "stage-isolated" : "stage-neutral"}`}>
                <div className="stage-step-header">
                  <span className="stage-number">Stage 5</span>
                  <span className={`stage-status-pill ${(stages?.privileged_identity_count || 0) > 0 ? "isolated" : "neutral"}`}>
                    {(stages?.privileged_identity_count || 0) > 0 ? `${stages.privileged_identity_count} ISOLATED` : "NONE"}
                  </span>
                </div>
                <div className="stage-step-name">
                  <ShieldAlert size={14} /> Privileged Target
                </div>
                <p className="stage-step-detail">
                  {(stages?.privileged_identity_count || 0) > 0
                    ? `${stages.privileged_identity_count} privileged identity(ies) exist in account (isolated from compute)`
                    : "No elevated privilege targets discovered"}
                </p>
              </div>
            </div>
          </div>

          <div className="zero-path-principles-grid">
            <div className="principle-item">
              <CheckCircle2 size={16} color="#56e6b5" />
              <div>
                <strong>Evidence-Backed Connectivity Only</strong>
                <span>Paths require verified EXPOSES and ATTACHED_TO / ASSUMES_ROLE relationships.</span>
              </div>
            </div>
            <div className="principle-item">
              <CheckCircle2 size={16} color="#56e6b5" />
              <div>
                <strong>No Speculative Escalation</strong>
                <span>An internet-exposed SG does NOT automatically become a confirmed attack chain.</span>
              </div>
            </div>
            <div className="principle-item">
              <CheckCircle2 size={16} color="#56e6b5" />
              <div>
                <strong>Deterministic Bounded Search</strong>
                <span>BFS traversal depth capped to avoid graph cycles and infinite loops.</span>
              </div>
            </div>
            <div className="principle-item">
              <CheckCircle2 size={16} color="#56e6b5" />
              <div>
                <strong>Strict Tenant & Account Boundaries</strong>
                <span>All relationship evaluation respects account IDs and user tenant isolation.</span>
              </div>
            </div>
          </div>
        </div>
      ) : (

        <div className="attack-path-list">

          {attackPaths.map(
            (path, index) => (
              <AttackPathCard
                key={
                  path?.path_id ||
                  path?.id ||
                  index
                }
                path={
                  path
                }
                index={
                  index
                }
              />
            )
          )}

        </div>
      )}

    </section>
  );
}


// ============================================================
// ATTACK PATH CARD
// ============================================================

function AttackPathCard({
  path,
  index,
}) {
  const nodes =
    getArray(
      path?.nodes ||
        path?.path ||
        path?.resources
    );

  return (
    <article className="attack-path-card">

      <div className="attack-path-card-header">

        <div>
          <span>
            ATTACK PATH
          </span>

          <h3>
            Verified chain #{index + 1}
          </h3>
        </div>

        <span className="verified-pill">
          <CheckCircle2
            size={13}
          />

          Verified
        </span>

      </div>


      <div className="attack-chain">

        {nodes.map(
          (node, nodeIndex) => {

            const nodeName =
              typeof node ===
              "string"
                ? node
                : getNodeName(
                    node
                  );

            const nodeType =
              typeof node ===
              "string"
                ? ""
                : getNodeType(
                    node
                  );

            return (
              <div
                className="attack-chain-step"
                key={`${nodeName}-${nodeIndex}`}
              >

                <div className="attack-chain-node">

                  <strong>
                    {compact(
                      nodeName
                    )}
                  </strong>

                  {nodeType && (
                    <span>
                      {nodeType.replaceAll(
                        "_",
                        " "
                      )}
                    </span>
                  )}

                </div>

                {nodeIndex <
                  nodes.length -
                    1 && (
                  <ArrowRight
                    size={17}
                  />
                )}

              </div>
            );
          }
        )}

      </div>

    </article>
  );
}


// ============================================================
// LOADING
// ============================================================

function GraphLoading() {
  return (
    <section className="graph-loading">

      <div className="loading-header">

        <div className="skeleton large" />
        <div className="skeleton medium" />

      </div>


      <div className="loading-kpis">

        {Array.from(
          {
            length: 5,
          }
        ).map(
          (_, index) => (
            <div
              className="loading-card"
              key={index}
            >
              <div className="skeleton small" />
              <div className="skeleton number" />
              <div className="skeleton medium" />
            </div>
          )
        )}

      </div>


      <div className="loading-workspace">

        <div className="loading-graph">

          <div className="skeleton medium" />

          <div className="loading-node-grid">

            {Array.from(
              {
                length: 8,
              }
            ).map(
              (_, index) => (
                <div
                  className="loading-node"
                  key={index}
                >
                  <div className="skeleton circle" />

                  <div>
                    <div className="skeleton small" />
                    <div className="skeleton tiny" />
                  </div>
                </div>
              )
            )}

          </div>

        </div>


        <div className="loading-details">

          <div className="skeleton medium" />

          <div className="skeleton large" />

          <div className="skeleton medium" />

          <div className="skeleton medium" />

        </div>

      </div>

    </section>
  );
}


export default SecurityGraph;