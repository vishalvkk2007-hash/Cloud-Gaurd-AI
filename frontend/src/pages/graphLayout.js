// ============================================================
// CloudGuardAI - Security Graph Layout & Visualization Engine
// Stage 1 Deterministic Ranked DAG Layout & Viewport Geometry
// ============================================================

export const NODE_WIDTH = 210;
export const NODE_HEIGHT = 62;
export const RANK_GAP_X = 160;
export const NODE_GAP_Y = 28;
export const MAX_PER_SUBCOLUMN = 8;
export const SUBCOLUMN_GAP_X = 40;
export const PADDING_X = 60;
export const PADDING_Y = 70;
export const MAX_VISIBLE_NODES = 500;

export const RELATIONSHIP_COLORS = {
  EXPOSES: "#fb7185", // Neon rose
  ASSUMES_ROLE: "#a78bfa", // Cyber violet
  GRANTS: "#fbbf24", // Gold
  TRUSTS: "#2dd4bf", // Teal
  CONNECTED_TO: "#38bdf8", // Sky blue
  CONTAINS: "#60a5fa", // Blue
  ASSOCIATED_WITH: "#94a3b8", // Slate
};

export const LAYER_DEFINITIONS = [
  { index: 0, key: "PERIMETER", label: "Ingress & Account", color: "#38bdf8" },
  { index: 1, key: "NETWORK", label: "Network Topology", color: "#60a5fa" },
  { index: 2, key: "FIREWALL", label: "Access Controls", color: "#2dd4bf" },
  { index: 3, key: "WORKLOAD", label: "Compute & Storage", color: "#56e6b5" },
  { index: 4, key: "IDENTITY", label: "IAM & Credentials", color: "#a78bfa" },
  { index: 5, key: "FINDINGS", label: "Security Findings", color: "#fb7185" },
];

// ============================================================
// DATA NORMALIZATION HELPERS
// ============================================================

export function text(value, fallback = "") {
  if (value === null || value === undefined) {
    return fallback;
  }
  return String(value);
}

export function upper(value, fallback = "") {
  return text(value, fallback).trim().toUpperCase();
}

export function number(value, fallback = 0) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

export function getArray(value) {
  return Array.isArray(value) ? value : [];
}

export function getNodeType(node) {
  return upper(
    node?.node_type ||
      node?.type ||
      node?.resource_type ||
      "RESOURCE"
  ).replaceAll(" ", "_");
}

export function getNodeId(node) {
  return text(
    node?.node_id ||
      node?.id ||
      node?.resource_id ||
      node?._id
  );
}

export function getNodeName(node) {
  return text(
    node?.resource_name ||
      node?.name ||
      node?.resource_id ||
      node?.node_id ||
      "Unknown resource"
  );
}

export function getNodeService(node) {
  return upper(
    node?.service ||
      node?.aws_service ||
      ""
  );
}

export function getEdgeType(edge) {
  return upper(
    edge?.relationship_type ||
      edge?.type ||
      edge?.relation ||
      "ASSOCIATED_WITH"
  ).replaceAll(" ", "_");
}

export function getEdgeSource(edge) {
  return text(
    edge?.source ||
      edge?.source_id ||
      edge?.from
  );
}

export function getEdgeTarget(edge) {
  return text(
    edge?.target ||
      edge?.target_id ||
      edge?.to
  );
}

export function getEvidence(edge) {
  const evidence = edge?.evidence;
  if (evidence && typeof evidence === "object") {
    return evidence;
  }
  return {};
}

export function isVerifiedEdge(edge) {
  const evidence = getEvidence(edge);
  return (
    evidence?.verified === true ||
    edge?.verified === true
  );
}

export function isFindingNode(node) {
  return getNodeType(node) === "FINDING";
}

export function getSeverity(node) {
  return upper(
    node?.severity ||
      node?.signals?.severity ||
      ""
  );
}

export function getSeverityClass(severity) {
  switch (upper(severity)) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "high";
    case "MEDIUM":
      return "medium";
    case "LOW":
      return "low";
    default:
      return "info";
  }
}

export function getRelationshipColor(type) {
  return RELATIONSHIP_COLORS[upper(type)] || "#94a3b8";
}

export function formatDate(value) {
  if (!value) {
    return "Unknown";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return text(value);
  }
  return date.toLocaleString();
}

export function compact(value, maxLen = 22) {
  const valueText = text(value);
  if (valueText.length <= maxLen) {
    return valueText;
  }
  const half = Math.floor((maxLen - 3) / 2);
  return `${valueText.slice(0, half)}…${valueText.slice(-half)}`;
}

export function extractAccountId(...sources) {
  const isAwsAccountId = (value) => /^\d{12}$/.test(text(value));

  for (const source of sources) {
    if (!source || typeof source !== "object") {
      continue;
    }
    const preferred =
      source.cloudguard_account_id ||
      source.cloudguardAccountId ||
      source.account?.id ||
      source.account?._id;

    if (preferred && !isAwsAccountId(preferred)) {
      return text(preferred);
    }
  }

  for (const source of sources) {
    if (!source || typeof source !== "object") {
      continue;
    }
    const direct = source.account_id || source.accountId;
    if (direct) {
      return text(direct);
    }
  }

  return "";
}

// ============================================================
// ARCHITECTURAL TIER ASSIGNMENT
// ============================================================

export function getLayerForNode(node) {
  const type = getNodeType(node);

  // Layer 0: External perimeter & root account anchor
  if (
    type === "INTERNET" ||
    type === "PUBLIC_INTERNET" ||
    type === "AWS_ACCOUNT"
  ) {
    return 0;
  }

  // Layer 1: Network infrastructure boundaries
  if (
    [
      "VPC",
      "SUBNET",
      "INTERNET_GATEWAY",
      "ROUTE_TABLE",
      "NAT_GATEWAY",
      "VPC_ENDPOINT",
    ].includes(type)
  ) {
    return 1;
  }

  // Layer 2: Access control firewalls & boundary filters
  if (
    [
      "SECURITY_GROUP",
      "EC2_SECURITY_GROUP",
      "NETWORK_ACL",
    ].includes(type)
  ) {
    return 2;
  }

  // Layer 3: Workloads, compute & active datastores
  if (
    [
      "EC2",
      "EC2_INSTANCE",
      "LAMBDA",
      "LAMBDA_FUNCTION",
      "RDS",
      "RDS_DATABASE",
      "RDS_INSTANCE",
      "S3",
      "S3_BUCKET",
    ].includes(type)
  ) {
    return 3;
  }

  // Layer 4: Identity, permissions & cryptographic keys
  if (
    [
      "IAM_ROLE",
      "IAM_POLICY",
      "IAM_USER",
      "IAM_USER_POLICY",
      "IAM_GROUP",
      "KMS",
      "KMS_KEY",
    ].includes(type)
  ) {
    return 4;
  }

  // Layer 5: High-priority security findings
  if (type === "FINDING") {
    return 5;
  }

  // Default to workload tier
  return 3;
}

export function getNodeGroupPriority(node) {
  const type = getNodeType(node);
  // Within Tier 3: Compute first, Data second
  if (["EC2", "EC2_INSTANCE"].includes(type)) return 10;
  if (["LAMBDA", "LAMBDA_FUNCTION"].includes(type)) return 20;
  if (["RDS", "RDS_DATABASE", "RDS_INSTANCE"].includes(type)) return 30;
  if (["S3", "S3_BUCKET"].includes(type)) return 40;

  // Within Tier 1: Ingress first, VPC, Route Table, Subnets
  if (["INTERNET_GATEWAY", "NAT_GATEWAY"].includes(type)) return 10;
  if (type === "VPC") return 20;
  if (type === "ROUTE_TABLE") return 30;
  if (type === "SUBNET") return 40;

  // Within Tier 4: Roles & Users first, then Policies, then Keys
  if (["IAM_ROLE", "IAM_USER"].includes(type)) return 10;
  if (type === "IAM_GROUP") return 20;
  if (["IAM_POLICY", "IAM_USER_POLICY"].includes(type)) return 30;
  if (["KMS", "KMS_KEY"].includes(type)) return 40;

  return 50;
}

// ============================================================
// DETERMINISTIC RANKED DAG LAYOUT
// ============================================================

export function buildGraphLayout(nodes, edges) {
  const safeNodes = getArray(nodes).slice(0, MAX_VISIBLE_NODES);

  const nodeMap = new Map(
    safeNodes.map((node) => [getNodeId(node), node])
  );

  const safeEdges = getArray(edges).filter(
    (edge) =>
      nodeMap.has(getEdgeSource(edge)) &&
      nodeMap.has(getEdgeTarget(edge))
  );

  if (safeNodes.length === 0) {
    return {
      nodes: [],
      edges: [],
      positions: new Map(),
      width: 900,
      height: 600,
      boundingBox: { minX: 0, minY: 0, maxX: 900, maxY: 600 },
      layers: [],
    };
  }

  // 1. Group nodes by architectural tier (0..5)
  const tierBuckets = Array.from({ length: 6 }, () => []);
  safeNodes.forEach((node) => {
    const tier = getLayerForNode(node);
    tierBuckets[tier].push(node);
  });

  // 2. Identify active tiers and calculate their grid dimensions
  const activeTiers = [];
  tierBuckets.forEach((tierNodes, tierIndex) => {
    if (tierNodes.length === 0) return;

    // Sort nodes deterministically: category priority first, then stable identifier
    tierNodes.sort((a, b) => {
      const prioA = getNodeGroupPriority(a);
      const prioB = getNodeGroupPriority(b);
      if (prioA !== prioB) return prioA - prioB;
      return getNodeId(a).localeCompare(getNodeId(b));
    });

    const numSubCols = Math.max(1, Math.ceil(tierNodes.length / MAX_PER_SUBCOLUMN));
    const rowsPerSubCol = Math.ceil(tierNodes.length / numSubCols);
    const tierHeight =
      rowsPerSubCol * (NODE_HEIGHT + NODE_GAP_Y) - NODE_GAP_Y;
    const tierWidth =
      numSubCols * NODE_WIDTH + (numSubCols - 1) * SUBCOLUMN_GAP_X;

    activeTiers.push({
      tierIndex,
      nodes: tierNodes,
      numSubCols,
      rowsPerSubCol,
      tierWidth,
      tierHeight,
    });
  });

  // 3. Compute maximum column height for canvas bounding
  const maxTierHeight = Math.max(
    NODE_HEIGHT,
    ...activeTiers.map((t) => t.tierHeight)
  );

  const positions = new Map();
  let currentX = PADDING_X;

  // 4. Place each tier horizontally with aligned top padding
  activeTiers.forEach((tier) => {
    const tierStartX = currentX;
    tier.startX = tierStartX;
    const tierStartY = PADDING_Y;

    tier.nodes.forEach((node, nodeIdx) => {
      const subCol = Math.floor(nodeIdx / tier.rowsPerSubCol);
      const row = nodeIdx % tier.rowsPerSubCol;

      const nodeX = tierStartX + subCol * (NODE_WIDTH + SUBCOLUMN_GAP_X);
      const nodeY = tierStartY + row * (NODE_HEIGHT + NODE_GAP_Y);

      positions.set(getNodeId(node), {
        x: Math.round(nodeX),
        y: Math.round(nodeY),
        tier: tier.tierIndex,
        col: subCol,
        row,
      });
    });

    currentX += tier.tierWidth + RANK_GAP_X;
  });

  const totalWidth = Math.max(900, currentX - RANK_GAP_X + PADDING_X);
  const totalHeight = Math.max(680, maxTierHeight + PADDING_Y + 80);

  // Compute bounding box of all placed nodes
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;

  positions.forEach((pos) => {
    minX = Math.min(minX, pos.x);
    minY = Math.min(minY, pos.y);
    maxX = Math.max(maxX, pos.x + NODE_WIDTH);
    maxY = Math.max(maxY, pos.y + NODE_HEIGHT);
  });

  return {
    nodes: safeNodes,
    edges: safeEdges,
    positions,
    width: totalWidth,
    height: totalHeight,
    boundingBox: {
      minX: Number.isFinite(minX) ? minX : 0,
      minY: Number.isFinite(minY) ? minY : 0,
      maxX: Number.isFinite(maxX) ? maxX : totalWidth,
      maxY: Number.isFinite(maxY) ? maxY : totalHeight,
    },
    activeTiers,
  };
}

// ============================================================
// CLEAN SVG EDGE PATH CALCULATION
// ============================================================

export function computeEdgePath(sourcePos, targetPos) {
  if (!sourcePos || !targetPos) {
    return "";
  }

  // Right edge middle of source
  const sx = sourcePos.x + NODE_WIDTH;
  const sy = sourcePos.y + NODE_HEIGHT / 2;

  // Left edge middle of target
  const tx = targetPos.x;
  const ty = targetPos.y + NODE_HEIGHT / 2;

  const dx = tx - sx;

  // Forward horizontal flow (left-to-right)
  if (dx >= 20) {
    const curveOffset = Math.max(36, dx * 0.45);
    const cp1x = sx + curveOffset;
    const cp1y = sy;
    const cp2x = tx - curveOffset;
    const cp2y = ty;
    return `M ${sx} ${sy} C ${cp1x} ${cp1y}, ${cp2x} ${cp2y}, ${tx} ${ty}`;
  }

  // Same column / same tier (e.g. within same rank)
  if (Math.abs(sourcePos.x - targetPos.x) < NODE_WIDTH * 0.8) {
    const arcX = Math.max(sourcePos.x, targetPos.x) + NODE_WIDTH + 48;
    return `M ${sourcePos.x + NODE_WIDTH} ${sy} C ${arcX} ${sy}, ${arcX} ${ty}, ${targetPos.x + NODE_WIDTH} ${ty}`;
  }

  // Reverse flow (target is to the left of source)
  const leftSx = sourcePos.x;
  const rightTx = targetPos.x + NODE_WIDTH;
  const arcY = Math.min(sy, ty) - 52;
  return `M ${leftSx} ${sy} C ${leftSx - 40} ${arcY}, ${rightTx + 40} ${arcY}, ${rightTx} ${ty}`;
}

// ============================================================
// AUTOMATIC VIEWPORT FITTING
// ============================================================

export function fitToViewport(containerWidth, containerHeight, layoutData, options = {}) {
  const cw = Math.max(100, containerWidth || 0);
  const ch = Math.max(100, containerHeight || 0);

  if (!layoutData || !layoutData.nodes || layoutData.nodes.length === 0) {
    return { zoom: 1.0, pan: { x: 0, y: 0 } };
  }

  // Single-node graph handling: center at 1.0 zoom
  if (layoutData.nodes.length === 1) {
    const singleNodeId = getNodeId(layoutData.nodes[0]);
    const pos = layoutData.positions.get(singleNodeId) || { x: PADDING_X, y: PADDING_Y };
    return {
      zoom: 1.0,
      pan: {
        x: Math.round(cw / 2 - (pos.x + NODE_WIDTH / 2)),
        y: Math.round(ch / 2 - (pos.y + NODE_HEIGHT / 2)),
      },
    };
  }

  const { minX, minY, maxX, maxY } = layoutData.boundingBox;
  const contentW = Math.max(50, maxX - minX);
  const contentH = Math.max(50, maxY - minY);

  const padding = 54;
  const availW = Math.max(100, cw - padding * 2);
  const availH = Math.max(100, ch - padding * 2);

  const scaleX = availW / contentW;
  const scaleY = availH / contentH;
  const rawScale = Math.min(scaleX, scaleY);

  const minClamp = typeof options.minZoom === "number" ? options.minZoom : 0.35;
  const maxClamp = typeof options.maxZoom === "number" ? options.maxZoom : 1.1;

  // Clamp zoom safely between configured bounds
  const fitZoom = Math.max(minClamp, Math.min(maxClamp, Number(rawScale.toFixed(2))));

  const midX = minX + contentW / 2;
  const midY = minY + contentH / 2;

  let panX = Math.round(cw / 2 - midX * fitZoom);
  let panY = Math.round(ch / 2 - midY * fitZoom);

  // If initial/legible mode is requested and zoom was clamped for readability,
  // align gracefully to the left to bring ingress/network tiers into immediate focus
  if (options.initialView && fitZoom > rawScale) {
    panX = Math.max(30, Math.round(padding - minX * fitZoom));
    panY = Math.max(30, Math.round(padding - minY * fitZoom));
  }

  return { zoom: fitZoom, pan: { x: panX, y: panY } };
}

// ============================================================
// INVESTIGATION VIEWS & ADVANCED FILTERING
// ============================================================

export function isVpcSubnetRelated(node, edges = []) {
  if (!node) return false;
  const type = getNodeType(node);
  if (
    [
      "VPC",
      "SUBNET",
      "INTERNET_GATEWAY",
      "ROUTE_TABLE",
      "NAT_GATEWAY",
      "VPC_ENDPOINT",
      "SECURITY_GROUP",
      "EC2_SECURITY_GROUP",
    ].includes(type)
  ) {
    return true;
  }

  // Explicit VPC or Subnet metadata attached to node
  if (
    node?.vpc_id ||
    node?.subnet_id ||
    node?.metadata?.vpc_id ||
    node?.metadata?.subnet_id
  ) {
    return true;
  }

  const nodeId = getNodeId(node);
  if (!nodeId) return false;

  return getArray(edges).some((edge) => {
    if (!isVerifiedEdge(edge)) return false;
    const src = getEdgeSource(edge);
    const tgt = getEdgeTarget(edge);
    const rel = getEdgeType(edge);
    if (
      ["CONTAINS", "HOSTS", "CONNECTED_TO", "ATTACHED_TO"].includes(rel)
    ) {
      return src === nodeId || tgt === nodeId;
    }
    return false;
  });
}

export function filterGraphData({
  nodes = [],
  edges = [],
  mode = "overview",
  searchQuery = "",
  serviceFilter = "ALL",
  accountFilter = "ALL",
  regionFilter = "ALL",
  severityFilter = "ALL",
  showFindings = true,
  verifiedOnly = false,
  selectedAttackPath = null,
} = {}) {
  const safeNodes = getArray(nodes);
  const safeEdges = getArray(edges);

  // 1. Base mode filtering
  let candidates = safeNodes;

  if (mode === "overview") {
    // High-level readable topology: suppress finding nodes by default
    if (!showFindings) {
      candidates = candidates.filter((n) => !isFindingNode(n));
    }
  } else if (mode === "resource-map") {
    // Group only where VPC/subnet relationships are verified
    candidates = candidates.filter((n) => isVpcSubnetRelated(n, safeEdges));
  } else if (mode === "attack-paths") {
    if (!showFindings) {
      candidates = candidates.filter((n) => !isFindingNode(n));
    }
  } else if (mode === "full-graph") {
    if (!showFindings) {
      candidates = candidates.filter((n) => !isFindingNode(n));
    }
  }

  // 2. Search filter
  const query = text(searchQuery).trim().toLowerCase();
  if (query) {
    candidates = candidates.filter((n) => {
      const id = getNodeId(n).toLowerCase();
      const name = getNodeName(n).toLowerCase();
      const arn = text(n?.resource_arn || n?.arn).toLowerCase();
      const type = getNodeType(n).toLowerCase();
      return (
        id.includes(query) ||
        name.includes(query) ||
        arn.includes(query) ||
        type.includes(query)
      );
    });
  }

  // 3. Service filter
  const normalizedService = upper(serviceFilter);
  if (normalizedService && normalizedService !== "ALL") {
    candidates = candidates.filter(
      (n) => getNodeService(n) === normalizedService
    );
  }

  // 4. Account filter
  const normalizedAccount = text(accountFilter).trim();
  if (normalizedAccount && normalizedAccount !== "ALL") {
    candidates = candidates.filter((n) => {
      const nodeAcc = text(
        n?.account_id ||
          n?.accountId ||
          n?.aws_account_id ||
          n?.awsAccountId
      );
      return nodeAcc === normalizedAccount;
    });
  }

  // 5. Region filter
  const normalizedRegion = text(regionFilter).trim();
  if (normalizedRegion && normalizedRegion !== "ALL") {
    candidates = candidates.filter((n) => {
      const nodeReg = text(n?.region || n?.metadata?.region);
      return nodeReg === normalizedRegion;
    });
  }

  // 6. Severity filter
  const normalizedSeverity = upper(severityFilter);
  if (normalizedSeverity && normalizedSeverity !== "ALL") {
    candidates = candidates.filter(
      (n) => getSeverity(n) === normalizedSeverity
    );
  }

  // 7. Edge filtering
  const candidateIds = new Set(candidates.map(getNodeId));
  const filteredEdges = safeEdges.filter((edge) => {
    if (verifiedOnly && !isVerifiedEdge(edge)) {
      return false;
    }
    return (
      candidateIds.has(getEdgeSource(edge)) &&
      candidateIds.has(getEdgeTarget(edge))
    );
  });

  // 8. Attack path step mapping (for attack-paths mode)
  const attackPathNodeIds = new Set();
  const attackPathEdgeKeys = new Set();
  if (mode === "attack-paths" && selectedAttackPath?.nodes) {
    const pNodes = getArray(selectedAttackPath.nodes).map(text);
    pNodes.forEach((id) => attackPathNodeIds.add(id));
    for (let i = 0; i < pNodes.length - 1; i++) {
      attackPathEdgeKeys.add(`${pNodes[i]}->${pNodes[i + 1]}`);
      attackPathEdgeKeys.add(`${pNodes[i + 1]}->${pNodes[i]}`);
    }
  }

  return {
    nodes: candidates,
    edges: filteredEdges,
    attackPathNodeIds,
    attackPathEdgeKeys,
  };
}
