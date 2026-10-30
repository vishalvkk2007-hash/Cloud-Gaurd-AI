import test from "node:test";
import assert from "node:assert/strict";
import {
  buildGraphLayout,
  computeEdgePath,
  filterGraphData,
  fitToViewport,
  getLayerForNode,
  isVpcSubnetRelated,
  NODE_WIDTH,
  NODE_HEIGHT,
} from "./graphLayout.js";

test("getLayerForNode classifies cloud resources into correct architectural tiers", () => {
  assert.equal(getLayerForNode({ node_type: "INTERNET" }), 0);
  assert.equal(getLayerForNode({ type: "AWS_ACCOUNT" }), 0);
  assert.equal(getLayerForNode({ resource_type: "VPC" }), 1);
  assert.equal(getLayerForNode({ node_type: "SUBNET" }), 1);
  assert.equal(getLayerForNode({ node_type: "SECURITY_GROUP" }), 2);
  assert.equal(getLayerForNode({ node_type: "EC2" }), 3);
  assert.equal(getLayerForNode({ node_type: "RDS_INSTANCE" }), 3);
  assert.equal(getLayerForNode({ node_type: "IAM_ROLE" }), 4);
  assert.equal(getLayerForNode({ node_type: "IAM_POLICY" }), 4);
  assert.equal(getLayerForNode({ node_type: "FINDING" }), 5);
});

test("buildGraphLayout handles empty graph safely without throwing or NaN", () => {
  const layout = buildGraphLayout([], []);
  assert.equal(layout.nodes.length, 0);
  assert.equal(layout.edges.length, 0);
  assert.equal(layout.positions.size, 0);
  assert.ok(layout.width > 0);
  assert.ok(layout.height > 0);

  const fitted = fitToViewport(1000, 600, layout);
  assert.equal(fitted.zoom, 1.0);
  assert.deepEqual(fitted.pan, { x: 0, y: 0 });
});

test("buildGraphLayout handles single-node graph and centers it", () => {
  const nodes = [{ node_id: "node-1", node_type: "EC2" }];
  const layout = buildGraphLayout(nodes, []);

  assert.equal(layout.nodes.length, 1);
  const pos = layout.positions.get("node-1");
  assert.ok(pos);
  assert.ok(Number.isFinite(pos.x));
  assert.ok(Number.isFinite(pos.y));

  const fitted = fitToViewport(1000, 600, layout);
  assert.equal(fitted.zoom, 1.0);
  assert.ok(Number.isFinite(fitted.pan.x));
  assert.ok(Number.isFinite(fitted.pan.y));
  // Single node center check
  const nodeCenterX = pos.x + NODE_WIDTH / 2 + fitted.pan.x;
  const nodeCenterY = pos.y + NODE_HEIGHT / 2 + fitted.pan.y;
  assert.equal(Math.round(nodeCenterX), 500);
  assert.equal(Math.round(nodeCenterY), 300);
});

test("buildGraphLayout prevents overlapping coordinates in multi-node graph", () => {
  const nodes = [
    { node_id: "internet-1", node_type: "INTERNET" },
    { node_id: "vpc-1", node_type: "VPC" },
    { node_id: "sg-1", node_type: "SECURITY_GROUP" },
    { node_id: "ec2-1", node_type: "EC2" },
    { node_id: "ec2-2", node_type: "EC2" },
    { node_id: "iam-1", node_type: "IAM_ROLE" },
  ];
  const edges = [
    { source: "internet-1", target: "sg-1", relationship_type: "EXPOSES" },
    { source: "sg-1", target: "ec2-1", relationship_type: "EXPOSES" },
    { source: "ec2-1", target: "iam-1", relationship_type: "ASSUMES_ROLE" },
  ];

  const layout = buildGraphLayout(nodes, edges);
  assert.equal(layout.nodes.length, 6);
  assert.equal(layout.edges.length, 3);

  // Check no two nodes overlap
  const placed = Array.from(layout.positions.entries());
  for (let i = 0; i < placed.length; i++) {
    for (let j = i + 1; j < placed.length; j++) {
      const [idA, posA] = placed[i];
      const [idB, posB] = placed[j];

      const xOverlap =
        posA.x < posB.x + NODE_WIDTH && posA.x + NODE_WIDTH > posB.x;
      const yOverlap =
        posA.y < posB.y + NODE_HEIGHT && posA.y + NODE_HEIGHT > posB.y;

      assert.ok(
        !(xOverlap && yOverlap),
        `Collision detected between ${idA} and ${idB}`
      );
    }
  }

  // Tiers flow left to right
  const posInternet = layout.positions.get("internet-1");
  const posVpc = layout.positions.get("vpc-1");
  const posSg = layout.positions.get("sg-1");
  const posEc2 = layout.positions.get("ec2-1");
  const posIam = layout.positions.get("iam-1");

  assert.ok(posInternet.x < posVpc.x, "Internet must be left of VPC");
  assert.ok(posVpc.x < posSg.x, "VPC must be left of SG");
  assert.ok(posSg.x < posEc2.x, "SG must be left of EC2");
  assert.ok(posEc2.x < posIam.x, "EC2 must be left of IAM");
});

test("computeEdgePath generates valid SVG cubic Bézier curves", () => {
  const posA = { x: 100, y: 100 };
  const posB = { x: 450, y: 100 };
  const forwardPath = computeEdgePath(posA, posB);
  assert.ok(forwardPath.startsWith("M 310 131 C"));
  assert.ok(forwardPath.includes("450 131"));

  const posSameCol = { x: 100, y: 200 };
  const sameColPath = computeEdgePath(posA, posSameCol);
  assert.ok(sameColPath.startsWith("M 310 131 C"));

  const reversePath = computeEdgePath(posB, posA);
  assert.ok(reversePath.startsWith("M 450 131 C"));
});

test("buildGraphLayout handles large tier with 20+ nodes via sub-column splitting without overlap", () => {
  const nodes = [];
  for (let i = 0; i < 20; i++) {
    nodes.push({ node_id: `ec2-${i}`, node_type: "EC2" });
  }
  const layout = buildGraphLayout(nodes, []);
  assert.equal(layout.nodes.length, 20);

  // Check no two nodes overlap in the large tier
  const placed = Array.from(layout.positions.entries());
  for (let i = 0; i < placed.length; i++) {
    for (let j = i + 1; j < placed.length; j++) {
      const [idA, posA] = placed[i];
      const [idB, posB] = placed[j];

      const xOverlap =
        posA.x < posB.x + NODE_WIDTH && posA.x + NODE_WIDTH > posB.x;
      const yOverlap =
        posA.y < posB.y + NODE_HEIGHT && posA.y + NODE_HEIGHT > posB.y;

      assert.ok(
        !(xOverlap && yOverlap),
        `Collision detected between ${idA} and ${idB}`
      );
    }
  }

  // Ensure auto-fit computes a valid scale < 1.0 to fit large graph
  const fitted = fitToViewport(1000, 600, layout);
  assert.ok(fitted.zoom <= 1.0);
  assert.ok(fitted.zoom >= 0.35);
});

test("buildGraphLayout records valid startX and width for active tiers", () => {
  const nodes = [
    { node_id: "net-1", node_type: "VPC" },
    { node_id: "app-1", node_type: "EC2" },
  ];
  const layout = buildGraphLayout(nodes, []);
  assert.equal(layout.activeTiers.length, 2);
  layout.activeTiers.forEach((tier) => {
    assert.ok(Number.isFinite(tier.startX));
    assert.ok(tier.startX >= 0);
    assert.ok(tier.tierWidth > 0);
  });
  assert.ok(layout.activeTiers[0].startX < layout.activeTiers[1].startX);
});

test("filterGraphData handles all four modes correctly", () => {
  const nodes = [
    { node_id: "internet-1", node_type: "INTERNET", service: "VPC" },
    { node_id: "vpc-1", node_type: "VPC", service: "VPC", account_id: "acc-1", region: "us-east-1" },
    { node_id: "subnet-1", node_type: "SUBNET", service: "VPC", vpc_id: "vpc-1", account_id: "acc-1", region: "us-east-1" },
    { node_id: "ec2-1", node_type: "EC2", service: "EC2", subnet_id: "subnet-1", account_id: "acc-1", region: "us-east-1", severity: "HIGH" },
    { node_id: "iam-1", node_type: "IAM_ROLE", service: "IAM", account_id: "acc-1", region: "us-east-1" },
    { node_id: "finding-1", node_type: "FINDING", service: "EC2", severity: "CRITICAL", account_id: "acc-1" },
  ];
  const edges = [
    { source: "internet-1", target: "vpc-1", relationship_type: "CONNECTED_TO", verified: true },
    { source: "vpc-1", target: "subnet-1", relationship_type: "CONTAINS", verified: true },
    { source: "subnet-1", target: "ec2-1", relationship_type: "HOSTS", verified: true },
    { source: "ec2-1", target: "iam-1", relationship_type: "ASSUMES_ROLE", verified: true },
    { source: "ec2-1", target: "finding-1", relationship_type: "EXPOSES", verified: false },
  ];

  // 1. Overview mode hides findings when showFindings: false
  const overview = filterGraphData({ nodes, edges, mode: "overview", showFindings: false });
  assert.equal(overview.nodes.some(n => n.node_type === "FINDING"), false);
  assert.equal(overview.nodes.length, 5);

  // 2. Attack-paths mode correctly maps attack path steps and edges
  const attackPath = {
    path_id: "AP-0001",
    nodes: ["internet-1", "vpc-1", "subnet-1", "ec2-1", "iam-1"],
  };
  const attackRes = filterGraphData({
    nodes,
    edges,
    mode: "attack-paths",
    selectedAttackPath: attackPath,
  });
  assert.ok(attackRes.attackPathNodeIds.has("internet-1"));
  assert.ok(attackRes.attackPathNodeIds.has("ec2-1"));
  assert.ok(attackRes.attackPathEdgeKeys.has("internet-1->vpc-1"));
  assert.ok(attackRes.attackPathEdgeKeys.has("subnet-1->ec2-1"));

  // 3. Resource-map mode isolates verified VPC/Subnet containment
  const resourceMap = filterGraphData({ nodes, edges, mode: "resource-map" });
  assert.ok(resourceMap.nodes.some(n => n.node_id === "vpc-1"));
  assert.ok(resourceMap.nodes.some(n => n.node_id === "subnet-1"));
  assert.ok(resourceMap.nodes.some(n => n.node_id === "ec2-1")); // attached via subnet_id and HOSTS edge
  assert.equal(resourceMap.nodes.some(n => n.node_id === "iam-1"), false); // pure IAM not in VPC

  // 4. Full-graph mode preserves complete topology
  const fullRes = filterGraphData({ nodes, edges, mode: "full-graph", showFindings: true });
  assert.equal(fullRes.nodes.length, 6);
  assert.equal(fullRes.edges.length, 5);
});

test("filterGraphData applies multi-dimensional search and filters", () => {
  const nodes = [
    { node_id: "i-001", resource_name: "prod-web", node_type: "EC2", service: "EC2", account_id: "111122223333", region: "us-east-1", severity: "HIGH" },
    { node_id: "i-002", resource_name: "staging-app", node_type: "EC2", service: "EC2", account_id: "111122223333", region: "eu-west-1", severity: "LOW" },
    { node_id: "db-001", resource_name: "prod-db", node_type: "RDS", service: "RDS", account_id: "444455556666", region: "us-east-1", severity: "CRITICAL" },
  ];
  const edges = [];

  // Search by name
  const searchName = filterGraphData({ nodes, edges, searchQuery: "prod" });
  assert.equal(searchName.nodes.length, 2);

  // Search by ID
  const searchId = filterGraphData({ nodes, edges, searchQuery: "i-002" });
  assert.equal(searchId.nodes.length, 1);
  assert.equal(searchId.nodes[0].node_id, "i-002");

  // Filter by service
  const serviceRes = filterGraphData({ nodes, edges, serviceFilter: "RDS" });
  assert.equal(serviceRes.nodes.length, 1);
  assert.equal(serviceRes.nodes[0].node_id, "db-001");

  // Filter by account
  const accountRes = filterGraphData({ nodes, edges, accountFilter: "444455556666" });
  assert.equal(accountRes.nodes.length, 1);
  assert.equal(accountRes.nodes[0].node_id, "db-001");

  // Filter by region
  const regionRes = filterGraphData({ nodes, edges, regionFilter: "eu-west-1" });
  assert.equal(regionRes.nodes.length, 1);
  assert.equal(regionRes.nodes[0].node_id, "i-002");

  // Filter by severity
  const severityRes = filterGraphData({ nodes, edges, severityFilter: "CRITICAL" });
  assert.equal(severityRes.nodes.length, 1);
  assert.equal(severityRes.nodes[0].node_id, "db-001");
});

test("filterGraphData safely handles empty, null, and disconnected graphs", () => {
  const emptyRes = filterGraphData();
  assert.deepEqual(emptyRes.nodes, []);
  assert.deepEqual(emptyRes.edges, []);
  assert.equal(emptyRes.attackPathNodeIds.size, 0);

  // Disconnected nodes
  const disconnectedNodes = [
    { node_id: "disc-1", node_type: "S3" },
    { node_id: "disc-2", node_type: "KMS" },
  ];
  const discRes = filterGraphData({ nodes: disconnectedNodes, edges: [] });
  assert.equal(discRes.nodes.length, 2);
  assert.equal(discRes.edges.length, 0);

  const layout = buildGraphLayout(disconnectedNodes, []);
  assert.equal(layout.nodes.length, 2);
  assert.ok(layout.positions.has("disc-1"));
  assert.ok(layout.positions.has("disc-2"));
});

test("tenant isolation: filtering strictly restricts resources to selected AWS account", () => {
  const multiTenantNodes = [
    { node_id: "res-tenant-A-1", account_id: "111111111111", node_type: "EC2" },
    { node_id: "res-tenant-A-2", account_id: "111111111111", node_type: "S3" },
    { node_id: "res-tenant-B-1", account_id: "222222222222", node_type: "EC2" },
    { node_id: "res-synthetic", node_type: "INTERNET" }, // internet anchor
  ];
  const multiTenantEdges = [
    { source: "res-tenant-A-1", target: "res-tenant-A-2", relationship_type: "CONTAINS", verified: true },
    { source: "res-tenant-B-1", target: "res-tenant-A-2", relationship_type: "EXPOSES", verified: true },
  ];

  const tenantARes = filterGraphData({
    nodes: multiTenantNodes,
    edges: multiTenantEdges,
    accountFilter: "111111111111",
  });
  // Must only contain Tenant A nodes
  assert.equal(tenantARes.nodes.length, 2);
  assert.ok(tenantARes.nodes.every((n) => n.account_id === "111111111111"));
  // Cross-tenant edges must be pruned
  assert.equal(tenantARes.edges.length, 1);
  assert.equal(tenantARes.edges[0].source, "res-tenant-A-1");
  assert.equal(tenantARes.edges[0].target, "res-tenant-A-2");
});

test("verified edges: verifiedOnly flag strictly excludes unverified or inferred edges", () => {
  const nodes = [
    { node_id: "node-1", node_type: "EC2" },
    { node_id: "node-2", node_type: "SECURITY_GROUP" },
    { node_id: "node-3", node_type: "S3" },
  ];
  const edges = [
    { source: "node-1", target: "node-2", relationship_type: "ASSOCIATED_WITH", verified: true },
    { source: "node-2", target: "node-3", relationship_type: "EXPOSES", verified: false, evidence: { inferred: true } },
  ];

  const verifiedRes = filterGraphData({ nodes, edges, verifiedOnly: true });
  assert.equal(verifiedRes.edges.length, 1);
  assert.equal(verifiedRes.edges[0].source, "node-1");
  assert.equal(verifiedRes.edges[0].target, "node-2");

  const unverifiedRes = filterGraphData({ nodes, edges, verifiedOnly: false });
  assert.equal(unverifiedRes.edges.length, 2);
});

test("fitToViewport enforces clamping bounds and pan centering", () => {
  // Massive graph: scale should not drop below min clamp (0.35)
  const hugeBoundingBox = { minX: 0, minY: 0, maxX: 10000, maxY: 10000 };
  const hugeLayout = { nodes: [{ node_id: "n1" }, { node_id: "n2" }], boundingBox: hugeBoundingBox, positions: new Map() };
  const hugeFit = fitToViewport(800, 600, hugeLayout);
  assert.equal(hugeFit.zoom, 0.35);

  // Tiny graph: scale should not exceed max clamp (1.1)
  const tinyBoundingBox = { minX: 0, minY: 0, maxX: 50, maxY: 50 };
  const tinyLayout = { nodes: [{ node_id: "n1" }, { node_id: "n2" }], boundingBox: tinyBoundingBox, positions: new Map() };
  const tinyFit = fitToViewport(800, 600, tinyLayout);
  assert.equal(tinyFit.zoom, 1.1);
});

test("buildGraphLayout preserves all 181 nodes and relationships without overlap in enterprise topology", () => {
  const nodes = [];
  const edges = [];

  // Tier 0 (2 nodes)
  nodes.push({ node_id: "internet-gateway-public", node_type: "INTERNET" });
  nodes.push({ node_id: "aws-account-root", node_type: "AWS_ACCOUNT" });

  // Tier 1 (12 nodes)
  for (let i = 0; i < 3; i++) {
    nodes.push({ node_id: `vpc-prod-0${i}`, node_type: "VPC" });
    edges.push({ source: "internet-gateway-public", target: `vpc-prod-0${i}`, relationship_type: "CONNECTED_TO", verified: true });
  }
  for (let i = 0; i < 9; i++) {
    nodes.push({ node_id: `subnet-app-0${i}`, node_type: "SUBNET" });
    edges.push({ source: `vpc-prod-0${i % 3}`, target: `subnet-app-0${i}`, relationship_type: "CONTAINS", verified: true });
  }

  // Tier 2 (20 nodes)
  for (let i = 0; i < 20; i++) {
    nodes.push({ node_id: `sg-firewall-0${i}`, node_type: "SECURITY_GROUP" });
    edges.push({ source: `subnet-app-0${i % 9}`, target: `sg-firewall-0${i}`, relationship_type: "PROTECTS", verified: true });
  }

  // Tier 3 (80 nodes: 40 EC2, 10 Lambda, 15 RDS, 15 S3)
  for (let i = 0; i < 40; i++) {
    nodes.push({ node_id: `i-0a8b9c${i}`, node_type: "EC2" });
    edges.push({ source: `sg-firewall-0${i % 20}`, target: `i-0a8b9c${i}`, relationship_type: "EXPOSES", verified: true });
  }
  for (let i = 0; i < 10; i++) nodes.push({ node_id: `arn:aws:lambda:fn-${i}`, node_type: "LAMBDA" });
  for (let i = 0; i < 15; i++) nodes.push({ node_id: `rds-cluster-db-${i}`, node_type: "RDS" });
  for (let i = 0; i < 15; i++) nodes.push({ node_id: `s3-data-bucket-${i}`, node_type: "S3" });

  // Tier 4 (40 nodes: 25 Roles, 15 Policies)
  for (let i = 0; i < 25; i++) {
    nodes.push({ node_id: `role-service-${i}`, node_type: "IAM_ROLE" });
    edges.push({ source: `i-0a8b9c${i % 40}`, target: `role-service-${i}`, relationship_type: "ASSUMES_ROLE", verified: true });
  }
  for (let i = 0; i < 15; i++) {
    nodes.push({ node_id: `policy-sec-${i}`, node_type: "IAM_POLICY" });
    edges.push({ source: `role-service-${i % 25}`, target: `policy-sec-${i}`, relationship_type: "GRANTS", verified: true });
  }

  // Tier 5 (27 findings)
  for (let i = 0; i < 27; i++) {
    nodes.push({ node_id: `finding-cve-${i}`, node_type: "FINDING" });
    edges.push({ source: `i-0a8b9c${i % 40}`, target: `finding-cve-${i}`, relationship_type: "EXPOSES", verified: true });
  }

  assert.equal(nodes.length, 181);
  assert.equal(edges.length, 139);

  const layout = buildGraphLayout(nodes, edges);

  // 1. All 181 input nodes represented
  assert.equal(layout.nodes.length, 181);
  assert.equal(layout.positions.size, 181);

  // 2. All 139 edges preserved and reference valid placed nodes
  assert.equal(layout.edges.length, 139);
  layout.edges.forEach((edge) => {
    assert.ok(layout.positions.has(edge.source));
    assert.ok(layout.positions.has(edge.target));
  });

  // 3. Zero coordinate collisions
  const placed = Array.from(layout.positions.entries());
  for (let i = 0; i < placed.length; i++) {
    for (let j = i + 1; j < placed.length; j++) {
      const [idA, posA] = placed[i];
      const [idB, posB] = placed[j];
      const xOverlap = posA.x < posB.x + NODE_WIDTH && posA.x + NODE_WIDTH > posB.x;
      const yOverlap = posA.y < posB.y + NODE_HEIGHT && posA.y + NODE_HEIGHT > posB.y;
      assert.ok(!(xOverlap && yOverlap), `Collision between ${idA} and ${idB}`);
    }
  }

  // 4. Initial legible viewport fits at readable zoom >= 0.70 with positive framing
  const legibleFit = fitToViewport(1000, 600, layout, { initialView: true, minZoom: 0.72 });
  assert.ok(legibleFit.zoom >= 0.70);
  assert.ok(legibleFit.pan.x >= 0, "Initial panX must not push nodes off screen");
  assert.ok(legibleFit.pan.y >= 0, "Initial panY must not push nodes off screen");
});
