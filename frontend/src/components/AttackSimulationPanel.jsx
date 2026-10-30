import { useState, useEffect } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Database,
  FileCheck2,
  HelpCircle,
  KeyRound,
  Play,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from "lucide-react";
import {
  runAttackSimulation,
  listAttackSimulations,
  generateRemediationPlan,
} from "../services/attackSimulationService";
import "./AttackSimulationPanel.css";

export default function AttackSimulationPanel({ accountId }) {
  const [loading, setLoading] = useState(false);
  const [generatingPlan, setGeneratingPlan] = useState(false);
  const [simulation, setSimulation] = useState(null);
  const [plan, setPlan] = useState(null);
  const [scenario, setScenario] = useState("BREACH_SIMULATION");
  const [error, setError] = useState(null);
  const [recentSimulations, setRecentSimulations] = useState([]);

  useEffect(() => {
    loadRecentSimulations();
  }, [accountId]);

  const loadRecentSimulations = async () => {
    try {
      const data = await listAttackSimulations(accountId, 5);
      setRecentSimulations(data || []);
      if (data && data.length > 0 && !simulation) {
        setSimulation(data[0]);
      }
    } catch (err) {
      // Non-fatal if no prior simulations
    }
  };

  const handleRunSimulation = async () => {
    setLoading(true);
    setError(null);
    setPlan(null);
    try {
      const res = await runAttackSimulation(accountId, null, scenario);
      setSimulation(res);
      await loadRecentSimulations();
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          err.response?.data?.message ||
          "Failed to execute attack simulation. Please ensure scan topology is available."
      );
    } finally {
      setLoading(false);
    }
  };

  const handleGeneratePlan = async () => {
    if (!simulation) return;
    setGeneratingPlan(true);
    setError(null);
    try {
      const res = await generateRemediationPlan({
        accountId,
        simulationId: simulation.simulation_id,
        planName: `Safety Plan - ${simulation.simulation_id}`,
      });
      setPlan(res);
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          err.response?.data?.message ||
          "Failed to generate draft remediation plan."
      );
    } finally {
      setGeneratingPlan(false);
    }
  };

  return (
    <section className="attack-simulation-panel">
      {/* Header */}
      <div className="sim-header">
        <div>
          <div className="sim-badge-row">
            <span className="sim-engine-pill">
              <Zap size={13} /> SIMULATION ENGINE 1.0
            </span>
            <span className="sim-safety-pill">
              <ShieldCheck size={13} /> READ-ONLY & NON-DESTRUCTIVE
            </span>
          </div>
          <h2>Breach Simulation & Safe Remediation Planning</h2>
          <p>
            Explore hypothetical breach vectors across verified AWS infrastructure topology.
            Identify critical choke points and generate non-destructive remediation plans with
            prerequisite and rollback safeguards.
          </p>
        </div>

        <div className="sim-action-controls">
          <select
            className="sim-scenario-select"
            value={scenario}
            onChange={(e) => setScenario(e.target.value)}
            disabled={loading}
          >
            <option value="BREACH_SIMULATION">Breach Vector (Internet-to-Identity)</option>
            <option value="FULL_TOPOLOGY">Full Asset Reachability</option>
            <option value="DATA_EXFILTRATION">Database & Storage Exposure</option>
          </select>

          <button
            className="sim-run-button"
            onClick={handleRunSimulation}
            disabled={loading}
          >
            {loading ? (
              <>
                <RotateCcw size={16} className="spin" /> Simulating...
              </>
            ) : (
              <>
                <Play size={16} /> Run Attack Simulation
              </>
            )}
          </button>
        </div>
      </div>

      {error && (
        <div className="sim-error-banner">
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      {/* KPI Cards when simulation exists */}
      {simulation && (
        <div className="sim-kpi-grid">
          <div className="sim-kpi-card">
            <div className="sim-kpi-icon orange">
              <Activity size={22} />
            </div>
            <div>
              <span className="sim-kpi-label">Simulated Paths</span>
              <strong className="sim-kpi-value">{simulation.paths_count || 0}</strong>
            </div>
          </div>

          <div className="sim-kpi-card">
            <div className="sim-kpi-icon red">
              <ShieldAlert size={22} />
            </div>
            <div>
              <span className="sim-kpi-label">Exploitability Score</span>
              <strong className="sim-kpi-value">
                {simulation.overall_exploitability_score?.toFixed(1) || "0.0"} / 100
              </strong>
            </div>
          </div>

          <div className="sim-kpi-card">
            <div className="sim-kpi-icon blue">
              <Server size={22} />
            </div>
            <div>
              <span className="sim-kpi-label">Total Verified Edges</span>
              <strong className="sim-kpi-value">{simulation.total_verified_edges || 0}</strong>
            </div>
          </div>

          <div className="sim-kpi-card">
            <div className="sim-kpi-icon green">
              <CheckCircle2 size={22} />
            </div>
            <div>
              <span className="sim-kpi-label">Choke Points Identified</span>
              <strong className="sim-kpi-value">{simulation.choke_points?.length || 0}</strong>
            </div>
          </div>
        </div>
      )}

      {/* Zero Path Diagnostics View */}
      {simulation && simulation.paths_count === 0 && (
        <div className="sim-zero-path-box">
          <div className="sim-zero-icon">
            <ShieldCheck size={36} color="#56e6b5" />
          </div>
          <div>
            <h3>Secure Boundary Verified: Zero Qualifying Breach Paths</h3>
            <p>
              The simulation engine evaluated {simulation.total_nodes_evaluated || 0} nodes and{" "}
              {simulation.total_edges_evaluated || 0} relationships. No complete verified path
              from public ingress to elevated identities was discovered.
            </p>
            <span className="sim-zero-pill">
              Category: {simulation.zero_path_diagnostics?.zero_path_category || "GENUINELY_ABSENT"}
            </span>
          </div>
        </div>
      )}

      {/* Simulated Paths List */}
      {simulation && simulation.simulated_paths && simulation.simulated_paths.length > 0 && (
        <div className="sim-section">
          <div className="sim-section-header">
            <h3>Verified Breach Vectors ({simulation.simulated_paths.length})</h3>
            <span className="sim-section-sub">
              Every participating relationship is backed by verified AWS scan telemetry
            </span>
          </div>

          <div className="sim-path-cards">
            {simulation.simulated_paths.map((p, idx) => (
              <div key={p.path_id || idx} className="sim-path-card">
                <div className="sim-path-top">
                  <div className="sim-path-meta">
                    <span className="sim-path-id">{p.path_id}</span>
                    <span className={`sim-sev-badge ${p.severity?.toLowerCase()}`}>
                      {p.severity}
                    </span>
                    <span className="sim-score-badge">Score {p.score?.toFixed(1)}</span>
                  </div>
                  <span className="sim-conf-badge">
                    <CheckCircle2 size={13} /> {p.explanation?.confidence || "HIGH"} CONFIDENCE
                  </span>
                </div>

                <div className="sim-step-sequence">
                  {p.nodes &&
                    p.nodes.map((nodeName, nidx) => (
                      <div key={nidx} className="sim-node-chip">
                        <span className="sim-node-idx">{nidx + 1}</span>
                        <strong className="sim-node-name">{nodeName}</strong>
                        {nidx < p.nodes.length - 1 && (
                          <ArrowRight size={14} className="sim-arrow" />
                        )}
                      </div>
                    ))}
                </div>

                {p.blast_radius && (
                  <div className="sim-blast-box">
                    <span className="sim-blast-title">Compromised Blast Radius:</span>
                    <div className="sim-blast-tags">
                      <span className="blast-tag compute">
                        <Server size={13} /> {p.blast_radius.reachable_compute?.length || 0} Compute
                      </span>
                      <span className="blast-tag db">
                        <Database size={13} /> {p.blast_radius.reachable_databases?.length || 0} DBs
                      </span>
                      <span className="blast-tag identity">
                        <KeyRound size={13} /> {p.blast_radius.privileged_identities?.length || 0} Privileged Roles
                      </span>
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Choke Point Cut-Set Analysis */}
      {simulation && simulation.choke_points && simulation.choke_points.length > 0 && (
        <div className="sim-section">
          <div className="sim-section-header">
            <div>
              <h3>Critical Choke-Point Analysis</h3>
              <p className="sim-section-sub">
                Remediating these strategic cut-points severs the maximum number of breach vectors
                with minimal operational footprint.
              </p>
            </div>

            <button
              className="sim-generate-plan-btn"
              onClick={handleGeneratePlan}
              disabled={generatingPlan}
            >
              {generatingPlan ? (
                <>
                  <RotateCcw size={15} className="spin" /> Generating Plan...
                </>
              ) : (
                <>
                  <FileCheck2 size={15} /> Generate Safe Remediation Plan
                </>
              )}
            </button>
          </div>

          <div className="choke-grid">
            {simulation.choke_points.map((cp, idx) => (
              <div key={cp.choke_point_id || idx} className="choke-card">
                <div className="choke-header">
                  <span className="choke-id">{cp.choke_point_id}</span>
                  <span className="choke-pct-badge">{cp.neutralization_percentage}% Neutralized</span>
                </div>

                <div className="choke-body">
                  <h4 className="choke-title">{cp.source} → {cp.target}</h4>
                  <p className="choke-rationale">{cp.rationale}</p>

                  <div className="choke-footer">
                    <span className="choke-action-pill">
                      Action: {cp.recommended_action_id}
                    </span>
                    <span className={`impact-pill ${cp.operational_impact?.toLowerCase()}`}>
                      Impact: {cp.operational_impact}
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Draft Remediation Plan View */}
      {plan && (
        <div className="sim-plan-container">
          <div className="plan-header">
            <div>
              <div className="plan-status-row">
                <span className="plan-draft-badge">STATUS: {plan.status}</span>
                <span className="plan-gate-badge">
                  <HelpCircle size={13} /> REQUIRES HUMAN APPROVAL
                </span>
              </div>
              <h3 className="plan-title">{plan.plan_name}</h3>
              <p className="plan-disclaimer">{plan.disclaimer}</p>
            </div>

            <div className="plan-stats">
              <div>
                <span>Total Actions</span>
                <strong>{plan.total_actions_count}</strong>
              </div>
              <div>
                <span>Risk Reduction</span>
                <strong>-{plan.projected_risk_reduction_points} pts</strong>
              </div>
            </div>
          </div>

          <div className="plan-actions-list">
            {plan.actions &&
              plan.actions.map((act) => (
                <div key={act.step_order} className="plan-action-item">
                  <div className="plan-step-num">{act.step_order}</div>
                  <div className="plan-action-content">
                    <div className="plan-action-top">
                      <h4>{act.title}</h4>
                      <span className="plan-approval-tag">{act.approval_state}</span>
                    </div>
                    <p className="plan-action-desc">{act.rationale}</p>

                    <div className="plan-safeguards-grid">
                      <div className="safeguard-box">
                        <strong>Prerequisites:</strong>
                        <pre>{act.prerequisites}</pre>
                      </div>
                      <div className="safeguard-box">
                        <strong>Verification:</strong>
                        <pre>{act.verification_steps}</pre>
                      </div>
                      <div className="safeguard-box">
                        <strong>Rollback Strategy:</strong>
                        <pre>{act.rollback_strategy}</pre>
                      </div>
                    </div>
                  </div>
                </div>
              ))}
          </div>
        </div>
      )}
    </section>
  );
}
