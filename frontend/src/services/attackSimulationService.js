// ============================================================
// CloudGuardAI - Attack Simulation & Remediation Planning Service
// Phase 10 Frontend API Client
// ============================================================

import api from "./api";

const SIM_API = "/attack-simulation";

/**
 * Execute an in-memory, read-only attack simulation on verified AWS topology.
 *
 * @param {string} [accountId]
 * @param {string} [entryPointId]
 * @param {string} [scenario]
 * @returns {Promise<Object>}
 */
export async function runAttackSimulation(accountId, entryPointId, scenario = "BREACH_SIMULATION") {
  const payload = {
    scenario,
  };
  if (accountId) {
    payload.account_id = accountId;
  }
  if (entryPointId) {
    payload.entry_point_id = entryPointId;
  }

  const response = await api.post(`${SIM_API}/simulate`, payload);
  return response.data?.data || null;
}

/**
 * List recent attack simulations for an account.
 *
 * @param {string} [accountId]
 * @param {number} [limit=20]
 * @returns {Promise<Array>}
 */
export async function listAttackSimulations(accountId, limit = 20) {
  const params = { limit };
  if (accountId) {
    params.account_id = accountId;
  }

  const response = await api.get(`${SIM_API}/simulations`, { params });
  return response.data?.data || [];
}

/**
 * Retrieve details of an attack simulation by ID.
 *
 * @param {string} simulationId
 * @returns {Promise<Object>}
 */
export async function getAttackSimulation(simulationId) {
  if (!simulationId) return null;
  const response = await api.get(`${SIM_API}/simulations/${simulationId}`);
  return response.data?.data || null;
}

/**
 * Generate a non-destructive, advisory draft remediation plan based on choke points.
 *
 * @param {Object} options
 * @param {string} options.accountId
 * @param {string} [options.simulationId]
 * @param {Array<string>} [options.selectedChokePointIds]
 * @param {string} [options.planName]
 * @returns {Promise<Object>}
 */
export async function generateRemediationPlan({
  accountId,
  simulationId,
  selectedChokePointIds,
  planName,
}) {
  const payload = {
    account_id: accountId,
  };
  if (simulationId) payload.simulation_id = simulationId;
  if (selectedChokePointIds && selectedChokePointIds.length > 0) {
    payload.selected_choke_point_ids = selectedChokePointIds;
  }
  if (planName) payload.plan_name = planName;

  const response = await api.post(`${SIM_API}/plans/generate`, payload);
  return response.data?.data || null;
}

/**
 * Retrieve details of a remediation plan by ID.
 *
 * @param {string} planId
 * @returns {Promise<Object>}
 */
export async function getRemediationPlan(planId) {
  if (!planId) return null;
  const response = await api.get(`${SIM_API}/plans/${planId}`);
  return response.data?.data || null;
}

/**
 * List recent remediation plans for an account.
 *
 * @param {string} [accountId]
 * @param {number} [limit=20]
 * @returns {Promise<Array>}
 */
export async function listRemediationPlans(accountId, limit = 20) {
  const params = { limit };
  if (accountId) {
    params.account_id = accountId;
  }

  const response = await api.get(`${SIM_API}/plans`, { params });
  return response.data?.data || [];
}
