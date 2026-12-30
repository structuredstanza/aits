// @ts-check
'use strict';

/**
 * Applies daemon `/v1/status` payload fields onto an oracle state object.
 * @param {any} state
 * @param {any} st
 */
function applyOracleStatus(state, st) {
  if (!st || typeof st !== 'object') return;
  if (typeof st.oracle_enabled === 'boolean') state.oracleEnabled = st.oracle_enabled;
  state.posture = st.posture || state.posture || 'ACTIVE';
  state.judgeEnabled = Boolean(st.judge_enabled);
  state.kbRuleCount = typeof st.kb_rule_count === 'number' ? st.kb_rule_count : 0;
  state.vpnOk = Boolean(st.vpn_ok);
  state.coverageStatus = st.roe_loaded ? 'ROE LOADED' : 'NO ROE';
  state.runtimeContainers = typeof st.runtime_containers === 'number' ? st.runtime_containers : 0;
  state.runtimeNoiseScore = typeof st.runtime_noise_score === 'number' ? st.runtime_noise_score : 0;
  state.runtimeAlerts = Array.isArray(st.runtime_alerts) ? st.runtime_alerts : [];
  state.pendingApprovals = typeof st.pending_approvals === 'number' ? st.pending_approvals : 0;
  state.halted = Boolean(st.halted);
  state.haltReason = typeof st.halt_reason === 'string' ? st.halt_reason : '';
}

/**
 * Handles `/oracle on | off | status | tier2 on|off` slash commands in Room chat.
 * @param {string} input
 * @param {any} opsecClient
 * @param {any} [sessionState]
 * @returns {Promise<{ handled: boolean, text?: string, state?: any, status?: any, error?: string }>}
 */
async function handleOracleSlashCommand(input, opsecClient, sessionState = {}) {
  const trimmed = typeof input === 'string' ? input.trim() : '';
  if (!/^\/oracle(?:\s|$)/i.test(trimmed)) {
    return { handled: false };
  }

  const state = sessionState && typeof sessionState === 'object' ? sessionState : {};
  if (typeof state.oracleEnabled !== 'boolean') state.oracleEnabled = true;
  if (typeof state.judgeEnabled !== 'boolean') state.judgeEnabled = false;

  const parts = trimmed.split(/\s+/).slice(1);
  const sub = (parts[0] || 'status').toLowerCase();
  const arg = (parts[1] || '').toLowerCase();
  const configured = Boolean(opsecClient && typeof opsecClient.isConfigured === 'function' && opsecClient.isConfigured());

  if (sub === 'status') {
    if (!configured) {
      state.posture = 'STANDALONE';
      state.coverageStatus = 'STANDALONE';
      return {
        handled: true,
        state,
        text: `ORACLE: STANDALONE (opsecSocket not configured) | GATING: ${state.oracleEnabled ? 'ON' : 'OFF'} | TIER2: ${state.judgeEnabled ? 'ON' : 'OFF'}`
      };
    }
    try {
      const st = await opsecClient.status();
      applyOracleStatus(state, st);
      const vpnLabel = st && st.vpn_ok ? 'OK' : (st && st.require_vpn ? 'DOWN' : 'N/A');
      const rtAlerts = state.runtimeAlerts.length > 0 ? ` (${state.runtimeAlerts.join('; ')})` : '';
      const rtSuffix = (state.runtimeContainers > 0 || state.runtimeNoiseScore > 0 || state.runtimeAlerts.length > 0)
        ? ` | RT: ${state.runtimeContainers}ctr noise=${state.runtimeNoiseScore}${rtAlerts}`
        : '';
      const askSuffix = state.pendingApprovals > 0 ? ` | ASK: ${state.pendingApprovals}` : '';
      return {
        handled: true,
        status: st,
        state,
        text: `ORACLE: ${state.oracleEnabled ? 'ON' : 'OFF'} | POSTURE: ${state.posture} | VPN: ${vpnLabel} | KB RULES: ${state.kbRuleCount} | TIER2: ${state.judgeEnabled ? 'ON' : 'OFF'} | SOCKET: ${opsecClient.socketPath}${rtSuffix}${askSuffix}`
      };
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      return {
        handled: true,
        error: msg,
        state,
        text: `ORACLE ERROR (fail-closed): ${msg} | SOCKET: ${opsecClient.socketPath}`
      };
    }
  }

  if (sub === 'on' || sub === 'off') {
    const enabled = sub === 'on';
    state.oracleEnabled = enabled;
    if (configured && typeof opsecClient.setConfig === 'function') {
      try {
        await opsecClient.setConfig({ oracle_enabled: enabled });
      } catch (err) {
        const msg = err && err.message ? err.message : String(err);
        return {
          handled: true,
          error: msg,
          state,
          text: `ORACLE GATING: ${enabled ? 'ON' : 'OFF'} (UDS config error: ${msg})`
        };
      }
    }
    return {
      handled: true,
      state,
      text: `ORACLE GATING: ${enabled ? 'ON' : 'OFF'}`
    };
  }

  if (sub === 'tier2' && (arg === 'on' || arg === 'off')) {
    const judgeEnabled = arg === 'on';
    state.judgeEnabled = judgeEnabled;
    if (configured && typeof opsecClient.setConfig === 'function') {
      try {
        await opsecClient.setConfig({ judge_enabled: judgeEnabled });
      } catch (err) {
        const msg = err && err.message ? err.message : String(err);
        return {
          handled: true,
          error: msg,
          state,
          text: `ORACLE TIER-2 JUDGE: ${judgeEnabled ? 'ON' : 'OFF'} (UDS config error: ${msg})`
        };
      }
    }
    return {
      handled: true,
      state,
      text: `ORACLE TIER-2 JUDGE: ${judgeEnabled ? 'ON' : 'OFF'}`
    };
  }

  return {
    handled: true,
    state,
    text: 'Usage: /oracle status | /oracle on | /oracle off | /oracle tier2 on | /oracle tier2 off'
  };
}

module.exports = {
  applyOracleStatus,
  handleOracleSlashCommand
};
