// @ts-check
'use strict';

const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const { MCPBridge } = require('./mcpBridge');
const { PROVIDERS, listProviderModels, LLMRouter } = require('./providers');
const { MODES, evaluateCommandWithOracle } = require('./guardrails');
const { OpsecClient } = require('./opsecClient');
const { BenchStore } = require('./projects');
const { BUILTIN_PERSONAS, buildSystemPrompt, loadWorkspaceCustomizations } = require('./personas');
const { AtlasIndex, DEFAULT_ATLAS_DIR } = require('./atlas');
const { buildTargetEnvironment, revealCredentialSecret } = require('./targetMap');

const MAX_LLM_HISTORY_MESSAGES = 80;

/**
 * Returns true when a URL targets a loopback address (127.0.0.0/8, localhost, ::1).
 * @param {string} rawUrl
 * @returns {boolean}
 */
function isLoopbackUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return true;
  try {
    const parsed = new URL(rawUrl.trim());
    const host = String(parsed.hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
    return host === 'localhost' || host === '::1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
  } catch (_) {
    return false;
  }
}

/**
 * Normalizes comma/newline-separated scope values into a deduplicated string array.
 * @param {string | string[] | undefined} raw
 * @returns {string[]}
 */
function normalizeScopeList(raw) {
  const list = Array.isArray(raw) ? raw : String(raw || '').split(/[\n,]+/);
  return Array.from(new Set(list.map((s) => String(s || '').trim()).filter(Boolean)));
}

/**
 * Formats an MCP exec result combining stdout, stderr (if non-empty), and non-zero exit code.
 * @param {any} result
 * @returns {string}
 */
function formatExecOutput(result) {
  if (typeof result === 'string') {
    return result || '(no output)';
  }
  if (!result || typeof result !== 'object') {
    return '(no output)';
  }
  const hasStd = typeof result.stdout === 'string' || typeof result.stderr === 'string' || typeof result.output === 'string';
  const exitCode = typeof result.exit_code === 'number'
    ? result.exit_code
    : (typeof result.exitCode === 'number' ? result.exitCode : 0);
  if (!hasStd && exitCode === 0) {
    return JSON.stringify(result, null, 2);
  }
  const parts = [];
  const mainOut = typeof result.stdout === 'string'
    ? result.stdout
    : (typeof result.output === 'string' ? result.output : '');
  if (mainOut) parts.push(mainOut);
  if (typeof result.stderr === 'string' && result.stderr) {
    parts.push(`[stderr]\n${result.stderr}`);
  }
  if (exitCode !== 0) {
    parts.push(`[exit_code=${exitCode}]`);
  }
  return parts.length > 0 ? parts.join('\n') : '(no output)';
}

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

/**
 * Extracts shell command blocks (```bash|sh|zsh|shell|cmd ... ```) from an LLM response.
 * @param {string} text
 * @returns {string[]}
 */
function extractCommandsFromResponse(text) {
  if (!text || typeof text !== 'string') return [];
  const commands = [];
  const fenceRe = /```(?:bash|sh|zsh|shell|cmd)\s*\n([\s\S]*?)```/gi;
  let match;
  while ((match = fenceRe.exec(text)) !== null) {
    const body = match[1].trim();
    if (body) commands.push(body);
  }
  return commands;
}

/**
 * Shared headless Bench engine used by both the VS Code extension and standalone web server.
 */
class BenchCore {
  /**
   * @param {object} [opts]
   * @param {any} [opts.store]
   * @param {string} [opts.storageDir]
   * @param {any} [opts.secretStore]
   * @param {any} [opts.mcpBridge]
   * @param {string} [opts.mcpBinaryPath]
   * @param {() => Promise<any[]>} [opts.listContainers]
   * @param {any} [opts.opsecClient]
   * @param {string} [opts.opsecSocket]
   * @param {any} [opts.llmRouter]
   * @param {any} [opts.atlasIndex]
   * @param {string[]} [opts.atlasDirs]
   * @param {string} [opts.workspaceDir]
   * @param {string} [opts.aitsHome]
   * @param {string} [opts.defaultProvider]
   * @param {string} [opts.defaultModel]
   * @param {string} [opts.ollamaUrl]
   * @param {string} [opts.lmStudioUrl]
   * @param {boolean} [opts.redactCloud]
   * @param {string} [opts.initialNotice]
   * @param {boolean} [opts.refreshContainersOnReady]
   * @param {(msg: any) => void} [opts.onEmit]
   * @param {() => void} [opts.onTreeChange]
   * @param {(provider?: string) => Promise<any>} [opts.onSetApiKey]
   */
  constructor(opts = {}) {
    this.workspaceDir = opts.workspaceDir || '';
    this.workspaceTrusted = opts.workspaceTrusted !== false;
    this.aitsHome = opts.aitsHome;
    this.secretStore = opts.secretStore || null;
    this.defaultProvider = opts.defaultProvider || 'ollama';
    this.defaultModel = opts.defaultModel || 'llama3.1';
    this.refreshContainersOnReady = Boolean(opts.refreshContainersOnReady);
    this._onEmit = typeof opts.onEmit === 'function' ? opts.onEmit : null;
    this._onTreeChange = typeof opts.onTreeChange === 'function' ? opts.onTreeChange : null;
    this._onSetApiKey = typeof opts.onSetApiKey === 'function' ? opts.onSetApiKey : null;
    this._localHaltOverride = false;
    this._localHaltReason = '';
    this._redactCloud = opts.redactCloud !== undefined ? Boolean(opts.redactCloud) : true;
    this._ollamaUrl = opts.ollamaUrl || PROVIDERS.ollama.baseUrl;
    this._lmStudioUrl = opts.lmStudioUrl || PROVIDERS.lmstudio.baseUrl;
    /** @type {Set<string>} */
    this._busySessions = new Set();
    /** @type {any} */
    this._pendingAtlasResults = null;

    const storageDir = opts.storageDir || path.join(opts.aitsHome || path.join(os.homedir(), '.aits'), 'bench');
    this.store = opts.store || new BenchStore(storageDir);
    let storeLoadError = '';
    if (typeof this.store.load === 'function') {
      try {
        this.store.load();
      } catch (err) {
        const msg = err && err.message ? err.message : String(err);
        const backup = this.store.corruptBackupPath ? ` (backup: ${path.basename(this.store.corruptBackupPath)})` : '';
        storeLoadError = `STATE RECOVERY ERROR: ${msg}${backup}`;
      }
    }
    this.storeLoadError = storeLoadError;

    this.mcpBridge = opts.mcpBridge || new MCPBridge({
      binaryPath: opts.mcpBinaryPath || 'aits-mcp'
    });
    this._listContainers = typeof opts.listContainers === 'function'
      ? opts.listContainers
      : () => (typeof this.mcpBridge.listContainers === 'function' ? this.mcpBridge.listContainers() : Promise.resolve([]));

    this.opsecClient = opts.opsecClient || new OpsecClient({ socketPath: opts.opsecSocket || '' });
    this.oracleState = {
      oracleEnabled: true,
      judgeEnabled: false,
      posture: this.opsecClient.isConfigured() ? 'ACTIVE' : 'STANDALONE',
      noiseScore: 0,
      coverageStatus: this.opsecClient.isConfigured() ? 'READY' : 'STANDALONE',
      kbRuleCount: 0,
      vpnOk: false,
      runtimeContainers: 0,
      runtimeNoiseScore: 0,
      runtimeAlerts: [],
      pendingApprovals: 0,
      halted: false,
      haltReason: ''
    };

    this.llmRouter = opts.llmRouter || new LLMRouter({
      secretStore: this.secretStore || undefined,
      redactCloud: opts.redactCloud !== undefined ? opts.redactCloud : true,
      ollamaUrl: opts.ollamaUrl,
      lmStudioUrl: opts.lmStudioUrl,
      opsecClient: this.opsecClient,
      oracleEnabled: this.oracleState.oracleEnabled
    });

    this.atlasIndex = opts.atlasIndex || new AtlasIndex(opts.atlasDirs || [DEFAULT_ATLAS_DIR]);
    try {
      if (typeof this.atlasIndex.build === 'function') {
        this.atlasIndex.build();
      }
    } catch (_) {
      // Atlas directory may be empty during isolated unit tests
    }

    this.customizations = this._loadCustomizations();
    /** @type {any[]} */
    this.containers = [];
    /** @type {Record<string, { models: string[], live: boolean, error?: string }>} */
    this.probedModels = {};
    /** @type {Record<string, boolean>} */
    this.keyStatus = {};
    /** @type {any} */
    this.targetMap = { subnets: [], hosts: [], edges: [], creds: [], stats: {} };
    /** @type {Map<string, any>} */
    this.pendingApprovals = new Map();
    /** @type {any[]} */
    this.oracleApprovals = [];
    /** @type {Map<string, Set<string>>} */
    this.sessionTaints = new Map();
    /** @type {string | null} */
    this.activeProjectId = null;
    /** @type {string | null} */
    this.activeRoomId = null;
    this.notice = this.storeLoadError || opts.initialNotice || 'READY · ZERO TELEMETRY';

    this._ensureDefaultWorkspace();
    this.rebuildTargetMap();
  }

  /** @returns {any[]} */
  getHydratedProjects() {
    const projects = this.store.listProjects() || [];
    return projects.map((proj) => {
      const rooms = typeof this.store.listRooms === 'function'
        ? this.store.listRooms(proj.id)
        : (proj.rooms || []);
      const hydratedRooms = rooms.map((room) => {
        const sessions = typeof this.store.listSessions === 'function'
          ? this.store.listSessions(room.id)
          : (room.sessions || []);
        return Object.assign({}, room, { sessions });
      });
      return Object.assign({}, proj, { rooms: hydratedRooms });
    });
  }

  _loadCustomizations() {
    if (!this.workspaceDir || this.workspaceTrusted === false) {
      return { rules: [], skills: [], brief: '', hooks: {} };
    }
    try {
      return loadWorkspaceCustomizations(this.workspaceDir, { trusted: this.workspaceTrusted }) || { rules: [], skills: [], brief: '', hooks: {} };
    } catch (_) {
      return { rules: [], skills: [], brief: '', hooks: {} };
    }
  }

  /**
   * Appends a message to a session if it still exists (no-ops cleanly if deleted mid-flight).
   * @param {string} sessionId
   * @param {Record<string, any>} msg
   */
  _safeAppendMessage(sessionId, msg) {
    if (!sessionId) return null;
    if (typeof this.store.getSession === 'function' && !this.store.getSession(sessionId)) {
      return null;
    }
    try {
      return this.store.appendMessage(sessionId, msg);
    } catch (err) {
      if (err && /Session not found/i.test(String(err.message || ''))) {
        return null;
      }
      throw err;
    }
  }

  /**
   * Resets Oracle telemetry and approvals to standalone defaults (e.g. when opsecSocket is cleared).
   */
  resetOracleStandalone() {
    this._localHaltOverride = false;
    this._localHaltReason = '';
    this.oracleApprovals = [];
    this.oracleState = {
      oracleEnabled: true,
      judgeEnabled: false,
      posture: 'STANDALONE',
      noiseScore: 0,
      coverageStatus: 'STANDALONE',
      kbRuleCount: 0,
      vpnOk: false,
      runtimeContainers: 0,
      runtimeNoiseScore: 0,
      runtimeAlerts: [],
      pendingApprovals: 0,
      halted: false,
      haltReason: ''
    };
    if (this.llmRouter && typeof this.llmRouter.setOracleEnabled === 'function') {
      this.llmRouter.setOracleEnabled(true);
    }
  }

  _defaultContainerName() {
    if (this.containers.length === 0) return '';
    const running = this.containers.find((c) => {
      if (typeof c !== 'object' || !c) return false;
      const st = String(c.status || c.state || '').toLowerCase();
      return st.includes('running') || st.startsWith('up');
    });
    const first = running || this.containers[0];
    return typeof first === 'string' ? first : (first.name || first.id || '');
  }

  /**
   * @param {string} projectId
   * @param {string} roomName
   */
  createRoomWithDefaultSession(projectId, roomName) {
    const room = this.store.createRoom(projectId, roomName);
    this.store.createSession(projectId, room.id, {
      title: 'Session 1',
      provider: this.defaultProvider,
      model: this.defaultModel,
      mode: 'ask',
      persona: 'operator',
      container: this._defaultContainerName()
    });
    this.activeRoomId = room.id;
    return room;
  }

  _ensureDefaultWorkspace() {
    const projects = this.store.listProjects();
    if (!projects || projects.length === 0) {
      const proj = this.store.createProject({
        name: 'Default Engagement',
        containers: [],
        scope: { inScope: [], outOfScope: [] }
      });
      this.activeProjectId = proj.id;
      this.createRoomWithDefaultSession(proj.id, 'Main Room');
    } else {
      const hydrated = this.getHydratedProjects();
      const first = hydrated[0];
      this.activeProjectId = this.activeProjectId || first.id;
      const firstRoom = first.rooms && first.rooms[0];
      this.activeRoomId = this.activeRoomId || (firstRoom ? firstRoom.id : null);
    }
  }

  getActiveProject() {
    const projects = this.getHydratedProjects();
    return projects.find((p) => p.id === this.activeProjectId) || projects[0] || null;
  }

  getActiveRoom() {
    const project = this.getActiveProject();
    if (!project || !Array.isArray(project.rooms)) return null;
    return project.rooms.find((r) => r.id === this.activeRoomId) || project.rooms[0] || null;
  }

  getActiveKillChain() {
    const project = this.getActiveProject();
    if (!project) return [];
    return this.store.getKillChain(project.id) || [];
  }

  getActiveTargets() {
    const project = this.getActiveProject();
    if (!project || typeof this.store.getTargets !== 'function') return [];
    return this.store.getTargets(project.id) || [];
  }

  rebuildTargetMap() {
    const project = this.getActiveProject();
    this.targetMap = buildTargetEnvironment({
      workspaceDir: this.workspaceDir,
      aitsHome: this.aitsHome,
      killChain: this.getActiveKillChain(),
      projectTargets: this.getActiveTargets(),
      scope: project && project.scope ? project.scope : { inScope: [], outOfScope: [] }
    });
    return this.targetMap;
  }

  /** @param {string} credId */
  revealCredential(credId) {
    return revealCredentialSecret(credId, {
      workspaceDir: this.workspaceDir,
      aitsHome: this.aitsHome
    });
  }

  _applyLocalHaltOverride() {
    if (this._localHaltOverride && !this.oracleState.halted) {
      this.oracleState.halted = true;
      this.oracleState.haltReason = this._localHaltReason || this.oracleState.haltReason;
    }
  }

  async syncOracleStatus() {
    if (!this.opsecClient || typeof this.opsecClient.isConfigured !== 'function' || !this.opsecClient.isConfigured()) {
      return;
    }
    try {
      const st = await this.opsecClient.status();
      if (st && typeof st === 'object') {
        applyOracleStatus(this.oracleState, st);
        this._applyLocalHaltOverride();
        this.oracleState.noiseScore = Math.max(this.oracleState.noiseScore || 0, this.oracleState.runtimeNoiseScore);
        if (this.llmRouter && typeof this.llmRouter.setOracleEnabled === 'function') {
          this.llmRouter.setOracleEnabled(Boolean(this.oracleState.oracleEnabled));
        }
      }
      if (typeof this.opsecClient.listApprovals === 'function') {
        try {
          const list = await this.opsecClient.listApprovals('pending');
          this.oracleApprovals = Array.isArray(list) ? list : [];
        } catch (_) {
          // Keep existing approvals list on transient error
        }
      }
    } catch (_) {
      this.oracleState.coverageStatus = 'OFFLINE';
    }
  }

  async refreshKeyStatus() {
    const status = {};
    for (const [id, info] of Object.entries(PROVIDERS)) {
      if (!info || info.isLocal) continue;
      let present = false;
      if (this.secretStore && typeof this.secretStore.get === 'function') {
        try {
          const val = await this.secretStore.get(`aits.key.${id}`);
          present = Boolean(val && String(val).trim());
        } catch (_) {
          present = false;
        }
      }
      status[id] = present;
    }
    this.keyStatus = status;
    return status;
  }

  /** @param {string} sessionId */
  findSessionById(sessionId) {
    const projects = this.getHydratedProjects();
    for (const proj of projects) {
      for (const room of proj.rooms || []) {
        for (const session of room.sessions || []) {
          if (session.id === sessionId) {
            return { project: proj, room, session };
          }
        }
      }
    }
    return null;
  }

  /**
   * @param {any} msg
   * @param {(m: any) => void} [sink]
   */
  _emit(msg, sink) {
    if (typeof sink === 'function') {
      sink(msg);
    } else if (this._onEmit) {
      this._onEmit(msg);
    }
  }

  _notifyTreeChange() {
    if (this._onTreeChange) {
      this._onTreeChange();
    }
  }

  buildStateSnapshot() {
    /** @type {Record<string, any[]>} */
    const pendingBySession = {};
    for (const approval of this.pendingApprovals.values()) {
      if (!pendingBySession[approval.sessionId]) {
        pendingBySession[approval.sessionId] = [];
      }
      pendingBySession[approval.sessionId].push({
        id: approval.id,
        sessionId: approval.sessionId,
        container: approval.container,
        command: approval.command,
        mode: approval.mode,
        outOfScope: Boolean(approval.evaluation && approval.evaluation.outOfScope),
        oracleAsk: Boolean(approval.evaluation && approval.evaluation.oracleAsk),
        oracleDecisionId: (approval.evaluation && approval.evaluation.oracleDecisionId) || '',
        reason: (approval.evaluation && approval.evaluation.reason) || ''
      });
    }

    /** @type {Record<string, { count: number, ids: string[] }>} */
    const sessionTaints = {};
    for (const [sid, taintSet] of this.sessionTaints.entries()) {
      if (taintSet && taintSet.size > 0) {
        const ids = Array.from(taintSet);
        sessionTaints[sid] = { count: ids.length, ids };
      }
    }

    const cust = this.customizations || { rules: [], skills: [], brief: '', hooks: [] };
    const hooksCount = Array.isArray(cust.hooks)
      ? cust.hooks.length
      : (cust.hooks && typeof cust.hooks === 'object' ? Object.keys(cust.hooks).length : 0);

    const redactCloud = this.llmRouter && typeof this.llmRouter.redactCloud === 'boolean'
      ? this.llmRouter.redactCloud
      : this._redactCloud;
    const ollamaUrl = this.llmRouter && typeof this.llmRouter.ollamaUrl === 'string' && this.llmRouter.ollamaUrl
      ? this.llmRouter.ollamaUrl
      : this._ollamaUrl;
    const lmStudioUrl = this.llmRouter && typeof this.llmRouter.lmStudioUrl === 'string' && this.llmRouter.lmStudioUrl
      ? this.llmRouter.lmStudioUrl
      : this._lmStudioUrl;

    return {
      projects: this.getHydratedProjects(),
      activeProjectId: this.activeProjectId,
      activeRoomId: this.activeRoomId,
      busySessions: Array.from(this._busySessions),
      redactCloud,
      localProviderLoopback: {
        ollama: isLoopbackUrl(ollamaUrl),
        lmstudio: isLoopbackUrl(lmStudioUrl)
      },
      containers: this.containers,
      providers: PROVIDERS,
      probedModels: this.probedModels,
      keyStatus: this.keyStatus,
      modes: Object.values(MODES),
      personas: BUILTIN_PERSONAS,
      killChain: this.getActiveKillChain(),
      targetMap: this.targetMap,
      pendingApprovals: pendingBySession,
      sessionTaints,
      oracleApprovals: Array.isArray(this.oracleApprovals) ? this.oracleApprovals : [],
      customizations: {
        rules: Array.isArray(cust.rules) ? cust.rules.length : 0,
        skills: Array.isArray(cust.skills) ? cust.skills.length : 0,
        hasBrief: Boolean(cust.brief),
        hooks: hooksCount
      },
      oracle: {
        configured: Boolean(this.opsecClient && this.opsecClient.isConfigured()),
        enabled: this.oracleState.oracleEnabled,
        judgeEnabled: this.oracleState.judgeEnabled,
        posture: this.oracleState.posture,
        noiseScore: this.oracleState.noiseScore,
        coverageStatus: this.oracleState.coverageStatus,
        kbRuleCount: this.oracleState.kbRuleCount,
        vpnOk: this.oracleState.vpnOk,
        runtimeContainers: this.oracleState.runtimeContainers,
        runtimeNoiseScore: this.oracleState.runtimeNoiseScore,
        runtimeAlerts: this.oracleState.runtimeAlerts,
        pendingApprovals: this.oracleState.pendingApprovals,
        halted: Boolean(this.oracleState.halted),
        haltReason: this.oracleState.haltReason || '',
        socketPath: (this.opsecClient && this.opsecClient.socketPath) || ''
      },
      notice: this.notice
    };
  }

  /** @param {(m: any) => void} [sink] */
  postState(sink) {
    this._emit({ type: 'stateUpdate', state: this.buildStateSnapshot() }, sink);
  }

  /**
   * Probes live models for a provider and caches them in `this.probedModels`.
   * @param {string} providerId
   * @param {string} [sessionId]
   * @param {(m: any) => void} [sink]
   */
  async probeProviderModels(providerId, sessionId, sink) {
    const res = this.llmRouter && typeof this.llmRouter.listModels === 'function'
      ? await this.llmRouter.listModels(providerId)
      : await listProviderModels(providerId);
    this.probedModels[providerId] = {
      models: Array.isArray(res.models) ? res.models : [],
      live: Boolean(res.live),
      error: res.error || ''
    };
    if (sessionId && res.live && Array.isArray(res.models) && res.models.length > 0) {
      const found = this.findSessionById(sessionId);
      if (found && found.session.provider === providerId && !res.models.includes(found.session.model)) {
        this.store.updateSessionSettings(sessionId, { model: res.models[0] });
      }
    }
    if (res.live) {
      this.notice = `PROBED ${providerId.toUpperCase()}: ${res.models.length} MODEL(S)`;
    } else if (res.error) {
      this.notice = `MODEL PROBE (${providerId.toUpperCase()}): ${res.error}`;
    }
    this._emit({
      type: 'modelsProbed',
      provider: providerId,
      models: this.probedModels[providerId].models,
      live: this.probedModels[providerId].live,
      error: this.probedModels[providerId].error
    }, sink);
    this.postState(sink);
    return this.probedModels[providerId];
  }

  /** @param {(m: any) => void} [sink] */
  async refreshAll(sink) {
    this.customizations = this._loadCustomizations();
    try {
      if (typeof this.atlasIndex.build === 'function') {
        this.atlasIndex.build();
      }
    } catch (_) {
      // Ignore missing custom atlas dir
    }

    try {
      const list = await this._listContainers();
      if (Array.isArray(list)) {
        this.containers = list;
      }
    } catch (_) {
      // aits-mcp / podman may not be running yet; keep existing container cache
    }

    await this.refreshKeyStatus();
    await this.syncOracleStatus();
    this.rebuildTargetMap();
    this.notice = `REFRESHED · ${this.containers.length} CONTAINER(S) · ${(this.targetMap.hosts || []).length} TARGET(S)`;
    this._notifyTreeChange();
    this.postState(sink);
  }

  /**
   * Handles all bidirectional cockpit messages (VS Code Webview or standalone HTTP).
   * @param {any} msg
   * @param {(m: any) => void} [sink]
   */
  async handleMessage(msg, sink) {
    if (!msg || typeof msg !== 'object') return;

    switch (msg.type) {
      case 'ready': {
        if (this.refreshContainersOnReady) {
          try {
            const list = await this._listContainers();
            if (Array.isArray(list)) this.containers = list;
          } catch (_) {
            // ignore
          }
        }
        await this.refreshKeyStatus();
        await this.syncOracleStatus();
        this.rebuildTargetMap();
        if (this.refreshContainersOnReady && !this.storeLoadError) {
          this.notice = `READY · ${this.containers.length} CONTAINER(S) · ${(this.targetMap.hosts || []).length} TARGET(S)`;
        }
        this.postState(sink);
        if (this._pendingAtlasResults) {
          const pending = this._pendingAtlasResults;
          this._pendingAtlasResults = null;
          this._emit(pending, sink);
        }
        return;
      }

      case 'createProject': {
        const rawScope = msg.scope && typeof msg.scope === 'object' ? msg.scope : {};
        const proj = this.store.createProject({
          name: msg.name || 'New Engagement',
          containers: Array.isArray(msg.containers) ? msg.containers : [],
          scope: {
            inScope: normalizeScopeList(rawScope.inScope),
            outOfScope: normalizeScopeList(rawScope.outOfScope)
          }
        });
        this.activeProjectId = proj.id;
        this.createRoomWithDefaultSession(proj.id, 'Main Room');
        this.rebuildTargetMap();
        this.notice = `CREATED PROJECT: ${proj.name}`;
        this._notifyTreeChange();
        this.postState(sink);
        return;
      }

      case 'updateProjectScope': {
        const targetProj = msg.projectId
          ? this.getHydratedProjects().find((p) => p.id === msg.projectId)
          : this.getActiveProject();
        if (!targetProj) {
          this.notice = 'SCOPE UPDATE FAILED: PROJECT NOT FOUND';
          this.postState(sink);
          return;
        }
        const rawScope = msg.scope && typeof msg.scope === 'object' ? msg.scope : {};
        const nextScope = {
          inScope: normalizeScopeList(rawScope.inScope),
          outOfScope: normalizeScopeList(rawScope.outOfScope)
        };
        if (typeof this.store.updateProjectScope === 'function') {
          this.store.updateProjectScope(targetProj.id, nextScope);
        } else {
          const stored = typeof this.store.getProject === 'function'
            ? this.store.getProject(targetProj.id)
            : (this.store.listProjects() || []).find((p) => p.id === targetProj.id);
          if (!stored) return;
          stored.scope = nextScope;
          stored.updatedAt = new Date().toISOString();
          this.store.save();
        }
        this.rebuildTargetMap();
        this.notice = `SCOPE UPDATED · ${nextScope.inScope.length} IN / ${nextScope.outOfScope.length} OUT`;
        this._notifyTreeChange();
        this.postState(sink);
        return;
      }

      case 'selectProject': {
        const proj = this.getHydratedProjects().find((p) => p.id === msg.projectId);
        if (!proj) {
          this.notice = `UNKNOWN PROJECT: ${msg.projectId || ''}`;
          this.postState(sink);
          return;
        }
        this.activeProjectId = proj.id;
        this.activeRoomId = proj.rooms && proj.rooms[0] ? proj.rooms[0].id : null;
        this.rebuildTargetMap();
        this._notifyTreeChange();
        this.postState(sink);
        return;
      }

      case 'createRoom': {
        const project = this.getActiveProject();
        if (!project) return;
        const name = typeof msg.name === 'string' && msg.name.trim()
          ? msg.name.trim()
          : `Room ${(project.rooms || []).length + 1}`;
        const room = this.createRoomWithDefaultSession(project.id, name);
        this.notice = `CREATED ROOM: ${room.name}`;
        this._notifyTreeChange();
        this.postState(sink);
        return;
      }

      case 'selectRoom': {
        const proj = this.getActiveProject();
        const room = proj && Array.isArray(proj.rooms)
          ? proj.rooms.find((r) => r.id === msg.roomId)
          : null;
        if (!room) {
          this.notice = `UNKNOWN ROOM: ${msg.roomId || ''}`;
          this.postState(sink);
          return;
        }
        this.activeRoomId = room.id;
        this.postState(sink);
        return;
      }

      case 'deleteRoom': {
        const project = this.getActiveProject();
        if (!project || !msg.roomId || typeof this.store.deleteRoom !== 'function') return;
        const pid = msg.projectId || project.id;
        const res = this.store.deleteRoom(pid, msg.roomId);
        if (!res.deleted) return;
        for (const [id, appr] of this.pendingApprovals.entries()) {
          if (!this.findSessionById(appr.sessionId)) this.pendingApprovals.delete(id);
        }
        for (const sid of Array.from(this.sessionTaints.keys())) {
          if (!this.findSessionById(sid)) this.sessionTaints.delete(sid);
        }
        for (const sid of Array.from(this._busySessions)) {
          if (!this.findSessionById(sid)) this._busySessions.delete(sid);
        }
        let remaining = res.remainingRooms;
        if (!remaining || remaining.length === 0) {
          remaining = [this.createRoomWithDefaultSession(pid, 'Main Room')];
        }
        if (this.activeRoomId === msg.roomId) {
          this.activeRoomId = remaining[0].id;
        }
        this.notice = 'ROOM CLOSED';
        this._notifyTreeChange();
        this.postState(sink);
        return;
      }

      case 'createSession': {
        const project = this.getActiveProject();
        const room = this.getActiveRoom();
        if (!project || !room) return;
        const idx = (room.sessions || []).length + 1;
        this.store.createSession(project.id, room.id, {
          title: msg.title || msg.name || `Session ${idx}`,
          provider: msg.provider || this.defaultProvider,
          model: msg.model || this.defaultModel,
          mode: msg.mode || 'ask',
          persona: msg.persona || 'operator',
          container: msg.container || this._defaultContainerName()
        });
        this.notice = 'SESSION CREATED';
        this._notifyTreeChange();
        this.postState(sink);
        return;
      }

      case 'deleteSession': {
        if (!msg.sessionId || typeof this.store.deleteSession !== 'function') return;
        const res = this.store.deleteSession(msg.sessionId);
        if (!res.deleted) return;
        for (const [id, appr] of this.pendingApprovals.entries()) {
          if (appr.sessionId === msg.sessionId) this.pendingApprovals.delete(id);
        }
        this.sessionTaints.delete(msg.sessionId);
        this._busySessions.delete(msg.sessionId);
        this.notice = 'SESSION CLOSED';
        this._notifyTreeChange();
        this.postState(sink);
        return;
      }

      case 'updateSessionSettings': {
        if (!msg.sessionId || !msg.patch) return;
        this.store.updateSessionSettings(msg.sessionId, msg.patch);
        this._notifyTreeChange();
        this.postState(sink);
        return;
      }

      case 'probeModels': {
        if (!msg.provider) return;
        await this.probeProviderModels(String(msg.provider), msg.sessionId, sink);
        return;
      }

      case 'saveApiKey': {
        const providerId = String(msg.provider || '').trim();
        const secretKey = String(msg.apiKey || '').trim();
        if (!providerId || !PROVIDERS[providerId] || !secretKey || !this.secretStore || typeof this.secretStore.store !== 'function') return;
        await this.secretStore.store(`aits.key.${providerId}`, secretKey);
        await this.refreshKeyStatus();
        if (!sink) {
          this.notice = `API KEY STORED: ${providerId.toUpperCase()} · PROBING MODELS...`;
          this.postState();
        }
        await this.probeProviderModels(providerId, undefined, sink);
        return;
      }

      case 'clearApiKey': {
        const providerId = String(msg.provider || '').trim();
        if (!providerId || !PROVIDERS[providerId]) return;
        if (this.secretStore && typeof this.secretStore.delete === 'function') {
          await this.secretStore.delete(`aits.key.${providerId}`);
        }
        delete this.probedModels[providerId];
        await this.refreshKeyStatus();
        this.notice = `API KEY CLEARED: ${providerId.toUpperCase()}`;
        this.postState(sink);
        return;
      }

      case 'refreshTargetMap': {
        this.rebuildTargetMap();
        this.notice = `TARGET MAP SYNCED · ${(this.targetMap.hosts || []).length} HOST(S)`;
        this.postState(sink);
        return;
      }

      case 'addTargetHost': {
        const project = this.getActiveProject();
        if (!project || !msg.target || typeof this.store.addTargetHost !== 'function') return;
        const added = this.store.addTargetHost(project.id, msg.target);
        this.rebuildTargetMap();
        this.notice = `TARGET RECORDED: ${added.ip || added.hostname}`;
        this.postState(sink);
        return;
      }

      case 'revealCred': {
        const credId = String(msg.credId || '').trim();
        const secret = credId ? this.revealCredential(credId) : '';
        this._emit({ type: 'credRevealed', credId, secret }, sink);
        return;
      }

      case 'addKillChainNode': {
        const project = this.getActiveProject();
        if (!project || !msg.node) return;
        this.store.addKillChainNode(project.id, msg.node);
        this.rebuildTargetMap();
        this.notice = `KILL-CHAIN NODE RECORDED: ${msg.node.title || msg.node.stage}`;
        this._notifyTreeChange();
        this.postState(sink);
        return;
      }

      case 'searchAtlas': {
        const results = this.atlasIndex.search(String(msg.query || ''), msg.limit || 8);
        this._emit({ type: 'atlasResults', query: msg.query || '', results }, sink);
        return;
      }

      case 'getAtlasDocument': {
        const doc = this.atlasIndex.getDocument(String(msg.id || ''));
        this._emit({ type: 'atlasDocument', document: doc || null }, sink);
        return;
      }

      case 'sendPrompt': {
        await this._handleSendPrompt(msg.sessionId, msg.prompt, msg.explicitCommand, sink);
        return;
      }

      case 'runCommand': {
        const found = this.findSessionById(msg.sessionId);
        const cmd = typeof msg.command === 'string' ? msg.command.trim() : '';
        if (!found || !cmd) return;
        await this._evaluateAndRunCommands(found.session.id, found.project, found.session, [cmd], sink);
        this.postState(sink);
        return;
      }

      case 'approveCommand': {
        await this._handleApproveCommand(msg.approvalId, sink);
        return;
      }

      case 'denyCommand': {
        await this._handleDenyCommand(msg.approvalId, sink);
        return;
      }

      case 'refreshOracle': {
        await this.syncOracleStatus();
        const snap = this.buildStateSnapshot();
        this._emit({
          type: 'oracleUpdate',
          oracle: snap.oracle,
          oracleApprovals: snap.oracleApprovals
        }, sink);
        return;
      }

      case 'decideOracleApproval': {
        const decisionId = String(msg.decisionId || '').trim();
        const decision = String(msg.decision || '').trim().toLowerCase();
        const reason = typeof msg.reason === 'string' && msg.reason.trim()
          ? msg.reason.trim()
          : 'decided in AITS Bench';
        if (!decisionId || !decision) return;
        if (this.opsecClient && typeof this.opsecClient.decideApproval === 'function') {
          try {
            await this.opsecClient.decideApproval(decisionId, decision, reason);
            this.notice = `ORACLE APPROVAL (${decision.toUpperCase()}): ${decisionId}`;
          } catch (err) {
            this.notice = `ORACLE APPROVAL ERROR: ${err && err.message ? err.message : String(err)}`;
          }
        }
        await this.syncOracleStatus();
        this.postState(sink);
        return;
      }

      case 'toggleHalt': {
        const oracleConfigured = Boolean(
          this.opsecClient &&
          (typeof this.opsecClient.isConfigured !== 'function' || this.opsecClient.isConfigured())
        );

        if (msg.halted === true) {
          const reason = typeof msg.reason === 'string' && msg.reason.trim()
            ? msg.reason.trim()
            : 'operator halt from AITS Bench';
          let haltErr = '';
          if (oracleConfigured && typeof this.opsecClient.setHalt === 'function') {
            try {
              await this.opsecClient.setHalt(true, reason);
            } catch (err) {
              haltErr = err && err.message ? err.message : String(err);
            }
          }
          this.oracleState.halted = true;
          this.oracleState.haltReason = reason;
          if (haltErr) {
            this._localHaltOverride = true;
            this._localHaltReason = reason;
          }

          let killedCount = null;
          const bridgeStarted = Boolean(
            this.mcpBridge &&
            typeof this.mcpBridge.callTool === 'function' &&
            (typeof this.mcpBridge.isRunning !== 'boolean' || this.mcpBridge.isRunning)
          );
          if (bridgeStarted) {
            try {
              const res = await this.mcpBridge.callTool('kill_all_jobs', {});
              if (res && typeof res.killed === 'number') {
                killedCount = res.killed;
              }
            } catch (_) {
              // Best-effort emergency stop of running MCP background jobs
            }
          }

          await this.syncOracleStatus();
          if (haltErr) {
            this.oracleState.halted = true;
            this.oracleState.haltReason = reason;
          }
          const jobSuffix = killedCount !== null ? ` · KILLED ${killedCount} JOB(S)` : '';
          this.notice = haltErr
            ? `HALT ACTIVE (ORACLE ERR: ${haltErr})${jobSuffix}`
            : `EMERGENCY HALT ACTIVE · ${reason}${jobSuffix}`;
          this.postState(sink);
          return;
        }

        if (msg.halted === false) {
          let resumeErr = '';
          if (oracleConfigured && typeof this.opsecClient.setHalt === 'function') {
            try {
              await this.opsecClient.setHalt(false, '');
            } catch (err) {
              resumeErr = err && err.message ? err.message : String(err);
            }
          }
          if (!resumeErr) {
            this._localHaltOverride = false;
            this._localHaltReason = '';
            this.oracleState.halted = false;
            this.oracleState.haltReason = '';
          }
          await this.syncOracleStatus();
          this.notice = resumeErr ? `RESUME ERROR: ${resumeErr}` : 'HALT CLEARED · OPERATIONS RESUMED';
          this.postState(sink);
          return;
        }
        return;
      }

      case 'refreshContainers': {
        await this.refreshAll(sink);
        return;
      }

      case 'setApiKey': {
        if (this._onSetApiKey) {
          await this._onSetApiKey(msg.provider);
        }
        return;
      }

      default:
        return;
    }
  }

  /**
   * @param {string} sessionId
   * @param {string} prompt
   * @param {string} [explicitCommand]
   * @param {(m: any) => void} [sink]
   */
  async _handleSendPrompt(sessionId, prompt, explicitCommand, sink) {
    const found = this.findSessionById(sessionId);
    if (!found) return;
    const { project, session } = found;

    this._safeAppendMessage(sessionId, {
      role: 'user',
      content: String(prompt || ''),
      timestamp: new Date().toISOString()
    });
    if (!sink) this.postState();

    const slash = await handleOracleSlashCommand(String(prompt || ''), this.opsecClient, this.oracleState);
    if (slash.handled) {
      this._applyLocalHaltOverride();
      if (this.llmRouter && typeof this.llmRouter.setOracleEnabled === 'function') {
        this.llmRouter.setOracleEnabled(this.oracleState.oracleEnabled);
      }
      this._safeAppendMessage(sessionId, {
        role: 'guardrail',
        content: slash.text || '',
        timestamp: new Date().toISOString()
      });
      this.notice = slash.text || 'ORACLE COMMAND EXECUTED';
      this.postState(sink);
      return;
    }

    const personaObj = BUILTIN_PERSONAS[session.persona] || BUILTIN_PERSONAS.operator;
    const systemPrompt = buildSystemPrompt({
      persona: personaObj,
      rules: this.customizations.rules || [],
      skills: this.customizations.skills || [],
      brief: this.customizations.brief || '',
      scope: project.scope || { inScope: [], outOfScope: [] }
    });

    const history = (session.messages || [])
      .filter((m) => m.role === 'user' || m.role === 'assistant' || m.role === 'tool' || m.role === 'guardrail')
      .map((m) => {
        if (m.role === 'tool') {
          return { role: 'user', content: `[TOOL OUTPUT]\n${m.content || ''}` };
        }
        if (m.role === 'guardrail') {
          return { role: 'user', content: `[GUARDRAIL]\n${m.content || ''}` };
        }
        return { role: m.role, content: m.content || '' };
      })
      .filter((m) => String(m.content || '').trim().length > 0)
      .slice(-MAX_LLM_HISTORY_MESSAGES);

    let response;
    this._busySessions.add(sessionId);
    this.postState(sink);
    try {
      response = await this.llmRouter.chat({
        provider: session.provider || this.defaultProvider,
        model: session.model || this.defaultModel,
        messages: history,
        systemPrompt
      });
    } catch (err) {
      this._busySessions.delete(sessionId);
      const errMsg = err && err.message ? err.message : String(err);
      this._safeAppendMessage(sessionId, {
        role: 'guardrail',
        content: `LLM ERROR: ${errMsg}`,
        timestamp: new Date().toISOString()
      });
      this.notice = `LLM ERROR: ${errMsg}`;
      this.postState(sink);
      return;
    } finally {
      if (this._busySessions.delete(sessionId)) {
        this.postState(sink);
      }
    }

    if (!this.findSessionById(sessionId)) {
      this.postState(sink);
      return;
    }

    const replyText = typeof response === 'string'
      ? response
      : (response && (response.content || response.text)) || '';

    this._safeAppendMessage(sessionId, {
      role: 'assistant',
      content: replyText,
      timestamp: new Date().toISOString()
    });

    const commands = explicitCommand
      ? [explicitCommand]
      : extractCommandsFromResponse(replyText);

    await this._evaluateAndRunCommands(sessionId, project, session, commands, sink);
    this.postState(sink);
  }

  /**
   * Evaluates extracted or explicit commands against guardrails/Oracle, queuing approvals or executing in container.
   * @param {string} sessionId
   * @param {any} project
   * @param {any} session
   * @param {string[]} commands
   * @param {(m: any) => void} [sink]
   */
  async _evaluateAndRunCommands(sessionId, project, session, commands, sink) {
    if (!Array.isArray(commands) || commands.length === 0) return;

    if (this.oracleState && this.oracleState.halted) {
      const reason = this.oracleState.haltReason
        ? `DENY · EMERGENCY HALT ACTIVE (${this.oracleState.haltReason})`
        : 'DENY · EMERGENCY HALT ACTIVE';
      for (const command of commands) {
        const evaluation = {
          allowed: false,
          requiresApproval: false,
          blockedBySafetyFloor: false,
          outOfScope: false,
          oracleBlocked: true,
          oracleVerdict: 'DENY',
          reason
        };
        this._safeAppendMessage(sessionId, {
          role: 'guardrail',
          content: `${reason}\nCommand: ${command}`,
          timestamp: new Date().toISOString()
        });
        this._emit({ type: 'guardrailBlocked', sessionId, command, evaluation }, sink);
      }
      this.notice = 'DENY · EMERGENCY HALT ACTIVE';
      return;
    }

    const container = session.container || (project.containers && project.containers[0]) || this._defaultContainerName();
    const mode = session.mode || 'ask';
    const scope = project.scope || { inScope: [], outOfScope: [] };

    for (const command of commands) {
      const evaluation = await evaluateCommandWithOracle({
        command,
        mode,
        scope,
        container,
        agentId: sessionId,
        taintIds: Array.from(this.sessionTaints.get(sessionId) || []),
        opsecClient: this.opsecClient,
        oracleEnabled: this.oracleState.oracleEnabled,
        halted: Boolean(this.oracleState && this.oracleState.halted),
        haltReason: (this.oracleState && this.oracleState.haltReason) || ''
      });

      if (typeof evaluation.noiseScore === 'number') {
        this.oracleState.noiseScore = evaluation.noiseScore;
      }
      if (evaluation.posture) {
        this.oracleState.posture = evaluation.posture;
      }
      if (evaluation.coverageStatus) {
        this.oracleState.coverageStatus = evaluation.coverageStatus;
      }

      if (evaluation.blockedBySafetyFloor || evaluation.oracleBlocked || (!evaluation.allowed && !evaluation.requiresApproval)) {
        const prefix = evaluation.oracleBlocked ? 'OPSEC ORACLE BLOCKED' : 'GUARDRAIL BLOCKED';
        const blockMsg = `${prefix}: ${evaluation.reason || 'Blocked by safety policy.'}\nCommand: ${command}`;
        this._safeAppendMessage(sessionId, {
          role: 'guardrail',
          content: blockMsg,
          timestamp: new Date().toISOString()
        });
        this.notice = evaluation.oracleBlocked
          ? `ORACLE: COMMAND BLOCKED (${evaluation.oracleVerdict || 'DENY'})`
          : 'GUARDRAIL: COMMAND BLOCKED BY SAFETY FLOOR';
        this._emit({ type: 'guardrailBlocked', sessionId, command, evaluation }, sink);
        continue;
      }

      if (evaluation.requiresApproval) {
        const approvalId = crypto.randomBytes(8).toString('hex');
        const pending = {
          id: approvalId,
          sessionId,
          container,
          command,
          mode,
          oracleDecisionId: evaluation.oracleDecisionId || '',
          evaluation
        };
        this.pendingApprovals.set(approvalId, pending);
        this.notice = evaluation.oracleAsk
          ? 'ORACLE APPROVAL REQUIRED (ASK)'
          : `APPROVAL REQUIRED (${mode.toUpperCase()})`;
        this._emit({ type: 'approvalRequired', approval: pending }, sink);
        continue;
      }

      await this._executeInContainer(sessionId, container, command);
    }
  }

  /**
   * @param {string} approvalId
   * @param {(m: any) => void} [sink]
   */
  async _handleApproveCommand(approvalId, sink) {
    const pending = this.pendingApprovals.get(approvalId);
    if (!pending) return;

    if (this.oracleState && this.oracleState.halted) {
      const reason = this.oracleState.haltReason
        ? `DENY · EMERGENCY HALT ACTIVE (${this.oracleState.haltReason})`
        : 'DENY · EMERGENCY HALT ACTIVE';
      this._safeAppendMessage(pending.sessionId, {
        role: 'guardrail',
        content: `${reason}\nCommand: ${pending.command}`,
        timestamp: new Date().toISOString()
      });
      this.notice = 'DENY · EMERGENCY HALT ACTIVE';
      this.postState(sink);
      return;
    }

    this.pendingApprovals.delete(approvalId);

    const oracleDecisionId = pending.evaluation && pending.evaluation.oracleDecisionId
      ? String(pending.evaluation.oracleDecisionId)
      : '';
    if (
      oracleDecisionId &&
      this.opsecClient &&
      (typeof this.opsecClient.isConfigured !== 'function' || this.opsecClient.isConfigured()) &&
      typeof this.opsecClient.decideApproval === 'function'
    ) {
      try {
        await this.opsecClient.decideApproval(oracleDecisionId, 'approve', 'approved in AITS Bench');
      } catch (_) {
        // Recheck below enforces fail-closed if decision could not be recorded
      }
    }

    const recheck = await evaluateCommandWithOracle({
      command: pending.command,
      mode: 'bypass',
      scope: { inScope: [], outOfScope: [] },
      container: pending.container,
      agentId: pending.sessionId,
      taintIds: Array.from(this.sessionTaints.get(pending.sessionId) || []),
      approvalId: oracleDecisionId || undefined,
      opsecClient: this.opsecClient,
      oracleEnabled: this.oracleState.oracleEnabled,
      halted: Boolean(this.oracleState && this.oracleState.halted),
      haltReason: (this.oracleState && this.oracleState.haltReason) || ''
    });
    if (recheck.blockedBySafetyFloor || recheck.oracleBlocked || recheck.oracleAsk) {
      this._safeAppendMessage(pending.sessionId, {
        role: 'guardrail',
        content: `GUARDRAIL BLOCKED: ${recheck.reason || 'Hard safety floor cannot be overridden.'}`,
        timestamp: new Date().toISOString()
      });
      this.postState(sink);
      return;
    }

    await this._executeInContainer(pending.sessionId, pending.container, pending.command);
    this.postState(sink);
  }

  /**
   * @param {string} approvalId
   * @param {(m: any) => void} [sink]
   */
  async _handleDenyCommand(approvalId, sink) {
    const pending = this.pendingApprovals.get(approvalId);
    if (!pending) return;
    this.pendingApprovals.delete(approvalId);

    const oracleDecisionId = pending.oracleDecisionId || (pending.evaluation && pending.evaluation.oracleDecisionId)
      ? String(pending.oracleDecisionId || pending.evaluation.oracleDecisionId)
      : '';
    if (
      oracleDecisionId &&
      this.opsecClient &&
      (typeof this.opsecClient.isConfigured !== 'function' || this.opsecClient.isConfigured()) &&
      typeof this.opsecClient.decideApproval === 'function'
    ) {
      try {
        await this.opsecClient.decideApproval(oracleDecisionId, 'deny', 'denied in AITS Bench');
        this.oracleApprovals = this.oracleApprovals.filter((a) => a && a.decision_id !== oracleDecisionId);
      } catch (_) {
        // Still record local denial even if Oracle UDS is unreachable
      }
    }

    this._safeAppendMessage(pending.sessionId, {
      role: 'guardrail',
      content: `OPERATOR DENIED EXECUTION: ${pending.command}`,
      timestamp: new Date().toISOString()
    });
    this.notice = 'COMMAND DENIED BY OPERATOR';
    this.postState(sink);
  }

  /**
   * @param {string} sessionId
   * @param {string} container
   * @param {string} command
   */
  async _executeInContainer(sessionId, container, command) {
    if (this.oracleState && this.oracleState.halted) {
      const reason = this.oracleState.haltReason
        ? `DENY · EMERGENCY HALT ACTIVE (${this.oracleState.haltReason})`
        : 'DENY · EMERGENCY HALT ACTIVE';
      this._safeAppendMessage(sessionId, {
        role: 'guardrail',
        content: `${reason}\nCommand: ${command}`,
        timestamp: new Date().toISOString()
      });
      this.notice = 'DENY · EMERGENCY HALT ACTIVE';
      return;
    }

    try {
      const result = await this.mcpBridge.execCommand(container, command, 60);
      const output = formatExecOutput(result);

      const taintId = (result && typeof result === 'object' && typeof result.taint_id === 'string' && result.taint_id.trim())
        ? result.taint_id.trim()
        : `tnt-${crypto.createHash('sha256').update(`${container || ''}|${command || ''}|${output}`).digest('hex').slice(0, 12)}`;
      if (sessionId) {
        let taints = this.sessionTaints.get(sessionId);
        if (!taints) {
          taints = new Set();
          this.sessionTaints.set(sessionId, taints);
        }
        taints.add(taintId);
      }

      if (this.opsecClient && typeof this.opsecClient.isConfigured === 'function' && this.opsecClient.isConfigured() && this.oracleState.oracleEnabled) {
        const screenRes = await this.opsecClient.screen('indirect_prompt_injection', output);
        if (screenRes && screenRes.blocked) {
          this._safeAppendMessage(sessionId, {
            role: 'guardrail',
            content: `$ ${command}\n[OPSEC SCREEN BLOCKED TOOL OUTPUT] ${screenRes.reason || 'Potential indirect prompt injection detected.'}`,
            timestamp: new Date().toISOString()
          });
          this.notice = 'ORACLE: TOOL OUTPUT SCREENED/BLOCKED';
          return;
        }
      }

      this._safeAppendMessage(sessionId, {
        role: 'tool',
        content: `$ ${command}\n${output}`,
        timestamp: new Date().toISOString()
      });
      this.notice = `EXECUTED IN ${container || 'CONTAINER'}`;
    } catch (err) {
      this._safeAppendMessage(sessionId, {
        role: 'tool',
        content: `$ ${command}\n[MCP execution error] ${err && err.message ? err.message : String(err)}`,
        timestamp: new Date().toISOString()
      });
    }
  }
}

module.exports = {
  BenchCore,
  handleOracleSlashCommand,
  extractCommandsFromResponse
};
