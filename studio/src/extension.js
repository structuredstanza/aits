// @ts-check
'use strict';

const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const vscode = require('vscode');

const { MCPBridge } = require('./mcpBridge');
const { PROVIDERS, listProviderModels, LLMRouter } = require('./providers');
const { MODES, evaluateCommand, evaluateCommandWithOracle } = require('./guardrails');
const { OpsecClient } = require('./opsecClient');
const { BenchStore } = require('./projects');
const { BUILTIN_PERSONAS, buildSystemPrompt, loadWorkspaceCustomizations } = require('./personas');
const { AtlasIndex } = require('./atlas');
const { getWebviewHtml } = require('./webview');
const { buildTargetEnvironment } = require('./targetMap');

/** @type {BenchController | null} */
let activeController = null;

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
      state.posture = (st && st.posture) || state.posture || 'ACTIVE';
      state.judgeEnabled = Boolean(st && st.judge_enabled);
      state.kbRuleCount = typeof (st && st.kb_rule_count) === 'number' ? st.kb_rule_count : 0;
      state.vpnOk = Boolean(st && st.vpn_ok);
      state.coverageStatus = st && st.roe_loaded ? 'ROE LOADED' : 'NO ROE';
      const vpnLabel = st && st.vpn_ok ? 'OK' : (st && st.require_vpn ? 'DOWN' : 'N/A');
      return {
        handled: true,
        status: st,
        state,
        text: `ORACLE: ${state.oracleEnabled ? 'ON' : 'OFF'} | POSTURE: ${state.posture} | VPN: ${vpnLabel} | KB RULES: ${state.kbRuleCount} | TIER2: ${state.judgeEnabled ? 'ON' : 'OFF'} | SOCKET: ${opsecClient.socketPath}`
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
 * Sidebar TreeDataProvider for AITS Core containers discovered via aits-mcp.
 */
class ContainersTreeProvider {
  /** @param {() => any[]} getContainers */
  constructor(getContainers) {
    this._getContainers = getContainers;
    this._onDidChangeTreeData = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._onDidChangeTreeData.event;
  }

  refresh() {
    this._onDidChangeTreeData.fire(undefined);
  }

  /** @param {any} element */
  getTreeItem(element) {
    return element;
  }

  /** @param {any} [element] */
  getChildren(element) {
    if (element) return [];
    const containers = this._getContainers() || [];
    if (containers.length === 0) {
      const empty = new vscode.TreeItem('No active containers', vscode.TreeItemCollapsibleState.None);
      empty.description = 'Run aits start <name>';
      return [empty];
    }
    return containers.map((c) => {
      const name = typeof c === 'string' ? c : (c.name || c.id || 'container');
      const item = new vscode.TreeItem(name, vscode.TreeItemCollapsibleState.None);
      item.description = typeof c === 'object' ? (c.status || c.state || c.image || '') : '';
      item.tooltip = typeof c === 'object' ? JSON.stringify(c) : name;
      item.contextValue = 'aitsContainer';
      item.command = {
        command: 'aitsBench.openCockpit',
        title: 'Open Cockpit'
      };
      return item;
    });
  }
}

/**
 * Sidebar TreeDataProvider for Projects, Rooms, and parallel Sessions.
 */
class ProjectsTreeProvider {
  /** @param {() => any[]} getProjects */
  constructor(getProjects) {
    this._getProjects = getProjects;
    this._onDidChangeTreeData = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._onDidChangeTreeData.event;
  }

  refresh() {
    this._onDidChangeTreeData.fire(undefined);
  }

  /** @param {any} element */
  getTreeItem(element) {
    return element;
  }

  /** @param {any} [element] */
  getChildren(element) {
    if (!element) {
      const projects = this._getProjects() || [];
      return projects.map((p) => {
        const hasRooms = Array.isArray(p.rooms) && p.rooms.length > 0;
        const item = new vscode.TreeItem(
          p.name || p.id,
          hasRooms ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.None
        );
        item.description = `${(p.rooms || []).length} room(s)`;
        item.contextValue = 'aitsProject';
        item._nodeType = 'project';
        item._project = p;
        return item;
      });
    }

    if (element._nodeType === 'project' && element._project) {
      const rooms = element._project.rooms || [];
      return rooms.map((r) => {
        const hasSessions = Array.isArray(r.sessions) && r.sessions.length > 0;
        const item = new vscode.TreeItem(
          r.name || r.id,
          hasSessions ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None
        );
        item.description = `${(r.sessions || []).length} session(s)`;
        item.contextValue = 'aitsRoom';
        item._nodeType = 'room';
        item._project = element._project;
        item._room = r;
        item.command = {
          command: 'aitsBench.openCockpit',
          title: 'Open Room in Cockpit',
          arguments: [{ projectId: element._project.id, roomId: r.id }]
        };
        return item;
      });
    }

    if (element._nodeType === 'room' && element._room) {
      const sessions = element._room.sessions || [];
      return sessions.map((s) => {
        const item = new vscode.TreeItem(s.title || s.name || s.id, vscode.TreeItemCollapsibleState.None);
        item.description = `${s.provider || 'ollama'} · ${(s.mode || 'ask').toUpperCase()}`;
        item.contextValue = 'aitsSession';
        item.command = {
          command: 'aitsBench.openCockpit',
          title: 'Focus Session',
          arguments: [{ projectId: element._project.id, roomId: element._room.id }]
        };
        return item;
      });
    }

    return [];
  }
}

/**
 * Sidebar TreeDataProvider for the active project's Kill-Chain nodes.
 */
class KillChainTreeProvider {
  /** @param {() => any[]} getNodes */
  constructor(getNodes) {
    this._getNodes = getNodes;
    this._onDidChangeTreeData = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._onDidChangeTreeData.event;
  }

  refresh() {
    this._onDidChangeTreeData.fire(undefined);
  }

  /** @param {any} element */
  getTreeItem(element) {
    return element;
  }

  /** @param {any} [element] */
  getChildren(element) {
    if (element) return [];
    const nodes = this._getNodes() || [];
    if (nodes.length === 0) {
      const empty = new vscode.TreeItem('No kill-chain nodes', vscode.TreeItemCollapsibleState.None);
      empty.description = 'Add from Cockpit';
      return [empty];
    }
    return nodes.map((n) => {
      const item = new vscode.TreeItem(n.title || n.host || n.id || 'node', vscode.TreeItemCollapsibleState.None);
      item.description = String(n.stage || 'recon').toUpperCase();
      item.tooltip = n.detail || n.evidence || '';
      item.contextValue = 'aitsKillChainNode';
      return item;
    });
  }
}

/**
 * Coordinates Bench state, MCPBridge, LLMRouter, Guardrails, AtlasIndex, TreeViews, and the Cockpit Webview.
 */
class BenchController {
  /**
   * @param {any} context
   * @param {object} [deps]
   * @param {any} [deps.mcpBridge]
   * @param {any} [deps.llmRouter]
   * @param {any} [deps.store]
   * @param {any} [deps.atlasIndex]
   * @param {string} [deps.workspaceDir]
   */
  constructor(context, deps) {
    this.context = context;
    this.deps = deps || {};
    this.config = vscode.workspace.getConfiguration('aitsBench');

    const storageDir =
      (context.globalStorageUri && context.globalStorageUri.fsPath) ||
      path.join(os.homedir(), '.aits', 'bench');

    this.store = this.deps.store || new BenchStore(storageDir);
    if (typeof this.store.load === 'function') {
      try {
        this.store.load();
      } catch (_) {
        // Fresh store on first run
      }
    }

    this.mcpBridge = this.deps.mcpBridge || new MCPBridge({
      binaryPath: this.config.get('mcpBinaryPath', 'aits-mcp')
    });

    const opsecSocket = this.config.get('opsecSocket', '');
    this.opsecClient = this.deps.opsecClient || new OpsecClient({ socketPath: opsecSocket });
    this.oracleState = {
      oracleEnabled: true,
      judgeEnabled: false,
      posture: this.opsecClient.isConfigured() ? 'ACTIVE' : 'STANDALONE',
      noiseScore: 0,
      coverageStatus: this.opsecClient.isConfigured() ? 'READY' : 'STANDALONE',
      kbRuleCount: 0,
      vpnOk: false
    };

    this.llmRouter = this.deps.llmRouter || new LLMRouter({
      secretStore: context.secrets,
      redactCloud: this.config.get('redactCloudOutput', true),
      ollamaUrl: this.config.get('ollamaUrl', 'http://127.0.0.1:11434'),
      lmStudioUrl: this.config.get('lmStudioUrl', 'http://127.0.0.1:1234'),
      opsecClient: this.opsecClient,
      oracleEnabled: this.oracleState.oracleEnabled
    });

    const builtinAtlasDir = path.join(
      (context.extensionUri && context.extensionUri.fsPath) || path.resolve(__dirname, '..'),
      'atlas'
    );
    const extraAtlasDir = this.config.get('atlasDir', '');
    const atlasDirs = [builtinAtlasDir];
    if (extraAtlasDir && typeof extraAtlasDir === 'string' && extraAtlasDir.trim()) {
      atlasDirs.push(extraAtlasDir.trim());
    }

    this.atlasIndex = this.deps.atlasIndex || new AtlasIndex(atlasDirs);
    try {
      if (typeof this.atlasIndex.build === 'function') {
        this.atlasIndex.build();
      }
    } catch (_) {
      // Atlas directory may be empty during isolated unit tests
    }

    const firstFolder =
      Array.isArray(vscode.workspace.workspaceFolders) && vscode.workspace.workspaceFolders[0]
        ? vscode.workspace.workspaceFolders[0].uri.fsPath
        : '';
    this.workspaceDir = this.deps.workspaceDir !== undefined ? this.deps.workspaceDir : firstFolder;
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
    /** @type {any} */
    this.panel = null;
    /** @type {string | null} */
    this.activeProjectId = null;
    /** @type {string | null} */
    this.activeRoomId = null;
    this.notice = 'READY · ZERO TELEMETRY';

    this._ensureDefaultWorkspace();
    this.rebuildTargetMap();

    this.containersTree = new ContainersTreeProvider(() => this.containers);
    this.projectsTree = new ProjectsTreeProvider(() => this.getHydratedProjects());
    this.killChainTree = new KillChainTreeProvider(() => this.getActiveKillChain());
  }

  /**
   * Hydrates normalized BenchStore projects, rooms, and sessions into nested trees for UI & TreeViews.
   * @returns {any[]}
   */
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
    if (!this.workspaceDir) {
      return { rules: [], skills: [], brief: '', hooks: [] };
    }
    try {
      const loaded = loadWorkspaceCustomizations(this.workspaceDir);
      return loaded || { rules: [], skills: [], brief: '', hooks: [] };
    } catch (_) {
      return { rules: [], skills: [], brief: '', hooks: [] };
    }
  }

  _ensureDefaultWorkspace() {
    const projects = this.store.listProjects();
    if (!projects || projects.length === 0) {
      const proj = this.store.createProject({
        name: 'Default Engagement',
        containers: [],
        scope: { inScope: [], outOfScope: [] }
      });
      const room = this.store.createRoom(proj.id, 'Main Room');
      this.store.createSession(proj.id, room.id, {
        title: 'Session 1',
        provider: this.config.get('defaultProvider', 'ollama'),
        model: this.config.get('defaultModel', 'llama3.1'),
        mode: 'ask',
        persona: 'operator',
        container: ''
      });
      this.activeProjectId = proj.id;
      this.activeRoomId = room.id;
      if (typeof this.store.save === 'function') this.store.save();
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
      killChain: this.getActiveKillChain(),
      projectTargets: this.getActiveTargets(),
      scope: project && project.scope ? project.scope : { inScope: [], outOfScope: [] }
    });
    return this.targetMap;
  }

  async refreshKeyStatus() {
    const status = {};
    for (const [id, info] of Object.entries(PROVIDERS)) {
      if (!info || info.isLocal) continue;
      let present = false;
      if (this.context && this.context.secrets && typeof this.context.secrets.get === 'function') {
        try {
          const val = await this.context.secrets.get(`aits.key.${id}`);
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

  /**
   * Probes live models for a provider and caches them in `this.probedModels`.
   * @param {string} providerId
   * @param {string} [sessionId]
   */
  async probeProviderModels(providerId, sessionId) {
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
      if (found && !res.models.includes(found.session.model)) {
        this.store.updateSessionSettings(sessionId, { model: res.models[0] });
        if (typeof this.store.save === 'function') this.store.save();
      }
    }
    if (res.live) {
      this.notice = `PROBED ${providerId.toUpperCase()}: ${res.models.length} MODEL(S)`;
    } else if (res.error) {
      this.notice = `MODEL PROBE (${providerId.toUpperCase()}): ${res.error}`;
    }
    if (this.panel && this.panel.webview) {
      this.panel.webview.postMessage({
        type: 'modelsProbed',
        provider: providerId,
        models: this.probedModels[providerId].models,
        live: this.probedModels[providerId].live,
        error: this.probedModels[providerId].error
      });
    }
    this.postState();
    return this.probedModels[providerId];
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

  buildStateSnapshot() {
    const pendingBySession = {};
    for (const approval of this.pendingApprovals.values()) {
      pendingBySession[approval.sessionId] = {
        id: approval.id,
        sessionId: approval.sessionId,
        container: approval.container,
        command: approval.command,
        mode: approval.mode,
        outOfScope: Boolean(approval.evaluation && approval.evaluation.outOfScope),
        reason: (approval.evaluation && approval.evaluation.reason) || ''
      };
    }

    const cust = this.customizations || { rules: [], skills: [], brief: '', hooks: [] };
    const hooksCount = Array.isArray(cust.hooks)
      ? cust.hooks.length
      : (cust.hooks && typeof cust.hooks === 'object' ? Object.keys(cust.hooks).length : 0);

    return {
      projects: this.getHydratedProjects(),
      activeProjectId: this.activeProjectId,
      activeRoomId: this.activeRoomId,
      containers: this.containers,
      providers: PROVIDERS,
      probedModels: this.probedModels,
      keyStatus: this.keyStatus,
      modes: Array.isArray(MODES) ? MODES : Object.values(MODES),
      personas: BUILTIN_PERSONAS,
      killChain: this.getActiveKillChain(),
      targetMap: this.targetMap,
      pendingApprovals: pendingBySession,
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
        socketPath: (this.opsecClient && this.opsecClient.socketPath) || ''
      },
      notice: this.notice
    };
  }

  postState() {
    if (!this.panel || !this.panel.webview) return;
    this.panel.webview.postMessage({
      type: 'stateUpdate',
      state: this.buildStateSnapshot()
    });
  }

  refreshTrees() {
    this.containersTree.refresh();
    this.projectsTree.refresh();
    this.killChainTree.refresh();
  }

  async refreshAll() {
    this.customizations = this._loadCustomizations();
    try {
      if (typeof this.atlasIndex.build === 'function') {
        this.atlasIndex.build();
      }
    } catch (_) {
      // Ignore missing custom atlas dir
    }

    try {
      if (typeof this.mcpBridge.listContainers === 'function') {
        const list = await this.mcpBridge.listContainers();
        if (Array.isArray(list)) {
          this.containers = list;
        }
      }
    } catch (_) {
      // aits-mcp may not be running yet; keep existing container cache
    }

    await this.refreshKeyStatus();
    this.rebuildTargetMap();
    this.notice = `REFRESHED · ${this.containers.length} CONTAINER(S) · ${(this.targetMap.hosts || []).length} TARGET(S)`;
    this.refreshTrees();
    this.postState();
  }

  /** @param {{ projectId?: string, roomId?: string }} [focus] */
  openCockpit(focus) {
    if (focus && focus.projectId) this.activeProjectId = focus.projectId;
    if (focus && focus.roomId) this.activeRoomId = focus.roomId;

    if (this.panel) {
      this.panel.reveal(vscode.ViewColumn.One);
      this.postState();
      return this.panel;
    }

    const mediaUri = vscode.Uri && typeof vscode.Uri.joinPath === 'function' && this.context.extensionUri
      ? vscode.Uri.joinPath(this.context.extensionUri, 'media')
      : this.context.extensionUri;

    const panel = vscode.window.createWebviewPanel(
      'aitsBench.cockpit',
      'AITS Bench Cockpit',
      vscode.ViewColumn.One,
      {
        enableScripts: true,
        retainContextWhenHidden: true,
        localResourceRoots: mediaUri ? [mediaUri] : []
      }
    );

    const { html } = getWebviewHtml({
      webview: panel.webview,
      extensionUri: this.context.extensionUri,
      vscodeUri: vscode.Uri
    });
    panel.webview.html = html;

    panel.webview.onDidReceiveMessage((msg) => {
      this.handleWebviewMessage(msg).catch((err) => {
        this.notice = `ERROR: ${err && err.message ? err.message : String(err)}`;
        this.postState();
      });
    });

    panel.onDidDispose(() => {
      this.panel = null;
    });

    this.panel = panel;
    return panel;
  }

  /** @param {string} [nameArg] */
  async createRoomCommand(nameArg) {
    const project = this.getActiveProject();
    if (!project) return null;

    const roomName = typeof nameArg === 'string' && nameArg.trim()
      ? nameArg.trim()
      : await vscode.window.showInputBox({
          prompt: 'Enter a name for the new AITS Bench Room',
          placeHolder: 'e.g. AD Enumeration + Web Audit'
        });

    if (!roomName) return null;

    const room = this.store.createRoom(project.id, roomName);
    this.store.createSession(project.id, room.id, {
      title: 'Session 1',
      provider: this.config.get('defaultProvider', 'ollama'),
      model: this.config.get('defaultModel', 'llama3.1'),
      mode: 'ask',
      persona: 'operator',
      container: this._defaultContainerName()
    });
    this.activeRoomId = room.id;
    if (typeof this.store.save === 'function') this.store.save();
    this.notice = `CREATED ROOM: ${room.name}`;
    this.refreshTrees();
    this.openCockpit({ projectId: project.id, roomId: room.id });
    this.postState();
    return room;
  }

  /** @param {string} [providerArg] */
  async setApiKeyCommand(providerArg) {
    const cloudProviders = Object.entries(PROVIDERS)
      .filter(([, info]) => !info.isLocal)
      .map(([id, info]) => ({
        label: info.name || info.label || id,
        description: id,
        id
      }));

    let providerId = typeof providerArg === 'string' && PROVIDERS[providerArg] ? providerArg : '';
    if (!providerId) {
      const picked = await vscode.window.showQuickPick(cloudProviders, {
        placeHolder: 'Select cloud LLM provider (stored exclusively in OS keychain SecretStorage)'
      });
      if (!picked) return false;
      providerId = picked.id || picked.description || picked.label;
    }

    const secretKey = await vscode.window.showInputBox({
      prompt: `Enter API key for ${providerId} (saved to VS Code SecretStorage only)`,
      password: true,
      ignoreFocusOut: true
    });

    if (!secretKey) return false;
    await this.context.secrets.store(`aits.key.${providerId}`, secretKey.trim());
    await this.refreshKeyStatus();
    this.notice = `API KEY STORED IN SECRETSTORAGE: ${providerId.toUpperCase()}`;
    vscode.window.showInformationMessage(`AITS Bench: Saved ${providerId} API key in OS SecretStorage.`);
    this.postState();
    return true;
  }

  /** @param {string} [queryArg] */
  async searchAtlasCommand(queryArg) {
    const query = typeof queryArg === 'string' && queryArg.trim()
      ? queryArg.trim()
      : await vscode.window.showInputBox({
          prompt: 'Search offline Atlas offensive knowledge base',
          placeHolder: 'e.g. kerberoasting, suid, chisel, sqli'
        });

    if (!query) return [];
    const results = this.atlasIndex.search(query, 8);
    this.openCockpit();
    if (this.panel && this.panel.webview) {
      this.panel.webview.postMessage({
        type: 'atlasResults',
        query,
        results
      });
    }
    return results;
  }

  _defaultContainerName() {
    if (this.containers.length === 0) return '';
    const first = this.containers[0];
    return typeof first === 'string' ? first : (first.name || first.id || '');
  }

  /**
   * Handles all bidirectional Webview postMessage events.
   * @param {any} msg
   */
  async handleWebviewMessage(msg) {
    if (!msg || typeof msg !== 'object') return;

    switch (msg.type) {
      case 'ready': {
        await this.refreshKeyStatus();
        this.rebuildTargetMap();
        this.postState();
        return;
      }

      case 'createProject': {
        const proj = this.store.createProject({
          name: msg.name || 'New Engagement',
          containers: Array.isArray(msg.containers) ? msg.containers : [],
          scope: msg.scope || { inScope: [], outOfScope: [] }
        });
        const room = this.store.createRoom(proj.id, 'Main Room');
        this.store.createSession(proj.id, room.id, {
          name: 'Session 1',
          provider: this.config.get('defaultProvider', 'ollama'),
          model: this.config.get('defaultModel', 'llama3.1'),
          mode: 'ask',
          persona: 'operator',
          container: this._defaultContainerName()
        });
        this.activeProjectId = proj.id;
        this.activeRoomId = room.id;
        if (typeof this.store.save === 'function') this.store.save();
        this.refreshTrees();
        this.postState();
        return;
      }

      case 'selectProject': {
        this.activeProjectId = msg.projectId;
        const proj = this.getActiveProject();
        this.activeRoomId = proj && proj.rooms && proj.rooms[0] ? proj.rooms[0].id : null;
        this.refreshTrees();
        this.postState();
        return;
      }

      case 'createRoom': {
        const project = this.getActiveProject();
        if (!project) return;
        const count = (project.rooms || []).length + 1;
        await this.createRoomCommand(msg.name || `Room ${count}`);
        return;
      }

      case 'selectRoom': {
        this.activeRoomId = msg.roomId;
        this.postState();
        return;
      }

      case 'deleteRoom': {
        const project = this.getActiveProject();
        if (!project || !msg.roomId || typeof this.store.deleteRoom !== 'function') return;
        const pid = msg.projectId || project.id;
        const res = this.store.deleteRoom(pid, msg.roomId);
        if (!res.deleted) return;
        let remaining = res.remainingRooms;
        if (!remaining || remaining.length === 0) {
          const fresh = this.store.createRoom(pid, 'Main Room');
          this.store.createSession(pid, fresh.id, {
            title: 'Session 1',
            provider: this.config.get('defaultProvider', 'ollama'),
            model: this.config.get('defaultModel', 'llama3.1'),
            mode: 'ask',
            persona: 'operator',
            container: this._defaultContainerName()
          });
          remaining = [fresh];
        }
        if (this.activeRoomId === msg.roomId) {
          this.activeRoomId = remaining[0].id;
        }
        this.notice = 'ROOM CLOSED';
        this.refreshTrees();
        this.postState();
        return;
      }

      case 'deleteSession': {
        if (!msg.sessionId || typeof this.store.deleteSession !== 'function') return;
        const res = this.store.deleteSession(msg.sessionId);
        if (!res.deleted) return;
        for (const [id, appr] of this.pendingApprovals.entries()) {
          if (appr.sessionId === msg.sessionId) this.pendingApprovals.delete(id);
        }
        this.notice = 'SESSION CLOSED';
        this.refreshTrees();
        this.postState();
        return;
      }

      case 'probeModels': {
        if (!msg.provider) return;
        await this.probeProviderModels(String(msg.provider), msg.sessionId);
        return;
      }

      case 'saveApiKey': {
        const providerId = String(msg.provider || '').trim();
        const secretKey = String(msg.apiKey || '').trim();
        if (!providerId || !PROVIDERS[providerId] || !secretKey) return;
        await this.context.secrets.store(`aits.key.${providerId}`, secretKey);
        await this.refreshKeyStatus();
        this.notice = `API KEY STORED: ${providerId.toUpperCase()} · PROBING MODELS...`;
        this.postState();
        await this.probeProviderModels(providerId);
        return;
      }

      case 'clearApiKey': {
        const providerId = String(msg.provider || '').trim();
        if (!providerId || !PROVIDERS[providerId]) return;
        if (this.context && this.context.secrets && typeof this.context.secrets.delete === 'function') {
          await this.context.secrets.delete(`aits.key.${providerId}`);
        }
        delete this.probedModels[providerId];
        await this.refreshKeyStatus();
        this.notice = `API KEY CLEARED: ${providerId.toUpperCase()}`;
        this.postState();
        return;
      }

      case 'refreshTargetMap': {
        this.rebuildTargetMap();
        this.notice = `TARGET MAP SYNCED · ${(this.targetMap.hosts || []).length} HOST(S)`;
        this.postState();
        return;
      }

      case 'addTargetHost': {
        const project = this.getActiveProject();
        if (!project || !msg.target || typeof this.store.addTargetHost !== 'function') return;
        const added = this.store.addTargetHost(project.id, msg.target);
        this.rebuildTargetMap();
        this.notice = `TARGET RECORDED: ${added.ip || added.hostname}`;
        this.postState();
        return;
      }

      case 'createSession': {
        const project = this.getActiveProject();
        const room = this.getActiveRoom();
        if (!project || !room) return;
        const idx = (room.sessions || []).length + 1;
        this.store.createSession(project.id, room.id, {
          title: msg.title || msg.name || `Session ${idx}`,
          provider: msg.provider || this.config.get('defaultProvider', 'ollama'),
          model: msg.model || this.config.get('defaultModel', 'llama3.1'),
          mode: msg.mode || 'ask',
          persona: msg.persona || 'operator',
          container: msg.container || this._defaultContainerName()
        });
        if (typeof this.store.save === 'function') this.store.save();
        this.refreshTrees();
        this.postState();
        return;
      }

      case 'updateSessionSettings': {
        if (!msg.sessionId || !msg.patch) return;
        this.store.updateSessionSettings(msg.sessionId, msg.patch);
        if (typeof this.store.save === 'function') this.store.save();
        this.refreshTrees();
        this.postState();
        return;
      }

      case 'sendPrompt': {
        await this._handleSendPrompt(msg.sessionId, msg.prompt, msg.explicitCommand);
        return;
      }

      case 'approveCommand': {
        await this._handleApproveCommand(msg.approvalId);
        return;
      }

      case 'denyCommand': {
        this._handleDenyCommand(msg.approvalId);
        return;
      }

      case 'searchAtlas': {
        const results = this.atlasIndex.search(String(msg.query || ''), msg.limit || 8);
        if (this.panel && this.panel.webview) {
          this.panel.webview.postMessage({
            type: 'atlasResults',
            query: msg.query || '',
            results
          });
        }
        return;
      }

      case 'getAtlasDocument': {
        const doc = this.atlasIndex.getDocument(String(msg.id || ''));
        if (this.panel && this.panel.webview) {
          this.panel.webview.postMessage({
            type: 'atlasDocument',
            document: doc || null
          });
        }
        return;
      }

      case 'addKillChainNode': {
        const project = this.getActiveProject();
        if (!project || !msg.node) return;
        this.store.addKillChainNode(project.id, msg.node);
        if (typeof this.store.save === 'function') this.store.save();
        this.rebuildTargetMap();
        this.notice = `KILL-CHAIN NODE RECORDED: ${msg.node.title || msg.node.stage}`;
        this.refreshTrees();
        this.postState();
        return;
      }

      case 'refreshContainers': {
        await this.refreshAll();
        return;
      }

      case 'setApiKey': {
        await this.setApiKeyCommand(msg.provider);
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
   */
  async _handleSendPrompt(sessionId, prompt, explicitCommand) {
    const found = this.findSessionById(sessionId);
    if (!found) return;
    const { project, session } = found;

    this.store.appendMessage(sessionId, {
      role: 'user',
      content: String(prompt || ''),
      timestamp: new Date().toISOString()
    });
    if (typeof this.store.save === 'function') this.store.save();
    this.postState();

    const slash = await handleOracleSlashCommand(String(prompt || ''), this.opsecClient, this.oracleState);
    if (slash.handled) {
      if (this.llmRouter && typeof this.llmRouter.setOracleEnabled === 'function') {
        this.llmRouter.setOracleEnabled(this.oracleState.oracleEnabled);
      }
      this.store.appendMessage(sessionId, {
        role: 'guardrail',
        content: slash.text || '',
        timestamp: new Date().toISOString()
      });
      this.notice = slash.text || 'ORACLE COMMAND EXECUTED';
      if (typeof this.store.save === 'function') this.store.save();
      this.postState();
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
      .filter((m) => m.role === 'user' || m.role === 'assistant')
      .map((m) => ({ role: m.role, content: m.content }));

    const response = await this.llmRouter.chat({
      provider: session.provider || 'ollama',
      model: session.model || 'llama3.1',
      messages: history,
      systemPrompt
    });

    const replyText = typeof response === 'string'
      ? response
      : (response && (response.content || response.text)) || '';

    this.store.appendMessage(sessionId, {
      role: 'assistant',
      content: replyText,
      timestamp: new Date().toISOString()
    });

    const commands = explicitCommand
      ? [explicitCommand]
      : extractCommandsFromResponse(replyText);

    const container = session.container || (project.containers && project.containers[0]) || this._defaultContainerName();
    const mode = session.mode || 'ask';
    const scope = project.scope || { inScope: [], outOfScope: [] };

    for (const command of commands) {
      const evaluation = await evaluateCommandWithOracle({
        command,
        mode,
        scope,
        container,
        opsecClient: this.opsecClient,
        oracleEnabled: this.oracleState.oracleEnabled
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
        this.store.appendMessage(sessionId, {
          role: 'guardrail',
          content: blockMsg,
          timestamp: new Date().toISOString()
        });
        this.notice = evaluation.oracleBlocked
          ? `ORACLE: COMMAND BLOCKED (${evaluation.oracleVerdict || 'DENY'})`
          : 'GUARDRAIL: COMMAND BLOCKED BY SAFETY FLOOR';
        if (this.panel && this.panel.webview) {
          this.panel.webview.postMessage({
            type: 'guardrailBlocked',
            sessionId,
            command,
            evaluation
          });
        }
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
          evaluation
        };
        this.pendingApprovals.set(approvalId, pending);
        this.notice = `APPROVAL REQUIRED (${mode.toUpperCase()})`;
        if (this.panel && this.panel.webview) {
          this.panel.webview.postMessage({
            type: 'approvalRequired',
            approval: pending
          });
        }
        continue;
      }

      // Allowed without approval (auto / bypass and within safety floor & scope)
      await this._executeInContainer(sessionId, container, command);
    }

    if (typeof this.store.save === 'function') this.store.save();
    this.postState();
  }

  /** @param {string} approvalId */
  async _handleApproveCommand(approvalId) {
    const pending = this.pendingApprovals.get(approvalId);
    if (!pending) return;
    this.pendingApprovals.delete(approvalId);

    // Re-check non-bypassable hard safety floor and OPSEC Oracle before execution
    const recheck = await evaluateCommandWithOracle({
      command: pending.command,
      mode: 'bypass',
      scope: { inScope: [], outOfScope: [] },
      container: pending.container,
      opsecClient: this.opsecClient,
      oracleEnabled: this.oracleState.oracleEnabled
    });
    if (recheck.blockedBySafetyFloor || recheck.oracleBlocked) {
      this.store.appendMessage(pending.sessionId, {
        role: 'guardrail',
        content: `GUARDRAIL BLOCKED: ${recheck.reason || 'Hard safety floor cannot be overridden.'}`,
        timestamp: new Date().toISOString()
      });
      if (typeof this.store.save === 'function') this.store.save();
      this.postState();
      return;
    }

    await this._executeInContainer(pending.sessionId, pending.container, pending.command);
    if (typeof this.store.save === 'function') this.store.save();
    this.postState();
  }

  /** @param {string} approvalId */
  _handleDenyCommand(approvalId) {
    const pending = this.pendingApprovals.get(approvalId);
    if (!pending) return;
    this.pendingApprovals.delete(approvalId);
    this.store.appendMessage(pending.sessionId, {
      role: 'guardrail',
      content: `OPERATOR DENIED EXECUTION: ${pending.command}`,
      timestamp: new Date().toISOString()
    });
    this.notice = 'COMMAND DENIED BY OPERATOR';
    if (typeof this.store.save === 'function') this.store.save();
    this.postState();
  }

  /**
   * @param {string} sessionId
   * @param {string} container
   * @param {string} command
   */
  async _executeInContainer(sessionId, container, command) {
    try {
      const result = await this.mcpBridge.execCommand(container, command, 60);
      const output = typeof result === 'string'
        ? result
        : (result && (result.stdout || result.output || JSON.stringify(result, null, 2))) || '(no output)';

      if (this.opsecClient && typeof this.opsecClient.isConfigured === 'function' && this.opsecClient.isConfigured() && this.oracleState.oracleEnabled) {
        const screenRes = await this.opsecClient.screen('indirect_prompt_injection', output);
        if (screenRes && screenRes.blocked) {
          this.store.appendMessage(sessionId, {
            role: 'guardrail',
            content: `$ ${command}\n[OPSEC SCREEN BLOCKED TOOL OUTPUT] ${screenRes.reason || 'Potential indirect prompt injection detected.'}`,
            timestamp: new Date().toISOString()
          });
          this.notice = 'ORACLE: TOOL OUTPUT SCREENED/BLOCKED';
          return;
        }
      }

      this.store.appendMessage(sessionId, {
        role: 'tool',
        content: `$ ${command}\n${output}`,
        timestamp: new Date().toISOString()
      });
      this.notice = `EXECUTED IN ${container || 'CONTAINER'}`;
    } catch (err) {
      this.store.appendMessage(sessionId, {
        role: 'tool',
        content: `$ ${command}\n[MCP execution error] ${err && err.message ? err.message : String(err)}`,
        timestamp: new Date().toISOString()
      });
    }
  }

  async dispose() {
    if (this.panel) {
      this.panel.dispose();
      this.panel = null;
    }
    if (this.mcpBridge && typeof this.mcpBridge.stop === 'function') {
      await this.mcpBridge.stop();
    }
  }
}

/**
 * VS Code extension activation entrypoint.
 * @param {any} context
 * @param {object} [deps] - Optional dependency overrides for unit testing
 */
function activate(context, deps) {
  const controller = new BenchController(context, deps);
  activeController = controller;

  const subscriptions = context.subscriptions || [];
  subscriptions.push(
    vscode.window.registerTreeDataProvider('aitsBench.containers', controller.containersTree),
    vscode.window.registerTreeDataProvider('aitsBench.projects', controller.projectsTree),
    vscode.window.registerTreeDataProvider('aitsBench.killchain', controller.killChainTree),
    vscode.commands.registerCommand('aitsBench.openCockpit', (focus) => controller.openCockpit(focus)),
    vscode.commands.registerCommand('aitsBench.newRoom', (name) => controller.createRoomCommand(name)),
    vscode.commands.registerCommand('aitsBench.searchAtlas', (query) => controller.searchAtlasCommand(query)),
    vscode.commands.registerCommand('aitsBench.setApiKey', (provider) => controller.setApiKeyCommand(provider)),
    vscode.commands.registerCommand('aitsBench.refresh', () => controller.refreshAll())
  );

  return controller;
}

/**
 * VS Code extension deactivation entrypoint.
 */
async function deactivate() {
  if (activeController) {
    const ctrl = activeController;
    activeController = null;
    await ctrl.dispose();
  }
}

module.exports = {
  activate,
  deactivate,
  BenchController,
  ContainersTreeProvider,
  ProjectsTreeProvider,
  KillChainTreeProvider,
  extractCommandsFromResponse,
  handleOracleSlashCommand
};
