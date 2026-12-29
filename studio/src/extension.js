// @ts-check
'use strict';

const os = require('node:os');
const path = require('node:path');
const vscode = require('vscode');

const { PROVIDERS } = require('./providers');
const { getWebviewHtml } = require('./webview');
const { BenchCore, handleOracleSlashCommand, extractCommandsFromResponse } = require('./benchCore');

/** @type {BenchController | null} */
let activeController = null;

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
 * VS Code extension controller wrapping BenchCore with TreeViews, commands, and Cockpit Webview.
 */
class BenchController extends BenchCore {
  /**
   * @param {any} context
   * @param {object} [deps]
   * @param {any} [deps.mcpBridge]
   * @param {any} [deps.llmRouter]
   * @param {any} [deps.store]
   * @param {any} [deps.atlasIndex]
   * @param {any} [deps.opsecClient]
   * @param {string} [deps.workspaceDir]
   * @param {string} [deps.aitsHome]
   */
  constructor(context, deps) {
    const resolvedDeps = deps || {};
    const config = vscode.workspace.getConfiguration('aitsBench');

    const storageDir =
      (context.globalStorageUri && context.globalStorageUri.fsPath) ||
      path.join(os.homedir(), '.aits', 'bench');

    const builtinAtlasDir = path.join(
      (context.extensionUri && context.extensionUri.fsPath) || path.resolve(__dirname, '..'),
      'atlas'
    );
    const extraAtlasDir = config.get('atlasDir', '');
    const atlasDirs = [builtinAtlasDir];
    if (extraAtlasDir && typeof extraAtlasDir === 'string' && extraAtlasDir.trim()) {
      atlasDirs.push(extraAtlasDir.trim());
    }

    const firstFolder =
      Array.isArray(vscode.workspace.workspaceFolders) && vscode.workspace.workspaceFolders[0]
        ? vscode.workspace.workspaceFolders[0].uri.fsPath
        : '';
    const workspaceDir = resolvedDeps.workspaceDir !== undefined ? resolvedDeps.workspaceDir : firstFolder;
    const workspaceTrusted = vscode.workspace ? vscode.workspace.isTrusted !== false : true;

    super({
      store: resolvedDeps.store,
      storageDir,
      secretStore: context.secrets,
      mcpBridge: resolvedDeps.mcpBridge,
      mcpBinaryPath: config.get('mcpBinaryPath', 'aits-mcp'),
      opsecClient: resolvedDeps.opsecClient,
      opsecSocket: config.get('opsecSocket', ''),
      llmRouter: resolvedDeps.llmRouter,
      atlasIndex: resolvedDeps.atlasIndex,
      atlasDirs,
      workspaceDir,
      workspaceTrusted,
      aitsHome: resolvedDeps.aitsHome,
      defaultProvider: config.get('defaultProvider', 'ollama'),
      defaultModel: config.get('defaultModel', 'llama3.1'),
      ollamaUrl: config.get('ollamaUrl', 'http://127.0.0.1:11434'),
      lmStudioUrl: config.get('lmStudioUrl', 'http://127.0.0.1:1234'),
      redactCloud: config.get('redactCloudOutput', true),
      refreshContainersOnReady: true
    });

    this.context = context;
    this.deps = resolvedDeps;
    this.config = config;
    this._builtinAtlasDir = builtinAtlasDir;
    this._lastAtlasDir = typeof extraAtlasDir === 'string' ? extraAtlasDir.trim() : '';
    /** @type {any} */
    this.panel = null;
    this._webviewReady = false;

    this.containersTree = new ContainersTreeProvider(() => this.containers);
    this.projectsTree = new ProjectsTreeProvider(() => this.getHydratedProjects());
    this.killChainTree = new KillChainTreeProvider(() => this.getActiveKillChain());

    this._onEmit = (msg) => {
      if (this.panel && this.panel.webview) {
        this.panel.webview.postMessage(msg);
      }
    };
    this._onTreeChange = () => this.refreshTrees();
    this._onSetApiKey = (provider) => this.setApiKeyCommand(provider);
  }

  _loadCustomizations() {
    if (vscode.workspace && vscode.workspace.isTrusted === false) {
      this.workspaceTrusted = false;
      return { rules: [], skills: [], brief: '', hooks: {} };
    }
    this.workspaceTrusted = true;
    return super._loadCustomizations();
  }

  refreshTrees() {
    this.containersTree.refresh();
    this.projectsTree.refresh();
    this.killChainTree.refresh();
  }

  /**
   * Applies live `aitsBench.*` workspace configuration updates without reloading the extension.
   */
  async applyConfiguration() {
    const config = vscode.workspace.getConfiguration('aitsBench');
    this.config = config;
    this.defaultProvider = config.get('defaultProvider', 'ollama');
    this.defaultModel = config.get('defaultModel', 'llama3.1');
    if (!this.deps.mcpBridge && this.mcpBridge) {
      const nextBinaryPath = config.get('mcpBinaryPath', 'aits-mcp');
      if (this.mcpBridge.binaryPath !== nextBinaryPath) {
        if (typeof this.mcpBridge.stop === 'function') {
          await this.mcpBridge.stop();
        }
        this.mcpBridge.binaryPath = nextBinaryPath;
      }
    }
    if (!this.deps.opsecClient && this.opsecClient && typeof this.opsecClient.setSocketPath === 'function') {
      const nextSocket = String(config.get('opsecSocket', '') || '').trim();
      this.opsecClient.setSocketPath(nextSocket);
      if (!nextSocket) {
        this.resetOracleStandalone();
      }
    }
    if (!this.deps.atlasIndex && this.atlasIndex) {
      const nextExtraAtlas = String(config.get('atlasDir', '') || '').trim();
      if (nextExtraAtlas !== this._lastAtlasDir) {
        this._lastAtlasDir = nextExtraAtlas;
        const dirs = [this._builtinAtlasDir];
        if (nextExtraAtlas) dirs.push(nextExtraAtlas);
        this.atlasIndex.dirs = dirs;
        try {
          if (typeof this.atlasIndex.build === 'function') {
            this.atlasIndex.build();
          }
        } catch (_) {
          // Ignore unreadable custom atlasDir
        }
      }
    }
    if (this.llmRouter) {
      this.llmRouter.ollamaUrl = config.get('ollamaUrl', 'http://127.0.0.1:11434');
      this.llmRouter.lmStudioUrl = config.get('lmStudioUrl', 'http://127.0.0.1:1234');
      this.llmRouter.redactCloud = Boolean(config.get('redactCloudOutput', true));
    }
    this._ollamaUrl = config.get('ollamaUrl', 'http://127.0.0.1:11434');
    this._lmStudioUrl = config.get('lmStudioUrl', 'http://127.0.0.1:1234');
    this._redactCloud = Boolean(config.get('redactCloudOutput', true));
    await this.syncOracleStatus();
    this.postState();
  }

  /** @param {{ projectId?: string, roomId?: string }} [focus] */
  openCockpit(focus) {
    const projectChanged = Boolean(focus && focus.projectId && focus.projectId !== this.activeProjectId);
    if (focus && focus.projectId) this.activeProjectId = focus.projectId;
    if (focus && focus.roomId) this.activeRoomId = focus.roomId;
    if (projectChanged) this.rebuildTargetMap();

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
      return this.handleWebviewMessage(msg).catch((err) => {
        this.notice = `ERROR: ${err && err.message ? err.message : String(err)}`;
        this.postState();
      });
    });

    panel.onDidDispose(() => {
      this.panel = null;
      this._webviewReady = false;
    });

    this._webviewReady = false;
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

    const room = this.createRoomWithDefaultSession(project.id, roomName);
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
    const payload = { type: 'atlasResults', query, results };
    const wasReady = Boolean(this.panel && this._webviewReady);
    this.openCockpit();
    if (wasReady && this._webviewReady) {
      this._emit(payload);
    } else {
      this._pendingAtlasResults = payload;
    }
    return results;
  }

  /** @param {any} msg */
  async handleWebviewMessage(msg) {
    if (msg && msg.type === 'ready') {
      this._webviewReady = true;
    }
    return this.handleMessage(msg);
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

  if (vscode.workspace && typeof vscode.workspace.onDidChangeConfiguration === 'function') {
    subscriptions.push(
      vscode.workspace.onDidChangeConfiguration((e) => {
        if (!e || typeof e.affectsConfiguration !== 'function' || e.affectsConfiguration('aitsBench')) {
          controller.applyConfiguration().catch(() => {});
        }
      })
    );
  }

  if (vscode.workspace && typeof vscode.workspace.onDidGrantWorkspaceTrust === 'function') {
    subscriptions.push(
      vscode.workspace.onDidGrantWorkspaceTrust(() => {
        controller.customizations = controller._loadCustomizations();
        controller.postState();
      })
    );
  }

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
