#!/usr/bin/env node
// @ts-check
'use strict';

const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');

const studioRoot = path.resolve(__dirname, '..');
const { PROVIDERS, listProviderModels, LLMRouter } = require(path.join(studioRoot, 'src/providers'));
const { MODES, evaluateCommandWithOracle } = require(path.join(studioRoot, 'src/guardrails'));
const { OpsecClient } = require(path.join(studioRoot, 'src/opsecClient'));
const { BenchStore } = require(path.join(studioRoot, 'src/projects'));
const { BUILTIN_PERSONAS, buildSystemPrompt, loadWorkspaceCustomizations } = require(path.join(studioRoot, 'src/personas'));
const { AtlasIndex, DEFAULT_ATLAS_DIR } = require(path.join(studioRoot, 'src/atlas'));
const { getWebviewHtml } = require(path.join(studioRoot, 'src/webview'));
const { buildTargetEnvironment } = require(path.join(studioRoot, 'src/targetMap'));

function parseArgs(argv) {
  const out = {
    host: '127.0.0.1',
    port: 8788,
    workspaceDir: process.cwd(),
    aitsHome: path.join(os.homedir(), '.aits'),
    opsecSocket: ''
  };
  for (let i = 2; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--port' && argv[i + 1]) {
      out.port = Number(argv[++i]) || 8788;
    } else if (a === '--host' && argv[i + 1]) {
      out.host = String(argv[++i]);
    } else if (a === '--workspace' && argv[i + 1]) {
      out.workspaceDir = path.resolve(argv[++i]);
    } else if (a === '--opsec-socket' && argv[i + 1]) {
      out.opsecSocket = String(argv[++i]);
    }
  }
  if (!out.opsecSocket) {
    const defaultSock = path.join(out.aitsHome, 'opsec.sock');
    if (fs.existsSync(defaultSock)) {
      out.opsecSocket = defaultSock;
    }
  }
  return out;
}

/**
 * 0600 file-backed SecretStorage equivalent for standalone web mode.
 */
class FileSecretStore {
  /** @param {string} filePath */
  constructor(filePath) {
    this.filePath = filePath;
    this.map = this._load();
  }

  _load() {
    try {
      if (!fs.existsSync(this.filePath)) return {};
      const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch (_) {
      return {};
    }
  }

  _save() {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${this.filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.map, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, this.filePath);
  }

  async get(key) {
    return this.map[key];
  }

  async store(key, value) {
    this.map[key] = value;
    this._save();
  }

  async delete(key) {
    delete this.map[key];
    this._save();
  }
}

function listLocalContainers() {
  return new Promise((resolve) => {
    execFile('podman', ['ps', '-a', '--format', 'json'], { timeout: 3000 }, (err, stdout) => {
      if (err || !stdout) {
        resolve([]);
        return;
      }
      try {
        const parsed = JSON.parse(stdout);
        if (!Array.isArray(parsed)) {
          resolve([]);
          return;
        }
        const aitsOnly = parsed
          .map((c) => {
            const name = Array.isArray(c.Names) ? c.Names[0] : (c.Names || c.Id || '');
            return {
              name: String(name),
              status: String(c.State || c.Status || ''),
              image: String(c.Image || '')
            };
          })
          .filter((c) => c.name.startsWith('aits-') || c.image.includes('aits'));
        resolve(aitsOnly);
      } catch (_) {
        resolve([]);
      }
    });
  });
}

function createStandaloneServer(opts) {
  const storageDir = path.join(opts.aitsHome, 'bench');
  const store = new BenchStore(storageDir);
  try {
    store.load();
  } catch (_) {
    // fresh store
  }

  const secretStore = new FileSecretStore(path.join(opts.aitsHome, 'bench-keys.json'));
  const opsecClient = new OpsecClient({ socketPath: opts.opsecSocket || '' });
  const oracleState = {
    oracleEnabled: true,
    judgeEnabled: false,
    posture: opsecClient.isConfigured() ? 'ACTIVE' : 'STANDALONE',
    noiseScore: 0,
    coverageStatus: opsecClient.isConfigured() ? 'READY' : 'STANDALONE',
    kbRuleCount: 0,
    vpnOk: false
  };

  const llmRouter = new LLMRouter({
    secretStore,
    redactCloud: true,
    opsecClient,
    oracleEnabled: true
  });

  const atlasIndex = new AtlasIndex([DEFAULT_ATLAS_DIR]);
  try {
    atlasIndex.build();
  } catch (_) {
    // ignore
  }

  let containers = [];
  let activeProjectId = null;
  let activeRoomId = null;
  let notice = 'AITS BENCH · LOCAL STANDALONE MODE';
  /** @type {Record<string, { models: string[], live: boolean, error?: string }>} */
  const probedModels = {};
  /** @type {Record<string, boolean>} */
  let keyStatus = {};
  let targetMap = { subnets: [], hosts: [], edges: [], creds: [], stats: {} };
  const pendingApprovals = new Map();

  function getHydratedProjects() {
    return store.listProjects().map((proj) => ({
      ...proj,
      rooms: store.listRooms(proj.id).map((room) => ({
        ...room,
        sessions: store.listSessions(room.id)
      }))
    }));
  }

  function ensureWorkspace() {
    const projs = store.listProjects();
    if (projs.length === 0) {
      const p = store.createProject({ name: 'Default Engagement', containers: [], scope: { inScope: [], outOfScope: [] } });
      const r = store.createRoom(p.id, 'Main Room');
      store.createSession(p.id, r.id, { title: 'Session 1', provider: 'ollama', model: 'llama3.1', mode: 'ask', persona: 'operator' });
      activeProjectId = p.id;
      activeRoomId = r.id;
    } else {
      const hydrated = getHydratedProjects();
      activeProjectId = activeProjectId || hydrated[0].id;
      const rooms = hydrated[0].rooms || [];
      activeRoomId = activeRoomId || (rooms[0] ? rooms[0].id : null);
    }
  }

  function getActiveProject() {
    const hydrated = getHydratedProjects();
    return hydrated.find((p) => p.id === activeProjectId) || hydrated[0] || null;
  }

  function getActiveRoom() {
    const proj = getActiveProject();
    if (!proj || !Array.isArray(proj.rooms)) return null;
    return proj.rooms.find((r) => r.id === activeRoomId) || proj.rooms[0] || null;
  }

  async function syncOracleStatus() {
    if (!opsecClient.isConfigured()) return;
    try {
      const st = await opsecClient.status();
      if (st) {
        oracleState.posture = st.posture || oracleState.posture;
        oracleState.judgeEnabled = Boolean(st.judge_enabled);
        oracleState.kbRuleCount = typeof st.kb_rule_count === 'number' ? st.kb_rule_count : 0;
        oracleState.vpnOk = Boolean(st.vpn_ok);
        oracleState.coverageStatus = st.roe_loaded ? 'ROE LOADED' : 'NO ROE';
      }
    } catch (_) {
      oracleState.coverageStatus = 'OFFLINE';
    }
  }

  async function refreshKeyStatus() {
    const next = {};
    for (const [id, info] of Object.entries(PROVIDERS)) {
      if (info.isLocal) continue;
      next[id] = Boolean(await secretStore.get(`aits.key.${id}`));
    }
    keyStatus = next;
  }

  function rebuildTargetMap() {
    const proj = getActiveProject();
    targetMap = buildTargetEnvironment({
      workspaceDir: opts.workspaceDir,
      aitsHome: opts.aitsHome,
      killChain: proj ? store.getKillChain(proj.id) : [],
      projectTargets: proj ? store.getTargets(proj.id) : [],
      scope: proj && proj.scope ? proj.scope : { inScope: [], outOfScope: [] }
    });
  }

  function buildSnapshot() {
    const cust = loadWorkspaceCustomizations(opts.workspaceDir);
    const pendingBySession = {};
    for (const appr of pendingApprovals.values()) {
      pendingBySession[appr.sessionId] = appr;
    }
    return {
      projects: getHydratedProjects(),
      activeProjectId,
      activeRoomId,
      containers,
      providers: PROVIDERS,
      probedModels,
      keyStatus,
      modes: Object.values(MODES),
      personas: BUILTIN_PERSONAS,
      killChain: getActiveProject() ? store.getKillChain(getActiveProject().id) : [],
      targetMap,
      pendingApprovals: pendingBySession,
      customizations: {
        rules: cust.rules.length,
        skills: cust.skills.length,
        hasBrief: Boolean(cust.brief),
        hooks: Object.keys(cust.hooks || {}).length
      },
      oracle: {
        configured: opsecClient.isConfigured(),
        enabled: oracleState.oracleEnabled,
        judgeEnabled: oracleState.judgeEnabled,
        posture: oracleState.posture,
        noiseScore: oracleState.noiseScore,
        coverageStatus: oracleState.coverageStatus,
        kbRuleCount: oracleState.kbRuleCount,
        vpnOk: oracleState.vpnOk,
        socketPath: opsecClient.socketPath || ''
      },
      notice
    };
  }

  ensureWorkspace();

  async function handleMessage(msg) {
    /** @type {any[]} */
    const replies = [];
    if (!msg || typeof msg !== 'object') return replies;

    switch (msg.type) {
      case 'ready':
      case 'refreshContainers': {
        containers = await listLocalContainers();
        await refreshKeyStatus();
        await syncOracleStatus();
        rebuildTargetMap();
        notice = `READY · ${containers.length} CONTAINER(S) · ${(targetMap.hosts || []).length} TARGET(S)`;
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'selectProject': {
        activeProjectId = msg.projectId;
        const proj = getActiveProject();
        activeRoomId = proj && proj.rooms && proj.rooms[0] ? proj.rooms[0].id : null;
        rebuildTargetMap();
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'createRoom': {
        const proj = getActiveProject();
        if (proj) {
          const room = store.createRoom(proj.id, msg.name || `Room ${(proj.rooms || []).length + 1}`);
          store.createSession(proj.id, room.id, {
            title: 'Session 1',
            provider: 'ollama',
            model: 'llama3.1',
            mode: 'ask',
            persona: 'operator',
            container: containers[0] ? containers[0].name : ''
          });
          activeRoomId = room.id;
          notice = `CREATED ROOM: ${room.name}`;
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'selectRoom': {
        activeRoomId = msg.roomId;
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'deleteRoom': {
        const proj = getActiveProject();
        if (proj && msg.roomId) {
          const res = store.deleteRoom(msg.projectId || proj.id, msg.roomId);
          if (res.deleted) {
            let rem = res.remainingRooms;
            if (!rem || rem.length === 0) {
              const fresh = store.createRoom(proj.id, 'Main Room');
              store.createSession(proj.id, fresh.id, { title: 'Session 1', provider: 'ollama', model: 'llama3.1', mode: 'ask', persona: 'operator' });
              rem = [fresh];
            }
            if (activeRoomId === msg.roomId) activeRoomId = rem[0].id;
            notice = 'ROOM CLOSED';
          }
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'createSession': {
        const proj = getActiveProject();
        const room = getActiveRoom();
        if (proj && room) {
          store.createSession(proj.id, room.id, {
            title: msg.title || `Session ${(room.sessions || []).length + 1}`,
            provider: msg.provider || 'ollama',
            model: msg.model || 'llama3.1',
            mode: msg.mode || 'ask',
            persona: msg.persona || 'operator',
            container: containers[0] ? containers[0].name : ''
          });
          notice = 'SESSION CREATED';
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'deleteSession': {
        if (msg.sessionId) {
          store.deleteSession(msg.sessionId);
          notice = 'SESSION CLOSED';
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'updateSessionSettings': {
        if (msg.sessionId && msg.patch) {
          store.updateSessionSettings(msg.sessionId, msg.patch);
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'probeModels': {
        if (msg.provider) {
          const res = await llmRouter.listModels(String(msg.provider));
          probedModels[msg.provider] = {
            models: res.models || [],
            live: Boolean(res.live),
            error: res.error || ''
          };
          if (msg.sessionId && res.live && res.models.length > 0) {
            const s = store.getSession(msg.sessionId);
            if (s && !res.models.includes(s.model)) {
              store.updateSessionSettings(msg.sessionId, { model: res.models[0] });
            }
          }
          notice = res.live
            ? `PROBED ${String(msg.provider).toUpperCase()}: ${res.models.length} MODEL(S)`
            : `MODEL PROBE (${String(msg.provider).toUpperCase()}): ${res.error || 'offline'}`;
          replies.push({
            type: 'modelsProbed',
            provider: msg.provider,
            models: probedModels[msg.provider].models,
            live: probedModels[msg.provider].live,
            error: probedModels[msg.provider].error
          });
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'saveApiKey': {
        const pid = String(msg.provider || '').trim();
        const key = String(msg.apiKey || '').trim();
        if (pid && PROVIDERS[pid] && key) {
          await secretStore.store(`aits.key.${pid}`, key);
          await refreshKeyStatus();
          const res = await llmRouter.listModels(pid);
          probedModels[pid] = { models: res.models || [], live: Boolean(res.live), error: res.error || '' };
          notice = res.live
            ? `KEY SAVED (${pid.toUpperCase()}) · ${res.models.length} LIVE MODEL(S)`
            : `KEY SAVED (${pid.toUpperCase()}) · ${res.error || 'ready'}`;
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'clearApiKey': {
        const pid = String(msg.provider || '').trim();
        if (pid && PROVIDERS[pid]) {
          await secretStore.delete(`aits.key.${pid}`);
          delete probedModels[pid];
          await refreshKeyStatus();
          notice = `API KEY CLEARED: ${pid.toUpperCase()}`;
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'refreshTargetMap': {
        rebuildTargetMap();
        notice = `TARGET MAP SYNCED · ${(targetMap.hosts || []).length} HOST(S)`;
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'addTargetHost': {
        const proj = getActiveProject();
        if (proj && msg.target) {
          const added = store.addTargetHost(proj.id, msg.target);
          rebuildTargetMap();
          notice = `TARGET RECORDED: ${added.ip || added.hostname}`;
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'addKillChainNode': {
        const proj = getActiveProject();
        if (proj && msg.node) {
          store.addKillChainNode(proj.id, msg.node);
          rebuildTargetMap();
          notice = `KILL-CHAIN NODE RECORDED: ${msg.node.title || msg.node.stage}`;
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      case 'searchAtlas': {
        const results = atlasIndex.search(String(msg.query || ''), msg.limit || 8);
        replies.push({ type: 'atlasResults', query: msg.query || '', results });
        break;
      }

      case 'getAtlasDocument': {
        const doc = atlasIndex.getDocument(String(msg.id || ''));
        replies.push({ type: 'atlasDocument', document: doc || null });
        break;
      }

      case 'sendPrompt': {
        const session = store.getSession(msg.sessionId);
        const proj = getActiveProject();
        if (session && proj) {
          const prompt = String(msg.prompt || '').trim();
          store.appendMessage(session.id, { role: 'user', content: prompt });
          if (/^\/oracle\b/i.test(prompt)) {
            await syncOracleStatus();
            store.appendMessage(session.id, {
              role: 'guardrail',
              content: `ORACLE: ${opsecClient.isConfigured() ? oracleState.posture : 'STANDALONE'} | KB RULES: ${oracleState.kbRuleCount} | SOCKET: ${opsecClient.socketPath || 'unset'}`
            });
          } else {
            try {
              const cust = loadWorkspaceCustomizations(opts.workspaceDir);
              const systemPrompt = buildSystemPrompt({
                persona: BUILTIN_PERSONAS[session.persona] || BUILTIN_PERSONAS.operator,
                rules: cust.rules,
                skills: cust.skills,
                brief: cust.brief,
                scope: proj.scope
              });
              const history = (session.messages || [])
                .filter((m) => m.role === 'user' || m.role === 'assistant')
                .map((m) => ({ role: m.role, content: m.content }));
              const res = await llmRouter.chat({
                provider: session.provider,
                model: session.model,
                messages: history,
                systemPrompt
              });
              store.appendMessage(session.id, { role: 'assistant', content: res.content || '(empty response)' });
            } catch (err) {
              store.appendMessage(session.id, {
                role: 'guardrail',
                content: `LLM ERROR: ${err && err.message ? err.message : String(err)}`
              });
            }
          }
        }
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
      }

      default:
        replies.push({ type: 'stateUpdate', state: buildSnapshot() });
        break;
    }

    return replies;
  }

  const MIME = {
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.svg': 'image/svg+xml'
  };

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${opts.host}:${opts.port}`);

    if (req.method === 'GET' && reqUrl.pathname === '/') {
      const { html, nonce } = getWebviewHtml({
        cspSource: "'self'",
        styleUri: '/media/bench.css',
        scriptUri: '/media/bench.js',
        iconUri: '/media/icon.svg'
      });
      const standaloneHtml = html
        .replace(
          "default-src 'none';",
          "default-src 'none'; connect-src 'self';"
        )
        .replace(
          `<script nonce="${nonce}" src="/media/bench.js"></script>`,
          `<script nonce="${nonce}" src="/media/web-bridge.js"></script>\n  <script nonce="${nonce}" src="/media/bench.js"></script>`
        );
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(standaloneHtml);
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname.startsWith('/media/')) {
      const rel = path.basename(reqUrl.pathname);
      const filePath = path.join(studioRoot, 'media', rel);
      if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
        const ext = path.extname(filePath);
        res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
        res.end(fs.readFileSync(filePath));
        return;
      }
      res.writeHead(404);
      res.end('Not found');
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/api/message') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', async () => {
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
          const messages = await handleMessage(parsed);
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ messages }));
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: err && err.message ? err.message : String(err) }));
        }
      });
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  });

  return server;
}

if (require.main === module) {
  const opts = parseArgs(process.argv);
  const server = createStandaloneServer(opts);
  server.listen(opts.port, opts.host, () => {
    process.stdout.write(`AITS Bench Web listening on http://${opts.host}:${opts.port} (opsec=${opts.opsecSocket || 'standalone'})\n`);
  });
}

module.exports = {
  createStandaloneServer
};
