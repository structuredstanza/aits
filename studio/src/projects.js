// @ts-check
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

/**
 * @typedef {object} ProjectScope
 * @property {string[]} inScope
 * @property {string[]} outOfScope
 */

/**
 * @typedef {object} ProjectRecord
 * @property {string} id
 * @property {string} name
 * @property {string[]} containers
 * @property {ProjectScope} scope
 * @property {string} createdAt
 * @property {string} updatedAt
 */

/**
 * @typedef {object} RoomRecord
 * @property {string} id
 * @property {string} projectId
 * @property {string} name
 * @property {string[]} sessionIds
 * @property {string} createdAt
 */

/**
 * @typedef {object} SessionRecord
 * @property {string} id
 * @property {string} projectId
 * @property {string} roomId
 * @property {string} title
 * @property {string} provider
 * @property {string} model
 * @property {string} mode
 * @property {string} persona
 * @property {string} container
 * @property {Array<Record<string, any>>} messages
 * @property {string} createdAt
 * @property {string} updatedAt
 */

/**
 * @typedef {object} KillChainNode
 * @property {string} id
 * @property {string} projectId
 * @property {string} stage
 * @property {string} title
 * @property {string} detail
 * @property {string} [target]
 * @property {string} [severity]
 * @property {string} [sourceSessionId]
 * @property {string[]} [parentIds]
 * @property {string} timestamp
 */

const MAX_MESSAGE_CHARS = 64 * 1024;
const MAX_MESSAGES_PER_SESSION = 500;

const ALLOWED_SESSION_PATCH_KEYS = new Set([
  'title',
  'provider',
  'model',
  'mode',
  'persona',
  'container',
  'approvalRules',
  'verbosity'
]);

/**
 * Atomic 0600 JSON persistence store for AITS Bench Projects, Rooms, parallel Sessions, and Kill-Chain graphs.
 */
class BenchStore {
  /**
   * @param {string} storageDir
   */
  constructor(storageDir) {
    if (!storageDir || typeof storageDir !== 'string') {
      throw new Error('storageDir is required');
    }
    this.storageDir = storageDir;
    this.statePath = path.join(storageDir, 'bench-state.json');
    /** @type {string | null} */
    this.lastLoadError = null;
    /** @type {string | null} */
    this.corruptBackupPath = null;
    /** @type {{ version: number, projects: ProjectRecord[], rooms: RoomRecord[], sessions: SessionRecord[], killChain: Record<string, KillChainNode[]>, targets: Record<string, any[]> }} */
    this.state = {
      version: 1,
      projects: [],
      rooms: [],
      sessions: [],
      killChain: {},
      targets: {}
    };
  }

  /**
   * Creates a new engagement project bound to containers and scope rules.
   * @param {object} opts
   * @param {string} opts.name
   * @param {string[]} [opts.containers]
   * @param {{ inScope?: string[], outOfScope?: string[] }} [opts.scope]
   * @returns {ProjectRecord}
   */
  createProject({ name, containers = [], scope = {} }) {
    if (!name || typeof name !== 'string' || !name.trim()) {
      throw new Error('Project name is required');
    }
    const now = new Date().toISOString();
    /** @type {ProjectRecord} */
    const project = {
      id: generateId('proj'),
      name: name.trim(),
      containers: Array.isArray(containers) ? containers.filter(Boolean) : [],
      scope: {
        inScope: Array.isArray(scope?.inScope) ? scope.inScope.filter(Boolean) : [],
        outOfScope: Array.isArray(scope?.outOfScope) ? scope.outOfScope.filter(Boolean) : []
      },
      createdAt: now,
      updatedAt: now
    };
    this.state.projects.push(project);
    this.state.killChain[project.id] = [];
    this.state.targets[project.id] = [];
    this.save();
    return project;
  }

  /**
   * Lists all engagement projects.
   * @returns {ProjectRecord[]}
   */
  listProjects() {
    return this.state.projects.slice();
  }

  /**
   * @param {string} projectId
   * @returns {ProjectRecord | undefined}
   */
  getProject(projectId) {
    return this.state.projects.find((p) => p.id === projectId);
  }

  /**
   * Updates engagement scope (`inScope` / `outOfScope`) for a project and persists atomically.
   * @param {string} projectId
   * @param {{ inScope?: string[], outOfScope?: string[] }} scope
   * @returns {ProjectRecord}
   */
  updateProjectScope(projectId, scope) {
    const project = this.getProject(projectId);
    if (!project) {
      throw new Error(`Project not found: ${projectId}`);
    }
    project.scope = {
      inScope: Array.isArray(scope && scope.inScope) ? scope.inScope.filter(Boolean) : [],
      outOfScope: Array.isArray(scope && scope.outOfScope) ? scope.outOfScope.filter(Boolean) : []
    };
    project.updatedAt = new Date().toISOString();
    this.save();
    return project;
  }

  /**
   * Creates a Room (parallel session workspace) inside a project.
   * @param {string} projectId
   * @param {string} name
   * @returns {RoomRecord}
   */
  createRoom(projectId, name) {
    const project = this.getProject(projectId);
    if (!project) {
      throw new Error(`Project not found: ${projectId}`);
    }
    if (!name || typeof name !== 'string' || !name.trim()) {
      throw new Error('Room name is required');
    }
    /** @type {RoomRecord} */
    const room = {
      id: generateId('room'),
      projectId,
      name: name.trim(),
      sessionIds: [],
      createdAt: new Date().toISOString()
    };
    this.state.rooms.push(room);
    project.updatedAt = room.createdAt;
    this.save();
    return room;
  }

  /**
   * Lists rooms belonging to a project (or all rooms if projectId is omitted).
   * @param {string} [projectId]
   * @returns {RoomRecord[]}
   */
  listRooms(projectId) {
    if (!projectId) {
      return this.state.rooms.slice();
    }
    return this.state.rooms.filter((r) => r.projectId === projectId);
  }

  /**
   * Deletes a room and all sessions inside it.
   * @param {string} projectId
   * @param {string} roomId
   * @returns {{ deleted: boolean, remainingRooms: RoomRecord[] }}
   */
  deleteRoom(projectId, roomId) {
    const idx = this.state.rooms.findIndex((r) => r.id === roomId && (!projectId || r.projectId === projectId));
    if (idx === -1) {
      return { deleted: false, remainingRooms: this.listRooms(projectId) };
    }
    const [removed] = this.state.rooms.splice(idx, 1);
    const ownerProjectId = removed.projectId;
    this.state.sessions = this.state.sessions.filter((s) => s.roomId !== removed.id);
    const project = this.getProject(ownerProjectId);
    if (project) {
      project.updatedAt = new Date().toISOString();
    }
    this.save();
    return { deleted: true, remainingRooms: this.listRooms(ownerProjectId) };
  }

  /**
   * Deletes a single session by ID and detaches it from its parent room.
   * @param {string} sessionId
   * @returns {{ deleted: boolean, roomId: string | null }}
   */
  deleteSession(sessionId) {
    const idx = this.state.sessions.findIndex((s) => s.id === sessionId);
    if (idx === -1) {
      return { deleted: false, roomId: null };
    }
    const [removed] = this.state.sessions.splice(idx, 1);
    const room = this.state.rooms.find((r) => r.id === removed.roomId);
    if (room && Array.isArray(room.sessionIds)) {
      room.sessionIds = room.sessionIds.filter((id) => id !== sessionId);
    }
    const project = this.getProject(removed.projectId);
    if (project) {
      project.updatedAt = new Date().toISOString();
    }
    this.save();
    return { deleted: true, roomId: removed.roomId };
  }

  /**
   * Creates an AI session inside a project room with independent settings.
   * @param {string} projectId
   * @param {string} roomId
   * @param {Record<string, any>} [opts]
   * @returns {SessionRecord}
   */
  createSession(projectId, roomId, opts = {}) {
    const project = this.getProject(projectId);
    if (!project) {
      throw new Error(`Project not found: ${projectId}`);
    }
    const room = this.state.rooms.find((r) => r.id === roomId && r.projectId === projectId);
    if (!room) {
      throw new Error(`Room not found in project ${projectId}: ${roomId}`);
    }
    const now = new Date().toISOString();
    /** @type {SessionRecord} */
    const session = {
      id: generateId('sess'),
      projectId,
      roomId,
      title: typeof opts.title === 'string' && opts.title.trim() ? opts.title.trim() : `Session ${room.sessionIds.length + 1}`,
      provider: opts.provider || 'ollama',
      model: opts.model || 'llama3.1',
      mode: opts.mode || 'ask',
      persona: opts.persona || 'operator',
      container: opts.container || project.containers[0] || '',
      messages: [],
      createdAt: now,
      updatedAt: now
    };
    this.state.sessions.push(session);
    room.sessionIds.push(session.id);
    project.updatedAt = now;
    this.save();
    return session;
  }

  /**
   * @param {string} sessionId
   * @returns {SessionRecord | undefined}
   */
  getSession(sessionId) {
    return this.state.sessions.find((s) => s.id === sessionId);
  }

  /**
   * Lists sessions belonging to a room (or all sessions if roomId is omitted).
   * @param {string} [roomId]
   * @returns {SessionRecord[]}
   */
  listSessions(roomId) {
    if (!roomId) {
      return this.state.sessions.slice();
    }
    return this.state.sessions.filter((s) => s.roomId === roomId);
  }

  /**
   * Updates per-session settings (provider, model, mode, persona, container, title, etc.).
   * @param {string} sessionId
   * @param {Record<string, any>} patch
   * @returns {SessionRecord}
   */
  updateSessionSettings(sessionId, patch) {
    const session = this.getSession(sessionId);
    if (!session) {
      throw new Error(`Session not found: ${sessionId}`);
    }
    if (patch && typeof patch === 'object') {
      for (const [key, val] of Object.entries(patch)) {
        if (ALLOWED_SESSION_PATCH_KEYS.has(key) && val !== undefined) {
          /** @type {any} */ (session)[key] = val;
        }
      }
    }
    session.updatedAt = new Date().toISOString();
    this.save();
    return session;
  }

  /**
   * Appends a message to a session's persistent history.
   * @param {string} sessionId
   * @param {Record<string, any>} msg
   * @returns {Record<string, any>}
   */
  appendMessage(sessionId, msg) {
    const session = this.getSession(sessionId);
    if (!session) {
      throw new Error(`Session not found: ${sessionId}`);
    }
    let content = String(msg.content || '');
    if (content.length > MAX_MESSAGE_CHARS) {
      content = `${content.slice(0, MAX_MESSAGE_CHARS)}\n[truncated]`;
    }
    const entry = {
      ...msg,
      id: msg.id || generateId('msg'),
      role: msg.role || 'user',
      content,
      timestamp: msg.timestamp || new Date().toISOString()
    };
    session.messages.push(entry);
    if (session.messages.length > MAX_MESSAGES_PER_SESSION) {
      session.messages.splice(0, session.messages.length - MAX_MESSAGES_PER_SESSION);
    }
    session.updatedAt = new Date().toISOString();
    this.save();
    return entry;
  }

  /**
   * Adds a Kill-Chain node (recon, initial-access, credential, lateral-movement, privesc, domain-admin, etc.) to a project.
   * @param {string} projectId
   * @param {Partial<KillChainNode>} node
   * @returns {KillChainNode}
   */
  addKillChainNode(projectId, node) {
    const project = this.getProject(projectId);
    if (!project) {
      throw new Error(`Project not found: ${projectId}`);
    }
    if (!this.state.killChain[projectId]) {
      this.state.killChain[projectId] = [];
    }
    /** @type {KillChainNode} */
    const record = {
      id: generateId('kc'),
      projectId,
      stage: node.stage || 'recon',
      title: node.title || 'Untitled finding',
      detail: node.detail || '',
      target: node.target || '',
      severity: node.severity || 'info',
      sourceSessionId: node.sourceSessionId || '',
      parentIds: Array.isArray(node.parentIds) ? node.parentIds.slice() : [],
      timestamp: node.timestamp || new Date().toISOString()
    };
    this.state.killChain[projectId].push(record);
    project.updatedAt = record.timestamp;
    this.save();
    return record;
  }

  /**
   * Returns all Kill-Chain nodes for a project.
   * @param {string} projectId
   * @returns {KillChainNode[]}
   */
  getKillChain(projectId) {
    const nodes = this.state.killChain[projectId];
    return Array.isArray(nodes) ? nodes.slice() : [];
  }

  /**
   * Adds or updates a target host record inside a project's target inventory.
   * @param {string} projectId
   * @param {Record<string, any>} target
   * @returns {Record<string, any>}
   */
  addTargetHost(projectId, target) {
    const project = this.getProject(projectId);
    if (!project) {
      throw new Error(`Project not found: ${projectId}`);
    }
    if (!this.state.targets || typeof this.state.targets !== 'object') {
      this.state.targets = {};
    }
    if (!Array.isArray(this.state.targets[projectId])) {
      this.state.targets[projectId] = [];
    }
    const ip = String(target.ip || '').trim();
    const hostname = String(target.hostname || '').trim();
    if (!ip && !hostname) {
      throw new Error('Target IP or hostname is required');
    }
    const ipLow = ip.toLowerCase();
    const hostLow = hostname.toLowerCase();
    const existing = this.state.targets[projectId].find((t) => {
      const tIp = String(t.ip || '').trim().toLowerCase();
      const tHost = String(t.hostname || '').trim().toLowerCase();
      return Boolean((ipLow && tIp && tIp === ipLow) || (hostLow && tHost && tHost === hostLow));
    });
    const ports = Array.isArray(target.ports)
      ? target.ports.map((p) => String(p).trim()).filter(Boolean)
      : String(target.ports || '')
          .split(/[,\s]+/)
          .map((p) => p.trim())
          .filter(Boolean);
    const now = new Date().toISOString();
    if (existing) {
      if (hostname) existing.hostname = hostname;
      if (ip) existing.ip = ip;
      if (target.role) existing.role = String(target.role).trim();
      if (target.os) existing.os = String(target.os).trim();
      if (target.domain) existing.domain = String(target.domain).trim();
      if (target.status) existing.status = String(target.status).trim();
      if (target.notes) existing.notes = String(target.notes).trim();
      if (ports.length > 0) {
        const merged = new Set([...(Array.isArray(existing.ports) ? existing.ports : []), ...ports]);
        existing.ports = Array.from(merged);
      }
      existing.updatedAt = now;
      project.updatedAt = now;
      this.save();
      return existing;
    }
    const record = {
      id: generateId('tgt'),
      ip,
      hostname,
      role: String(target.role || '').trim(),
      os: String(target.os || '').trim(),
      domain: String(target.domain || '').trim(),
      status: String(target.status || 'discovered').trim(),
      ports,
      notes: String(target.notes || '').trim(),
      createdAt: now,
      updatedAt: now
    };
    this.state.targets[projectId].push(record);
    project.updatedAt = now;
    this.save();
    return record;
  }

  /**
   * Lists manually recorded target hosts for a project.
   * @param {string} projectId
   * @returns {Record<string, any>[]}
   */
  getTargets(projectId) {
    if (!this.state.targets || !Array.isArray(this.state.targets[projectId])) {
      return [];
    }
    return this.state.targets[projectId].slice();
  }

  /**
   * Atomically persists state to disk with 0600 permissions.
   */
  save() {
    fs.mkdirSync(this.storageDir, { recursive: true, mode: 0o700 });
    const tmpPath = path.join(
      this.storageDir,
      `.bench-state.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`
    );
    const payload = JSON.stringify(this.state, null, 2) + '\n';
    let renamed = false;
    try {
      fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600 });
      fs.chmodSync(tmpPath, 0o600);
      fs.renameSync(tmpPath, this.statePath);
      renamed = true;
    } finally {
      if (!renamed) {
        try {
          fs.unlinkSync(tmpPath);
        } catch (_) {
          // ignore cleanup error
        }
      }
    }
  }

  /**
   * Preserves a corrupt/unreadable state file under a timestamped `.corrupt.<ts>` backup.
   * @param {unknown} err
   */
  _preserveCorruptState(err) {
    const backupPath = `${this.statePath}.corrupt.${Date.now()}`;
    try {
      if (fs.existsSync(this.statePath)) {
        try {
          fs.renameSync(this.statePath, backupPath);
        } catch (_) {
          fs.copyFileSync(this.statePath, backupPath);
        }
        try {
          fs.chmodSync(backupPath, 0o600);
        } catch (_) {
          // ignore chmod error
        }
        this.corruptBackupPath = backupPath;
      }
    } catch (_) {
      // ignore backup error
    }
    this.lastLoadError = err instanceof Error ? err.message : String(err);
  }

  /**
   * Loads persisted state from disk if present.
   * Ignores ENOENT cleanly; preserves corrupt files before rethrowing.
   * @returns {BenchStore['state']}
   */
  load() {
    this.lastLoadError = null;
    this.corruptBackupPath = null;
    let raw;
    try {
      raw = fs.readFileSync(this.statePath, 'utf8');
    } catch (err) {
      if (err && /** @type {NodeJS.ErrnoException} */ (err).code === 'ENOENT') {
        return this.state;
      }
      this._preserveCorruptState(err);
      throw err;
    }
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('State file root must be a JSON object');
      }
      this.state = {
        version: typeof parsed.version === 'number' ? parsed.version : 1,
        projects: Array.isArray(parsed.projects) ? parsed.projects : [],
        rooms: Array.isArray(parsed.rooms) ? parsed.rooms : [],
        sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
        killChain: parsed.killChain && typeof parsed.killChain === 'object' ? parsed.killChain : {},
        targets: parsed.targets && typeof parsed.targets === 'object' ? parsed.targets : {}
      };
      return this.state;
    } catch (err) {
      this._preserveCorruptState(err);
      throw err;
    }
  }
}

/**
 * @param {string} prefix
 * @returns {string}
 */
function generateId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

module.exports = {
  BenchStore
};
