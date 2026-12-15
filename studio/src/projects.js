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
 * Atomic 0600 JSON persistence store for AITS Studio Projects, Rooms, parallel Sessions, and Kill-Chain graphs.
 */
class StudioStore {
  /**
   * @param {string} storageDir
   */
  constructor(storageDir) {
    if (!storageDir || typeof storageDir !== 'string') {
      throw new Error('storageDir is required');
    }
    this.storageDir = storageDir;
    this.statePath = path.join(storageDir, 'studio-state.json');
    /** @type {{ version: number, projects: ProjectRecord[], rooms: RoomRecord[], sessions: SessionRecord[], killChain: Record<string, KillChainNode[]> }} */
    this.state = {
      version: 1,
      projects: [],
      rooms: [],
      sessions: [],
      killChain: {}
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
    const entry = {
      id: generateId('msg'),
      role: msg.role || 'user',
      content: String(msg.content || ''),
      timestamp: msg.timestamp || new Date().toISOString(),
      ...msg
    };
    if (!entry.id) entry.id = generateId('msg');
    session.messages.push(entry);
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
   * Atomically persists state to disk with 0600 permissions.
   */
  save() {
    fs.mkdirSync(this.storageDir, { recursive: true, mode: 0o700 });
    const tmpPath = path.join(
      this.storageDir,
      `.studio-state.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`
    );
    const payload = JSON.stringify(this.state, null, 2) + '\n';
    fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, this.statePath);
  }

  /**
   * Loads persisted state from disk if present.
   * @returns {StudioStore['state']}
   */
  load() {
    if (!fs.existsSync(this.statePath)) {
      return this.state;
    }
    const raw = fs.readFileSync(this.statePath, 'utf8');
    const parsed = JSON.parse(raw);
    this.state = {
      version: typeof parsed.version === 'number' ? parsed.version : 1,
      projects: Array.isArray(parsed.projects) ? parsed.projects : [],
      rooms: Array.isArray(parsed.rooms) ? parsed.rooms : [],
      sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
      killChain: parsed.killChain && typeof parsed.killChain === 'object' ? parsed.killChain : {}
    };
    return this.state;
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
  StudioStore
};
