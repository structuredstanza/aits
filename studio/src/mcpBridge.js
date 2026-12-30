// @ts-check
'use strict';

const { spawn } = require('node:child_process');
const { EventEmitter } = require('node:events');
const { StringDecoder } = require('node:string_decoder');

const DEFAULT_MAX_BUFFER_BYTES = 4 * 1024 * 1024;

/**
 * @typedef {object} MCPTransportMock
 * @property {(req: object) => Promise<object>} [send]
 * @property {() => (Promise<void>|void)} [start]
 * @property {() => (Promise<void>|void)} [stop]
 * @property {import('node:stream').Writable} [stdin]
 * @property {import('node:stream').Readable} [stdout]
 * @property {import('node:stream').Readable} [stderr]
 * @property {() => void} [kill]
 */

/**
 * @typedef {object} MCPBridgeOptions
 * @property {string} [binaryPath]
 * @property {string[]} [args]
 * @property {NodeJS.ProcessEnv} [env]
 * @property {string} [cwd]
 * @property {number} [timeoutMs]
 * @property {MCPTransportMock} [transport]
 */

/**
 * MCPBridge communicates with `aits-mcp` over newline-delimited JSON-RPC 2.0 stdio.
 * Supports an injected mock transport (either RPC-level `{ send }` or stream-level `{ stdin, stdout }`) for unit tests.
 */
class MCPBridge extends EventEmitter {
  /**
   * @param {MCPBridgeOptions} [opts]
   */
  constructor(opts = {}) {
    super();
    this.binaryPath = opts.binaryPath || 'aits-mcp';
    this.args = Array.isArray(opts.args) ? opts.args : [];
    this.env = opts.env;
    this.cwd = opts.cwd;
    this.timeoutMs = typeof opts.timeoutMs === 'number' && opts.timeoutMs > 0 ? opts.timeoutMs : 30000;
    this.maxBufferBytes = typeof opts.maxBufferBytes === 'number' && opts.maxBufferBytes > 0
      ? opts.maxBufferBytes
      : DEFAULT_MAX_BUFFER_BYTES;
    this.transport = opts.transport || null;

    /** @type {import('node:child_process').ChildProcess | null} */
    this._proc = null;
    /** @type {import('node:stream').Writable | null} */
    this._stdin = null;
    /** @type {import('node:stream').Readable | null} */
    this._stdout = null;
    this._started = false;
    /** @type {Promise<any> | null} */
    this._startPromise = null;
    this._nextId = 1;
    this._buffer = '';
    /** @type {StringDecoder | null} */
    this._decoder = null;
    /** @type {((chunk: Buffer | string) => void) | null} */
    this._onStdoutData = null;
    /** @type {((err: Error) => void) | null} */
    this._onStdinError = null;
    /** @type {Map<number, { resolve: (val: any) => void, reject: (err: Error) => void, timer: NodeJS.Timeout }>} */
    this._pending = new Map();
  }

  /**
   * @returns {boolean}
   */
  get isRunning() {
    return this._started;
  }

  /**
   * Starts the MCP process (or injected transport) and performs the MCP initialize handshake.
   * @returns {Promise<any>}
   */
  async start() {
    if (this._started) {
      return { alreadyStarted: true };
    }
    if (this._startPromise) {
      return this._startPromise;
    }

    this._startPromise = this._doStart()
      .then((res) => {
        this._started = true;
        return res;
      })
      .catch((err) => {
        this._started = false;
        throw err;
      })
      .finally(() => {
        this._startPromise = null;
      });

    return this._startPromise;
  }

  /** @returns {Promise<any>} */
  async _doStart() {
    if (this.transport && typeof this.transport.send === 'function') {
      if (typeof this.transport.start === 'function') {
        await this.transport.start();
      }
      return this._handshake();
    }

    if (this.transport && this.transport.stdin && this.transport.stdout) {
      this._stdin = this.transport.stdin;
      this._stdout = this.transport.stdout;
      this._attachStdinError(this._stdin, null);
      this._attachStdout(this._stdout);
      try {
        return await this._handshake();
      } catch (err) {
        await this.stop();
        throw err;
      }
    }

    const child = spawn(this.binaryPath, this.args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: this.env || process.env,
      cwd: this.cwd
    });

    this._proc = child;
    this._stdin = child.stdin;
    this._stdout = child.stdout;

    if (child.stdin) {
      this._attachStdinError(child.stdin, child);
    }

    child.on('error', (err) => {
      if (this._proc !== child) return;
      this._rejectAllPending(new Error(`MCP process error: ${err.message}`));
      this._started = false;
      this._proc = null;
      if (this.listenerCount('error') > 0) {
        this.emit('error', err);
      }
    });

    child.on('exit', (code, signal) => {
      if (this._proc !== child) return;
      this._rejectAllPending(new Error(`MCP process exited (code=${code}, signal=${signal})`));
      this._started = false;
      this._proc = null;
      this.emit('exit', { code, signal });
    });

    if (child.stderr) {
      child.stderr.on('data', (chunk) => {
        this.emit('stderr', chunk.toString('utf8'));
      });
    }

    if (this._stdout) {
      this._attachStdout(this._stdout);
    }

    try {
      return await this._handshake();
    } catch (err) {
      await this.stop();
      throw err;
    }
  }

  /**
   * Stops the MCP process or mock transport and rejects any pending requests.
   * Closes child stdio streams, sends SIGTERM, and escalates to SIGKILL if needed so shutdown never hangs.
   * @returns {Promise<void>}
   */
  async stop() {
    this._started = false;
    this._rejectAllPending(new Error('MCPBridge stopped'));
    this._detachStdout();
    this._detachStdinError();

    if (this.transport) {
      if (typeof this.transport.stop === 'function') {
        await this.transport.stop();
      } else if (typeof this.transport.kill === 'function') {
        this.transport.kill();
      }
    }

    const proc = this._proc;
    this._proc = null;

    if (proc) {
      try {
        if (proc.stdin && !proc.stdin.destroyed) {
          proc.stdin.end();
          proc.stdin.destroy();
        }
      } catch (_) {
        // Ignore stream close errors
      }
      try {
        if (proc.stdout && !proc.stdout.destroyed) {
          proc.stdout.destroy();
        }
      } catch (_) {
        // Ignore stream close errors
      }
      try {
        if (proc.stderr && !proc.stderr.destroyed) {
          proc.stderr.destroy();
        }
      } catch (_) {
        // Ignore stream close errors
      }

      if (proc.exitCode === null && proc.signalCode === null) {
        await new Promise((resolve) => {
          let settled = false;
          const done = () => {
            if (settled) return;
            settled = true;
            clearTimeout(killTimer);
            clearTimeout(giveUpTimer);
            proc.removeListener('exit', done);
            proc.removeListener('close', done);
            resolve(undefined);
          };

          proc.once('exit', done);
          proc.once('close', done);

          try {
            proc.kill('SIGTERM');
          } catch (_) {
            done();
            return;
          }

          const killTimer = setTimeout(() => {
            if (proc.exitCode === null && proc.signalCode === null) {
              try {
                proc.kill('SIGKILL');
              } catch (_) {
                // Ignore if already dead
              }
            }
          }, 500);
          killTimer.unref();

          const giveUpTimer = setTimeout(() => {
            try {
              proc.unref();
            } catch (_) {
              // Ignore
            }
            done();
          }, 1500);
          giveUpTimer.unref();
        });
      }

      try {
        proc.unref();
      } catch (_) {
        // Ignore
      }
    }

    this._stdin = null;
    this._stdout = null;
    this._buffer = '';
    this._decoder = null;
    this._startPromise = null;
  }

  /**
   * Lists AITS-managed containers via `list_containers`.
   * @param {boolean} [all=true]
   * @returns {Promise<any[]>}
   */
  async listContainers(all = true) {
    const res = await this._callTool('list_containers', { all });
    if (Array.isArray(res)) {
      return res;
    }
    if (res && Array.isArray(res.containers)) {
      return res.containers;
    }
    return [];
  }

  /**
   * Executes a shell command inside an allowed AITS container via `exec_command`.
   * @param {string} container
   * @param {string} command
   * @param {number} [timeoutSec]
   * @param {{ agentId?: string, approvalId?: string }} [opts]
   * @returns {Promise<any>}
   */
  async execCommand(container, command, timeoutSec, opts = {}) {
    if (!container || typeof container !== 'string') {
      throw new Error('container name is required');
    }
    if (!command || typeof command !== 'string') {
      throw new Error('command is required');
    }
    /** @type {Record<string, any>} */
    const args = {
      container_name: container,
      command
    };
    if (typeof timeoutSec === 'number' && timeoutSec > 0) {
      args.timeout_sec = Math.floor(timeoutSec);
    }
    if (opts && opts.agentId) {
      args.agent_id = String(opts.agentId);
    }
    if (opts && opts.approvalId) {
      args.approval_id = String(opts.approvalId);
    }
    const rpcTimeoutMs = typeof timeoutSec === 'number' && timeoutSec > 0
      ? Math.max(this.timeoutMs, (timeoutSec + 10) * 1000)
      : this.timeoutMs;
    return this._callTool('exec_command', args, rpcTimeoutMs);
  }

  /**
   * Runs a declarative YAML workflow inside an allowed AITS container via `run_workflow`.
   * @param {string} container
   * @param {string} workflow
   * @param {Record<string, string>} [vars]
   * @returns {Promise<any>}
   */
  async runWorkflow(container, workflow, vars = {}) {
    if (!container || typeof container !== 'string') {
      throw new Error('container name is required');
    }
    if (!workflow || typeof workflow !== 'string') {
      throw new Error('workflow name is required');
    }
    return this._callTool('run_workflow', {
      container_name: container,
      workflow_name: workflow,
      variables: vars || {}
    });
  }

  /**
   * Lists available declarative workflows via `list_workflows`.
   * @returns {Promise<any[]>}
   */
  async listWorkflows() {
    const res = await this._callTool('list_workflows', {});
    if (Array.isArray(res)) {
      return res;
    }
    if (res && Array.isArray(res.workflows)) {
      return res.workflows;
    }
    return [];
  }

  /**
   * Sends a raw JSON-RPC 2.0 request and awaits its response.
   * @param {string} method
   * @param {any} [params]
   * @param {number} [timeoutMs]
   * @returns {Promise<any>}
   */
  async request(method, params, timeoutMs) {
    if (!this._started) {
      await this.start();
    }
    return this._sendRequest(method, params, timeoutMs);
  }

  /**
   * Sends a JSON-RPC 2.0 request directly without triggering `start()`.
   * @param {string} method
   * @param {any} [params]
   * @param {number} [timeoutMs]
   * @returns {Promise<any>}
   */
  async _sendRequest(method, params, timeoutMs) {
    const id = this._nextId++;
    const payload = {
      jsonrpc: '2.0',
      id,
      method,
      params: params === undefined ? {} : params
    };

    if (this.transport && typeof this.transport.send === 'function') {
      const resp = await this.transport.send(payload);
      return this._unwrapRpcResponse(resp, method);
    }

    if (!this._stdin) {
      throw new Error('MCPBridge stdin is not available');
    }

    const effectiveTimeout = typeof timeoutMs === 'number' && timeoutMs > 0 ? timeoutMs : this.timeoutMs;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pending.delete(id);
        reject(new Error(`MCP request "${method}" timed out after ${effectiveTimeout}ms`));
      }, effectiveTimeout);

      this._pending.set(id, { resolve, reject, timer });
      const line = JSON.stringify(payload) + '\n';
      this._stdin?.write(line, 'utf8', (err) => {
        if (err) {
          clearTimeout(timer);
          this._pending.delete(id);
          reject(err);
        }
      });
    });
  }

  /**
   * Sends a JSON-RPC 2.0 notification (no response expected).
   * @param {string} method
   * @param {any} [params]
   * @returns {Promise<void>}
   */
  async notify(method, params) {
    const payload = {
      jsonrpc: '2.0',
      method,
      params: params === undefined ? {} : params
    };

    if (this.transport && typeof this.transport.send === 'function') {
      await this.transport.send(payload);
      return;
    }

    if (this._stdin && !this._stdin.destroyed && this._stdin.writable) {
      this._stdin.write(JSON.stringify(payload) + '\n', 'utf8', () => {});
    }
  }

  /**
   * @returns {Promise<any>}
   */
  async _handshake() {
    const initResult = await this._sendRequest('initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: {
        name: 'aits-bench',
        version: '0.1.0'
      }
    });
    await this.notify('notifications/initialized', {});
    return initResult;
  }

  /**
   * Calls an arbitrary MCP tool by name with JSON arguments.
   * @param {string} name
   * @param {Record<string, any>} [args]
   * @param {number} [timeoutMs]
   * @returns {Promise<any>}
   */
  async callTool(name, args = {}, timeoutMs) {
    return this._callTool(name, args || {}, timeoutMs);
  }

  /**
   * @param {string} name
   * @param {Record<string, any>} args
   * @param {number} [timeoutMs]
   * @returns {Promise<any>}
   */
  async _callTool(name, args, timeoutMs) {
    const result = await this.request('tools/call', { name, arguments: args }, timeoutMs);
    if (!result) {
      return null;
    }
    if (result.isError) {
      const errText = extractContentText(result) || `MCP tool "${name}" failed`;
      throw new Error(errText);
    }
    const text = extractContentText(result);
    if (text !== null) {
      const trimmed = text.trim();
      if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
        try {
          return JSON.parse(trimmed);
        } catch (_) {
          return { output: text };
        }
      }
      return { output: text };
    }
    return result;
  }

  /**
   * @param {import('node:stream').Writable} stream
   * @param {import('node:child_process').ChildProcess | null} child
   */
  _attachStdinError(stream, child) {
    this._detachStdinError();
    this._onStdinError = (err) => {
      if (child && this._proc !== child) return;
      this._rejectAllPending(new Error(`MCP stdin error: ${err.message}`));
      this._started = false;
      if (this.listenerCount('error') > 0) {
        this.emit('error', err);
      }
    };
    stream.on('error', this._onStdinError);
  }

  _detachStdinError() {
    if (this._stdin && this._onStdinError) {
      this._stdin.removeListener('error', this._onStdinError);
    }
    this._onStdinError = null;
  }

  /**
   * @param {import('node:stream').Readable} stream
   */
  _attachStdout(stream) {
    this._detachStdout();
    this._decoder = new StringDecoder('utf8');
    this._onStdoutData = (chunk) => {
      const text = Buffer.isBuffer(chunk) ? this._decoder.write(chunk) : String(chunk);
      if (this._buffer.length + text.length > this.maxBufferBytes) {
        this._buffer = '';
        this._rejectAllPending(new Error(`MCP stdout buffer exceeded ${this.maxBufferBytes} bytes`));
        return;
      }
      this._buffer += text;
      let idx;
      while ((idx = this._buffer.indexOf('\n')) !== -1) {
        const line = this._buffer.slice(0, idx).trim();
        this._buffer = this._buffer.slice(idx + 1);
        if (!line) {
          continue;
        }
        this._handleLine(line);
      }
    };
    stream.on('data', this._onStdoutData);
  }

  _detachStdout() {
    if (this._stdout && this._onStdoutData) {
      this._stdout.removeListener('data', this._onStdoutData);
    }
    this._onStdoutData = null;
  }

  /**
   * @param {string} line
   */
  _handleLine(line) {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch (_) {
      return;
    }
    if (msg && typeof msg.id === 'number' && this._pending.has(msg.id)) {
      const entry = this._pending.get(msg.id);
      if (!entry) return;
      this._pending.delete(msg.id);
      clearTimeout(entry.timer);
      if (msg.error) {
        entry.reject(new Error(msg.error.message || `JSON-RPC error ${msg.error.code}`));
      } else {
        entry.resolve(msg.result);
      }
    }
  }

  /**
   * @param {any} resp
   * @param {string} method
   */
  _unwrapRpcResponse(resp, method) {
    if (!resp) {
      return null;
    }
    if (resp.error) {
      throw new Error(resp.error.message || `MCP "${method}" error (${resp.error.code})`);
    }
    return Object.prototype.hasOwnProperty.call(resp, 'result') ? resp.result : resp;
  }

  /**
   * @param {Error} err
   */
  _rejectAllPending(err) {
    for (const [, entry] of this._pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(err);
    }
    this._pending.clear();
  }
}

/**
 * Extracts concatenated text from MCP `ToolCallResult.content`.
 * @param {any} result
 * @returns {string | null}
 */
function extractContentText(result) {
  if (!result || !Array.isArray(result.content)) {
    return null;
  }
  const parts = [];
  for (const item of result.content) {
    if (item && item.type === 'text' && typeof item.text === 'string') {
      parts.push(item.text);
    }
  }
  return parts.length > 0 ? parts.join('\n') : null;
}

module.exports = {
  MCPBridge
};
