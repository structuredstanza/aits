// @ts-check
'use strict';

const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const DEFAULT_TIMEOUT_MS = 5000;

/**
 * Expands a leading `~/` to the current user's home directory.
 * @param {string} rawPath
 * @returns {string}
 */
function expandSocketPath(rawPath) {
  const trimmed = typeof rawPath === 'string' ? rawPath.trim() : '';
  if (!trimmed) return '';
  if (trimmed === '~') return os.homedir();
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return path.join(os.homedir(), trimmed.slice(2));
  }
  return trimmed;
}

/**
 * Local-only Unix Domain Socket HTTP/JSON client for the AITS Oracle (`aits-oracle`).
 * Uses Node built-in `http.request({ socketPath, ... })` with zero TCP and zero external dependencies.
 *
 * Standalone vs Fail-Closed:
 * - When `socketPath` is empty, `isConfigured()` is `false` (standalone zero-friction mode).
 * - When configured, any socket error, timeout, or non-200 HTTP response fails closed.
 */
class OpsecClient {
  /**
   * @param {object} [opts]
   * @param {string} [opts.socketPath]
   * @param {number} [opts.timeoutMs]
   */
  constructor(opts = {}) {
    this.rawSocketPath = typeof opts.socketPath === 'string' ? opts.socketPath.trim() : '';
    this.socketPath = expandSocketPath(this.rawSocketPath);
    this.timeoutMs = typeof opts.timeoutMs === 'number' && opts.timeoutMs > 0
      ? opts.timeoutMs
      : DEFAULT_TIMEOUT_MS;
  }

  /**
   * Returns true if a UDS socket path is configured.
   * @returns {boolean}
   */
  isConfigured() {
    return Boolean(this.socketPath);
  }

  /**
   * Updates the configured socket path at runtime.
   * @param {string} socketPath
   */
  setSocketPath(socketPath) {
    this.rawSocketPath = typeof socketPath === 'string' ? socketPath.trim() : '';
    this.socketPath = expandSocketPath(this.rawSocketPath);
  }

  /**
   * Performs an HTTP/JSON request over the configured Unix Domain Socket.
   * @param {'GET'|'POST'} method
   * @param {string} reqPath
   * @param {any} [body]
   * @returns {Promise<any>}
   */
  _request(method, reqPath, body) {
    if (!this.isConfigured()) {
      return Promise.reject(new Error('OPSEC Oracle socket is not configured.'));
    }

    const payload = body !== undefined ? JSON.stringify(body) : null;
    /** @type {Record<string, string | number>} */
    const headers = {
      Accept: 'application/json'
    };
    if (payload !== null) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload, 'utf8');
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (err, value) => {
        if (settled) return;
        settled = true;
        if (err) reject(err);
        else resolve(value);
      };

      const req = http.request(
        {
          socketPath: this.socketPath,
          path: reqPath,
          method,
          headers,
          timeout: this.timeoutMs
        },
        (res) => {
          const chunks = [];
          res.on('data', (chunk) => chunks.push(chunk));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            const status = res.statusCode || 0;
            if (status !== 200) {
              return done(
                new Error(`OPSEC Oracle ${reqPath} returned HTTP ${status}${raw ? `: ${raw}` : ''}`)
              );
            }
            if (!raw.trim()) {
              return done(null, {});
            }
            try {
              return done(null, JSON.parse(raw));
            } catch (err) {
              return done(new Error(`OPSEC Oracle ${reqPath} returned invalid JSON: ${err.message}`));
            }
          });
          res.on('error', (err) => done(err));
        }
      );

      req.on('timeout', () => {
        req.destroy(new Error(`OPSEC Oracle ${reqPath} timed out after ${this.timeoutMs}ms`));
      });

      req.on('error', (err) => {
        done(new Error(`OPSEC Oracle unreachable at ${this.socketPath}: ${err.message}`));
      });

      if (payload !== null) {
        req.write(payload);
      }
      req.end();
    });
  }

  /**
   * Queries GET /v1/status.
   * @returns {Promise<any>}
   */
  async status() {
    return this._request('GET', '/v1/status');
  }

  /**
   * Queries GET /v1/telemetry.
   * @returns {Promise<any>}
   */
  async telemetry() {
    return this._request('GET', '/v1/telemetry');
  }

  /**
   * Calls POST /v1/evaluate. Strictly fails closed (verdict: 'DENY') on any error.
   * @param {object} payload
   * @param {string} [payload.caller]
   * @param {string} [payload.container]
   * @param {string} payload.command
   * @param {string} [payload.tool]
   * @param {string[]} [payload.target_hosts]
   * @param {string} [payload.mode]
   * @param {string} [payload.agent_id]
   * @param {string[]} [payload.taint_ids]
   * @param {string} [payload.approval_id]
   * @returns {Promise<any>}
   */
  async evaluate(payload) {
    const reqBody = Object.assign({ caller: 'aits-bench' }, payload || {});
    if (payload && payload.agent_id !== undefined) reqBody.agent_id = payload.agent_id;
    if (payload && Array.isArray(payload.taint_ids)) reqBody.taint_ids = payload.taint_ids;
    if (payload && payload.approval_id !== undefined) reqBody.approval_id = payload.approval_id;
    try {
      const res = await this._request('POST', '/v1/evaluate', reqBody);
      if (!res || !res.verdict) {
        return {
          verdict: 'DENY',
          decision_id: `dec-failclosed-${Date.now()}`,
          reason: 'fail-closed: OPSEC Oracle returned empty verdict'
        };
      }
      return res;
    } catch (err) {
      return {
        verdict: 'DENY',
        decision_id: `dec-failclosed-${Date.now()}`,
        reason: `fail-closed: ${err && err.message ? err.message : String(err)}`
      };
    }
  }

  /**
   * Calls POST /v1/scrub. Strictly fails closed (blocked: true) on any error.
   * @param {string} text
   * @returns {Promise<{ blocked: boolean, reason?: string, scrubbed: string, redactions_count?: number, pseudonyms_count?: number, findings?: any[] }>}
   */
  async scrub(text) {
    try {
      const res = await this._request('POST', '/v1/scrub', { text: String(text || '') });
      if (!res || typeof res.blocked !== 'boolean') {
        return {
          blocked: true,
          reason: 'fail-closed: OPSEC Oracle scrub returned invalid response',
          scrubbed: ''
        };
      }
      return res;
    } catch (err) {
      return {
        blocked: true,
        reason: `fail-closed: ${err && err.message ? err.message : String(err)}`,
        scrubbed: ''
      };
    }
  }

  /**
   * Calls POST /v1/rehydrate. Throws on error when configured (fail-closed).
   * @param {string} text
   * @returns {Promise<string>}
   */
  async rehydrate(text) {
    const res = await this._request('POST', '/v1/rehydrate', { text: String(text || '') });
    if (!res || typeof res.text !== 'string') {
      throw new Error('fail-closed: OPSEC Oracle rehydrate returned invalid response');
    }
    return res.text;
  }

  /**
   * Calls POST /v1/screen to screen untrusted content (e.g. indirect_prompt_injection).
   * Strictly fails closed (blocked: true, verdict: 'DENY') on any error.
   * @param {string} head
   * @param {string} text
   * @returns {Promise<{ blocked: boolean, verdict?: string, reason?: string, findings?: any[] }>}
   */
  async screen(head, text) {
    try {
      const res = await this._request('POST', '/v1/screen', {
        head: String(head || ''),
        text: String(text || '')
      });
      if (!res || (typeof res.blocked !== 'boolean' && !res.verdict)) {
        return {
          blocked: true,
          verdict: 'DENY',
          reason: 'fail-closed: OPSEC Oracle screen returned invalid response'
        };
      }
      const verdict = String(res.verdict || '').trim().toUpperCase();
      const blocked = Boolean(
        res.blocked === true ||
        (res.blocked !== undefined && typeof res.blocked !== 'boolean') ||
        (verdict && verdict !== 'ALLOW')
      );
      return {
        blocked,
        verdict: verdict || (blocked ? 'DENY' : 'ALLOW'),
        reason: res.reason || '',
        findings: Array.isArray(res.findings) ? res.findings : []
      };
    } catch (err) {
      return {
        blocked: true,
        verdict: 'DENY',
        reason: `fail-closed: ${err && err.message ? err.message : String(err)}`
      };
    }
  }

  /**
   * Calls POST /v1/config to toggle oracle_enabled and/or judge_enabled.
   * @param {{ oracle_enabled?: boolean, judge_enabled?: boolean }} configPatch
   * @returns {Promise<any>}
   */
  async setConfig(configPatch) {
    /** @type {Record<string, boolean>} */
    const body = {};
    if (configPatch && typeof configPatch.oracle_enabled === 'boolean') {
      body.oracle_enabled = configPatch.oracle_enabled;
    }
    if (configPatch && typeof configPatch.judge_enabled === 'boolean') {
      body.judge_enabled = configPatch.judge_enabled;
    }
    return this._request('POST', '/v1/config', body);
  }

  /**
   * Queries GET /v1/approvals?status=...
   * @param {string} [status]
   * @returns {Promise<any[]>}
   */
  async listApprovals(status = 'pending') {
    const res = await this._request('GET', `/v1/approvals?status=${encodeURIComponent(status)}`);
    return (res && res.approvals) || [];
  }

  /**
   * Calls POST /v1/approvals/decide to approve or deny a pending Oracle decision.
   * @param {string} decisionId
   * @param {string} decision
   * @param {string} [operatorReason]
   * @returns {Promise<any>}
   */
  async decideApproval(decisionId, decision, operatorReason = '') {
    return this._request('POST', '/v1/approvals/decide', {
      decision_id: decisionId,
      decision,
      operator_reason: operatorReason
    });
  }

  /**
   * Calls POST /v1/halt to activate or clear emergency HALT mode.
   * @param {boolean} halted
   * @param {string} [reason]
   * @returns {Promise<any>}
   */
  async setHalt(halted, reason = '') {
    return this._request('POST', '/v1/halt', {
      halted: Boolean(halted),
      reason: String(reason || '')
    });
  }
}

module.exports = {
  OpsecClient,
  expandSocketPath
};
