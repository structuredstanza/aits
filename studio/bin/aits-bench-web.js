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
const { BenchCore } = require(path.join(studioRoot, 'src/benchCore'));
const { getWebviewHtml } = require(path.join(studioRoot, 'src/webview'));

const MAX_BODY_BYTES = 1024 * 1024;
const MIME = {
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function parseArgs(argv) {
  const out = {
    host: '127.0.0.1',
    port: 8788,
    allowRemote: false,
    publicHost: '',
    workspaceDir: process.cwd(),
    aitsHome: path.join(os.homedir(), '.aits'),
    opsecSocket: '',
    ollamaUrl: '',
    lmStudioUrl: ''
  };
  for (let i = 2; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--port' && argv[i + 1] !== undefined) {
      const p = Number(argv[++i]);
      if (Number.isInteger(p) && p >= 0 && p <= 65535) {
        out.port = p;
      }
    } else if (a === '--host' && argv[i + 1]) {
      out.host = String(argv[++i]);
    } else if (a === '--allow-remote') {
      out.allowRemote = true;
    } else if (a === '--public-host' && argv[i + 1]) {
      out.publicHost = String(argv[++i]);
    } else if (a === '--workspace' && argv[i + 1]) {
      out.workspaceDir = path.resolve(argv[++i]);
    } else if (a === '--opsec-socket' && argv[i + 1]) {
      out.opsecSocket = String(argv[++i]);
    } else if (a === '--ollama-url' && argv[i + 1]) {
      out.ollamaUrl = String(argv[++i]);
    } else if (a === '--lmstudio-url' && argv[i + 1]) {
      out.lmStudioUrl = String(argv[++i]);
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
 * Strips optional IPv6 brackets and lowercases a host string.
 * @param {string} host
 * @returns {string}
 */
function normalizeHost(host) {
  const h = String(host || '').trim().toLowerCase();
  return h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h;
}

/**
 * Returns true if the bind host is strictly loopback (127.0.0.1, localhost, or ::1).
 * @param {string} host
 * @returns {boolean}
 */
function isLoopbackHost(host) {
  const h = normalizeHost(host);
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

/**
 * Brackets IPv6 host literals for safe `new URL(...)` / Host header construction.
 * @param {string} host
 * @returns {string}
 */
function formatHostForUrl(host) {
  const h = normalizeHost(host || '127.0.0.1');
  return h.includes(':') ? `[${h}]` : h;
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

function parseContainerPsOutput(stdout) {
  const text = String(stdout || '').trim();
  if (!text) return [];
  let items = [];
  if (text.startsWith('[')) {
    const parsed = JSON.parse(text);
    items = Array.isArray(parsed) ? parsed : [];
  } else {
    items = text.split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
  }
  return items
    .map((c) => {
      const name = Array.isArray(c.Names) ? c.Names[0] : (c.Names || c.Name || c.Id || c.ID || '');
      return {
        name: String(name),
        status: String(c.State || c.Status || ''),
        image: String(c.Image || '')
      };
    })
    .filter((c) => c.name.startsWith('aits-') || c.image.includes('aits'));
}

function listLocalContainers(execFn = execFile) {
  const runRuntime = (bin) => new Promise((resolve, reject) => {
    execFn(bin, ['ps', '-a', '--format', 'json'], { timeout: 3000 }, (err, stdout) => {
      if (err) {
        reject(err);
        return;
      }
      try {
        resolve(parseContainerPsOutput(stdout));
      } catch (parseErr) {
        reject(parseErr);
      }
    });
  });
  return runRuntime('podman').catch(() => runRuntime('docker')).catch(() => []);
}

/**
 * @param {string} configuredHost
 * @param {number} port
 */
function buildAllowedHosts(configuredHost, port) {
  return new Set([
    `127.0.0.1:${port}`,
    `localhost:${port}`,
    `[::1]:${port}`,
    `${formatHostForUrl(configuredHost)}:${port}`
  ]);
}

/**
 * Parses a Host header (or host[:port] value) into normalized hostname and optional port.
 * @param {string} rawHost
 * @returns {{ raw: string, host: string, port: string } | null}
 */
function parseHostHeader(rawHost) {
  const raw = String(rawHost || '').trim().toLowerCase();
  if (!raw) return null;
  try {
    const u = new URL(`http://${raw}`);
    if (u.username || u.password || u.pathname !== '/' || u.search || u.hash) {
      return null;
    }
    return {
      raw,
      host: normalizeHost(u.hostname),
      port: u.port || ''
    };
  } catch (_) {
    return null;
  }
}

/**
 * @param {http.ServerResponse} res
 * @param {number} status
 * @param {any} payload
 * @param {Record<string, string>} [extraHeaders]
 */
function sendJson(res, status, payload, extraHeaders) {
  res.writeHead(
    status,
    Object.assign(
      {
        'Content-Type': 'application/json; charset=utf-8',
        'X-Content-Type-Options': 'nosniff'
      },
      extraHeaders
    )
  );
  res.end(JSON.stringify(payload));
}

/**
 * Constant-time session token verification for POST /api/message.
 * @param {string} expected
 * @param {string | string[] | undefined} provided
 * @returns {boolean}
 */
function verifySessionToken(expected, provided) {
  if (typeof provided !== 'string' || !provided) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function createStandaloneServer(opts) {
  const bindHost = String((opts && opts.host) || '127.0.0.1').trim();
  const isLoopback = isLoopbackHost(bindHost);
  const allowRemote = Boolean(opts && opts.allowRemote);
  const normBind = normalizeHost(bindHost);
  const isWildcardBind = normBind === '0.0.0.0' || normBind === '::';
  const publicTarget = opts && opts.publicHost ? parseHostHeader(String(opts.publicHost)) : null;
  if (!isLoopback && !allowRemote) {
    throw new Error(`Refusing to bind non-loopback host "${bindHost}" without --allow-remote`);
  }
  const envToken = typeof process.env.AITS_BENCH_TOKEN === 'string' ? process.env.AITS_BENCH_TOKEN.trim() : '';
  const explicitToken = opts && typeof opts.token === 'string' ? opts.token.trim() : '';
  if (!isLoopback && !explicitToken && !envToken) {
    throw new Error('Non-loopback bind requires AITS_BENCH_TOKEN environment variable');
  }
  const sessionToken = explicitToken || envToken || crypto.randomBytes(32).toString('hex');
  const aitsHome = opts.aitsHome || path.join(os.homedir(), '.aits');
  const secretStore = new FileSecretStore(path.join(aitsHome, 'bench-keys.json'));
  const core = new BenchCore({
    storageDir: path.join(aitsHome, 'bench'),
    secretStore,
    opsecSocket: opts.opsecSocket || '',
    opsecClient: opts.opsecClient,
    llmRouter: opts.llmRouter,
    mcpBridge: opts.mcpBridge,
    listContainers: opts.listContainers || listLocalContainers,
    workspaceDir: opts.workspaceDir || '',
    aitsHome,
    ollamaUrl: opts.ollamaUrl || undefined,
    lmStudioUrl: opts.lmStudioUrl || undefined,
    initialNotice: 'AITS BENCH · LOCAL STANDALONE MODE',
    refreshContainersOnReady: true
  });

  const server = http.createServer((req, res) => {
    const addr = server.address();
    const activePort = addr && typeof addr === 'object' && addr.port ? addr.port : opts.port;
    const allowedHosts = buildAllowedHosts(bindHost, activePort);
    const reqHost = String(req.headers.host || '').trim().toLowerCase();

    const isAllowedHost = (candidateHost) => {
      if (allowedHosts.has(candidateHost)) return true;
      const parsed = parseHostHeader(candidateHost);
      if (!parsed) return false;
      if (publicTarget) {
        if (publicTarget.port) {
          if (parsed.host === publicTarget.host && parsed.port === publicTarget.port) return true;
        } else if (parsed.host === publicTarget.host && (!parsed.port || parsed.port === String(activePort))) {
          return true;
        }
      }
      if (allowRemote && isWildcardBind && parsed.port === String(activePort)) {
        return true;
      }
      return false;
    };

    if (!isAllowedHost(reqHost)) {
      sendJson(res, 403, { error: 'Forbidden host' });
      return;
    }

    let reqUrl;
    try {
      reqUrl = new URL(req.url || '/', `http://${formatHostForUrl(bindHost)}:${activePort}`);
    } catch (_) {
      sendJson(res, 400, { error: 'Malformed URL' });
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/') {
      const { html, nonce } = getWebviewHtml({
        cspSource: "'self'",
        styleUri: '/media/bench.css',
        scriptUri: '/media/bench.js',
        iconUri: '/media/icon.svg'
      });
      let standaloneHtml = html
        .replace(
          "default-src 'none';",
          "default-src 'none'; connect-src 'self';"
        )
        .replace(
          `<script nonce="${nonce}" src="/media/bench.js"></script>`,
          `<script nonce="${nonce}" src="/media/web-bridge.js"></script>\n  <script nonce="${nonce}" src="/media/bench.js"></script>`
        );
      if (isLoopback) {
        standaloneHtml = standaloneHtml.replace(
          '<title>AITS Bench Cockpit</title>',
          `<meta name="aits-bench-token" content="${sessionToken}">\n  <title>AITS Bench Cockpit</title>`
        );
      }
      const httpCsp = `default-src 'none'; connect-src 'self'; style-src 'self'; script-src 'nonce-${nonce}'; img-src 'self' data:; frame-ancestors 'none';`;
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': httpCsp
      });
      res.end(standaloneHtml);
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname.startsWith('/media/')) {
      const rel = path.basename(reqUrl.pathname);
      const filePath = path.join(studioRoot, 'media', rel);
      if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
        const ext = path.extname(filePath);
        res.writeHead(200, {
          'Content-Type': MIME[ext] || 'application/octet-stream',
          'X-Content-Type-Options': 'nosniff'
        });
        res.end(fs.readFileSync(filePath));
        return;
      }
      res.writeHead(404, { 'X-Content-Type-Options': 'nosniff' });
      res.end('Not found');
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/api/message') {
      if (req.headers.origin !== undefined) {
        const origin = String(req.headers.origin).trim().toLowerCase();
        const allowedOrigins = new Set(Array.from(allowedHosts, (h) => `http://${h}`));
        let originOk = allowedOrigins.has(origin);
        if (!originOk && ((allowRemote && isWildcardBind) || publicTarget)) {
          try {
            const originUrl = new URL(origin);
            if (originUrl.protocol === 'http:' || originUrl.protocol === 'https:') {
              const originHostPort = originUrl.host.toLowerCase();
              if (originHostPort === reqHost && isAllowedHost(originHostPort)) {
                originOk = true;
              }
            }
          } catch (_) {
            originOk = false;
          }
        }
        if (!originOk) {
          sendJson(res, 403, { error: 'Forbidden origin' });
          return;
        }
      }

      if (!verifySessionToken(sessionToken, req.headers['x-aits-token'])) {
        sendJson(res, 401, { error: 'Missing or invalid session token' });
        return;
      }

      const contentType = String(req.headers['content-type'] || '').trim().toLowerCase();
      if (!contentType.startsWith('application/json')) {
        sendJson(res, 415, { error: 'Unsupported Media Type: application/json required' });
        return;
      }

      const declaredLen = Number(req.headers['content-length']);
      if (Number.isFinite(declaredLen) && declaredLen > MAX_BODY_BYTES) {
        req.resume();
        res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8', Connection: 'close' });
        res.end(JSON.stringify({ error: 'Payload too large' }));
        return;
      }

      /** @type {Buffer[]} */
      const chunks = [];
      let totalBytes = 0;
      let settled = false;

      req.on('error', (err) => {
        if (settled) return;
        settled = true;
        if (!res.headersSent) {
          sendJson(res, 400, { error: err && err.message ? err.message : 'Request stream error' });
        } else {
          res.end();
        }
      });

      req.on('data', (chunk) => {
        if (settled) return;
        totalBytes += chunk.length;
        if (totalBytes > MAX_BODY_BYTES) {
          settled = true;
          chunks.length = 0;
          req.resume();
          res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8', Connection: 'close' });
          res.end(JSON.stringify({ error: 'Payload too large' }));
          return;
        }
        chunks.push(chunk);
      });

      req.on('end', async () => {
        if (settled) return;
        settled = true;
        let parsed;
        try {
          parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        } catch (_) {
          sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        try {
          /** @type {any[]} */
          const messages = [];
          await core.handleMessage(parsed, (m) => messages.push(m));
          if (messages.length === 0) {
            messages.push({ type: 'stateUpdate', state: core.buildStateSnapshot() });
          }
          sendJson(res, 200, { messages });
        } catch (err) {
          sendJson(res, 500, { error: err && err.message ? err.message : String(err) });
        }
      });
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  });

  server.on('close', () => {
    if (core.mcpBridge && typeof core.mcpBridge.stop === 'function') {
      Promise.resolve(core.mcpBridge.stop()).catch(() => {});
    }
  });

  return server;
}

if (require.main === module) {
  const opts = parseArgs(process.argv);
  const server = createStandaloneServer(opts);
  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    server.close(() => {
      process.exit(0);
    });
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
  server.listen(opts.port, opts.host, () => {
    const addr = server.address();
    const boundPort = addr && typeof addr === 'object' ? addr.port : opts.port;
    process.stdout.write(`AITS Bench Web listening on http://${formatHostForUrl(opts.host)}:${boundPort} (opsec=${opts.opsecSocket || 'standalone'})\n`);
  });
}

module.exports = {
  createStandaloneServer,
  parseArgs,
  isLoopbackHost,
  formatHostForUrl,
  listLocalContainers,
  parseContainerPsOutput
};
