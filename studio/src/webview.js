// @ts-check
'use strict';

const crypto = require('node:crypto');
const path = require('node:path');

/**
 * Generates a cryptographically strong hex nonce for strict CSP script tags.
 * @returns {string}
 */
function generateNonce() {
  return crypto.randomBytes(16).toString('hex');
}

/**
 * Builds the strict Content-Security-Policy directive string.
 * Zero inline scripts or inline styles are permitted.
 * @param {string} cspSource
 * @param {string} nonce
 * @returns {string}
 */
function buildCspHeader(cspSource, nonce) {
  return `default-src 'none'; style-src ${cspSource}; script-src 'nonce-${nonce}'; img-src ${cspSource} data:;`;
}

/**
 * Escapes HTML attribute values safely.
 * @param {string} value
 * @returns {string}
 */
function escapeAttr(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/**
 * Renders the AITS Studio Cockpit Webview HTML with strict nonce CSP and zero inline scripts/styles.
 * @param {object} opts
 * @param {any} [opts.webview]
 * @param {any} [opts.extensionUri]
 * @param {any} [opts.vscodeUri] - Optional vscode.Uri helper when joining paths
 * @param {string} [opts.nonce]
 * @param {string} [opts.cspSource]
 * @param {string} [opts.styleUri]
 * @param {string} [opts.scriptUri]
 * @param {string} [opts.iconUri]
 * @returns {{ html: string, nonce: string, csp: string }}
 */
function getWebviewHtml(opts) {
  const nonce = opts.nonce || generateNonce();
  const cspSource = opts.cspSource || (opts.webview ? opts.webview.cspSource : 'vscode-webview:');

  /**
   * @param {string} filename
   * @param {string|undefined} override
   */
  function resolveMediaUri(filename, override) {
    if (override) return override;
    if (opts.webview && opts.extensionUri) {
      const target = opts.vscodeUri && typeof opts.vscodeUri.joinPath === 'function'
        ? opts.vscodeUri.joinPath(opts.extensionUri, 'media', filename)
        : path.join(opts.extensionUri.fsPath || String(opts.extensionUri), 'media', filename);
      return String(opts.webview.asWebviewUri(target));
    }
    return `media/${filename}`;
  }

  const styleUri = resolveMediaUri('studio.css', opts.styleUri);
  const scriptUri = resolveMediaUri('studio.js', opts.scriptUri);
  const iconUri = resolveMediaUri('icon.svg', opts.iconUri);
  const csp = buildCspHeader(cspSource, nonce);

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy" content="${escapeAttr(csp)}">
  <title>AITS Studio Cockpit</title>
  <link rel="stylesheet" href="${escapeAttr(styleUri)}">
</head>
<body>
  <div class="cockpit-shell">
    <header class="topbar">
      <div class="topbar-left">
        <div class="brand-mark">
          <img src="${escapeAttr(iconUri)}" alt="AITS Studio">
          <span>AITS STUDIO</span>
        </div>
        <select id="project-select" class="project-select" aria-label="Active Project"></select>
        <nav id="room-tabs" class="room-tabs" aria-label="Rooms"></nav>
        <button id="btn-new-room" type="button" class="btn-compact">+ Room</button>
        <button id="btn-new-session" type="button" class="btn-accent btn-compact">+ Session</button>
      </div>
      <div class="topbar-right">
        <button id="btn-toggle-killchain" type="button" class="btn-compact">Kill-Chain</button>
        <button id="btn-toggle-atlas" type="button" class="btn-compact">Atlas</button>
        <button id="btn-set-key" type="button" class="btn-compact">API Key</button>
        <button id="btn-refresh" type="button" class="btn-compact">Refresh</button>
      </div>
    </header>

    <div class="status-strip">
      <div class="status-strip-group">
        <span id="status-containers" class="status-pill">CONTAINERS: 0</span>
        <span id="status-customizations" class="status-pill">RULES:0 SKILLS:0 HOOKS:0</span>
      </div>
      <div class="status-strip-group oracle-meter" aria-label="Room OPSEC Meter">
        <span id="oracle-posture" class="status-pill">ORACLE: STANDALONE</span>
        <span class="oracle-noise-wrap">
          <span id="oracle-noise-label" class="status-pill">NOISE: 0</span>
          <progress id="oracle-noise-bar" class="oracle-noise-bar" max="100" value="0"></progress>
        </span>
        <span id="oracle-coverage" class="status-pill">COV: STANDALONE</span>
        <span id="oracle-tier2" class="status-pill">TIER2: OFF</span>
      </div>
      <div id="status-notice">READY · ZERO TELEMETRY</div>
    </div>

    <main class="workspace-body">
      <div class="session-grid-wrap">
        <div id="session-grid" class="session-grid cols-1"></div>
      </div>

      <aside id="killchain-panel" class="side-panel hidden" aria-label="Kill-Chain Tracker">
        <div class="panel-header">
          <span>KILL-CHAIN TIMELINE</span>
        </div>
        <div id="killchain-list" class="panel-body"></div>
        <div class="kc-form">
          <select id="kc-stage" aria-label="Kill-Chain Stage">
            <option value="recon">RECON</option>
            <option value="initial-access">INITIAL ACCESS</option>
            <option value="execution">EXECUTION</option>
            <option value="credential-access">CREDENTIAL ACCESS</option>
            <option value="lateral-movement">LATERAL MOVEMENT</option>
            <option value="privilege-escalation">PRIVILEGE ESCALATION</option>
            <option value="domain-dominance">DOMAIN DOMINANCE</option>
          </select>
          <input id="kc-title" type="text" placeholder="Host / finding title (e.g. DC01 Kerberoast)">
          <input id="kc-detail" type="text" placeholder="Evidence, IP, credential, or pivot note">
          <button id="btn-add-kc" type="button" class="btn-accent btn-compact">+ Record Node</button>
        </div>
      </aside>

      <aside id="atlas-panel" class="side-panel hidden" aria-label="Offline Atlas Search">
        <div class="panel-header">
          <span>OFFLINE ATLAS</span>
        </div>
        <div class="atlas-search-bar">
          <input id="atlas-query" type="text" placeholder="Search techniques, payloads, pivots...">
          <button id="btn-atlas-search" type="button" class="btn-accent btn-compact">Search</button>
        </div>
        <div class="panel-body">
          <div id="atlas-results"></div>
          <pre id="atlas-doc-view" class="atlas-doc-view hidden"></pre>
        </div>
      </aside>
    </main>
  </div>
  <script nonce="${escapeAttr(nonce)}" src="${escapeAttr(scriptUri)}"></script>
</body>
</html>`;

  return { html, nonce, csp };
}

module.exports = {
  generateNonce,
  buildCspHeader,
  getWebviewHtml
};
