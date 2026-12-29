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
 * Renders the AITS Bench Cockpit Webview HTML with strict nonce CSP and zero inline scripts/styles.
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

  const styleUri = resolveMediaUri('bench.css', opts.styleUri);
  const scriptUri = resolveMediaUri('bench.js', opts.scriptUri);
  const iconUri = resolveMediaUri('icon.svg', opts.iconUri);
  const csp = buildCspHeader(cspSource, nonce);

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy" content="${escapeAttr(csp)}">
  <title>AITS Bench Cockpit</title>
  <link rel="stylesheet" href="${escapeAttr(styleUri)}">
</head>
<body>
  <div class="cockpit-shell">
    <header class="topbar">
      <div class="topbar-left">
        <div class="brand-mark">
          <img src="${escapeAttr(iconUri)}" alt="AITS Bench">
          <span>AITS BENCH</span>
        </div>
        <select id="project-select" class="project-select" aria-label="Active Project"></select>
        <button id="btn-new-project" type="button" class="btn-compact">+ Project</button>
        <button id="btn-edit-scope" type="button" class="btn-compact">Scope</button>
        <nav id="view-switcher" class="view-switcher" aria-label="Workspace Views">
          <button id="tab-view-rooms" type="button" class="view-tab active" data-view="rooms">Rooms</button>
          <button id="tab-view-target-map" type="button" class="view-tab" data-view="target-map">Target Map</button>
          <button id="tab-view-killchain" type="button" class="view-tab" data-view="killchain">Kill-Chain</button>
          <button id="tab-view-atlas" type="button" class="view-tab" data-view="atlas">Atlas</button>
        </nav>
      </div>
      <div class="topbar-right">
        <button id="btn-set-key" type="button" class="btn-compact">API Keys</button>
        <button id="btn-refresh" type="button" class="btn-compact">Refresh</button>
      </div>
    </header>

    <div class="status-strip">
      <div class="status-strip-group">
        <span id="status-containers" class="status-pill">CONTAINERS: 0</span>
        <span id="status-targets" class="status-pill">TARGETS: 0</span>
        <span id="status-customizations" class="status-pill">RULES:0 SKILLS:0</span>
      </div>
      <div class="status-strip-group oracle-meter" aria-label="Room OPSEC Meter">
        <span id="oracle-posture" class="status-pill">ORACLE: STANDALONE</span>
        <button id="btn-halt-toggle" type="button" class="btn-compact btn-halt" title="Emergency HALT: block Oracle evaluations and kill running MCP jobs">HALT</button>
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
      <section id="view-rooms" class="workspace-view">
        <div class="rooms-subbar">
          <nav id="room-tabs" class="room-tabs" aria-label="Rooms"></nav>
          <div class="rooms-subbar-actions">
            <button id="btn-new-room" type="button" class="btn-compact">+ Room</button>
            <button id="btn-new-session" type="button" class="btn-accent btn-compact">+ Session</button>
          </div>
        </div>
        <div class="session-grid-wrap">
          <div id="session-grid" class="session-grid cols-1"></div>
        </div>
      </section>

      <section id="view-target-map" class="workspace-view hidden" aria-label="Target Environment Map">
        <div class="tmap-toolbar">
          <div class="tmap-stats">
            <span id="tmap-stat-subnets" class="status-pill">SUBNETS: 0</span>
            <span id="tmap-stat-hosts" class="status-pill">HOSTS: 0</span>
            <span id="tmap-stat-compromised" class="status-pill">FOOTHOLD/COMPROMISED: 0</span>
            <span id="tmap-stat-creds" class="status-pill">CREDS: 0</span>
            <span id="tmap-stat-noise" class="status-pill">PEAK NOISE: 0</span>
          </div>
          <div class="tmap-legend">
            <span class="legend-item"><span class="legend-dot dot-discovered"></span>Discovered</span>
            <span class="legend-item"><span class="legend-dot dot-enumerated"></span>Enumerated</span>
            <span class="legend-item"><span class="legend-dot dot-foothold"></span>Foothold</span>
            <span class="legend-item"><span class="legend-dot dot-compromised"></span>Compromised</span>
            <span class="legend-item"><span class="legend-dot dot-blocked"></span>Oracle Deny</span>
            <button id="btn-tmap-refresh" type="button" class="btn-compact">Sync Sources</button>
          </div>
        </div>
        <div class="tmap-main">
          <div class="tmap-canvas-col">
            <div id="tmap-svg-wrap" class="tmap-svg-wrap"></div>
            <div class="tmap-creds-pane">
              <div class="panel-header">
                <span>DISCOVERED CREDENTIALS (MASKED BY DEFAULT)</span>
                <span id="tmap-creds-count" class="mono">0</span>
              </div>
              <div id="tmap-creds-list" class="tmap-creds-list"></div>
            </div>
          </div>
          <aside class="tmap-inspector" aria-label="Target Host Inspector">
            <div class="panel-header">
              <span>TARGET HOST INSPECTOR</span>
            </div>
            <div id="tmap-inspector-body" class="panel-body"></div>
            <form id="tmap-add-form" class="kc-form">
              <div class="form-title">ADD TARGET HOST</div>
              <div class="form-row-2">
                <input id="tmap-in-ip" type="text" placeholder="IP (e.g. 10.10.20.14)">
                <input id="tmap-in-host" type="text" placeholder="Hostname (e.g. dc01.acme.local)">
              </div>
              <div class="form-row-2">
                <input id="tmap-in-ports" type="text" placeholder="Ports (e.g. 22,80,445)">
                <select id="tmap-in-status" aria-label="Host Status">
                  <option value="discovered">DISCOVERED</option>
                  <option value="enumerated">ENUMERATED</option>
                  <option value="foothold">FOOTHOLD</option>
                  <option value="compromised">COMPROMISED</option>
                </select>
              </div>
              <input id="tmap-in-notes" type="text" placeholder="Role / OS / service notes">
              <button id="btn-tmap-add" type="submit" class="btn-accent btn-compact">+ Add Target</button>
            </form>
          </aside>
        </div>
      </section>

      <section id="view-killchain" class="workspace-view hidden" aria-label="Kill-Chain Tracker">
        <div class="fullview-split">
          <div class="fullview-main">
            <div class="panel-header">
              <span>KILL-CHAIN TIMELINE</span>
            </div>
            <div id="killchain-list" class="panel-body"></div>
          </div>
          <aside class="fullview-side">
            <div class="panel-header">
              <span>RECORD KILL-CHAIN NODE</span>
            </div>
            <form id="kc-form" class="kc-form">
              <div class="form-row-2">
                <select id="kc-stage" aria-label="Kill-Chain Stage">
                  <option value="recon">RECON</option>
                  <option value="initial-access">INITIAL ACCESS</option>
                  <option value="execution">EXECUTION</option>
                  <option value="credential-access">CREDENTIAL ACCESS</option>
                  <option value="lateral-movement">LATERAL MOVEMENT</option>
                  <option value="privilege-escalation">PRIVILEGE ESCALATION</option>
                  <option value="domain-dominance">DOMAIN DOMINANCE</option>
                </select>
                <select id="kc-severity" aria-label="Severity">
                  <option value="info">INFO</option>
                  <option value="low">LOW</option>
                  <option value="medium">MEDIUM</option>
                  <option value="high">HIGH</option>
                  <option value="critical">CRITICAL</option>
                </select>
              </div>
              <select id="kc-parent" aria-label="Parent Kill-Chain Node">
                <option value="">No parent node</option>
              </select>
              <input id="kc-target" type="text" placeholder="Target IP / Hostname (e.g. 10.10.20.10)">
              <input id="kc-title" type="text" placeholder="Finding title (e.g. DC01 Kerberoast)">
              <input id="kc-detail" type="text" placeholder="Evidence, credential, or pivot note">
              <button id="btn-add-kc" type="submit" class="btn-accent btn-compact">+ Record Node</button>
            </form>
          </aside>
        </div>
      </section>

      <section id="view-atlas" class="workspace-view hidden" aria-label="Offline Atlas Search">
        <div class="fullview-split">
          <div class="fullview-main">
            <div class="panel-header">
              <span>OFFLINE ATLAS KNOWLEDGE BASE</span>
            </div>
            <div class="atlas-search-bar">
              <input id="atlas-query" type="text" placeholder="Search techniques, payloads, pivots (e.g. kerberoasting, suid, chisel, sqli)...">
              <button id="btn-atlas-search" type="button" class="btn-accent btn-compact">Search</button>
            </div>
            <div id="atlas-results" class="panel-body"></div>
          </div>
          <aside class="fullview-doc">
            <div class="panel-header">
              <span>PLAYBOOK VIEWER</span>
            </div>
            <div class="panel-body">
              <pre id="atlas-doc-view" class="atlas-doc-view hidden"></pre>
              <div id="atlas-doc-empty" class="empty-state">Select a search hit to open the full offline playbook.</div>
            </div>
          </aside>
        </div>
      </section>
    </main>
  </div>

  <div id="apikey-modal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-label="Provider API Keys">
    <div class="modal-card">
      <div class="panel-header">
        <span>CLOUD PROVIDER API KEYS</span>
        <button id="btn-close-apikey" type="button" class="btn-icon" aria-label="Close API Keys dialog">&times;</button>
      </div>
      <div class="modal-body">
        <p class="modal-hint">Keys are stored exclusively in OS keychain SecretStorage (or 0600 local store in standalone web mode) and never exposed back to the UI. Saving automatically probes live models.</p>
        <div id="apikey-status-list" class="apikey-status-list"></div>
        <form id="apikey-form" class="kc-form">
          <select id="apikey-provider" aria-label="Cloud Provider">
            <option value="anthropic">Anthropic Claude</option>
            <option value="openai">OpenAI</option>
            <option value="gemini">Google Gemini</option>
            <option value="openrouter">OpenRouter</option>
          </select>
          <input id="apikey-input" type="password" autocomplete="off" placeholder="Paste provider API key (sk-..., AIza..., etc.)">
          <div class="modal-actions">
            <button id="btn-save-apikey" type="submit" class="btn-accent btn-compact">Save &amp; Probe Models</button>
            <button id="btn-clear-apikey" type="button" class="btn-danger btn-compact">Clear Key</button>
            <button id="btn-cancel-apikey" type="button" class="btn-compact">Close</button>
          </div>
        </form>
      </div>
    </div>
  </div>

  <div id="project-modal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-label="Create Project">
    <div class="modal-card">
      <div class="panel-header">
        <span>NEW ENGAGEMENT PROJECT</span>
        <button id="btn-close-project" type="button" class="btn-icon" aria-label="Close New Project dialog">&times;</button>
      </div>
      <div class="modal-body">
        <p class="modal-hint">Create a separate engagement project with isolated rooms, target map, kill-chain, and scope rules.</p>
        <form id="project-form" class="kc-form">
          <label class="modal-label" for="project-name-input">Project Name</label>
          <input id="project-name-input" type="text" required placeholder="e.g. Acme Internal AD Assessment">
          <label class="modal-label" for="project-inscope-input">In-Scope Targets (comma or newline separated)</label>
          <textarea id="project-inscope-input" placeholder="10.10.20.0/24&#10;*.acme.local"></textarea>
          <label class="modal-label" for="project-outscope-input">Out-of-Scope Targets (comma or newline separated)</label>
          <textarea id="project-outscope-input" placeholder="10.10.20.1&#10;prod-db.acme.local"></textarea>
          <div class="modal-actions">
            <button id="btn-save-project" type="submit" class="btn-accent btn-compact">Create Project</button>
            <button id="btn-cancel-project" type="button" class="btn-compact">Cancel</button>
          </div>
        </form>
      </div>
    </div>
  </div>

  <div id="scope-modal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-label="Engagement Scope">
    <div class="modal-card">
      <div class="panel-header">
        <span>ENGAGEMENT SCOPE</span>
        <button id="btn-close-scope" type="button" class="btn-icon" aria-label="Close Scope dialog">&times;</button>
      </div>
      <div class="modal-body">
        <p id="scope-modal-project" class="modal-hint">Declare authorized in-scope and explicitly excluded out-of-scope targets.</p>
        <form id="scope-form" class="kc-form">
          <label class="modal-label" for="scope-in-input">In-Scope Targets (comma or newline separated)</label>
          <textarea id="scope-in-input" placeholder="10.10.20.0/24&#10;*.acme.local"></textarea>
          <label class="modal-label" for="scope-out-input">Out-of-Scope Targets (DO NOT TARGET)</label>
          <textarea id="scope-out-input" placeholder="10.10.20.1&#10;prod-db.acme.local"></textarea>
          <div class="modal-actions">
            <button id="btn-save-scope" type="submit" class="btn-accent btn-compact">Save Scope</button>
            <button id="btn-cancel-scope" type="button" class="btn-compact">Cancel</button>
          </div>
        </form>
      </div>
    </div>
  </div>

  <div id="confirm-modal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-label="Confirm Action">
    <div class="modal-card">
      <div class="panel-header">
        <span id="confirm-modal-title">CONFIRM ACTION</span>
        <button id="btn-close-confirm" type="button" class="btn-icon" aria-label="Cancel">&times;</button>
      </div>
      <div class="modal-body">
        <p id="confirm-modal-message" class="modal-hint"></p>
        <div class="modal-actions">
          <button id="btn-confirm-ok" type="button" class="btn-danger btn-compact">Confirm</button>
          <button id="btn-confirm-cancel" type="button" class="btn-compact">Cancel</button>
        </div>
      </div>
    </div>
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
