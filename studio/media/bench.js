// @ts-check
'use strict';

(function initBenchWebview() {
  /** @type {{ postMessage: (msg: any) => void, getState: () => any, setState: (s: any) => void }} */
  const vscode = typeof acquireVsCodeApi === 'function'
    ? acquireVsCodeApi()
    : { postMessage() {}, getState() { return null; }, setState() {} };

  const SVG_NS = 'http://www.w3.org/2000/svg';

  /** @type {any} */
  let appState = {
    projects: [],
    activeProjectId: null,
    activeRoomId: null,
    busySessions: [],
    redactCloud: true,
    localProviderLoopback: { ollama: true, lmstudio: true },
    containers: [],
    providers: {},
    probedModels: {},
    keyStatus: {},
    modes: ['plan', 'ask', 'auto', 'bypass'],
    personas: {},
    killChain: [],
    targetMap: { subnets: [], hosts: [], edges: [], creds: [], stats: {} },
    pendingApprovals: {},
    sessionTaints: {},
    oracleApprovals: [],
    customizations: { rules: 0, skills: 0, hasBrief: false, hooks: 0 },
    oracle: { configured: false, enabled: true, judgeEnabled: false, posture: 'STANDALONE', noiseScore: 0, coverageStatus: 'STANDALONE', pendingApprovals: 0, halted: false, haltReason: '' },
    atlasResults: [],
    atlasDocument: null,
    notice: ''
  };

  /** @type {'rooms'|'target-map'|'killchain'|'atlas'} */
  let activeView = 'rooms';
  /** @type {string | null} */
  let selectedTargetId = null;
  /** @type {Map<string, string>} */
  const revealedSecrets = new Map();
  /** @type {Map<string, { prevLastKey: string, prevLen: number, prompt: string, submittedAt: number }>} */
  const optimisticBusy = new Map();
  /** @type {(() => void) | null} */
  let pendingConfirmAction = null;
  /** @type {any} */
  let oraclePollTimer = null;
  let oraclePollInFlight = false;
  let oracleErrorStreak = 0;
  const ORACLE_POLL_BASE_MS = 3000;
  const ORACLE_POLL_MAX_MS = 15000;

  const els = {
    projectSelect: /** @type {HTMLSelectElement} */ (document.getElementById('project-select')),
    btnNewProject: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-new-project')),
    btnEditScope: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-edit-scope')),
    viewTabs: Array.from(document.querySelectorAll('.view-tab')),
    viewRooms: /** @type {HTMLElement} */ (document.getElementById('view-rooms')),
    viewTargetMap: /** @type {HTMLElement} */ (document.getElementById('view-target-map')),
    viewKillChain: /** @type {HTMLElement} */ (document.getElementById('view-killchain')),
    viewAtlas: /** @type {HTMLElement} */ (document.getElementById('view-atlas')),
    roomTabs: /** @type {HTMLElement} */ (document.getElementById('room-tabs')),
    btnNewRoom: /** @type {HTMLButtonElement} */ (document.getElementById('btn-new-room')),
    btnNewSession: /** @type {HTMLButtonElement} */ (document.getElementById('btn-new-session')),
    btnSetKey: /** @type {HTMLButtonElement} */ (document.getElementById('btn-set-key')),
    btnRefresh: /** @type {HTMLButtonElement} */ (document.getElementById('btn-refresh')),
    statusContainers: /** @type {HTMLElement} */ (document.getElementById('status-containers')),
    statusTargets: /** @type {HTMLElement | null} */ (document.getElementById('status-targets')),
    statusCustomizations: /** @type {HTMLElement} */ (document.getElementById('status-customizations')),
    oraclePosture: /** @type {HTMLElement | null} */ (document.getElementById('oracle-posture')),
    btnHaltToggle: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-halt-toggle')),
    oracleNoiseLabel: /** @type {HTMLElement | null} */ (document.getElementById('oracle-noise-label')),
    oracleNoiseBar: /** @type {HTMLProgressElement | null} */ (document.getElementById('oracle-noise-bar')),
    oracleCoverage: /** @type {HTMLElement | null} */ (document.getElementById('oracle-coverage')),
    oracleTier2: /** @type {HTMLElement | null} */ (document.getElementById('oracle-tier2')),
    statusNotice: /** @type {HTMLElement} */ (document.getElementById('status-notice')),
    sessionGrid: /** @type {HTMLElement} */ (document.getElementById('session-grid')),
    // Target Map
    tmapStatSubnets: /** @type {HTMLElement} */ (document.getElementById('tmap-stat-subnets')),
    tmapStatHosts: /** @type {HTMLElement} */ (document.getElementById('tmap-stat-hosts')),
    tmapStatCompromised: /** @type {HTMLElement} */ (document.getElementById('tmap-stat-compromised')),
    tmapStatCreds: /** @type {HTMLElement} */ (document.getElementById('tmap-stat-creds')),
    tmapStatNoise: /** @type {HTMLElement} */ (document.getElementById('tmap-stat-noise')),
    btnTmapRefresh: /** @type {HTMLButtonElement} */ (document.getElementById('btn-tmap-refresh')),
    tmapSvgWrap: /** @type {HTMLElement} */ (document.getElementById('tmap-svg-wrap')),
    tmapCredsCount: /** @type {HTMLElement} */ (document.getElementById('tmap-creds-count')),
    tmapCredsList: /** @type {HTMLElement} */ (document.getElementById('tmap-creds-list')),
    tmapInspectorBody: /** @type {HTMLElement} */ (document.getElementById('tmap-inspector-body')),
    tmapAddForm: /** @type {HTMLFormElement} */ (document.getElementById('tmap-add-form')),
    tmapInIp: /** @type {HTMLInputElement} */ (document.getElementById('tmap-in-ip')),
    tmapInHost: /** @type {HTMLInputElement} */ (document.getElementById('tmap-in-host')),
    tmapInPorts: /** @type {HTMLInputElement} */ (document.getElementById('tmap-in-ports')),
    tmapInStatus: /** @type {HTMLSelectElement} */ (document.getElementById('tmap-in-status')),
    tmapInNotes: /** @type {HTMLInputElement} */ (document.getElementById('tmap-in-notes')),
    // Kill-Chain
    killChainList: /** @type {HTMLElement} */ (document.getElementById('killchain-list')),
    kcForm: /** @type {HTMLFormElement | null} */ (document.getElementById('kc-form')),
    kcStage: /** @type {HTMLSelectElement} */ (document.getElementById('kc-stage')),
    kcSeverity: /** @type {HTMLSelectElement | null} */ (document.getElementById('kc-severity')),
    kcParent: /** @type {HTMLSelectElement | null} */ (document.getElementById('kc-parent')),
    kcTarget: /** @type {HTMLInputElement | null} */ (document.getElementById('kc-target')),
    kcTitle: /** @type {HTMLInputElement} */ (document.getElementById('kc-title')),
    kcDetail: /** @type {HTMLInputElement} */ (document.getElementById('kc-detail')),
    btnAddKc: /** @type {HTMLButtonElement} */ (document.getElementById('btn-add-kc')),
    // Atlas
    atlasQuery: /** @type {HTMLInputElement} */ (document.getElementById('atlas-query')),
    btnAtlasSearch: /** @type {HTMLButtonElement} */ (document.getElementById('btn-atlas-search')),
    atlasResults: /** @type {HTMLElement} */ (document.getElementById('atlas-results')),
    atlasDocView: /** @type {HTMLElement} */ (document.getElementById('atlas-doc-view')),
    atlasDocEmpty: /** @type {HTMLElement | null} */ (document.getElementById('atlas-doc-empty')),
    // API Key modal
    apikeyModal: /** @type {HTMLElement} */ (document.getElementById('apikey-modal')),
    apikeyStatusList: /** @type {HTMLElement} */ (document.getElementById('apikey-status-list')),
    apikeyForm: /** @type {HTMLFormElement} */ (document.getElementById('apikey-form')),
    apikeyProvider: /** @type {HTMLSelectElement} */ (document.getElementById('apikey-provider')),
    apikeyInput: /** @type {HTMLInputElement} */ (document.getElementById('apikey-input')),
    btnCloseApikey: /** @type {HTMLButtonElement} */ (document.getElementById('btn-close-apikey')),
    btnClearApikey: /** @type {HTMLButtonElement} */ (document.getElementById('btn-clear-apikey')),
    btnCancelApikey: /** @type {HTMLButtonElement} */ (document.getElementById('btn-cancel-apikey')),
    // Project modal
    projectModal: /** @type {HTMLElement | null} */ (document.getElementById('project-modal')),
    projectForm: /** @type {HTMLFormElement | null} */ (document.getElementById('project-form')),
    projectNameInput: /** @type {HTMLInputElement | null} */ (document.getElementById('project-name-input')),
    projectInScopeInput: /** @type {HTMLTextAreaElement | null} */ (document.getElementById('project-inscope-input')),
    projectOutScopeInput: /** @type {HTMLTextAreaElement | null} */ (document.getElementById('project-outscope-input')),
    btnCloseProject: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-close-project')),
    btnCancelProject: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-cancel-project')),
    // Scope modal
    scopeModal: /** @type {HTMLElement | null} */ (document.getElementById('scope-modal')),
    scopeModalProject: /** @type {HTMLElement | null} */ (document.getElementById('scope-modal-project')),
    scopeForm: /** @type {HTMLFormElement | null} */ (document.getElementById('scope-form')),
    scopeInInput: /** @type {HTMLTextAreaElement | null} */ (document.getElementById('scope-in-input')),
    scopeOutInput: /** @type {HTMLTextAreaElement | null} */ (document.getElementById('scope-out-input')),
    btnCloseScope: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-close-scope')),
    btnCancelScope: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-cancel-scope')),
    // Confirm modal
    confirmModal: /** @type {HTMLElement | null} */ (document.getElementById('confirm-modal')),
    confirmModalTitle: /** @type {HTMLElement | null} */ (document.getElementById('confirm-modal-title')),
    confirmModalMessage: /** @type {HTMLElement | null} */ (document.getElementById('confirm-modal-message')),
    btnCloseConfirm: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-close-confirm')),
    btnConfirmOk: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-confirm-ok')),
    btnConfirmCancel: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-confirm-cancel'))
  };

  /**
   * @param {string} tag
   * @param {string} [className]
   * @param {string} [text]
   */
  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  /**
   * @param {string} tag
   * @param {Record<string, string | number>} [attrs]
   * @param {string} [text]
   */
  function createSvgEl(tag, attrs, text) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        el.setAttribute(k, String(v));
      }
    }
    if (text !== undefined) el.textContent = text;
    return el;
  }

  /** @param {HTMLElement} el */
  function clearEl(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function getActiveProject() {
    if (!Array.isArray(appState.projects)) return null;
    return appState.projects.find((p) => p.id === appState.activeProjectId) || appState.projects[0] || null;
  }

  function getActiveRoom() {
    const project = getActiveProject();
    if (!project || !Array.isArray(project.rooms)) return null;
    return project.rooms.find((r) => r.id === appState.activeRoomId) || project.rooms[0] || null;
  }

  function isLocalProvider(providerId) {
    const entry = appState.providers && appState.providers[providerId];
    return Boolean(entry && entry.isLocal);
  }

  /** @param {'rooms'|'target-map'|'killchain'|'atlas'} nextView */
  function setActiveView(nextView) {
    activeView = nextView;
    for (const tab of els.viewTabs) {
      const v = tab.getAttribute('data-view');
      tab.classList.toggle('active', v === activeView);
    }
    els.viewRooms.classList.toggle('hidden', activeView !== 'rooms');
    els.viewTargetMap.classList.toggle('hidden', activeView !== 'target-map');
    els.viewKillChain.classList.toggle('hidden', activeView !== 'killchain');
    els.viewAtlas.classList.toggle('hidden', activeView !== 'atlas');

    if (activeView === 'rooms') {
      renderSessionGrid();
    } else if (activeView === 'target-map') {
      renderTargetMap();
      vscode.postMessage({ type: 'refreshTargetMap' });
    } else if (activeView === 'killchain') {
      renderKillChain();
    } else if (activeView === 'atlas') {
      renderAtlas();
    }
  }

  /**
   * @param {string} raw
   * @returns {string[]}
   */
  function parseScopeEntries(raw) {
    return Array.from(new Set(String(raw || '').split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)));
  }

  function openProjectModal() {
    if (!els.projectModal) return;
    if (els.projectNameInput) els.projectNameInput.value = '';
    if (els.projectInScopeInput) els.projectInScopeInput.value = '';
    if (els.projectOutScopeInput) els.projectOutScopeInput.value = '';
    els.projectModal.classList.remove('hidden');
    if (els.projectNameInput) els.projectNameInput.focus();
  }

  function closeProjectModal() {
    if (els.projectModal) els.projectModal.classList.add('hidden');
  }

  function openScopeModal() {
    if (!els.scopeModal) return;
    const project = getActiveProject();
    const scope = (project && project.scope) || { inScope: [], outOfScope: [] };
    if (els.scopeModalProject) {
      els.scopeModalProject.textContent = project
        ? `Scope for "${project.name || project.id}" (comma or newline separated).`
        : 'Declare authorized in-scope and explicitly excluded out-of-scope targets.';
    }
    if (els.scopeInInput) {
      els.scopeInInput.value = Array.isArray(scope.inScope) ? scope.inScope.join('\n') : '';
    }
    if (els.scopeOutInput) {
      els.scopeOutInput.value = Array.isArray(scope.outOfScope) ? scope.outOfScope.join('\n') : '';
    }
    els.scopeModal.classList.remove('hidden');
    if (els.scopeInInput) els.scopeInInput.focus();
  }

  function closeScopeModal() {
    if (els.scopeModal) els.scopeModal.classList.add('hidden');
  }

  function openApiKeyModal(preselectProvider) {
    if (preselectProvider && Array.from(els.apikeyProvider.options).some((o) => o.value === preselectProvider)) {
      els.apikeyProvider.value = preselectProvider;
    }
    els.apikeyInput.value = '';
    renderApiKeyModal();
    els.apikeyModal.classList.remove('hidden');
    els.apikeyInput.focus();
  }

  function closeApiKeyModal() {
    els.apikeyModal.classList.add('hidden');
    els.apikeyInput.value = '';
  }

  /**
   * Opens the accessible in-DOM confirm dialog (works in both VS Code Webview and standalone browser).
   * @param {string} title
   * @param {string} message
   * @param {() => void} onConfirm
   */
  function requestConfirm(title, message, onConfirm) {
    if (!els.confirmModal || !els.confirmModalTitle || !els.confirmModalMessage) {
      onConfirm();
      return;
    }
    pendingConfirmAction = onConfirm;
    els.confirmModalTitle.textContent = title;
    els.confirmModalMessage.textContent = message;
    els.confirmModal.classList.remove('hidden');
    if (els.btnConfirmOk) els.btnConfirmOk.focus();
  }

  function closeConfirmModal() {
    pendingConfirmAction = null;
    if (els.confirmModal) els.confirmModal.classList.add('hidden');
  }

  function renderApiKeyModal() {
    clearEl(els.apikeyStatusList);
    const keyStatus = appState.keyStatus || {};
    const providers = appState.providers || {};
    for (const [id, info] of Object.entries(providers)) {
      if (!info || info.isLocal) continue;
      const hasKey = Boolean(keyStatus[id]);
      const item = createEl('div', 'apikey-status-item');
      item.appendChild(createEl('span', '', info.name || id));
      const pill = createEl(
        'span',
        'status-pill ' + (hasKey ? 'oracle-badge-on' : 'oracle-badge-off'),
        hasKey ? 'KEY SET' : 'UNSET'
      );
      item.appendChild(pill);
      els.apikeyStatusList.appendChild(item);
    }
  }

  function renderTopBar() {
    clearEl(els.projectSelect);
    const projects = Array.isArray(appState.projects) ? appState.projects : [];
    for (const proj of projects) {
      const opt = createEl('option', '', proj.name || proj.id);
      opt.setAttribute('value', proj.id);
      if (proj.id === appState.activeProjectId) opt.setAttribute('selected', 'selected');
      els.projectSelect.appendChild(opt);
    }

    clearEl(els.roomTabs);
    const project = getActiveProject();
    const rooms = project && Array.isArray(project.rooms) ? project.rooms : [];
    for (const room of rooms) {
      const wrap = createEl('div', 'room-tab-wrap' + (room.id === appState.activeRoomId ? ' active' : ''));
      const btn = createEl('button', 'room-tab', room.name || room.id);
      btn.setAttribute('type', 'button');
      btn.addEventListener('click', () => {
        vscode.postMessage({ type: 'selectRoom', roomId: room.id });
      });
      wrap.appendChild(btn);

      const closeBtn = createEl('button', 'room-tab-close', '×');
      closeBtn.setAttribute('type', 'button');
      closeBtn.setAttribute('title', `Close room "${room.name || room.id}"`);
      closeBtn.setAttribute('aria-label', `Close room ${room.name || room.id}`);
      closeBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        const hasHistory = Array.isArray(room.sessions) && room.sessions.some(
          (s) => Array.isArray(s.messages) && s.messages.length > 0
        );
        const doDelete = () => {
          vscode.postMessage({ type: 'deleteRoom', projectId: project ? project.id : '', roomId: room.id });
        };
        if (hasHistory) {
          requestConfirm(
            'CLOSE ROOM',
            `Close room "${room.name || room.id}" and discard its session history?`,
            doDelete
          );
        } else {
          doDelete();
        }
      });
      wrap.appendChild(closeBtn);
      els.roomTabs.appendChild(wrap);
    }

    const containerCount = Array.isArray(appState.containers) ? appState.containers.length : 0;
    els.statusContainers.textContent = `CONTAINERS: ${containerCount}`;
    const hostCount = (appState.targetMap && Array.isArray(appState.targetMap.hosts)) ? appState.targetMap.hosts.length : 0;
    if (els.statusTargets) {
      els.statusTargets.textContent = `TARGETS: ${hostCount}`;
    }
    const c = appState.customizations || { rules: 0, skills: 0, hasBrief: false, hooks: 0 };
    const hooksPart = c.hooks > 0 ? ` HOOKS:${c.hooks}` : '';
    els.statusCustomizations.textContent = `RULES:${c.rules || 0} SKILLS:${c.skills || 0}${hooksPart}`;

    if (els.btnEditScope) {
      const scope = (project && project.scope) || { inScope: [], outOfScope: [] };
      const inLen = Array.isArray(scope.inScope) ? scope.inScope.length : 0;
      const outLen = Array.isArray(scope.outOfScope) ? scope.outOfScope.length : 0;
      els.btnEditScope.title = `Edit engagement scope (${inLen} in-scope, ${outLen} out-of-scope)`;
    }

    renderOracleStatus();
  }

  function renderOracleStatus() {
    const o = appState.oracle || {};
    const halted = Boolean(o.halted);
    const posture = o.configured ? (o.enabled === false ? 'OFF' : (o.posture || 'ACTIVE')) : 'STANDALONE';
    const noise = Math.max(0, Math.min(100, Number(o.noiseScore || 0)));
    const cov = o.coverageStatus || (o.configured ? 'READY' : 'STANDALONE');
    const tier2On = Boolean(o.judgeEnabled);

    if (els.oraclePosture) {
      const active = Boolean(o.configured && o.enabled !== false);
      const hasRtAlerts = active && Array.isArray(o.runtimeAlerts) && o.runtimeAlerts.length > 0;
      const pendingAskCount = active ? Number(o.pendingApprovals || 0) : 0;
      const pendingAsk = pendingAskCount > 0 ? ` · ASK:${pendingAskCount}` : '';
      if (halted) {
        els.oraclePosture.textContent = 'ORACLE: HALTED';
        els.oraclePosture.title = o.haltReason ? `HALTED: ${o.haltReason}` : 'Emergency HALT active';
        els.oraclePosture.className = 'status-pill oracle-badge-danger';
      } else {
        els.oraclePosture.textContent = `ORACLE: ${String(posture).toUpperCase()}${hasRtAlerts ? ` · RT:${o.runtimeAlerts.length}!` : ''}${pendingAsk}`;
        els.oraclePosture.title = hasRtAlerts
          ? o.runtimeAlerts.join('\n')
          : (o.runtimeContainers > 0 ? `Runtime containers: ${o.runtimeContainers} (noise=${o.runtimeNoiseScore || 0})` : '');
        const badgeClass = hasRtAlerts
          ? 'oracle-badge-danger'
          : (pendingAskCount > 0 ? 'oracle-badge-warn' : (active ? 'oracle-badge-on' : 'oracle-badge-off'));
        els.oraclePosture.className = `status-pill ${badgeClass}`;
      }
    }
    if (els.btnHaltToggle) {
      els.btnHaltToggle.textContent = halted ? 'RESUME' : 'HALT';
      els.btnHaltToggle.className = halted ? 'btn-compact btn-halt-active' : 'btn-compact btn-halt';
      els.btnHaltToggle.title = halted
        ? `Resume operations (${o.haltReason || 'operator halt'})`
        : 'Emergency HALT: block Oracle evaluations and kill running MCP jobs';
      els.btnHaltToggle.setAttribute('aria-pressed', halted ? 'true' : 'false');
    }
    if (els.oracleNoiseLabel) {
      els.oracleNoiseLabel.textContent = `NOISE: ${noise}`;
    }
    if (els.oracleNoiseBar) {
      els.oracleNoiseBar.value = noise;
      const noiseLevelClass = noise >= 70 ? 'noise-high' : (noise >= 40 ? 'noise-mid' : 'noise-low');
      els.oracleNoiseBar.className = `oracle-noise-bar ${noiseLevelClass}`;
    }
    if (els.oracleCoverage) {
      els.oracleCoverage.textContent = `COV: ${String(cov).toUpperCase()}`;
    }
    if (els.oracleTier2) {
      els.oracleTier2.textContent = `TIER2: ${tier2On ? 'ON' : 'OFF'}`;
      els.oracleTier2.className = 'status-pill ' + (tier2On ? 'oracle-badge-on' : 'oracle-badge-off');
    }

    const noticeText = appState.notice || 'READY · ZERO TELEMETRY';
    els.statusNotice.textContent = noticeText;
    els.statusNotice.title = noticeText;
    els.statusNotice.classList.toggle('notice-halted', halted);
  }

  function renderOracleApprovals() {
    let banner = document.getElementById('oracle-approvals-banner');
    const approvals = Array.isArray(appState.oracleApprovals) ? appState.oracleApprovals : [];
    if (approvals.length === 0) {
      if (banner) {
        clearEl(banner);
        banner.classList.add('hidden');
      }
      return;
    }

    if (!banner) {
      banner = createEl('div', 'oracle-approvals-banner');
      banner.id = 'oracle-approvals-banner';
      const statusStrip = document.querySelector('.status-strip');
      if (statusStrip && statusStrip.parentNode) {
        statusStrip.parentNode.insertBefore(banner, statusStrip.nextSibling);
      } else {
        document.body.prepend(banner);
      }
    }

    clearEl(banner);
    banner.classList.remove('hidden');

    for (const appr of approvals) {
      if (!appr || typeof appr !== 'object') continue;
      const decisionId = String(appr.decision_id || '');
      const item = createEl('div', 'oracle-approval-item');
      const head = createEl('div', 'approval-header');
      const source = [
        appr.caller || 'external-agent',
        appr.agent_id ? `agent:${appr.agent_id}` : '',
        appr.container || ''
      ].filter(Boolean).join(' · ');
      head.appendChild(createEl('span', '', `ORACLE APPROVAL QUEUE · ${source}`));
      head.appendChild(createEl('span', 'mono', decisionId));
      item.appendChild(head);

      item.appendChild(createEl('div', 'approval-command', String(appr.command || '')));
      if (appr.reason) {
        item.appendChild(createEl('div', 'kc-detail', String(appr.reason)));
      }

      const actions = createEl('div', 'approval-actions');
      const approveBtn = createEl('button', 'btn-accent btn-compact', 'Approve');
      approveBtn.setAttribute('type', 'button');
      approveBtn.addEventListener('click', () => {
        vscode.postMessage({ type: 'decideOracleApproval', decisionId, decision: 'approve' });
      });
      const denyBtn = createEl('button', 'btn-danger btn-compact', 'Deny');
      denyBtn.setAttribute('type', 'button');
      denyBtn.addEventListener('click', () => {
        vscode.postMessage({ type: 'decideOracleApproval', decisionId, decision: 'deny' });
      });
      actions.appendChild(approveBtn);
      actions.appendChild(denyBtn);
      item.appendChild(actions);
      banner.appendChild(item);
    }
  }

  /**
   * Renders a message body safely via DOM nodes (zero innerHTML), turning fenced code blocks
   * in assistant responses into interactive Copy + Run blocks.
   * @param {string} content
   * @param {string} sessionId
   * @param {string} role
   * @returns {HTMLElement}
   */
  function renderMessageBody(content, sessionId, role) {
    const body = createEl('div', 'msg-body');
    const text = String(content || '');
    if (role !== 'assistant' || !text.includes('```')) {
      body.textContent = text;
      return body;
    }

    const fenceRe = /```([a-zA-Z0-9_-]*)[ \t]*\r?\n([\s\S]*?)```/g;
    let lastIdx = 0;
    let match;
    let foundFence = false;

    while ((match = fenceRe.exec(text)) !== null) {
      foundFence = true;
      const before = text.slice(lastIdx, match.index);
      if (before.trim()) {
        body.appendChild(createEl('div', 'msg-text', before.replace(/^\n+|\n+$/g, '')));
      }

      const lang = (match[1] || '').trim().toLowerCase();
      const code = match[2].replace(/\n$/, '');

      const block = createEl('div', 'code-block');
      const header = createEl('div', 'code-block-header');
      header.appendChild(createEl('span', '', lang || 'code'));

      const actions = createEl('div', 'code-block-actions');
      const copyBtn = createEl('button', 'btn-compact', 'Copy');
      copyBtn.setAttribute('type', 'button');
      /** @type {any} */
      let copyTimer = null;
      copyBtn.addEventListener('click', () => {
        const showStatus = (label) => {
          copyBtn.textContent = label;
          if (copyTimer) clearTimeout(copyTimer);
          copyTimer = setTimeout(() => {
            copyBtn.textContent = 'Copy';
            copyTimer = null;
          }, 1200);
        };
        const fallbackCopy = () => {
          try {
            const ta = document.createElement('textarea');
            ta.value = code;
            ta.setAttribute('readonly', 'readonly');
            ta.className = 'sr-only-copy';
            document.body.appendChild(ta);
            ta.select();
            const ok = typeof document.execCommand === 'function' && document.execCommand('copy') === true;
            document.body.removeChild(ta);
            showStatus(ok ? 'Copied' : 'Copy failed');
          } catch (_) {
            showStatus('Copy failed');
          }
        };
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          navigator.clipboard.writeText(code)
            .then(() => showStatus('Copied'))
            .catch(() => fallbackCopy());
        } else {
          fallbackCopy();
        }
      });
      actions.appendChild(copyBtn);

      const isShell = !lang || ['bash', 'sh', 'zsh', 'shell', 'cmd'].includes(lang);
      if (isShell && code.trim()) {
        const runBtn = createEl('button', 'btn-accent btn-compact', 'Run');
        runBtn.setAttribute('type', 'button');
        runBtn.setAttribute('title', 'Evaluate via Guardrails/Oracle and execute in session container');
        runBtn.addEventListener('click', () => {
          vscode.postMessage({ type: 'runCommand', sessionId, command: code });
        });
        actions.appendChild(runBtn);
      }

      header.appendChild(actions);
      block.appendChild(header);
      block.appendChild(createEl('pre', 'code-block-pre', code));
      body.appendChild(block);

      lastIdx = fenceRe.lastIndex;
    }

    if (!foundFence) {
      body.textContent = text;
      return body;
    }

    const tail = text.slice(lastIdx);
    if (tail.trim()) {
      body.appendChild(createEl('div', 'msg-text', tail.replace(/^\n+|\n+$/g, '')));
    }
    return body;
  }

  /**
   * Returns normalized containers sorted with running containers first.
   * @returns {Array<{ name: string, status: string, running: boolean }>}
   */
  function getSortedContainers() {
    const raw = Array.isArray(appState.containers) ? appState.containers : [];
    const list = raw
      .map((c) => {
        if (typeof c === 'string') return { name: c, status: '', running: false };
        if (!c || typeof c !== 'object') return null;
        const name = String(c.name || c.id || '').trim();
        if (!name) return null;
        const status = String(c.status || c.state || '');
        const lower = status.toLowerCase();
        return { name, status, running: lower.includes('running') || lower.startsWith('up') };
      })
      .filter(Boolean);
    list.sort((a, b) => Number(b.running) - Number(a.running) || a.name.localeCompare(b.name));
    return /** @type {Array<{ name: string, status: string, running: boolean }>} */ (list);
  }

  /**
   * Synchronizes a `<select>` element's options and selected value only when changed,
   * preserving open dropdown state when identical.
   * @param {HTMLSelectElement} sel
   * @param {Array<{ value: string, label: string, title?: string }>} options
   * @param {string} selectedValue
   */
  function syncSelectOptions(sel, options, selectedValue) {
    const optsKey = options.map((o) => `${o.value}\0${o.label}\0${o.title || ''}`).join('\n');
    if (sel.dataset.optsKey !== optsKey) {
      clearEl(sel);
      for (const o of options) {
        const opt = createEl('option', '', o.label);
        opt.setAttribute('value', o.value);
        if (o.title) opt.setAttribute('title', o.title);
        if (o.value === selectedValue) opt.setAttribute('selected', 'selected');
        sel.appendChild(opt);
      }
      sel.dataset.optsKey = optsKey;
    }
    if (sel.value !== selectedValue && document.activeElement !== sel) {
      sel.value = selectedValue;
    }
  }

  /**
   * Builds a stable comparison key for a session message.
   * @param {any} msg
   * @returns {string}
   */
  function getMessageKey(msg) {
    if (!msg || typeof msg !== 'object') return '';
    return `${msg.timestamp || ''}|${msg.role || ''}|${String(msg.content || '').slice(0, 40)}`;
  }

  /**
   * Builds a `.msg-card` DOM node for a single session message.
   * @param {any} msg
   * @param {string} sessionId
   * @returns {HTMLElement}
   */
  function createMessageCard(msg, sessionId) {
    const role = msg.role || 'assistant';
    const card = createEl('article', `msg-card role-${role}`);
    const meta = createEl('div', 'msg-meta');
    meta.appendChild(createEl('span', '', role));
    if (msg.timestamp) {
      meta.appendChild(createEl('span', '', String(msg.timestamp).slice(11, 19)));
    }
    card.appendChild(meta);
    card.appendChild(renderMessageBody(msg.content || '', sessionId, role));
    /** @type {any} */ (card)._msgFullKey = `${msg.timestamp || ''}\0${role}\0${msg.content || ''}`;
    return card;
  }

  /**
   * Creates the keyed DOM shell for a `.session-pane` once; subsequent updates mutate only changed parts.
   * @param {any} session
   * @returns {HTMLElement}
   */
  function createSessionPane(session) {
    const pane = createEl('section', 'session-pane');
    pane.setAttribute('data-session-id', session.id);

    const header = createEl('header', 'session-header');
    const topRow = createEl('div', 'session-header-row');
    const titleGroup = createEl('div', 'session-controls');
    const titleEl = createEl('span', 'session-title');
    const containerPill = createEl('span', 'status-pill mono hidden');
    titleGroup.appendChild(titleEl);
    titleGroup.appendChild(containerPill);
    topRow.appendChild(titleGroup);

    const badgeGroup = createEl('div', 'session-controls');
    const opsecBadge = createEl('span', 'opsec-badge');
    const taintPill = createEl('span', 'opsec-badge taint-badge hidden');
    const modeBadge = createEl('span', 'mode-badge');
    const closeSessBtn = createEl('button', 'btn-icon', '×');
    closeSessBtn.setAttribute('type', 'button');
    closeSessBtn.addEventListener('click', () => {
      const cur = /** @type {any} */ (pane)._session;
      if (!cur) return;
      const hasHistory = Array.isArray(cur.messages) && cur.messages.length > 0;
      const doDelete = () => {
        vscode.postMessage({ type: 'deleteSession', sessionId: cur.id });
      };
      if (hasHistory) {
        requestConfirm(
          'CLOSE SESSION',
          `Close session "${cur.title || cur.id}" and discard ${cur.messages.length} message(s)?`,
          doDelete
        );
      } else {
        doDelete();
      }
    });
    badgeGroup.appendChild(opsecBadge);
    badgeGroup.appendChild(taintPill);
    badgeGroup.appendChild(modeBadge);
    badgeGroup.appendChild(closeSessBtn);
    topRow.appendChild(badgeGroup);
    header.appendChild(topRow);

    const controlsRow = createEl('div', 'session-controls');

    const containerSel = /** @type {HTMLSelectElement} */ (createEl('select', 'session-select'));
    containerSel.setAttribute('aria-label', 'Container');
    containerSel.setAttribute('title', 'Target AITS execution container for this session');
    containerSel.addEventListener('change', () => {
      const cur = /** @type {any} */ (pane)._session;
      if (!cur) return;
      vscode.postMessage({
        type: 'updateSessionSettings',
        sessionId: cur.id,
        patch: { container: containerSel.value }
      });
    });
    controlsRow.appendChild(containerSel);

    const providerSel = /** @type {HTMLSelectElement} */ (createEl('select', 'session-select'));
    providerSel.setAttribute('aria-label', 'LLM Provider');
    providerSel.addEventListener('change', () => {
      const cur = /** @type {any} */ (pane)._session;
      if (!cur) return;
      const nextProvider = providerSel.value;
      const probe = appState.probedModels && appState.probedModels[nextProvider];
      const pInfo = appState.providers[nextProvider];
      const firstProbed = probe && Array.isArray(probe.models) && probe.models[0];
      const defaultModel = firstProbed || (pInfo && pInfo.defaultModel) || cur.model || '';
      vscode.postMessage({
        type: 'updateSessionSettings',
        sessionId: cur.id,
        patch: { provider: nextProvider, model: defaultModel }
      });
      vscode.postMessage({ type: 'probeModels', provider: nextProvider, sessionId: cur.id });
    });
    controlsRow.appendChild(providerSel);

    const modelSel = /** @type {HTMLSelectElement} */ (createEl('select', 'session-select'));
    modelSel.setAttribute('aria-label', 'Model');
    modelSel.addEventListener('change', () => {
      const cur = /** @type {any} */ (pane)._session;
      if (!cur) return;
      vscode.postMessage({
        type: 'updateSessionSettings',
        sessionId: cur.id,
        patch: { model: modelSel.value }
      });
    });
    controlsRow.appendChild(modelSel);

    const probeBtn = createEl('button', 'btn-probe', '↻');
    probeBtn.setAttribute('type', 'button');
    probeBtn.addEventListener('click', () => {
      const cur = /** @type {any} */ (pane)._session;
      if (!cur) return;
      vscode.postMessage({ type: 'probeModels', provider: cur.provider, sessionId: cur.id });
    });
    controlsRow.appendChild(probeBtn);

    const modeSel = /** @type {HTMLSelectElement} */ (createEl('select', 'session-select'));
    modeSel.setAttribute('aria-label', 'Execution Mode');
    modeSel.setAttribute('title', 'Execution guardrail mode: PLAN (read-only), ASK (approve each command), AUTO (in-scope auto-exec), BYPASS (skip approval except hard safety floor & Oracle)');
    modeSel.addEventListener('change', () => {
      const cur = /** @type {any} */ (pane)._session;
      if (!cur) return;
      vscode.postMessage({
        type: 'updateSessionSettings',
        sessionId: cur.id,
        patch: { mode: modeSel.value }
      });
    });
    controlsRow.appendChild(modeSel);

    const personaSel = /** @type {HTMLSelectElement} */ (createEl('select', 'session-select'));
    personaSel.setAttribute('aria-label', 'Persona');
    personaSel.addEventListener('change', () => {
      const cur = /** @type {any} */ (pane)._session;
      if (!cur) return;
      vscode.postMessage({
        type: 'updateSessionSettings',
        sessionId: cur.id,
        patch: { persona: personaSel.value }
      });
    });
    controlsRow.appendChild(personaSel);

    header.appendChild(controlsRow);
    const personaHint = createEl('div', 'persona-hint hidden');
    header.appendChild(personaHint);
    pane.appendChild(header);

    const feed = createEl('div', 'session-messages');
    pane.appendChild(feed);

    const approvalsStack = createEl('div', 'session-approvals-stack hidden');
    pane.appendChild(approvalsStack);

    const composer = createEl('form', 'session-composer');
    const input = /** @type {HTMLTextAreaElement} */ (createEl('textarea', 'session-input'));
    const sendBtn = createEl('button', 'btn-accent btn-compact', 'Send');
    sendBtn.setAttribute('type', 'submit');

    composer.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const cur = /** @type {any} */ (pane)._session;
      if (!cur) return;
      const prompt = input.value.trim();
      if (!prompt) return;
      input.value = '';
      if (!Array.isArray(cur.messages)) cur.messages = [];
      const prevLen = cur.messages.length;
      const prevLastMsg = prevLen > 0 ? cur.messages[prevLen - 1] : null;
      const prevLastKey = getMessageKey(prevLastMsg);
      cur.messages.push({
        role: 'user',
        content: prompt,
        timestamp: new Date().toISOString()
      });
      optimisticBusy.set(cur.id, {
        prevLastKey,
        prevLen: prevLen + 1,
        prompt,
        submittedAt: Date.now()
      });
      renderSessionGrid();
      vscode.postMessage({ type: 'sendPrompt', sessionId: cur.id, prompt });
    });

    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && !ev.shiftKey) {
        ev.preventDefault();
        composer.requestSubmit();
      }
    });

    composer.appendChild(input);
    composer.appendChild(sendBtn);
    pane.appendChild(composer);

    /** @type {any} */ (pane)._refs = {
      titleEl,
      containerPill,
      opsecBadge,
      taintPill,
      modeBadge,
      closeSessBtn,
      containerSel,
      providerSel,
      modelSel,
      probeBtn,
      modeSel,
      personaSel,
      personaHint,
      feed,
      approvalsStack,
      input,
      busyEl: null
    };
    return pane;
  }

  /**
   * Incrementally patches an existing `.session-pane` DOM node without recreating `<select>` or `<textarea>` elements.
   * @param {HTMLElement} pane
   * @param {any} session
   * @param {{ providerKeys: string[], modes: string[], personaKeys: string[], sortedContainers: Array<{ name: string, status: string, running: boolean }> }} ctx
   * @param {boolean} isNewPane
   */
  function updateSessionPane(pane, session, ctx, isNewPane) {
    /** @type {any} */ (pane)._session = session;
    const r = /** @type {any} */ (pane)._refs;

    // 1. Title, container pill, OPSEC/taint/mode badges
    const titleText = session.title || session.name || session.id;
    if (r.titleEl.textContent !== titleText) r.titleEl.textContent = titleText;

    if (session.container) {
      if (r.containerPill.textContent !== session.container) r.containerPill.textContent = session.container;
      r.containerPill.classList.remove('hidden');
    } else {
      r.containerPill.classList.add('hidden');
    }

    const local = isLocalProvider(session.provider);
    let opsecLabel;
    let opsecClass;
    if (local) {
      const loopbackMap = appState.localProviderLoopback || {};
      const isLoopback = loopbackMap[session.provider] !== false;
      opsecLabel = isLoopback ? 'LOCAL · AIR-GAP' : 'REMOTE · SELF-HOSTED';
      opsecClass = isLoopback ? 'badge-local' : 'badge-cloud';
    } else {
      const isRedacted = appState.redactCloud !== false;
      opsecLabel = isRedacted ? 'CLOUD · REDACTED' : 'CLOUD · UNREDACTED';
      opsecClass = isRedacted ? 'badge-cloud' : 'badge-danger';
    }
    const nextOpsecClass = `opsec-badge ${opsecClass}`;
    if (r.opsecBadge.className !== nextOpsecClass) r.opsecBadge.className = nextOpsecClass;
    if (r.opsecBadge.textContent !== opsecLabel) r.opsecBadge.textContent = opsecLabel;

    const taintInfo = appState.sessionTaints && appState.sessionTaints[session.id];
    if (taintInfo && Number(taintInfo.count || 0) > 0) {
      const taintLabel = `TAINTED:${taintInfo.count}`;
      const idsPreview = Array.isArray(taintInfo.ids) ? taintInfo.ids.slice(-5).join(', ') : '';
      const taintTitle = `CaMeL untrusted tool outputs tracked (${taintInfo.count}): ${idsPreview}`;
      if (r.taintPill.textContent !== taintLabel) r.taintPill.textContent = taintLabel;
      if (r.taintPill.getAttribute('title') !== taintTitle) r.taintPill.setAttribute('title', taintTitle);
      r.taintPill.classList.remove('hidden');
    } else {
      r.taintPill.classList.add('hidden');
    }

    const modeLabel = (session.mode || 'ask').toUpperCase();
    if (r.modeBadge.textContent !== modeLabel) r.modeBadge.textContent = modeLabel;

    const closeTitle = `Close session "${session.title || session.id}"`;
    if (r.closeSessBtn.getAttribute('title') !== closeTitle) {
      r.closeSessBtn.setAttribute('title', closeTitle);
      r.closeSessBtn.setAttribute('aria-label', `Close session ${session.title || session.id}`);
    }

    // 2. Selectors (options updated only when list actually changes)
    const { providerKeys, modes, personaKeys, sortedContainers } = ctx;
    const knownNames = new Set(sortedContainers.map((c) => c.name));
    /** @type {Array<{ value: string, label: string, title?: string }>} */
    const containerOpts = [];
    if (sortedContainers.length === 0 && !session.container) {
      containerOpts.push({ value: '', label: '(no container)' });
    } else {
      if (!session.container) {
        const defaultRunning = sortedContainers.find((c) => c.running) || sortedContainers[0];
        containerOpts.push({ value: '', label: defaultRunning ? `auto (${defaultRunning.name})` : '(no container)' });
      }
      if (session.container && !knownNames.has(session.container)) {
        containerOpts.push({ value: session.container, label: session.container });
      }
      for (const c of sortedContainers) {
        containerOpts.push({
          value: c.name,
          label: c.running || !c.status ? c.name : `${c.name} (${c.status})`
        });
      }
    }
    syncSelectOptions(r.containerSel, containerOpts, session.container || '');

    const providerOpts = providerKeys.map((pk) => {
      const pInfo = appState.providers[pk];
      return {
        value: pk,
        label: (pInfo && (pInfo.name || pInfo.label)) ? (pInfo.name || pInfo.label) : pk
      };
    });
    syncSelectOptions(r.providerSel, providerOpts, session.provider || '');

    const probeEntry = (appState.probedModels && appState.probedModels[session.provider]) || null;
    const pInfo = appState.providers && appState.providers[session.provider];
    /** @type {string[]} */
    const modelOptions = [];
    if (probeEntry && Array.isArray(probeEntry.models)) {
      for (const m of probeEntry.models) {
        if (m && !modelOptions.includes(m)) modelOptions.push(m);
      }
    }
    if (session.model && !modelOptions.includes(session.model)) {
      modelOptions.unshift(session.model);
    }
    if (modelOptions.length === 0 && pInfo && pInfo.defaultModel) {
      modelOptions.push(pInfo.defaultModel);
    }
    const modelTitle = probeEntry && probeEntry.live
      ? `Live models probed from ${session.provider}`
      : (probeEntry && probeEntry.error
        ? `Probe note: ${probeEntry.error}`
        : 'Click ↻ to probe live models from this provider');
    if (r.modelSel.getAttribute('title') !== modelTitle) r.modelSel.setAttribute('title', modelTitle);
    syncSelectOptions(r.modelSel, modelOptions.map((m) => ({ value: m, label: m })), session.model || '');

    const probeTitle = probeEntry && probeEntry.error
      ? `Probe models (${probeEntry.error})`
      : `Probe live available models from ${session.provider}`;
    if (r.probeBtn.getAttribute('title') !== probeTitle) r.probeBtn.setAttribute('title', probeTitle);

    syncSelectOptions(r.modeSel, modes.map((m) => ({ value: m, label: m.toUpperCase() })), session.mode || 'ask');

    const activePersonaObj = (appState.personas && appState.personas[session.persona]) || null;
    const personaTooltip = activePersonaObj && activePersonaObj.description
      ? `${activePersonaObj.name || session.persona}: ${activePersonaObj.description}`
      : 'Select AI assistant persona (Operator = direct execution, Mentor = guided explanations, Stealth = OPSEC-first low noise)';
    if (r.personaSel.getAttribute('title') !== personaTooltip) r.personaSel.setAttribute('title', personaTooltip);
    const personaOpts = personaKeys.map((pe) => {
      const peObj = appState.personas && appState.personas[pe];
      return {
        value: pe,
        label: (peObj && peObj.name ? peObj.name : pe).toUpperCase(),
        title: peObj && peObj.description ? peObj.description : ''
      };
    });
    syncSelectOptions(r.personaSel, personaOpts, session.persona || 'operator');

    const hintParts = [];
    if (activePersonaObj && activePersonaObj.description) {
      hintParts.push(`${(activePersonaObj.name || session.persona).toUpperCase()}: ${activePersonaObj.description}`);
    }
    if (probeEntry && probeEntry.live) {
      hintParts.push(`MODELS: ${probeEntry.models.length} LIVE`);
    } else if (probeEntry && probeEntry.error) {
      hintParts.push(`MODELS: ${probeEntry.error}`);
    }
    if (hintParts.length > 0) {
      const hintText = hintParts.join(' · ');
      if (r.personaHint.textContent !== hintText) r.personaHint.textContent = hintText;
      r.personaHint.classList.remove('hidden');
    } else {
      r.personaHint.classList.add('hidden');
    }

    // 3. Keyed incremental message feed patching
    const feed = r.feed;
    const atBottom = isNewPane || (feed.scrollHeight - feed.scrollTop - feed.clientHeight) <= 24;
    const messages = Array.isArray(session.messages) ? session.messages : [];
    const serverBusy = Array.isArray(appState.busySessions) && appState.busySessions.includes(session.id);
    const isBusy = serverBusy || optimisticBusy.has(session.id);
    let feedChanged = false;

    const existingEmpty = feed.querySelector(':scope > .empty-state');
    const existingCards = Array.from(feed.querySelectorAll(':scope > .msg-card'));

    if (messages.length === 0) {
      for (const card of existingCards) {
        feed.removeChild(card);
        feedChanged = true;
      }
      if (!existingEmpty) {
        feed.insertBefore(
          createEl('div', 'empty-state', 'Session ready. Enter an engagement objective, command request, or /oracle status below.'),
          r.busyEl && r.busyEl.parentNode === feed ? r.busyEl : null
        );
        feedChanged = true;
      }
    } else {
      if (existingEmpty) {
        feed.removeChild(existingEmpty);
        feedChanged = true;
      }
      /** @type {Map<string, HTMLElement[]>} */
      const pool = new Map();
      for (const card of existingCards) {
        const k = /** @type {any} */ (card)._msgFullKey || '';
        let queue = pool.get(k);
        if (!queue) {
          queue = [];
          pool.set(k, queue);
        }
        queue.push(/** @type {HTMLElement} */ (card));
      }

      /** @type {HTMLElement[]} */
      const nextCards = [];
      for (const msg of messages) {
        const role = msg.role || 'assistant';
        const fullKey = `${msg.timestamp || ''}\0${role}\0${msg.content || ''}`;
        const queue = pool.get(fullKey);
        if (queue && queue.length > 0) {
          nextCards.push(/** @type {HTMLElement} */ (queue.shift()));
        } else {
          nextCards.push(createMessageCard(msg, session.id));
          feedChanged = true;
        }
      }

      for (const queue of pool.values()) {
        for (const leftover of queue) {
          if (leftover.parentNode === feed) {
            feed.removeChild(leftover);
            feedChanged = true;
          }
        }
      }

      for (let i = 0; i < nextCards.length; i += 1) {
        const desired = nextCards[i];
        const currentAtSlot = feed.children[i];
        if (currentAtSlot !== desired) {
          feed.insertBefore(desired, currentAtSlot || null);
          feedChanged = true;
        }
      }
    }

    if (isBusy) {
      if (!r.busyEl) {
        r.busyEl = createEl('div', 'session-busy', 'PROCESSING...');
      }
      if (r.busyEl.parentNode !== feed || feed.lastElementChild !== r.busyEl) {
        feed.appendChild(r.busyEl);
        feedChanged = true;
      }
    } else if (r.busyEl && r.busyEl.parentNode === feed) {
      feed.removeChild(r.busyEl);
      feedChanged = true;
    }

    if (isNewPane || (atBottom && feedChanged)) {
      feed.scrollTop = feed.scrollHeight;
    }

    // 4. Approval banner stack (rebuild only when pending list changes)
    const rawPending = appState.pendingApprovals && appState.pendingApprovals[session.id];
    const pendingList = Array.isArray(rawPending) ? rawPending : (rawPending ? [rawPending] : []);
    const apprKey = pendingList.map((p) => `${p.id}|${p.oracleDecisionId || ''}|${p.oracleAsk ? 1 : 0}|${p.outOfScope ? 1 : 0}|${p.command || ''}|${p.reason || ''}`).join('\n');
    if (r.approvalsStack.dataset.apprKey !== apprKey) {
      r.approvalsStack.dataset.apprKey = apprKey;
      clearEl(r.approvalsStack);
      if (pendingList.length === 0) {
        r.approvalsStack.classList.add('hidden');
      } else {
        r.approvalsStack.classList.remove('hidden');
        for (const pending of pendingList) {
          const bar = createEl('div', 'approval-bar');
          const barHead = createEl('div', 'approval-header');
          const headLabel = pending.oracleAsk
            ? `ORACLE ASK · ${pending.container || 'container'}`
            : `APPROVAL REQUIRED · ${pending.container || 'container'}`;
          barHead.appendChild(createEl('span', '', headLabel));
          const rightTag = pending.oracleDecisionId
            ? `${pending.mode ? pending.mode.toUpperCase() : 'ASK'} · ${pending.oracleDecisionId}`
            : (pending.mode ? pending.mode.toUpperCase() : 'ASK');
          barHead.appendChild(createEl('span', 'mono', rightTag));
          bar.appendChild(barHead);

          bar.appendChild(createEl('div', 'approval-command', pending.command || ''));

          if (pending.outOfScope) {
            bar.appendChild(createEl('div', 'approval-warning', `SCOPE WARNING: ${pending.reason || 'Target outside declared scope'}`));
          } else if (pending.reason) {
            bar.appendChild(createEl('div', 'kc-detail', pending.reason));
          }

          const actions = createEl('div', 'approval-actions');
          const approveBtn = createEl('button', 'btn-accent btn-compact', 'Approve & Exec');
          approveBtn.setAttribute('type', 'button');
          approveBtn.addEventListener('click', () => {
            vscode.postMessage({ type: 'approveCommand', approvalId: pending.id, sessionId: session.id });
          });
          const denyBtn = createEl('button', 'btn-danger btn-compact', 'Deny');
          denyBtn.setAttribute('type', 'button');
          denyBtn.addEventListener('click', () => {
            vscode.postMessage({ type: 'denyCommand', approvalId: pending.id, sessionId: session.id });
          });
          actions.appendChild(approveBtn);
          actions.appendChild(denyBtn);
          bar.appendChild(actions);
          r.approvalsStack.appendChild(bar);
        }
      }
    }

    // 5. Composer placeholder (never recreates <textarea>)
    const placeholder = `Prompt ${session.title || session.name || 'session'}...`;
    if (r.input.getAttribute('placeholder') !== placeholder) {
      r.input.setAttribute('placeholder', placeholder);
    }
  }

  function renderSessionGrid() {
    const room = getActiveRoom();
    const sessions = room && Array.isArray(room.sessions) ? room.sessions : [];

    els.sessionGrid.className = 'session-grid';
    if (sessions.length >= 5) {
      els.sessionGrid.classList.add('cols-many');
    } else {
      const cols = Math.min(Math.max(sessions.length, 1), 4);
      els.sessionGrid.classList.add(`cols-${cols}`);
    }

    /** @type {Map<string, HTMLElement>} */
    const existingById = new Map();
    for (const oldPane of Array.from(els.sessionGrid.querySelectorAll(':scope > .session-pane'))) {
      const sid = oldPane.getAttribute('data-session-id');
      if (sid) existingById.set(sid, /** @type {HTMLElement} */ (oldPane));
    }

    if (sessions.length === 0) {
      for (const oldPane of existingById.values()) {
        els.sessionGrid.removeChild(oldPane);
      }
      if (!els.sessionGrid.querySelector(':scope > .empty-state')) {
        els.sessionGrid.appendChild(createEl('div', 'empty-state', 'No active sessions in this room. Click + SESSION to spawn a parallel operator pane.'));
      }
      return;
    }

    const emptyNode = els.sessionGrid.querySelector(':scope > .empty-state');
    if (emptyNode) {
      els.sessionGrid.removeChild(emptyNode);
    }

    const desiredIds = new Set(sessions.map((s) => s.id));
    for (const [sid, oldPane] of existingById.entries()) {
      if (!desiredIds.has(sid)) {
        els.sessionGrid.removeChild(oldPane);
        existingById.delete(sid);
      }
    }

    const ctx = {
      providerKeys: Object.keys(appState.providers || {}),
      modes: Array.isArray(appState.modes) ? appState.modes : ['plan', 'ask', 'auto', 'bypass'],
      personaKeys: Object.keys(appState.personas || { operator: {}, mentor: {}, stealth: {} }),
      sortedContainers: getSortedContainers()
    };

    for (let i = 0; i < sessions.length; i += 1) {
      const session = sessions[i];
      let pane = existingById.get(session.id);
      const isNewPane = !pane;
      if (!pane) {
        pane = createSessionPane(session);
      }
      updateSessionPane(pane, session, ctx, isNewPane);
      const currentChild = els.sessionGrid.children[i];
      if (currentChild !== pane) {
        els.sessionGrid.insertBefore(pane, currentChild || null);
      }
    }
  }

  function renderTargetMap() {
    const tmap = appState.targetMap || { subnets: [], hosts: [], edges: [], creds: [], stats: {} };
    const stats = tmap.stats || {};
    const subnets = Array.isArray(tmap.subnets) ? tmap.subnets : [];
    const hosts = Array.isArray(tmap.hosts) ? tmap.hosts : [];
    const edges = Array.isArray(tmap.edges) ? tmap.edges : [];
    const creds = Array.isArray(tmap.creds) ? tmap.creds : [];

    els.tmapStatSubnets.textContent = `SUBNETS: ${stats.subnetCount || subnets.length}`;
    els.tmapStatHosts.textContent = `HOSTS: ${stats.hostCount || hosts.length}`;
    els.tmapStatCompromised.textContent = `FOOTHOLD/COMPROMISED: ${stats.compromisedCount || 0}`;
    els.tmapStatCreds.textContent = `CREDS: ${stats.credCount || creds.length}`;
    els.tmapStatNoise.textContent = `PEAK NOISE: ${stats.maxNoise || 0}`;

    if (hosts.length > 0 && (!selectedTargetId || !hosts.some((h) => h.id === selectedTargetId))) {
      selectedTargetId = hosts[0].id;
    } else if (hosts.length === 0) {
      selectedTargetId = null;
    }

    // 1. Render interactive SVG Target Topology
    clearEl(els.tmapSvgWrap);
    if (hosts.length === 0) {
      els.tmapSvgWrap.appendChild(
        createEl(
          'div',
          'empty-state',
          'No target hosts discovered yet. Run scans via AITS Core / Trace, add hosts with aits-hist, record Kill-Chain nodes, or add a target manually on the right.'
        )
      );
    } else {
      const nodeW = 200;
      const nodeH = 74;
      const colGap = 24;
      const rowGap = 22;
      const maxCols = 3;
      const egressX = 24;
      const egressW = 136;
      const egressH = 58;
      const subnetStartX = egressX + egressW + 64;

      /** @type {Map<string, { cx: number, cy: number, leftX: number, rightX: number }>} */
      const coords = new Map();
      let curY = 24;
      let maxWidth = subnetStartX + nodeW + 60;

      /** @type {Array<{ cidr: string, x: number, y: number, w: number, h: number, hostBoxes: Array<{ host: any, x: number, y: number }> }>} */
      const layoutSubnets = [];

      for (const subnet of subnets) {
        const sHosts = Array.isArray(subnet.hosts) ? subnet.hosts : [];
        const cols = Math.min(Math.max(sHosts.length, 1), maxCols);
        const rows = Math.ceil(sHosts.length / maxCols);
        const boxW = cols * nodeW + (cols - 1) * colGap + 32;
        const boxH = 38 + rows * nodeH + Math.max(0, rows - 1) * rowGap + 18;
        const hostBoxes = [];
        for (let i = 0; i < sHosts.length; i += 1) {
          const r = Math.floor(i / maxCols);
          const c = i % maxCols;
          const nx = subnetStartX + 16 + c * (nodeW + colGap);
          const ny = curY + 34 + r * (nodeH + rowGap);
          hostBoxes.push({ host: sHosts[i], x: nx, y: ny });
          coords.set(sHosts[i].id, {
            cx: nx + nodeW / 2,
            cy: ny + nodeH / 2,
            leftX: nx,
            rightX: nx + nodeW
          });
        }
        layoutSubnets.push({ cidr: subnet.cidr, x: subnetStartX, y: curY, w: boxW, h: boxH, hostBoxes });
        maxWidth = Math.max(maxWidth, subnetStartX + boxW + 32);
        curY += boxH + 24;
      }

      const svgHeight = Math.max(curY + 16, 260);
      const egressY = Math.max(24, Math.floor((svgHeight - egressH) / 2));
      coords.set('attacker_egress', {
        cx: egressX + egressW / 2,
        cy: egressY + egressH / 2,
        leftX: egressX,
        rightX: egressX + egressW
      });

      const svg = createSvgEl('svg', {
        class: 'tmap-svg',
        width: maxWidth,
        height: svgHeight,
        viewBox: `0 0 ${maxWidth} ${svgHeight}`
      });

      // Draw subnet groups first
      for (const sub of layoutSubnets) {
        svg.appendChild(createSvgEl('rect', {
          class: 'svg-subnet-box',
          x: sub.x,
          y: sub.y,
          width: sub.w,
          height: sub.h
        }));
        svg.appendChild(createSvgEl('text', {
          class: 'svg-subnet-label',
          x: sub.x + 12,
          y: sub.y + 20
        }, `SUBNET ${sub.cidr} (${sub.hostBoxes.length})`));
      }

      // Draw edges
      for (const edge of edges) {
        const from = coords.get(edge.from);
        const to = coords.get(edge.to);
        if (!from || !to) continue;
        const x1 = from.rightX;
        const y1 = from.cy;
        const x2 = to.leftX;
        const y2 = to.cy;
        const midX = Math.round((x1 + x2) / 2);
        const d = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
        svg.appendChild(createSvgEl('path', {
          class: `svg-edge edge-${edge.kind || 'direct'}`,
          d
        }));
        if (edge.label) {
          svg.appendChild(createSvgEl('text', {
            class: 'svg-edge-label',
            x: midX,
            y: Math.round((y1 + y2) / 2) - 4,
            'text-anchor': 'middle'
          }, String(edge.label).slice(0, 14)));
        }
      }

      // Draw Egress anchor node
      const egressG = createSvgEl('g', { class: 'svg-node status-egress' });
      egressG.appendChild(createSvgEl('rect', {
        class: 'svg-node-box',
        x: egressX,
        y: egressY,
        width: egressW,
        height: egressH
      }));
      egressG.appendChild(createSvgEl('text', {
        class: 'svg-node-title',
        x: egressX + 10,
        y: egressY + 23
      }, 'OPERATOR EGRESS'));
      egressG.appendChild(createSvgEl('text', {
        class: 'svg-node-meta',
        x: egressX + 10,
        y: egressY + 41
      }, 'VPN / AITS CORE'));
      svg.appendChild(egressG);

      // Draw Target Host nodes
      for (const sub of layoutSubnets) {
        for (const item of sub.hostBoxes) {
          const h = item.host;
          const isSelected = h.id === selectedTargetId;
          const selectHost = () => {
            selectedTargetId = h.id;
            renderTargetMap();
          };
          const g = createSvgEl('g', {
            class: `svg-node status-${h.status || 'discovered'}${isSelected ? ' selected' : ''}`,
            tabindex: '0',
            role: 'button',
            'aria-label': `Inspect target ${h.hostname || h.ip || h.id}`
          });
          g.addEventListener('click', selectHost);
          g.addEventListener('keydown', (ev) => {
            if (ev.key === 'Enter' || ev.key === ' ') {
              ev.preventDefault();
              selectHost();
            }
          });

          g.appendChild(createSvgEl('rect', {
            class: 'svg-node-box',
            x: item.x,
            y: item.y,
            width: nodeW,
            height: nodeH
          }));

          const titleText = (h.hostname || h.ip || h.id).slice(0, 22);
          g.appendChild(createSvgEl('text', {
            class: 'svg-node-title',
            x: item.x + 10,
            y: item.y + 20
          }, titleText));

          const subLine = [h.ip && h.hostname ? h.ip : '', h.domain || h.role || h.os || '']
            .filter(Boolean)
            .join(' · ')
            .slice(0, 26) || (h.status || 'discovered').toUpperCase();
          g.appendChild(createSvgEl('text', {
            class: 'svg-node-sub',
            x: item.x + 10,
            y: item.y + 38
          }, subLine));

          const portsSummary = Array.isArray(h.ports) && h.ports.length > 0
            ? `P:${h.ports.slice(0, 4).join(',')}`
            : (Array.isArray(h.services) && h.services.length > 0 ? h.services.slice(0, 3).join(',') : 'NO PORTS');
          g.appendChild(createSvgEl('text', {
            class: 'svg-node-meta',
            x: item.x + 10,
            y: item.y + 58
          }, portsSummary.slice(0, 18)));

          const noiseVal = Number(h.maxNoise || 0);
          const noiseClass = noiseVal >= 75 ? 'svg-node-noise-high' : (noiseVal >= 45 ? 'svg-node-noise-mid' : 'svg-node-noise-low');
          const rightBadge = h.lastVerdict === 'DENY'
            ? 'DENY'
            : (noiseVal > 0 ? `N:${noiseVal}` : (h.status || 'TGT').slice(0, 6).toUpperCase());
          g.appendChild(createSvgEl('text', {
            class: `svg-node-meta ${noiseClass}`,
            x: item.x + nodeW - 10,
            y: item.y + 58,
            'text-anchor': 'end'
          }, rightBadge));

          svg.appendChild(g);
        }
      }

      els.tmapSvgWrap.appendChild(svg);
    }

    // 2. Render Credentials Pane
    els.tmapCredsCount.textContent = `${creds.length} RECORD(S)`;
    clearEl(els.tmapCredsList);
    if (creds.length === 0) {
      els.tmapCredsList.appendChild(createEl('div', 'empty-state', 'No credentials harvested in aits-hist yet.'));
    } else {
      for (const c of creds) {
        const row = createEl('div', 'cred-row');
        const userLabel = c.domain ? `${c.domain}\\${c.username}` : c.username;
        row.appendChild(createEl('span', '', userLabel));
        row.appendChild(createEl('span', '', c.service || c.notes || '—'));
        const isShown = revealedSecrets.has(c.id);
        row.appendChild(createEl('span', '', isShown ? (revealedSecrets.get(c.id) || '—') : (c.secretPreview || '••••')));
        const toggleBtn = createEl('button', 'btn-compact', isShown ? 'Hide' : 'Reveal');
        toggleBtn.setAttribute('type', 'button');
        toggleBtn.addEventListener('click', () => {
          if (revealedSecrets.has(c.id)) {
            revealedSecrets.delete(c.id);
            renderTargetMap();
          } else {
            vscode.postMessage({ type: 'revealCred', credId: c.id });
          }
        });
        row.appendChild(toggleBtn);
        els.tmapCredsList.appendChild(row);
      }
    }

    // 3. Render Host Inspector
    clearEl(els.tmapInspectorBody);
    const activeHost = hosts.find((h) => h.id === selectedTargetId) || null;
    if (!activeHost) {
      els.tmapInspectorBody.appendChild(createEl('div', 'empty-state', 'Click any target host node on the canvas to inspect open services, MITRE tags, and Oracle telemetry.'));
      return;
    }

    const card = createEl('div', 'inspector-card');
    const kvPairs = [
      ['TARGET', activeHost.label || activeHost.ip || activeHost.hostname],
      ['SUBNET', activeHost.subnet || '—'],
      ['STATUS', String(activeHost.status || 'discovered').toUpperCase()],
      ['DOMAIN / ROLE', [activeHost.domain, activeHost.role].filter(Boolean).join(' · ') || '—'],
      ['OS', activeHost.os || '—'],
      ['PORTS', activeHost.ports && activeHost.ports.length ? activeHost.ports.join(', ') : '—'],
      ['SERVICES', activeHost.services && activeHost.services.length ? activeHost.services.join(', ') : '—'],
      ['MAX NOISE', `${activeHost.maxNoise || 0} (${activeHost.lastVerdict || 'NONE'})`],
      ['MITRE', activeHost.mitre && activeHost.mitre.length ? activeHost.mitre.join(', ') : '—'],
      ['SOURCES', activeHost.sources && activeHost.sources.length ? activeHost.sources.join(', ') : '—']
    ];
    for (const [k, v] of kvPairs) {
      const row = createEl('div', 'inspector-kv');
      row.appendChild(createEl('span', 'inspector-k', k));
      row.appendChild(createEl('span', 'inspector-v', String(v)));
      card.appendChild(row);
    }
    if (activeHost.notes) {
      card.appendChild(createEl('div', 'kc-detail', `Notes: ${activeHost.notes}`));
    }
    const promoteBtn = createEl('button', 'btn-compact', '+ Promote to Kill-Chain');
    promoteBtn.setAttribute('type', 'button');
    promoteBtn.addEventListener('click', () => {
      vscode.postMessage({
        type: 'addKillChainNode',
        node: {
          stage: activeHost.status === 'compromised' ? 'privilege-escalation' : 'recon',
          target: activeHost.ip || activeHost.hostname,
          title: `Target ${activeHost.label}`,
          detail: [
            activeHost.ports && activeHost.ports.length ? `Ports: ${activeHost.ports.join(',')}` : '',
            activeHost.services && activeHost.services.length ? `Services: ${activeHost.services.join(',')}` : '',
            activeHost.notes || ''
          ].filter(Boolean).join(' | ')
        }
      });
    });
    card.appendChild(promoteBtn);
    els.tmapInspectorBody.appendChild(card);

    if (Array.isArray(activeHost.activity) && activeHost.activity.length > 0) {
      els.tmapInspectorBody.appendChild(createEl('div', 'form-title', 'RECENT TRACE / KILL-CHAIN ACTIVITY'));
      for (const act of activeHost.activity) {
        const aRow = createEl('div', 'activity-row');
        if (act.kind === 'trace') {
          aRow.appendChild(createEl('div', '', `[${act.verdict} · N:${act.noise}] ${act.command}`));
          if (act.decisionId) {
            aRow.appendChild(createEl('div', 'inspector-k', `${act.decisionId} · exit=${act.exitCode ?? '—'}`));
          }
        } else {
          aRow.appendChild(createEl('div', '', `[KC:${String(act.stage || '').toUpperCase()}] ${act.summary}`));
          if (act.detail) aRow.appendChild(createEl('div', 'inspector-k', act.detail));
        }
        els.tmapInspectorBody.appendChild(aRow);
      }
    }
  }

  function renderKillChain() {
    clearEl(els.killChainList);
    const nodes = Array.isArray(appState.killChain) ? appState.killChain : [];

    if (els.kcParent) {
      const prevParent = els.kcParent.value;
      clearEl(els.kcParent);
      const noneOpt = createEl('option', '', 'No parent node');
      noneOpt.setAttribute('value', '');
      els.kcParent.appendChild(noneOpt);
      for (const n of nodes) {
        const opt = createEl('option', '', `[${String(n.stage || 'recon').toUpperCase()}] ${n.title || n.id}`);
        opt.setAttribute('value', n.id);
        if (n.id === prevParent) opt.setAttribute('selected', 'selected');
        els.kcParent.appendChild(opt);
      }
    }

    if (nodes.length === 0) {
      els.killChainList.appendChild(createEl('div', 'empty-state', 'No kill-chain nodes recorded yet.'));
      return;
    }
    const byId = new Map(nodes.map((n) => [n.id, n]));
    for (const node of nodes) {
      const card = createEl('div', 'kc-node');
      const stageParts = [node.stage || 'recon'];
      if (node.severity) stageParts.push(String(node.severity).toUpperCase());
      if (node.target) stageParts.push(node.target);
      card.appendChild(createEl('div', 'kc-stage', stageParts.join(' · ')));
      card.appendChild(createEl('div', 'kc-title', node.title || node.host || node.id));
      if (Array.isArray(node.parentIds) && node.parentIds.length > 0) {
        const parentLabels = node.parentIds
          .map((pid) => {
            const p = byId.get(pid);
            return p ? (p.title || p.id) : pid;
          })
          .join(', ');
        card.appendChild(createEl('div', 'kc-detail', `Parent: ${parentLabels}`));
      }
      if (node.detail || node.evidence) {
        card.appendChild(createEl('div', 'kc-detail', node.detail || node.evidence));
      }
      els.killChainList.appendChild(card);
    }
  }

  function renderAtlas() {
    clearEl(els.atlasResults);
    const results = Array.isArray(appState.atlasResults) ? appState.atlasResults : [];
    if (results.length === 0) {
      els.atlasResults.appendChild(createEl('div', 'empty-state', 'Search offline Atlas playbooks (e.g. kerberoasting, suid, chisel, sqli).'));
    } else {
      for (const hit of results) {
        const openHit = () => {
          vscode.postMessage({ type: 'getAtlasDocument', id: hit.docId || hit.id });
        };
        const card = createEl('div', 'atlas-result');
        card.setAttribute('tabindex', '0');
        card.setAttribute('role', 'button');
        card.setAttribute('aria-label', `Open playbook ${hit.title || hit.heading || hit.id}`);
        const head = createEl('div', 'atlas-result-head');
        head.appendChild(createEl('span', '', hit.title || hit.heading || hit.id));
        head.appendChild(createEl('span', '', hit.score !== undefined ? Number(hit.score).toFixed(2) : ''));
        card.appendChild(head);
        card.appendChild(createEl('div', 'atlas-result-snippet', hit.snippet || hit.content || ''));
        card.addEventListener('click', openHit);
        card.addEventListener('keydown', (ev) => {
          if (ev.key === 'Enter' || ev.key === ' ') {
            ev.preventDefault();
            openHit();
          }
        });
        els.atlasResults.appendChild(card);
      }
    }

    if (appState.atlasDocument) {
      els.atlasDocView.classList.remove('hidden');
      if (els.atlasDocEmpty) els.atlasDocEmpty.classList.add('hidden');
      els.atlasDocView.textContent = appState.atlasDocument.content || '';
    } else {
      els.atlasDocView.classList.add('hidden');
      if (els.atlasDocEmpty) els.atlasDocEmpty.classList.remove('hidden');
      els.atlasDocView.textContent = '';
    }
  }

  function renderAll() {
    renderTopBar();
    renderOracleApprovals();
    if (activeView === 'rooms') {
      renderSessionGrid();
    } else if (activeView === 'target-map') {
      renderTargetMap();
    } else if (activeView === 'killchain') {
      renderKillChain();
    } else if (activeView === 'atlas') {
      renderAtlas();
    }
    if (!els.apikeyModal.classList.contains('hidden')) {
      renderApiKeyModal();
    }
  }

  // Event bindings
  els.projectSelect.addEventListener('change', () => {
    revealedSecrets.clear();
    vscode.postMessage({ type: 'selectProject', projectId: els.projectSelect.value });
  });

  if (els.btnNewProject) {
    els.btnNewProject.addEventListener('click', openProjectModal);
  }
  if (els.btnEditScope) {
    els.btnEditScope.addEventListener('click', openScopeModal);
  }

  for (const tab of els.viewTabs) {
    tab.addEventListener('click', () => {
      const targetView = tab.getAttribute('data-view');
      if (targetView === 'rooms' || targetView === 'target-map' || targetView === 'killchain' || targetView === 'atlas') {
        setActiveView(targetView);
      }
    });
  }

  els.btnNewRoom.addEventListener('click', () => {
    vscode.postMessage({ type: 'createRoom' });
  });

  els.btnNewSession.addEventListener('click', () => {
    vscode.postMessage({ type: 'createSession' });
  });

  els.btnSetKey.addEventListener('click', () => {
    openApiKeyModal();
  });

  els.btnRefresh.addEventListener('click', () => {
    vscode.postMessage({ type: 'refreshContainers' });
  });

  if (els.btnHaltToggle) {
    els.btnHaltToggle.addEventListener('click', () => {
      const halted = Boolean(appState.oracle && appState.oracle.halted);
      if (halted) {
        vscode.postMessage({ type: 'toggleHalt', halted: false });
        return;
      }
      requestConfirm(
        'EMERGENCY HALT',
        'Activate emergency HALT? This blocks new Oracle executions and terminates all running MCP background jobs.',
        () => {
          vscode.postMessage({ type: 'toggleHalt', halted: true, reason: 'operator emergency halt' });
        }
      );
    });
  }

  els.btnTmapRefresh.addEventListener('click', () => {
    vscode.postMessage({ type: 'refreshTargetMap' });
  });

  els.tmapAddForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const ip = els.tmapInIp.value.trim();
    const hostname = els.tmapInHost.value.trim();
    if (!ip && !hostname) return;
    vscode.postMessage({
      type: 'addTargetHost',
      target: {
        ip,
        hostname,
        ports: els.tmapInPorts.value.trim(),
        status: els.tmapInStatus.value,
        notes: els.tmapInNotes.value.trim()
      }
    });
    els.tmapInIp.value = '';
    els.tmapInHost.value = '';
    els.tmapInPorts.value = '';
    els.tmapInNotes.value = '';
  });

  function submitKillChainNode() {
    const title = els.kcTitle.value.trim();
    if (!title) return;
    const parentId = els.kcParent ? els.kcParent.value.trim() : '';
    vscode.postMessage({
      type: 'addKillChainNode',
      node: {
        stage: els.kcStage.value,
        severity: els.kcSeverity ? els.kcSeverity.value : 'info',
        parentIds: parentId ? [parentId] : [],
        target: els.kcTarget ? els.kcTarget.value.trim() : '',
        title,
        detail: els.kcDetail.value.trim()
      }
    });
    if (els.kcTarget) els.kcTarget.value = '';
    els.kcTitle.value = '';
    els.kcDetail.value = '';
  }

  if (els.kcForm) {
    els.kcForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      submitKillChainNode();
    });
  } else if (els.btnAddKc) {
    els.btnAddKc.addEventListener('click', submitKillChainNode);
  }

  function triggerAtlasSearch() {
    const query = els.atlasQuery.value.trim();
    if (!query) return;
    vscode.postMessage({ type: 'searchAtlas', query, limit: 8 });
  }

  els.btnAtlasSearch.addEventListener('click', triggerAtlasSearch);
  els.atlasQuery.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      triggerAtlasSearch();
    }
  });

  // API Key Modal bindings
  els.btnCloseApikey.addEventListener('click', closeApiKeyModal);
  els.btnCancelApikey.addEventListener('click', closeApiKeyModal);
  els.apikeyModal.addEventListener('click', (ev) => {
    if (ev.target === els.apikeyModal) closeApiKeyModal();
  });

  els.apikeyForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const provider = els.apikeyProvider.value;
    const apiKey = els.apikeyInput.value.trim();
    if (!provider || !apiKey) return;
    vscode.postMessage({ type: 'saveApiKey', provider, apiKey });
    els.apikeyInput.value = '';
    closeApiKeyModal();
  });

  els.btnClearApikey.addEventListener('click', () => {
    const provider = els.apikeyProvider.value;
    if (!provider) return;
    vscode.postMessage({ type: 'clearApiKey', provider });
    els.apikeyInput.value = '';
  });

  // Project & Scope Modal bindings
  if (els.btnCloseProject) els.btnCloseProject.addEventListener('click', closeProjectModal);
  if (els.btnCancelProject) els.btnCancelProject.addEventListener('click', closeProjectModal);
  if (els.projectModal) {
    els.projectModal.addEventListener('click', (ev) => {
      if (ev.target === els.projectModal) closeProjectModal();
    });
  }
  if (els.projectForm) {
    els.projectForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const name = els.projectNameInput ? els.projectNameInput.value.trim() : '';
      if (!name) return;
      const inScope = parseScopeEntries(els.projectInScopeInput ? els.projectInScopeInput.value : '');
      const outOfScope = parseScopeEntries(els.projectOutScopeInput ? els.projectOutScopeInput.value : '');
      revealedSecrets.clear();
      vscode.postMessage({
        type: 'createProject',
        name,
        scope: { inScope, outOfScope }
      });
      closeProjectModal();
    });
  }

  if (els.btnCloseScope) els.btnCloseScope.addEventListener('click', closeScopeModal);
  if (els.btnCancelScope) els.btnCancelScope.addEventListener('click', closeScopeModal);
  if (els.scopeModal) {
    els.scopeModal.addEventListener('click', (ev) => {
      if (ev.target === els.scopeModal) closeScopeModal();
    });
  }
  if (els.scopeForm) {
    els.scopeForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const project = getActiveProject();
      if (!project) return;
      const inScope = parseScopeEntries(els.scopeInInput ? els.scopeInInput.value : '');
      const outOfScope = parseScopeEntries(els.scopeOutInput ? els.scopeOutInput.value : '');
      vscode.postMessage({
        type: 'updateProjectScope',
        projectId: project.id,
        scope: { inScope, outOfScope }
      });
      closeScopeModal();
    });
  }

  // Confirm Modal bindings
  if (els.btnCloseConfirm) els.btnCloseConfirm.addEventListener('click', closeConfirmModal);
  if (els.btnConfirmCancel) els.btnConfirmCancel.addEventListener('click', closeConfirmModal);
  if (els.confirmModal) {
    els.confirmModal.addEventListener('click', (ev) => {
      if (ev.target === els.confirmModal) closeConfirmModal();
    });
  }
  if (els.btnConfirmOk) {
    els.btnConfirmOk.addEventListener('click', () => {
      const action = pendingConfirmAction;
      closeConfirmModal();
      if (typeof action === 'function') action();
    });
  }
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      if (els.confirmModal && !els.confirmModal.classList.contains('hidden')) {
        closeConfirmModal();
      } else if (els.projectModal && !els.projectModal.classList.contains('hidden')) {
        closeProjectModal();
      } else if (els.scopeModal && !els.scopeModal.classList.contains('hidden')) {
        closeScopeModal();
      } else if (!els.apikeyModal.classList.contains('hidden')) {
        closeApiKeyModal();
      }
    }
  });

  /** @param {any} nextState */
  function reconcileOptimisticBusy(nextState) {
    if (optimisticBusy.size === 0) return;
    const serverBusySet = new Set(Array.isArray(nextState.busySessions) ? nextState.busySessions : []);
    /** @type {Map<string, any>} */
    const sessionById = new Map();
    for (const proj of (Array.isArray(nextState.projects) ? nextState.projects : [])) {
      for (const room of (Array.isArray(proj.rooms) ? proj.rooms : [])) {
        for (const sess of (Array.isArray(room.sessions) ? room.sessions : [])) {
          sessionById.set(sess.id, sess);
        }
      }
    }
    const now = Date.now();
    for (const [sid, entry] of optimisticBusy.entries()) {
      const sess = sessionById.get(sid);
      if (!sess || serverBusySet.has(sid)) {
        optimisticBusy.delete(sid);
        continue;
      }
      const msgs = Array.isArray(sess.messages) ? sess.messages : [];
      const lastMsg = msgs.length > 0 ? msgs[msgs.length - 1] : null;
      const curLastKey = getMessageKey(lastMsg);
      const elapsed = now - entry.submittedAt;
      const waitingForReply = Boolean(lastMsg && lastMsg.role === 'user' && lastMsg.content === entry.prompt);
      if (elapsed > 120000 || (!waitingForReply && (curLastKey !== entry.prevLastKey || msgs.length > entry.prevLen))) {
        optimisticBusy.delete(sid);
      }
    }
  }

  /** @param {number} [delayMs] */
  function scheduleOraclePoll(delayMs) {
    if (oraclePollTimer) {
      clearTimeout(oraclePollTimer);
      oraclePollTimer = null;
    }
    if (document.visibilityState !== 'visible' || !(appState.oracle && appState.oracle.configured)) {
      return;
    }
    const waitMs = typeof delayMs === 'number'
      ? delayMs
      : Math.min(ORACLE_POLL_MAX_MS, ORACLE_POLL_BASE_MS * Math.pow(2, oracleErrorStreak));
    oraclePollTimer = setTimeout(() => {
      oraclePollTimer = null;
      if (document.visibilityState !== 'visible' || !(appState.oracle && appState.oracle.configured) || oraclePollInFlight) {
        return;
      }
      oraclePollInFlight = true;
      vscode.postMessage({ type: 'refreshOracle' });
    }, waitMs);
  }

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      if (!oraclePollInFlight && !oraclePollTimer && appState.oracle && appState.oracle.configured) {
        scheduleOraclePoll(ORACLE_POLL_BASE_MS);
      }
    } else if (oraclePollTimer) {
      clearTimeout(oraclePollTimer);
      oraclePollTimer = null;
    }
  });

  window.addEventListener('message', (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== 'object') return;

    switch (msg.type) {
      case 'stateUpdate':
        appState = Object.assign({}, appState, msg.state || {});
        reconcileOptimisticBusy(appState);
        renderAll();
        if (appState.oracle && appState.oracle.configured) {
          if (!oraclePollInFlight && !oraclePollTimer) {
            scheduleOraclePoll(ORACLE_POLL_BASE_MS);
          }
        } else if (oraclePollTimer) {
          clearTimeout(oraclePollTimer);
          oraclePollTimer = null;
          oraclePollInFlight = false;
          oracleErrorStreak = 0;
        }
        break;
      case 'oracleUpdate':
        if (msg.oracle) appState.oracle = msg.oracle;
        if (Array.isArray(msg.oracleApprovals)) appState.oracleApprovals = msg.oracleApprovals;
        renderOracleStatus();
        renderOracleApprovals();
        oraclePollInFlight = false;
        if (appState.oracle && String(appState.oracle.coverageStatus || '').toUpperCase() === 'OFFLINE') {
          oracleErrorStreak = Math.min(oracleErrorStreak + 1, 3);
        } else {
          oracleErrorStreak = 0;
        }
        scheduleOraclePoll();
        break;
      case 'modelsProbed':
        if (msg.provider) {
          appState.probedModels = Object.assign({}, appState.probedModels || {}, {
            [msg.provider]: {
              models: Array.isArray(msg.models) ? msg.models : [],
              live: Boolean(msg.live),
              error: msg.error || ''
            }
          });
          if (activeView === 'rooms') {
            renderSessionGrid();
          }
        }
        break;
      case 'credRevealed':
        if (msg.credId) {
          revealedSecrets.set(String(msg.credId), String(msg.secret || ''));
          if (activeView === 'target-map') {
            renderTargetMap();
          }
        }
        break;
      case 'openApiKeyModal':
        openApiKeyModal(msg.provider);
        break;
      case 'atlasResults':
        appState.atlasResults = Array.isArray(msg.results) ? msg.results : [];
        if (msg.query) els.atlasQuery.value = msg.query;
        setActiveView('atlas');
        break;
      case 'atlasDocument':
        appState.atlasDocument = msg.document || null;
        setActiveView('atlas');
        break;
      case 'error':
        optimisticBusy.clear();
        if (oraclePollInFlight) {
          oraclePollInFlight = false;
          oracleErrorStreak = Math.min(oracleErrorStreak + 1, 3);
          scheduleOraclePoll();
        }
        appState.notice = `ERROR: ${msg.error || 'Request failed'}`;
        renderOracleStatus();
        if (activeView === 'rooms') {
          renderSessionGrid();
        }
        break;
      case 'notice':
        appState.notice = msg.text || '';
        renderOracleStatus();
        break;
      default:
        break;
    }
  });

  vscode.postMessage({ type: 'ready' });
})();
