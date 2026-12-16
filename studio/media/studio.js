// @ts-check
'use strict';

(function initStudioWebview() {
  /** @type {{ postMessage: (msg: any) => void, getState: () => any, setState: (s: any) => void }} */
  const vscode = typeof acquireVsCodeApi === 'function'
    ? acquireVsCodeApi()
    : { postMessage() {}, getState() { return null; }, setState() {} };

  /** @type {any} */
  let appState = {
    projects: [],
    activeProjectId: null,
    activeRoomId: null,
    containers: [],
    providers: {},
    modes: ['plan', 'ask', 'auto', 'bypass'],
    personas: {},
    killChain: [],
    pendingApprovals: {},
    customizations: { rules: 0, skills: 0, hasBrief: false, hooks: 0 },
    oracle: { configured: false, enabled: true, judgeEnabled: false, posture: 'STANDALONE', noiseScore: 0, coverageStatus: 'STANDALONE' },
    atlasResults: [],
    atlasDocument: null,
    notice: ''
  };

  let showKillChain = false;
  let showAtlas = false;

  const els = {
    projectSelect: /** @type {HTMLSelectElement} */ (document.getElementById('project-select')),
    roomTabs: /** @type {HTMLElement} */ (document.getElementById('room-tabs')),
    btnNewRoom: /** @type {HTMLButtonElement} */ (document.getElementById('btn-new-room')),
    btnNewSession: /** @type {HTMLButtonElement} */ (document.getElementById('btn-new-session')),
    btnToggleKillChain: /** @type {HTMLButtonElement} */ (document.getElementById('btn-toggle-killchain')),
    btnToggleAtlas: /** @type {HTMLButtonElement} */ (document.getElementById('btn-toggle-atlas')),
    btnSetKey: /** @type {HTMLButtonElement} */ (document.getElementById('btn-set-key')),
    btnRefresh: /** @type {HTMLButtonElement} */ (document.getElementById('btn-refresh')),
    statusContainers: /** @type {HTMLElement} */ (document.getElementById('status-containers')),
    statusCustomizations: /** @type {HTMLElement} */ (document.getElementById('status-customizations')),
    oraclePosture: /** @type {HTMLElement | null} */ (document.getElementById('oracle-posture')),
    oracleNoiseLabel: /** @type {HTMLElement | null} */ (document.getElementById('oracle-noise-label')),
    oracleNoiseBar: /** @type {HTMLProgressElement | null} */ (document.getElementById('oracle-noise-bar')),
    oracleCoverage: /** @type {HTMLElement | null} */ (document.getElementById('oracle-coverage')),
    oracleTier2: /** @type {HTMLElement | null} */ (document.getElementById('oracle-tier2')),
    statusNotice: /** @type {HTMLElement} */ (document.getElementById('status-notice')),
    sessionGrid: /** @type {HTMLElement} */ (document.getElementById('session-grid')),
    killChainPanel: /** @type {HTMLElement} */ (document.getElementById('killchain-panel')),
    killChainList: /** @type {HTMLElement} */ (document.getElementById('killchain-list')),
    kcStage: /** @type {HTMLSelectElement} */ (document.getElementById('kc-stage')),
    kcTitle: /** @type {HTMLInputElement} */ (document.getElementById('kc-title')),
    kcDetail: /** @type {HTMLInputElement} */ (document.getElementById('kc-detail')),
    btnAddKc: /** @type {HTMLButtonElement} */ (document.getElementById('btn-add-kc')),
    atlasPanel: /** @type {HTMLElement} */ (document.getElementById('atlas-panel')),
    atlasQuery: /** @type {HTMLInputElement} */ (document.getElementById('atlas-query')),
    btnAtlasSearch: /** @type {HTMLButtonElement} */ (document.getElementById('btn-atlas-search')),
    atlasResults: /** @type {HTMLElement} */ (document.getElementById('atlas-results')),
    atlasDocView: /** @type {HTMLElement} */ (document.getElementById('atlas-doc-view'))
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
      const btn = createEl(
        'button',
        'room-tab' + (room.id === appState.activeRoomId ? ' active' : ''),
        room.name || room.id
      );
      btn.setAttribute('type', 'button');
      btn.addEventListener('click', () => {
        vscode.postMessage({ type: 'selectRoom', roomId: room.id });
      });
      els.roomTabs.appendChild(btn);
    }

    const containerCount = Array.isArray(appState.containers) ? appState.containers.length : 0;
    els.statusContainers.textContent = `CONTAINERS: ${containerCount}`;
    const c = appState.customizations || { rules: 0, skills: 0, hasBrief: false, hooks: 0 };
    els.statusCustomizations.textContent = `RULES:${c.rules || 0} SKILLS:${c.skills || 0} HOOKS:${c.hooks || 0}`;

    const o = appState.oracle || {};
    const posture = o.configured ? (o.enabled === false ? 'OFF' : (o.posture || 'ACTIVE')) : 'STANDALONE';
    const noise = Math.max(0, Math.min(100, Number(o.noiseScore || 0)));
    const cov = o.coverageStatus || (o.configured ? 'READY' : 'STANDALONE');
    const tier2On = Boolean(o.judgeEnabled);

    if (els.oraclePosture) {
      els.oraclePosture.textContent = `ORACLE: ${String(posture).toUpperCase()}`;
      els.oraclePosture.className = 'status-pill ' + (o.configured && o.enabled !== false ? 'oracle-badge-on' : 'oracle-badge-off');
    }
    if (els.oracleNoiseLabel) {
      els.oracleNoiseLabel.textContent = `NOISE: ${noise}`;
    }
    if (els.oracleNoiseBar) {
      els.oracleNoiseBar.value = noise;
    }
    if (els.oracleCoverage) {
      els.oracleCoverage.textContent = `COV: ${String(cov).toUpperCase()}`;
    }
    if (els.oracleTier2) {
      els.oracleTier2.textContent = `TIER2: ${tier2On ? 'ON' : 'OFF'}`;
      els.oracleTier2.className = 'status-pill ' + (tier2On ? 'oracle-badge-on' : 'oracle-badge-off');
    }

    els.statusNotice.textContent = appState.notice || 'READY · ZERO TELEMETRY';
  }

  function renderSessionGrid() {
    clearEl(els.sessionGrid);
    const room = getActiveRoom();
    const sessions = room && Array.isArray(room.sessions) ? room.sessions : [];

    els.sessionGrid.className = 'session-grid';
    const cols = Math.min(Math.max(sessions.length, 1), 4);
    els.sessionGrid.classList.add(`cols-${cols}`);

    if (sessions.length === 0) {
      els.sessionGrid.appendChild(createEl('div', 'empty-state', 'No active sessions in this room. Click + SESSION to spawn a parallel operator pane.'));
      return;
    }

    const providerKeys = Object.keys(appState.providers || {});
    const modes = Array.isArray(appState.modes) ? appState.modes : ['plan', 'ask', 'auto', 'bypass'];
    const personaKeys = Object.keys(appState.personas || { operator: {}, mentor: {} });

    for (const session of sessions) {
      const pane = createEl('section', 'session-pane');
      pane.setAttribute('data-session-id', session.id);

      // Header
      const header = createEl('header', 'session-header');
      const topRow = createEl('div', 'session-header-row');
      const titleGroup = createEl('div', 'session-controls');
      titleGroup.appendChild(createEl('span', 'session-title', session.title || session.name || session.id));
      if (session.container) {
        titleGroup.appendChild(createEl('span', 'status-pill mono', session.container));
      }
      topRow.appendChild(titleGroup);

      const badgeGroup = createEl('div', 'session-controls');
      const local = isLocalProvider(session.provider);
      const opsecBadge = createEl(
        'span',
        'opsec-badge ' + (local ? 'badge-local' : 'badge-cloud'),
        local ? 'LOCAL · AIR-GAP' : 'CLOUD · REDACTED'
      );
      badgeGroup.appendChild(opsecBadge);
      badgeGroup.appendChild(createEl('span', 'mode-badge', (session.mode || 'ask').toUpperCase()));
      topRow.appendChild(badgeGroup);
      header.appendChild(topRow);

      // Per-session selectors row
      const controlsRow = createEl('div', 'session-controls');

      const providerSel = /** @type {HTMLSelectElement} */ (createEl('select', 'session-select'));
      providerSel.setAttribute('aria-label', 'LLM Provider');
      for (const pk of providerKeys) {
        const pInfo = appState.providers[pk];
        const opt = createEl('option', '', (pInfo && (pInfo.name || pInfo.label)) ? (pInfo.name || pInfo.label) : pk);
        opt.setAttribute('value', pk);
        if (pk === session.provider) opt.setAttribute('selected', 'selected');
        providerSel.appendChild(opt);
      }
      providerSel.addEventListener('change', () => {
        const nextProvider = providerSel.value;
        const pInfo = appState.providers[nextProvider];
        const defaultModel = (pInfo && (pInfo.defaultModel || (Array.isArray(pInfo.models) && pInfo.models[0]))) || session.model || '';
        vscode.postMessage({
          type: 'updateSessionSettings',
          sessionId: session.id,
          patch: { provider: nextProvider, model: defaultModel }
        });
      });
      controlsRow.appendChild(providerSel);

      const modelInput = /** @type {HTMLInputElement} */ (createEl('input', 'session-select'));
      modelInput.setAttribute('type', 'text');
      modelInput.setAttribute('aria-label', 'Model');
      modelInput.value = session.model || '';
      modelInput.addEventListener('change', () => {
        vscode.postMessage({
          type: 'updateSessionSettings',
          sessionId: session.id,
          patch: { model: modelInput.value.trim() }
        });
      });
      controlsRow.appendChild(modelInput);

      const modeSel = /** @type {HTMLSelectElement} */ (createEl('select', 'session-select'));
      modeSel.setAttribute('aria-label', 'Execution Mode');
      for (const m of modes) {
        const opt = createEl('option', '', m.toUpperCase());
        opt.setAttribute('value', m);
        if (m === session.mode) opt.setAttribute('selected', 'selected');
        modeSel.appendChild(opt);
      }
      modeSel.addEventListener('change', () => {
        vscode.postMessage({
          type: 'updateSessionSettings',
          sessionId: session.id,
          patch: { mode: modeSel.value }
        });
      });
      controlsRow.appendChild(modeSel);

      const personaSel = /** @type {HTMLSelectElement} */ (createEl('select', 'session-select'));
      personaSel.setAttribute('aria-label', 'Persona');
      for (const pe of personaKeys) {
        const opt = createEl('option', '', pe.toUpperCase());
        opt.setAttribute('value', pe);
        if (pe === session.persona) opt.setAttribute('selected', 'selected');
        personaSel.appendChild(opt);
      }
      personaSel.addEventListener('change', () => {
        vscode.postMessage({
          type: 'updateSessionSettings',
          sessionId: session.id,
          patch: { persona: personaSel.value }
        });
      });
      controlsRow.appendChild(personaSel);

      header.appendChild(controlsRow);
      pane.appendChild(header);

      // Messages
      const feed = createEl('div', 'session-messages');
      const messages = Array.isArray(session.messages) ? session.messages : [];
      if (messages.length === 0) {
        feed.appendChild(createEl('div', 'empty-state', 'Session ready. Enter an engagement objective or command request below.'));
      } else {
        for (const msg of messages) {
          const role = msg.role || 'assistant';
          const card = createEl('article', `msg-card role-${role}`);
          const meta = createEl('div', 'msg-meta');
          meta.appendChild(createEl('span', '', role));
          if (msg.timestamp) {
            meta.appendChild(createEl('span', '', String(msg.timestamp).slice(11, 19)));
          }
          card.appendChild(meta);
          card.appendChild(createEl('div', 'msg-body', msg.content || ''));
          feed.appendChild(card);
        }
      }
      pane.appendChild(feed);

      // Pending approval bar for this session
      const pending = appState.pendingApprovals && appState.pendingApprovals[session.id];
      if (pending) {
        const bar = createEl('div', 'approval-bar');
        const barHead = createEl('div', 'approval-header');
        barHead.appendChild(createEl('span', '', `APPROVAL REQUIRED · ${pending.container || 'container'}`));
        barHead.appendChild(createEl('span', '', pending.mode ? pending.mode.toUpperCase() : 'ASK'));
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
        pane.appendChild(bar);
      }

      // Prompt Composer
      const composer = createEl('form', 'session-composer');
      const input = /** @type {HTMLTextAreaElement} */ (createEl('textarea', 'session-input'));
      input.setAttribute('placeholder', `Prompt ${session.title || session.name || 'session'}...`);
      const sendBtn = createEl('button', 'btn-accent btn-compact', 'Send');
      sendBtn.setAttribute('type', 'submit');

      composer.addEventListener('submit', (ev) => {
        ev.preventDefault();
        const prompt = input.value.trim();
        if (!prompt) return;
        input.value = '';
        vscode.postMessage({ type: 'sendPrompt', sessionId: session.id, prompt });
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

      els.sessionGrid.appendChild(pane);
      feed.scrollTop = feed.scrollHeight;
    }
  }

  function renderKillChain() {
    els.killChainPanel.classList.toggle('hidden', !showKillChain);
    clearEl(els.killChainList);
    const nodes = Array.isArray(appState.killChain) ? appState.killChain : [];
    if (nodes.length === 0) {
      els.killChainList.appendChild(createEl('div', 'empty-state', 'No kill-chain nodes recorded yet.'));
      return;
    }
    for (const node of nodes) {
      const card = createEl('div', 'kc-node');
      card.appendChild(createEl('div', 'kc-stage', node.stage || 'recon'));
      card.appendChild(createEl('div', 'kc-title', node.title || node.host || node.id));
      if (node.detail || node.evidence) {
        card.appendChild(createEl('div', 'kc-detail', node.detail || node.evidence));
      }
      els.killChainList.appendChild(card);
    }
  }

  function renderAtlas() {
    els.atlasPanel.classList.toggle('hidden', !showAtlas);
    clearEl(els.atlasResults);
    const results = Array.isArray(appState.atlasResults) ? appState.atlasResults : [];
    if (results.length === 0) {
      els.atlasResults.appendChild(createEl('div', 'empty-state', 'Search offline Atlas playbooks (e.g. kerberoasting, suid, chisel, sqli).'));
    } else {
      for (const hit of results) {
        const card = createEl('div', 'atlas-result');
        const head = createEl('div', 'atlas-result-head');
        head.appendChild(createEl('span', '', hit.title || hit.heading || hit.id));
        head.appendChild(createEl('span', '', hit.score !== undefined ? Number(hit.score).toFixed(2) : ''));
        card.appendChild(head);
        card.appendChild(createEl('div', 'atlas-result-snippet', hit.snippet || hit.content || ''));
        card.addEventListener('click', () => {
          vscode.postMessage({ type: 'getAtlasDocument', id: hit.docId || hit.id });
        });
        els.atlasResults.appendChild(card);
      }
    }

    if (appState.atlasDocument) {
      els.atlasDocView.classList.remove('hidden');
      els.atlasDocView.textContent = appState.atlasDocument.content || '';
    } else {
      els.atlasDocView.classList.add('hidden');
      els.atlasDocView.textContent = '';
    }
  }

  function renderAll() {
    renderTopBar();
    renderSessionGrid();
    renderKillChain();
    renderAtlas();
  }

  // Event bindings
  els.projectSelect.addEventListener('change', () => {
    vscode.postMessage({ type: 'selectProject', projectId: els.projectSelect.value });
  });

  els.btnNewRoom.addEventListener('click', () => {
    vscode.postMessage({ type: 'createRoom' });
  });

  els.btnNewSession.addEventListener('click', () => {
    vscode.postMessage({ type: 'createSession' });
  });

  els.btnToggleKillChain.addEventListener('click', () => {
    showKillChain = !showKillChain;
    renderKillChain();
  });

  els.btnToggleAtlas.addEventListener('click', () => {
    showAtlas = !showAtlas;
    renderAtlas();
  });

  els.btnSetKey.addEventListener('click', () => {
    vscode.postMessage({ type: 'setApiKey' });
  });

  els.btnRefresh.addEventListener('click', () => {
    vscode.postMessage({ type: 'refreshContainers' });
  });

  els.btnAddKc.addEventListener('click', () => {
    const title = els.kcTitle.value.trim();
    if (!title) return;
    vscode.postMessage({
      type: 'addKillChainNode',
      node: {
        stage: els.kcStage.value,
        title,
        detail: els.kcDetail.value.trim()
      }
    });
    els.kcTitle.value = '';
    els.kcDetail.value = '';
  });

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

  window.addEventListener('message', (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== 'object') return;

    switch (msg.type) {
      case 'stateUpdate':
        appState = Object.assign({}, appState, msg.state || {});
        renderAll();
        break;
      case 'atlasResults':
        showAtlas = true;
        appState.atlasResults = Array.isArray(msg.results) ? msg.results : [];
        if (msg.query) els.atlasQuery.value = msg.query;
        renderAtlas();
        break;
      case 'atlasDocument':
        showAtlas = true;
        appState.atlasDocument = msg.document || null;
        renderAtlas();
        break;
      case 'notice':
        appState.notice = msg.text || '';
        renderTopBar();
        break;
      default:
        break;
    }
  });

  vscode.postMessage({ type: 'ready' });
})();
