// @ts-check
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');

const { BenchCore } = require('../src/benchCore');
const { BenchStore } = require('../src/projects');
const { AtlasIndex, expandTilde } = require('../src/atlas');
const { loadWorkspaceCustomizations } = require('../src/personas');
const { getWebviewHtml } = require('../src/webview');
const { parseArgs, listLocalContainers } = require('../bin/aits-bench-web');

test('H5.6: BenchCore tracks busySessions in snapshot during in-flight chat() across parallel sessions and clears on error', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-h56-'));
  try {
    let releaseA;
    let releaseB;
    const gateA = new Promise((r) => { releaseA = r; });
    const gateB = new Promise((r) => { releaseB = r; });
    const emitted = [];

    const core = new BenchCore({
      aitsHome: tmpDir,
      storageDir: tmpDir,
      listContainers: async () => [],
      onEmit: (m) => emitted.push(m),
      llmRouter: {
        chat: async ({ messages }) => {
          const last = messages[messages.length - 1].content;
          if (last === 'task-a') {
            await gateA;
            return { content: 'done-a' };
          }
          await gateB;
          throw new Error('boom-b');
        }
      }
    });

    const proj = core.getActiveProject();
    const room = core.getActiveRoom();
    const sessA = room.sessions[0];
    const sessB = core.store.createSession(proj.id, room.id, { title: 'Session 2' });

    const pA = core.handleMessage({ type: 'sendPrompt', sessionId: sessA.id, prompt: 'task-a' });
    const pB = core.handleMessage({ type: 'sendPrompt', sessionId: sessB.id, prompt: 'task-b' });

    // Wait a tick for both async handlers to reach llmRouter.chat()
    await new Promise((r) => setTimeout(r, 20));
    const midSnap = core.buildStateSnapshot();
    assert.ok(midSnap.busySessions.includes(sessA.id), 'Session A must be in busySessions while chat() is in flight');
    assert.ok(midSnap.busySessions.includes(sessB.id), 'Session B must be in busySessions in parallel');

    releaseB();
    await pB;
    const afterB = core.buildStateSnapshot();
    assert.ok(afterB.busySessions.includes(sessA.id), 'Session B error must not clear Session A busy state');
    assert.ok(!afterB.busySessions.includes(sessB.id), 'Session B must be removed in finally after error');

    releaseA();
    await pA;
    const finalSnap = core.buildStateSnapshot();
    assert.deepEqual(finalSnap.busySessions, []);
    assert.ok(emitted.some((m) => m.type === 'stateUpdate' && m.state.busySessions.includes(sessA.id)));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('H5.7 & L5.2: updateProjectScope persists scope atomically and selectProject/selectRoom reject invalid IDs', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-h57-'));
  try {
    const core = new BenchCore({
      aitsHome: tmpDir,
      storageDir: tmpDir,
      listContainers: async () => [],
      llmRouter: { chat: async () => ({ content: 'ok' }) }
    });

    const firstProj = core.getActiveProject();
    const firstRoom = core.getActiveRoom();

    await core.handleMessage({
      type: 'updateProjectScope',
      scope: {
        inScope: ['10.10.20.0/24', '*.acme.local'],
        outOfScope: ['10.10.20.1']
      }
    });

    assert.deepEqual(core.getActiveProject().scope, {
      inScope: ['10.10.20.0/24', '*.acme.local'],
      outOfScope: ['10.10.20.1']
    });

    const reloaded = new BenchStore(tmpDir);
    reloaded.load();
    assert.deepEqual(reloaded.getProject(firstProj.id)?.scope, {
      inScope: ['10.10.20.0/24', '*.acme.local'],
      outOfScope: ['10.10.20.1']
    });

    await core.handleMessage({ type: 'selectProject', projectId: 'proj_does_not_exist' });
    assert.equal(core.activeProjectId, firstProj.id, 'Invalid projectId must not overwrite activeProjectId');

    await core.handleMessage({ type: 'selectRoom', roomId: 'room_does_not_exist' });
    assert.equal(core.activeRoomId, firstRoom.id, 'Invalid roomId must not overwrite activeRoomId');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('H6.8 & L5.1: AtlasIndex expands ~/, skips headings inside fenced code blocks, and avoids subdirectory docId collisions', () => {
  const homeSub = fs.mkdtempSync(path.join(os.homedir(), '.aits-atlas-test-'));
  try {
    const tildeDir = `~/${path.basename(homeSub)}`;
    assert.equal(expandTilde(tildeDir), homeSub);

    fs.mkdirSync(path.join(homeSub, 'web'), { recursive: true });
    fs.mkdirSync(path.join(homeSub, 'ad'), { recursive: true });

    fs.writeFileSync(
      path.join(homeSub, 'web', 'notes.md'),
      [
        '# Web Notes',
        '',
        '## Real Section',
        'Use sqlmap or manual sqli payloads.',
        '',
        '```markdown',
        '## Fake Heading Inside Fence',
        '### Another Fake Heading',
        '```',
        'Back inside Real Section with zxcvwebmarker.'
      ].join('\n')
    );

    fs.writeFileSync(
      path.join(homeSub, 'ad', 'notes.md'),
      [
        '# AD Notes',
        '',
        '## Kerberoasting',
        'Extract TGS tickets with zxcvadmarker.'
      ].join('\n')
    );

    const index = new AtlasIndex([tildeDir, path.join(homeSub, 'non-existent-subdir')]);
    const stats = index.build();
    assert.equal(stats.documentCount, 2, 'Both web/notes.md and ad/notes.md must be indexed without docId collision');

    const webDoc = index.getDocument('web/notes');
    const adDoc = index.getDocument('ad/notes');
    assert.ok(webDoc && 'chunkIds' in webDoc);
    assert.ok(adDoc && 'chunkIds' in adDoc);
    assert.equal(webDoc.chunkIds.length, 2, 'Should have title chunk + single Real Section chunk (ignoring fenced headings)');
    const realChunk = index.getDocument(webDoc.chunkIds[1]);
    assert.ok(realChunk && 'section' in realChunk);
    assert.equal(realChunk.section, 'Real Section');
    assert.match(realChunk.content, /## Fake Heading Inside Fence/);
    assert.match(realChunk.content, /zxcvwebmarker/);

    const hits = index.search('zxcvwebmarker', 5);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].docId, 'web/notes');
    assert.equal(hits[0].section, 'Real Section');
  } finally {
    fs.rmSync(homeSub, { recursive: true, force: true });
  }
});

test('L5.2: loadWorkspaceCustomizations skips .md directories cleanly without EISDIR', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-personas-'));
  try {
    const rulesDir = path.join(tmpDir, '.aits', 'rules');
    fs.mkdirSync(path.join(rulesDir, 'nested.md'), { recursive: true });
    fs.writeFileSync(path.join(rulesDir, 'valid.md'), 'Always verify scope.');

    const res = loadWorkspaceCustomizations(tmpDir, { trusted: true });
    assert.equal(res.rules.length, 1);
    assert.equal(res.rules[0].name, 'valid');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('H5.7 & L5.2: webview.js passes strict CSP and includes Project/Scope controls without dead HOOKS:0', () => {
  const { html, nonce } = getWebviewHtml({
    cspSource: 'vscode-webview://unit',
    styleUri: 'vscode-webview://unit/bench.css',
    scriptUri: 'vscode-webview://unit/bench.js',
    iconUri: 'vscode-webview://unit/icon.svg'
  });

  assert.ok(html.includes(`script-src 'nonce-${nonce}'`));
  assert.ok(!/<style[\s>]/i.test(html));
  assert.ok(!/\son[a-z]+\s*=/i.test(html));
  assert.ok(!html.includes('unsafe-inline'));
  assert.ok(html.includes('id="btn-new-project"'));
  assert.ok(html.includes('id="btn-edit-scope"'));
  assert.ok(html.includes('id="project-modal"'));
  assert.ok(html.includes('id="scope-modal"'));
  assert.ok(!html.includes('HOOKS:0'));
});

test('M5.6 & M5.7: searchAtlasCommand queues results before ready and snapshot exposes redactCloud + localProviderLoopback', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-m56-'));
  const originalResolve = Module._resolveFilename;
  const fakeId = 'vscode';
  const posted = [];
  let messageListener = null;

  require.cache[fakeId] = /** @type {any} */ ({
    id: fakeId,
    filename: fakeId,
    loaded: true,
    exports: {
      EventEmitter: class { constructor() { this.event = () => ({ dispose() {} }); } fire() {} },
      TreeItem: class {},
      TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
      ViewColumn: { One: 1 },
      Uri: { file: (p) => ({ fsPath: p }), joinPath: (b, ...p) => ({ fsPath: path.join(b.fsPath, ...p) }) },
      workspace: {
        workspaceFolders: [],
        getConfiguration: () => ({
          get: (k, d) => ({
            redactCloudOutput: false,
            ollamaUrl: 'http://10.10.0.5:11434',
            lmStudioUrl: 'http://127.0.0.1:1234'
          }[k] ?? d)
        })
      },
      window: {
        registerTreeDataProvider: () => ({ dispose() {} }),
        createWebviewPanel: () => ({
          webview: {
            cspSource: 'vscode-webview://test',
            html: '',
            asWebviewUri: (u) => String(u.fsPath || u),
            postMessage: (m) => { posted.push(m); return Promise.resolve(true); },
            onDidReceiveMessage: (fn) => { messageListener = fn; return { dispose() {} }; }
          },
          reveal() {},
          onDidDispose() {},
          dispose() {}
        })
      },
      commands: { registerCommand: () => ({ dispose() {} }) }
    }
  });
  Module._resolveFilename = function patchedResolve(request, parent, isMain, options) {
    if (request === 'vscode') return fakeId;
    return originalResolve.call(this, request, parent, isMain, options);
  };

  try {
    const { BenchController } = require('../src/extension');
    const ctrl = new BenchController(
      {
        subscriptions: [],
        extensionUri: { fsPath: path.resolve(__dirname, '..') },
        globalStorageUri: { fsPath: tmpDir },
        secrets: { get: async () => undefined, store: async () => {}, delete: async () => {} }
      },
      {
        workspaceDir: '',
        mcpBridge: { listContainers: async () => [], stop: async () => {} },
        llmRouter: {
          redactCloud: false,
          ollamaUrl: 'http://10.10.0.5:11434',
          lmStudioUrl: 'http://127.0.0.1:1234',
          chat: async () => ({ content: 'ok' })
        }
      }
    );

    const snap = ctrl.buildStateSnapshot();
    assert.equal(snap.redactCloud, false);
    assert.deepEqual(snap.localProviderLoopback, { ollama: false, lmstudio: true });

    // Panel closed initially: searchAtlasCommand queues results instead of dropping them
    await ctrl.searchAtlasCommand('kerberoasting');
    assert.equal(posted.some((m) => m.type === 'atlasResults'), false);

    // Flushing when ready arrives
    await messageListener({ type: 'ready' });
    const flushed = posted.find((m) => m.type === 'atlasResults');
    assert.ok(flushed, 'Queued atlasResults must be flushed on ready');
    assert.equal(flushed.query, 'kerberoasting');
    assert.ok(flushed.results.length > 0);
  } finally {
    Module._resolveFilename = originalResolve;
    delete require.cache[fakeId];
    delete require.cache[require.resolve('../src/extension')];
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('L5.3: aits-bench-web parses --ollama-url/--lmstudio-url and falls back to docker when podman is unavailable', async () => {
  const args = parseArgs([
    'node',
    'aits-bench-web.js',
    '--ollama-url', 'http://10.0.0.2:11434',
    '--lmstudio-url', 'http://10.0.0.3:1234'
  ]);
  assert.equal(args.ollamaUrl, 'http://10.0.0.2:11434');
  assert.equal(args.lmStudioUrl, 'http://10.0.0.3:1234');

  const containers = await listLocalContainers((bin, _argv, _opts, cb) => {
    if (bin === 'podman') {
      cb(new Error('ENOENT podman'), '');
      return;
    }
    assert.equal(bin, 'docker');
    cb(null, JSON.stringify({ Names: 'aits-kali', State: 'running', Image: 'aits/full:latest' }) + '\n');
  });
  assert.deepEqual(containers, [
    { name: 'aits-kali', status: 'running', image: 'aits/full:latest' }
  ]);
});
