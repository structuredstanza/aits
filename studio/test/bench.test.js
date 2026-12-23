// @ts-check
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');

const { BenchStore } = require('../src/projects');
const { BUILTIN_PERSONAS, buildSystemPrompt } = require('../src/personas');
const { listProviderModels } = require('../src/providers');
const { buildTargetEnvironment, inferSubnet } = require('../src/targetMap');

test('BenchStore deleteRoom, deleteSession, and addTargetHost persist atomically', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-store-'));
  try {
    const store = new BenchStore(tmpDir);
    const proj = store.createProject({ name: 'Target Alpha' });
    const room1 = store.createRoom(proj.id, 'Recon');
    const room2 = store.createRoom(proj.id, 'Exploit');
    const s1 = store.createSession(proj.id, room1.id, { title: 'S1' });
    const s2 = store.createSession(proj.id, room1.id, { title: 'S2' });
    store.createSession(proj.id, room2.id, { title: 'S3' });

    const delSess = store.deleteSession(s1.id);
    assert.equal(delSess.deleted, true);
    assert.equal(store.listSessions(room1.id).length, 1);
    assert.equal(store.listSessions(room1.id)[0].id, s2.id);

    const delRoom = store.deleteRoom(proj.id, room1.id);
    assert.equal(delRoom.deleted, true);
    assert.equal(store.listRooms(proj.id).length, 1);
    assert.equal(store.listSessions(room1.id).length, 0);

    const tgt = store.addTargetHost(proj.id, {
      ip: '10.10.20.14',
      hostname: 'web01.acme.local',
      ports: '22,80,443',
      status: 'enumerated',
      notes: 'Apache 2.4'
    });
    assert.equal(tgt.ip, '10.10.20.14');
    assert.deepEqual(tgt.ports, ['22', '80', '443']);

    // Re-adding same IP merges ports without duplicating host
    store.addTargetHost(proj.id, { ip: '10.10.20.14', ports: '443,8080' });
    assert.equal(store.getTargets(proj.id).length, 1);
    assert.deepEqual(store.getTargets(proj.id)[0].ports, ['22', '80', '443', '8080']);

    const reloaded = new BenchStore(tmpDir);
    reloaded.load();
    assert.equal(reloaded.getTargets(proj.id).length, 1);
    assert.equal(reloaded.listRooms(proj.id).length, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('BUILTIN_PERSONAS includes stealth persona and buildSystemPrompt renders it', () => {
  assert.ok(BUILTIN_PERSONAS.stealth);
  assert.equal(BUILTIN_PERSONAS.stealth.name, 'Stealth');
  const prompt = buildSystemPrompt({ persona: 'stealth' });
  assert.match(prompt, /Persona: Stealth/);
  assert.match(prompt, /OPSEC/i);
});

test('listProviderModels probes Anthropic, OpenAI, Gemini, and Ollama and handles missing keys gracefully', async () => {
  const missingKey = await listProviderModels('anthropic', { apiKey: '' });
  assert.equal(missingKey.live, false);
  assert.match(missingKey.error || '', /API key/i);
  assert.ok(missingKey.models.length >= 1);

  const antRes = await listProviderModels('anthropic', {
    apiKey: 'sk-ant-test',
    fetchImpl: async (url, init) => {
      assert.match(String(url), /\/v1\/models$/);
      assert.equal(init.headers['x-api-key'], 'sk-ant-test');
      return /** @type {any} */ ({
        ok: true,
        status: 200,
        json: async () => ({ data: [{ id: 'claude-sonnet-4-5' }, { id: 'claude-3-5-haiku-latest' }] })
      });
    }
  });
  assert.equal(antRes.live, true);
  assert.deepEqual(antRes.models, ['claude-3-5-haiku-latest', 'claude-sonnet-4-5']);

  const oaiRes = await listProviderModels('openai', {
    apiKey: 'sk-test',
    fetchImpl: async () => /** @type {any} */ ({
      ok: true,
      status: 200,
      json: async () => ({ data: [{ id: 'gpt-4o' }, { id: 'whisper-1' }, { id: 'o3-mini' }] })
    })
  });
  assert.equal(oaiRes.live, true);
  assert.deepEqual(oaiRes.models, ['gpt-4o', 'o3-mini']);

  const gemRes = await listProviderModels('gemini', {
    apiKey: 'AIza-test',
    fetchImpl: async () => /** @type {any} */ ({
      ok: true,
      status: 200,
      json: async () => ({
        models: [
          { name: 'models/gemini-2.5-pro', supportedGenerationMethods: ['generateContent'] },
          { name: 'models/embedding-001', supportedGenerationMethods: ['embedContent'] }
        ]
      })
    })
  });
  assert.equal(gemRes.live, true);
  assert.deepEqual(gemRes.models, ['gemini-2.5-pro']);

  const ollamaRes = await listProviderModels('ollama', {
    fetchImpl: async () => /** @type {any} */ ({
      ok: true,
      status: 200,
      json: async () => ({ models: [{ name: 'qwen2.5:14b' }, { name: 'llama3.1:latest' }] })
    })
  });
  assert.equal(ollamaRes.live, true);
  assert.deepEqual(ollamaRes.models, ['llama3.1:latest', 'qwen2.5:14b']);
});

test('buildTargetEnvironment merges aits-hist, Kill-Chain, Trace logs, and Oracle receipts into Target Map', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-tmap-'));
  try {
    const histPath = path.join(tmpDir, '.aits-history.json');
    fs.writeFileSync(histPath, JSON.stringify({
      version: 1,
      hosts: [
        { id: 'H1', ip: '10.10.20.10', hostname: 'dc01.acme.local', role: 'DC', os: 'Windows Server 2022' }
      ],
      creds: [
        { id: 'C1', username: 'svc_sql', password: 'SuperSecretPassword!', domain: 'acme.local', service: 'MSSQL' }
      ]
    }));

    const auditPath = path.join(tmpDir, 'opsec-audit.ndjson');
    fs.writeFileSync(auditPath, [
      JSON.stringify({ decision_id: 'dec-1', verdict: 'ALLOW', noise_score: 25, mitre_ids: ['T1046'] }),
      JSON.stringify({ decision_id: 'dec-2', verdict: 'DENY', noise_score: 95, mitre_ids: ['T1003'] })
    ].join('\n') + '\n');

    const tracePath = path.join(tmpDir, 'logs.json');
    fs.writeFileSync(tracePath, [
      JSON.stringify({ raw_command: 'nmap -sS -T2 -p 22,80,443 10.10.20.14', exit_code: 0, opsec_decision_id: 'dec-1', opsec_noise_score: 25 }),
      JSON.stringify({ raw_command: 'impacket-secretsdump acme.local/admin@10.10.20.10', exit_code: 1, opsec_decision_id: 'dec-2', opsec_noise_score: 95 })
    ].join('\n') + '\n');

    const env = buildTargetEnvironment({
      historyPaths: [histPath],
      traceLogPaths: [tracePath],
      auditLogPath: auditPath,
      killChain: [
        { id: 'kc_1', stage: 'recon', target: '10.10.20.14', title: 'Web DMZ' },
        { id: 'kc_2', stage: 'credential-access', target: '10.10.20.10', title: 'DC01 Kerberoast', parentIds: ['kc_1'] }
      ]
    });

    assert.equal(inferSubnet('10.10.20.14'), '10.10.20.0/24');
    assert.equal(env.stats.subnetCount, 1);
    assert.equal(env.stats.hostCount, 2);
    assert.equal(env.stats.credCount, 1);
    assert.equal(env.stats.maxNoise, 95);

    const web = env.hosts.find((h) => h.ip === '10.10.20.14');
    assert.ok(web);
    assert.deepEqual(web.ports, ['22', '80', '443']);
    assert.equal(web.maxNoise, 25);
    assert.equal(web.lastVerdict, 'ALLOW');

    const dc = env.hosts.find((h) => h.ip === '10.10.20.10');
    assert.ok(dc);
    assert.equal(dc.hostname, 'dc01.acme.local');
    assert.equal(dc.maxNoise, 95);
    assert.equal(dc.status, 'compromised');
    assert.ok(env.edges.some((e) => e.kind === 'pivot' && e.from === web.id && e.to === dc.id));
    assert.match(env.creds[0].secretPreview, /^Su•+$/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('BenchController handles deleteRoom, deleteSession, saveApiKey + probeModels, and addTargetHost', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-ctrl-'));
  const originalResolve = Module._resolveFilename;
  const fakeId = 'vscode';
  require.cache[fakeId] = /** @type {any} */ ({
    id: fakeId,
    filename: fakeId,
    loaded: true,
    exports: {
      EventEmitter: class {
        constructor() { this.event = () => ({ dispose() {} }); }
        fire() {}
      },
      TreeItem: class {},
      TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
      ViewColumn: { One: 1 },
      Uri: { file: (p) => ({ fsPath: p }), joinPath: (b, ...p) => ({ fsPath: path.join(b.fsPath, ...p) }) },
      workspace: { workspaceFolders: [], getConfiguration: () => ({ get: (_, d) => d }) },
      window: { registerTreeDataProvider: () => ({ dispose() {} }), showInformationMessage: () => {} },
      commands: { registerCommand: () => ({ dispose() {} }) }
    }
  });
  Module._resolveFilename = function patchedResolve(request, parent, isMain, options) {
    if (request === 'vscode') return fakeId;
    return originalResolve.call(this, request, parent, isMain, options);
  };

  try {
    const { BenchController } = require('../src/extension');
    const secretsMap = new Map();
    const context = {
      subscriptions: [],
      extensionUri: { fsPath: path.resolve(__dirname, '..') },
      globalStorageUri: { fsPath: tmpDir },
      secrets: {
        get: async (k) => secretsMap.get(k),
        store: async (k, v) => secretsMap.set(k, v),
        delete: async (k) => secretsMap.delete(k)
      }
    };

    const controller = new BenchController(context, {
      workspaceDir: '',
      llmRouter: {
        chat: async () => ({ content: 'ok' }),
        listModels: async (provider) => ({ provider, models: ['claude-sonnet-4-5'], live: true })
      }
    });

    // Deleting the only room recreates a clean default room so cockpit never empties
    const initialRoom = controller.getActiveRoom();
    await controller.handleWebviewMessage({ type: 'deleteRoom', roomId: initialRoom.id });
    assert.ok(controller.getActiveRoom());
    assert.notEqual(controller.getActiveRoom().id, initialRoom.id);

    // Deleting a session detaches it cleanly
    const sess = controller.getActiveRoom().sessions[0];
    await controller.handleWebviewMessage({ type: 'deleteSession', sessionId: sess.id });
    assert.equal(controller.getActiveRoom().sessions.length, 0);

    // saveApiKey stores secret, sets keyStatus boolean (never raw key), and probes live models
    await controller.handleWebviewMessage({ type: 'saveApiKey', provider: 'anthropic', apiKey: 'sk-ant-live-key' });
    assert.equal(secretsMap.get('aits.key.anthropic'), 'sk-ant-live-key');
    const snap = controller.buildStateSnapshot();
    assert.equal(snap.keyStatus.anthropic, true);
    assert.deepEqual(snap.probedModels.anthropic.models, ['claude-sonnet-4-5']);
    assert.ok(!JSON.stringify(snap).includes('sk-ant-live-key'));

    // addTargetHost populates targetMap
    await controller.handleWebviewMessage({
      type: 'addTargetHost',
      target: { ip: '10.10.30.5', hostname: 'app01.corp', ports: '80,443', status: 'foothold' }
    });
    const afterTarget = controller.buildStateSnapshot();
    assert.ok(afterTarget.targetMap.hosts.some((h) => h.ip === '10.10.30.5'));
  } finally {
    Module._resolveFilename = originalResolve;
    delete require.cache[fakeId];
    delete require.cache[require.resolve('../src/extension')];
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
