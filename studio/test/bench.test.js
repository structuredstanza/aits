// @ts-check
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');

const { BenchStore } = require('../src/projects');
const { BenchCore } = require('../src/benchCore');
const { BUILTIN_PERSONAS, buildSystemPrompt } = require('../src/personas');
const { listProviderModels } = require('../src/providers');
const { buildTargetEnvironment, readNdjsonSafe, inferSubnet } = require('../src/targetMap');
const { createStandaloneServer, parseArgs } = require('../bin/aits-bench-web');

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
    fetchImpl: async (url, init) => {
      assert.ok(!String(url).includes('key='), 'Gemini API key must never be passed in query string');
      assert.match(String(url), /\/v1beta\/models$/);
      assert.equal(init.headers['x-goog-api-key'], 'AIza-test');
      return /** @type {any} */ ({
        ok: true,
        status: 200,
        json: async () => ({
          models: [
            { name: 'models/gemini-2.5-pro', supportedGenerationMethods: ['generateContent'] },
            { name: 'models/embedding-001', supportedGenerationMethods: ['embedContent'] }
          ]
        })
      });
    }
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
    assert.equal('secretRaw' in env.creds[0], false, 'buildTargetEnvironment must never include secretRaw');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('targetMap deduplicates IP+hostname hosts, prioritizes Kill-Chain node.target over detail IP, and tail-reads NDJSON', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-tmap-dedupe-'));
  try {
    const histPath = path.join(tmpDir, '.aits-history.json');
    fs.writeFileSync(histPath, JSON.stringify({
      version: 1,
      hosts: [
        { id: 'H1', ip: '10.10.20.10', hostname: 'dc01.acme.local', role: 'DC' }
      ],
      creds: []
    }));

    const env = buildTargetEnvironment({
      historyPaths: [histPath],
      traceLogPaths: [],
      auditLogPath: path.join(tmpDir, 'missing.ndjson'),
      killChain: [
        {
          id: 'kc_dc',
          stage: 'credential-access',
          target: 'dc01.acme.local',
          title: 'Kerberoast on DC01',
          detail: 'Pivoted from jumpbox 10.10.99.5 to extract TGS'
        }
      ]
    });

    assert.equal(env.hosts.length, 1, 'IP+hostname host and Kill-Chain hostname target must merge into one host card');
    assert.equal(env.hosts[0].ip, '10.10.20.10');
    assert.equal(env.hosts[0].hostname, 'dc01.acme.local');
    assert.ok(env.hosts[0].stages.includes('credential-access'));
    assert.ok(!env.hosts.some((h) => h.ip === '10.10.99.5'), 'Kill-Chain node.target must take precedence over IP in detail');

    // Tail read > 256 KiB NDJSON file: ignores early lines before tail window and skips partial first line cleanly
    const bigNdjson = path.join(tmpDir, 'big.ndjson');
    const pad = 'x'.repeat(200);
    const lines = [JSON.stringify({ idx: 0, marker: 'EARLY_RECORD', pad })];
    for (let i = 1; i <= 1500; i += 1) {
      lines.push(JSON.stringify({ idx: i, pad }));
    }
    lines.push(JSON.stringify({ idx: 9999, marker: 'TAIL_RECORD' }));
    fs.writeFileSync(bigNdjson, lines.join('\n') + '\n');
    assert.ok(fs.statSync(bigNdjson).size > 256 * 1024, 'Fixture NDJSON must exceed 256 KiB tail window');

    const parsed = readNdjsonSafe(bigNdjson, 100);
    assert.ok(parsed.length > 0 && parsed.length <= 100);
    assert.equal(parsed[parsed.length - 1].marker, 'TAIL_RECORD');
    assert.ok(!parsed.some((r) => r.marker === 'EARLY_RECORD'), 'Tail read must not load lines before the 256 KiB tail');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('BenchStore.appendMessage caps individual message length at 64 KiB and session history at 500 messages', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-cap-'));
  try {
    const store = new BenchStore(tmpDir);
    const proj = store.createProject({ name: 'Long Op' });
    const room = store.createRoom(proj.id, 'Main');
    const sess = store.createSession(proj.id, room.id, { title: 'S1' });

    const huge = 'A'.repeat(70 * 1024);
    const entry = store.appendMessage(sess.id, { role: 'tool', content: huge });
    assert.ok(entry.content.length < 66 * 1024);
    assert.ok(entry.content.endsWith('\n[truncated]'));

    for (let i = 0; i < 510; i += 1) {
      store.appendMessage(sess.id, { role: 'user', content: `msg-${i}` });
    }
    const updated = store.getSession(sess.id);
    assert.ok(updated);
    assert.equal(updated.messages.length, 500);
    assert.equal(updated.messages[updated.messages.length - 1].content, 'msg-509');
    assert.equal(updated.messages[0].content, 'msg-10');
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
      mcpBridge: {
        listContainers: async () => [],
        stop: async () => {}
      },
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

    // selectProject rebuilds Target Map for the selected project
    const firstProjId = controller.activeProjectId;
    await controller.handleWebviewMessage({ type: 'createProject', name: 'Second Engagement' });
    const secondProjId = controller.activeProjectId;
    assert.notEqual(secondProjId, firstProjId);
    await controller.handleWebviewMessage({
      type: 'addTargetHost',
      target: { ip: '10.20.40.8', hostname: 'db02.corp' }
    });
    assert.ok(controller.buildStateSnapshot().targetMap.hosts.some((h) => h.ip === '10.20.40.8'));
    assert.ok(!controller.buildStateSnapshot().targetMap.hosts.some((h) => h.ip === '10.10.30.5'));

    await controller.handleWebviewMessage({ type: 'selectProject', projectId: firstProjId });
    const switchedSnap = controller.buildStateSnapshot();
    assert.ok(switchedSnap.targetMap.hosts.some((h) => h.ip === '10.10.30.5'));
    assert.ok(!switchedSnap.targetMap.hosts.some((h) => h.ip === '10.20.40.8'));

    // ready & refreshAll sync opsecClient.status() cleanly and handle unreachable gracefully
    let failOracle = false;
    controller.opsecClient = {
      socketPath: '/tmp/fake.sock',
      isConfigured: () => true,
      status: async () => {
        if (failOracle) throw new Error('ECONNREFUSED');
        return { posture: 'stealth', judge_enabled: true, kb_rule_count: 42, vpn_ok: true, roe_loaded: true };
      }
    };
    await controller.handleWebviewMessage({ type: 'ready' });
    let oSnap = controller.buildStateSnapshot().oracle;
    assert.equal(oSnap.posture, 'stealth');
    assert.equal(oSnap.judgeEnabled, true);
    assert.equal(oSnap.kbRuleCount, 42);
    assert.equal(oSnap.vpnOk, true);
    assert.equal(oSnap.coverageStatus, 'ROE LOADED');

    failOracle = true;
    await controller.refreshAll();
    oSnap = controller.buildStateSnapshot().oracle;
    assert.equal(oSnap.coverageStatus, 'OFFLINE');
  } finally {
    Module._resolveFilename = originalResolve;
    delete require.cache[fakeId];
    delete require.cache[require.resolve('../src/extension')];
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

/**
 * Helper to issue raw HTTP requests against a local test server.
 * @param {{ port: number, method: string, path: string, headers?: Record<string, string>, body?: string }} reqOpts
 * @returns {Promise<{ status: number, headers: http.IncomingHttpHeaders, body: string }>}
 */
function rawHttpRequest(reqOpts) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: reqOpts.port,
        method: reqOpts.method,
        path: reqOpts.path,
        agent: false,
        headers: reqOpts.headers || {}
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({
          status: res.statusCode || 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8')
        }));
      }
    );
    req.on('error', reject);
    if (reqOpts.body !== undefined) {
      req.write(reqOpts.body);
    }
    req.end();
  });
}

test('createStandaloneServer enforces HTTP hardening, Oracle toggles, masked creds, and on-demand revealCred', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-web-'));
  const aitsHome = path.join(tmpDir, '.aits');
  const workspaceDir = path.join(tmpDir, 'ws');
  fs.mkdirSync(workspaceDir, { recursive: true });
  fs.writeFileSync(path.join(workspaceDir, '.aits-history.json'), JSON.stringify({
    version: 1,
    hosts: [{ id: 'H1', ip: '10.10.20.10', hostname: 'dc01.acme.local', role: 'DC' }],
    creds: [{ id: 'C1', username: 'svc_sql', password: 'UltraSecretPassword!99', domain: 'acme.local', service: 'MSSQL' }]
  }));

  const server = createStandaloneServer({
    host: '127.0.0.1',
    port: 0,
    workspaceDir,
    aitsHome,
    listContainers: async () => [],
    llmRouter: {
      chat: async () => ({ content: 'Run check:\n```bash\nwhoami\n```' }),
      listModels: async (p) => ({ provider: p, models: ['llama3.1'], live: true }),
      setOracleEnabled() {}
    }
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = /** @type {import('node:net').AddressInfo} */ (server.address());
  const port = addr.port;
  const hostHeader = `127.0.0.1:${port}`;

  try {
    // 1. Wrong Host header -> 403
    const badHost = await rawHttpRequest({
      port,
      method: 'GET',
      path: '/',
      headers: { Host: `evil.attacker:${port}` }
    });
    assert.equal(badHost.status, 403);

    // 2. Malformed URL -> 400
    const badUrl = await rawHttpRequest({
      port,
      method: 'GET',
      path: 'http://[invalid',
      headers: { Host: hostHeader }
    });
    assert.equal(badUrl.status, 400);

    // 2b. GET / returns security headers and injects per-start 64-hex session token
    const indexRes = await rawHttpRequest({
      port,
      method: 'GET',
      path: '/',
      headers: { Host: hostHeader }
    });
    assert.equal(indexRes.status, 200);
    assert.equal(indexRes.headers['x-frame-options'], 'DENY');
    assert.equal(indexRes.headers['x-content-type-options'], 'nosniff');
    assert.match(String(indexRes.headers['content-security-policy'] || ''), /frame-ancestors 'none'/);
    const tokenMatch = indexRes.body.match(/<meta name="aits-bench-token" content="([0-9a-f]{64})">/);
    assert.ok(tokenMatch, 'Served HTML must include 32-byte hex session token meta tag');
    const sessionToken = tokenMatch[1];

    const cssRes = await rawHttpRequest({
      port,
      method: 'GET',
      path: '/media/bench.css',
      headers: { Host: hostHeader }
    });
    assert.equal(cssRes.status, 200);
    assert.equal(cssRes.headers['x-content-type-options'], 'nosniff');

    // 3. CSRF wrong Origin on POST /api/message -> 403
    const badOrigin = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/message',
      headers: {
        Host: hostHeader,
        Origin: 'https://evil.example',
        'X-AITS-Token': sessionToken,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ type: 'ready' })
    });
    assert.equal(badOrigin.status, 403);

    // 3b. Missing or invalid X-AITS-Token -> 401
    const missingToken = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/message',
      headers: {
        Host: hostHeader,
        Origin: `http://${hostHeader}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ type: 'ready' })
    });
    assert.equal(missingToken.status, 401);

    const wrongToken = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/message',
      headers: {
        Host: hostHeader,
        Origin: `http://${hostHeader}`,
        'X-AITS-Token': '0'.repeat(64),
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ type: 'ready' })
    });
    assert.equal(wrongToken.status, 401);

    // 4. Non-JSON Content-Type -> 415
    const badCt = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/message',
      headers: {
        Host: hostHeader,
        Origin: `http://${hostHeader}`,
        'X-AITS-Token': sessionToken,
        'Content-Type': 'text/plain'
      },
      body: 'hello'
    });
    assert.equal(badCt.status, 415);

    // 5. Oversized payload (> 1 MiB) -> 413
    const hugeBody = JSON.stringify({ type: 'ready', pad: 'x'.repeat(1024 * 1024 + 64) });
    const tooBig = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/message',
      headers: {
        Host: hostHeader,
        Origin: `http://${hostHeader}`,
        'X-AITS-Token': sessionToken,
        'Content-Type': 'application/json',
        'Content-Length': String(Buffer.byteLength(hugeBody))
      },
      body: hugeBody
    });
    assert.equal(tooBig.status, 413);

    /** @param {any} msg */
    const postApi = async (msg) => {
      const body = JSON.stringify(msg);
      const r = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/api/message',
        headers: {
          Host: hostHeader,
          Origin: `http://${hostHeader}`,
          'X-AITS-Token': sessionToken,
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(body))
        },
        body
      });
      assert.equal(r.status, 200);
      return JSON.parse(r.body).messages;
    };

    // 6. ready stateUpdate must never contain secretRaw or plaintext credential password
    const readyMsgs = await postApi({ type: 'ready' });
    const stateMsg = readyMsgs.find((m) => m.type === 'stateUpdate');
    assert.ok(stateMsg);
    assert.ok(!JSON.stringify(stateMsg).includes('UltraSecretPassword!99'), 'Plaintext password must never be broadcast in stateUpdate');
    assert.ok(!JSON.stringify(stateMsg).includes('secretRaw'), 'secretRaw must not exist in stateUpdate');
    assert.equal(stateMsg.state.targetMap.creds.length, 1);
    assert.equal(stateMsg.state.targetMap.creds[0].id, 'C1');

    // 7. revealCred returns ONLY that credential's secret on demand
    const revealMsgs = await postApi({ type: 'revealCred', credId: 'C1' });
    assert.deepEqual(revealMsgs, [{ type: 'credRevealed', credId: 'C1', secret: 'UltraSecretPassword!99' }]);

    const unknownReveal = await postApi({ type: 'revealCred', credId: 'NO_SUCH_CRED' });
    assert.deepEqual(unknownReveal, [{ type: 'credRevealed', credId: 'NO_SUCH_CRED', secret: '' }]);

    // 8. /oracle off and /oracle tier2 on slash commands work in standalone mode
    const sessionId = stateMsg.state.projects[0].rooms[0].sessions[0].id;
    const offMsgs = await postApi({ type: 'sendPrompt', sessionId, prompt: '/oracle off' });
    const offState = offMsgs.find((m) => m.type === 'stateUpdate');
    assert.equal(offState.state.oracle.enabled, false);

    const tier2Msgs = await postApi({ type: 'sendPrompt', sessionId, prompt: '/oracle tier2 on' });
    const tier2State = tier2Msgs.find((m) => m.type === 'stateUpdate');
    assert.equal(tier2State.state.oracle.judgeEnabled, true);
  } finally {
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('H5.4: aits-bench-web handles --port 0, IPv6 --host ::1, refuses 0.0.0.0 without --allow-remote, and stops mcpBridge on close', async () => {
  const parsedPort0 = parseArgs(['node', 'aits-bench-web.js', '--port', '0', '--host', '::1']);
  assert.equal(parsedPort0.port, 0);
  assert.equal(parsedPort0.host, '::1');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-web-h54-'));
  try {
    assert.throws(
      () => createStandaloneServer({ host: '0.0.0.0', port: 0, aitsHome: tmpDir }),
      /Refusing to bind non-loopback host "0\.0\.0\.0" without --allow-remote/
    );

    let bridgeStopped = 0;
    const server = createStandaloneServer({
      host: '::1',
      port: 0,
      aitsHome: tmpDir,
      listContainers: async () => [],
      mcpBridge: {
        stop: async () => { bridgeStopped += 1; }
      }
    });

    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '::1', resolve);
    });
    const addr = /** @type {import('node:net').AddressInfo} */ (server.address());
    assert.ok(addr.port > 0);
    const v6HostHeader = `[::1]:${addr.port}`;

    const indexRes = await new Promise((resolve, reject) => {
      const req = http.request(
        { host: '::1', port: addr.port, method: 'GET', path: '/', agent: false, headers: { Host: v6HostHeader } },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
        }
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(indexRes.status, 200);
    const tokMatch = indexRes.body.match(/<meta name="aits-bench-token" content="([0-9a-f]{64})">/);
    assert.ok(tokMatch);

    const apiBody = JSON.stringify({ type: 'ready' });
    const apiRes = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: '::1',
          port: addr.port,
          method: 'POST',
          path: '/api/message',
          agent: false,
          headers: {
            Host: v6HostHeader,
            Origin: `http://${v6HostHeader}`,
            'X-AITS-Token': tokMatch[1],
            'Content-Type': 'application/json',
            'Content-Length': String(Buffer.byteLength(apiBody))
          }
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => resolve({ status: res.statusCode }));
        }
      );
      req.on('error', reject);
      req.write(apiBody);
      req.end();
    });
    assert.equal(apiRes.status, 200);

    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    assert.equal(bridgeStopped, 1, 'server.close() must stop mcpBridge');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('M5.2 & M5.3: probeProviderModels guards against stale provider switches and _executeInContainer preserves stderr + exit_code', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-m52-'));
  try {
    let releaseSlowProbe;
    const slowProbeReady = new Promise((resolve) => { releaseSlowProbe = resolve; });

    const core = new BenchCore({
      aitsHome: tmpDir,
      storageDir: tmpDir,
      listContainers: async () => [],
      mcpBridge: {
        execCommand: async () => ({
          stdout: 'partial out',
          stderr: 'permission denied',
          exit_code: 2
        })
      },
      llmRouter: {
        listModels: async (provider) => {
          if (provider === 'openai') {
            await slowProbeReady;
            return { provider: 'openai', models: ['gpt-4o'], live: true };
          }
          return { provider: 'anthropic', models: ['claude-sonnet-4-5'], live: true };
        }
      }
    });

    const sess = core.getActiveRoom().sessions[0];
    core.store.updateSessionSettings(sess.id, { provider: 'openai', model: 'gpt-4o-mini' });

    // Start slow probe for openai, then switch session to anthropic before openai probe resolves
    const staleProbeP = core.probeProviderModels('openai', sess.id);
    core.store.updateSessionSettings(sess.id, { provider: 'anthropic', model: 'claude-sonnet-4-5' });
    releaseSlowProbe();
    await staleProbeP;

    const after = core.findSessionById(sess.id).session;
    assert.equal(after.provider, 'anthropic');
    assert.equal(after.model, 'claude-sonnet-4-5', 'Stale probeModels response must not clobber switched provider model');

    // M5.3: _executeInContainer preserves stderr + [exit_code=N]
    await core._executeInContainer(sess.id, 'aits-kali', 'cat /etc/shadow');
    const lastMsg = core.findSessionById(sess.id).session.messages.at(-1);
    assert.equal(lastMsg.role, 'tool');
    assert.match(lastMsg.content, /partial out/);
    assert.match(lastMsg.content, /\[stderr\]\npermission denied/);
    assert.match(lastMsg.content, /\[exit_code=2\]/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('M5.8: targetMap does not create phantom "Found" hosts or substring IP false positives', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-m58-'));
  try {
    const histPath = path.join(tmpDir, '.aits-history.json');
    fs.writeFileSync(histPath, JSON.stringify({
      version: 1,
      hosts: [
        { id: 'H1', ip: '10.10.20.1', hostname: 'gw.acme.local' },
        { id: 'H2', ip: '10.10.20.14', hostname: 'web01.acme.local' }
      ],
      creds: [
        { id: 'C1', username: 'svc_web', password: 'Password123!', notes: 'Harvested from 10.10.20.14' }
      ]
    }));

    const env = buildTargetEnvironment({
      historyPaths: [histPath],
      traceLogPaths: [],
      auditLogPath: path.join(tmpDir, 'missing.ndjson'),
      killChain: [
        { id: 'kc_no_target', stage: 'recon', title: 'Found open SMB shares', detail: 'checked anonymous access' }
      ]
    });

    assert.equal(env.hosts.length, 2, 'Kill-Chain title without IP/hostname must not create phantom "Found" host');
    assert.ok(!env.hosts.some((h) => h.hostname === 'Found' || h.label === 'Found'));

    const gw = env.hosts.find((h) => h.ip === '10.10.20.1');
    const web = env.hosts.find((h) => h.ip === '10.10.20.14');
    assert.equal(gw.credsCount, 0, '10.10.20.1 must not match substring 10.10.20.14 in cred notes');
    assert.equal(web.credsCount, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fix #6: aits-bench-web --allow-remote + --public-host allows LAN/Tailscale Host/Origin and web-bridge caches/clears token', async () => {
  const parsed = parseArgs([
    'node',
    'aits-bench-web.js',
    '--host', '0.0.0.0',
    '--allow-remote',
    '--public-host', 'bench.tailnet.ts.net'
  ]);
  assert.equal(parsed.host, '0.0.0.0');
  assert.equal(parsed.allowRemote, true);
  assert.equal(parsed.publicHost, 'bench.tailnet.ts.net');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-remote-'));
  const token = 'remote-test-token-12345';
  const server = createStandaloneServer({
    host: '0.0.0.0',
    port: 0,
    allowRemote: true,
    publicHost: 'bench.tailnet.ts.net',
    token,
    aitsHome: tmpDir,
    listContainers: async () => []
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = /** @type {import('node:net').AddressInfo} */ (server.address());
  const port = addr.port;

  try {
    // 1. LAN / Tailscale IP with matching port is allowed and omits <meta name="aits-bench-token">
    const lanHost = `100.64.1.5:${port}`;
    const lanGet = await rawHttpRequest({
      port,
      method: 'GET',
      path: '/',
      headers: { Host: lanHost }
    });
    assert.equal(lanGet.status, 200);
    assert.ok(!lanGet.body.includes('aits-bench-token'), 'Remote mode must not embed token in HTML meta tag');

    // 2. Matching remote Origin on POST /api/message is allowed
    const lanPost = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/message',
      headers: {
        Host: lanHost,
        Origin: `http://${lanHost}`,
        'X-AITS-Token': token,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ type: 'ready' })
    });
    assert.equal(lanPost.status, 200);

    // 3. --public-host without port (e.g. TLS reverse proxy) is allowed
    const pubPost = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/message',
      headers: {
        Host: 'bench.tailnet.ts.net',
        Origin: 'https://bench.tailnet.ts.net',
        'X-AITS-Token': token,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ type: 'ready' })
    });
    assert.equal(pubPost.status, 200);

    // 4. Cross-origin attacker Origin and wrong-port Host are still rejected with 403
    const evilOrigin = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/message',
      headers: {
        Host: lanHost,
        Origin: 'https://evil.example',
        'X-AITS-Token': token,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ type: 'ready' })
    });
    assert.equal(evilOrigin.status, 403);

    const wrongPort = await rawHttpRequest({
      port,
      method: 'GET',
      path: '/',
      headers: { Host: '100.64.1.5:9999' }
    });
    assert.equal(wrongPort.status, 403);

    // 5. Verify media/web-bridge.js prompt, sessionStorage caching, and 401 clearing
    const vm = require('node:vm');
    const storageMap = new Map();
    let promptCalls = 0;
    let nextPromptVal = 'bad-token';
    let nextFetchStatus = 401;
    const dispatched = [];
    const sandbox = {
      window: {
        sessionStorage: {
          getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
          setItem: (k, v) => storageMap.set(k, String(v)),
          removeItem: (k) => storageMap.delete(k)
        },
        prompt: () => {
          promptCalls += 1;
          return nextPromptVal;
        },
        dispatchEvent: (ev) => dispatched.push(ev)
      },
      document: {
        querySelector: () => null
      },
      MessageEvent: class {
        constructor(type, init) {
          this.type = type;
          this.data = init && init.data;
        }
      },
      fetch: async (_url, init) => ({
        ok: nextFetchStatus >= 200 && nextFetchStatus < 300,
        status: nextFetchStatus,
        statusText: nextFetchStatus === 401 ? 'Unauthorized' : 'OK',
        _sentToken: init.headers['x-aits-token'],
        json: async () => (nextFetchStatus === 401 ? { error: 'Missing or invalid session token' } : { messages: [{ type: 'notice', text: 'ok' }] })
      })
    };
    const bridgeCode = fs.readFileSync(path.resolve(__dirname, '../media/web-bridge.js'), 'utf8');
    vm.runInNewContext(bridgeCode, sandbox);
    const api = sandbox.window.acquireVsCodeApi();

    api.postMessage({ type: 'ready' });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(promptCalls, 1);
    assert.equal(storageMap.has('aitsBenchToken'), false, 'HTTP 401 must clear sessionStorage token');

    nextPromptVal = token;
    nextFetchStatus = 200;
    api.postMessage({ type: 'ready' });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(promptCalls, 2);
    assert.equal(storageMap.get('aitsBenchToken'), token, 'Valid token must stay cached in sessionStorage');

    api.postMessage({ type: 'refreshContainers' });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(promptCalls, 2, 'Cached token must be reused without prompting again');
  } finally {
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Fix #9 & #14: bench.js reconciles .session-pane incrementally without destroying composer/selects and clears optimisticBusy at 500 messages', () => {
  const vm = require('node:vm');

  class MockClassList {
    constructor(el) {
      this._el = el;
      this._set = new Set();
    }
    _syncFrom(str) {
      this._set = new Set(String(str || '').split(/\s+/).filter(Boolean));
    }
    _write() {
      this._el._className = Array.from(this._set).join(' ');
    }
    add(...names) { for (const n of names) if (n) this._set.add(n); this._write(); }
    remove(...names) { for (const n of names) this._set.delete(n); this._write(); }
    toggle(name, force) {
      if (force === undefined) {
        if (this._set.has(name)) this._set.delete(name);
        else this._set.add(name);
      } else if (force) {
        this._set.add(name);
      } else {
        this._set.delete(name);
      }
      this._write();
    }
    contains(name) { return this._set.has(name); }
  }

  class MockElement {
    constructor(tag, id = '') {
      this.tagName = String(tag).toUpperCase();
      this.id = id;
      this.children = [];
      this.parentNode = null;
      this.attrs = {};
      this.dataset = {};
      this.listeners = {};
      this._textContent = '';
      this._className = '';
      this.classList = new MockClassList(this);
      this.value = '';
      this.scrollTop = 0;
      this.scrollHeight = 100;
      this.clientHeight = 100;
      if (id) this.attrs.id = id;
    }
    get className() { return this._className; }
    set className(v) {
      this._className = String(v || '');
      this.classList._syncFrom(this._className);
    }
    get textContent() { return this._textContent; }
    set textContent(v) { this._textContent = String(v ?? ''); }
    get firstChild() { return this.children[0] || null; }
    get lastElementChild() { return this.children[this.children.length - 1] || null; }
    get options() { return this.children.filter((c) => c.tagName === 'OPTION'); }
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === 'id') this.id = String(v);
      if (k === 'value') this.value = String(v);
    }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
    addEventListener(type, fn) {
      if (!this.listeners[type]) this.listeners[type] = [];
      this.listeners[type].push(fn);
    }
    dispatchEvent(ev) {
      for (const fn of (this.listeners[ev.type] || [])) fn(ev);
    }
    requestSubmit() {
      this.dispatchEvent({ type: 'submit', preventDefault() {} });
    }
    appendChild(child) {
      return this.insertBefore(child, null);
    }
    insertBefore(child, ref) {
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      if (!ref) {
        this.children.push(child);
      } else {
        const idx = this.children.indexOf(ref);
        if (idx === -1) this.children.push(child);
        else this.children.splice(idx, 0, child);
      }
      if (this.tagName === 'SELECT' && child.tagName === 'OPTION' && child.getAttribute('selected') === 'selected') {
        this.value = child.value;
      }
      return child;
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx !== -1) {
        this.children.splice(idx, 1);
        child.parentNode = null;
      }
      return child;
    }
    focus() {}
    querySelectorAll(sel) {
      const directOnly = sel.startsWith(':scope > ');
      const classMatch = sel.replace(':scope > ', '').replace(/^\./, '');
      const out = [];
      const walk = (node, depth) => {
        for (const c of node.children) {
          if (c.classList.contains(classMatch)) out.push(c);
          if (!directOnly && depth < 10) walk(c, depth + 1);
        }
      };
      walk(this, 0);
      return out;
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    }
  }

  const byId = new Map();
  const getEl = (id, tag = 'div') => {
    if (!byId.has(id)) byId.set(id, new MockElement(tag, id));
    return byId.get(id);
  };

  for (const [id, tag] of [
    ['project-select', 'select'], ['btn-new-project', 'button'], ['btn-edit-scope', 'button'],
    ['view-rooms', 'section'], ['view-target-map', 'section'], ['view-killchain', 'section'],
    ['view-atlas', 'section'], ['room-tabs', 'nav'], ['btn-new-room', 'button'],
    ['btn-new-session', 'button'], ['btn-set-key', 'button'], ['btn-refresh', 'button'],
    ['status-containers', 'span'], ['status-targets', 'span'], ['status-customizations', 'span'],
    ['oracle-posture', 'span'], ['btn-halt-toggle', 'button'], ['oracle-noise-label', 'span'],
    ['oracle-noise-bar', 'progress'], ['oracle-coverage', 'span'], ['oracle-tier2', 'span'],
    ['status-notice', 'div'], ['session-grid', 'div'], ['tmap-stat-subnets', 'span'],
    ['tmap-stat-hosts', 'span'], ['tmap-stat-compromised', 'span'], ['tmap-stat-creds', 'span'],
    ['tmap-stat-noise', 'span'], ['btn-tmap-refresh', 'button'], ['tmap-svg-wrap', 'div'],
    ['tmap-creds-count', 'span'], ['tmap-creds-list', 'div'], ['tmap-inspector-body', 'div'],
    ['tmap-add-form', 'form'], ['tmap-in-ip', 'input'], ['tmap-in-host', 'input'],
    ['tmap-in-ports', 'input'], ['tmap-in-status', 'select'], ['tmap-in-notes', 'input'],
    ['killchain-list', 'div'], ['kc-form', 'form'], ['kc-stage', 'select'],
    ['kc-severity', 'select'], ['kc-parent', 'select'], ['kc-target', 'input'],
    ['kc-title', 'input'], ['kc-detail', 'input'], ['btn-add-kc', 'button'],
    ['atlas-query', 'input'], ['btn-atlas-search', 'button'], ['atlas-results', 'div'],
    ['atlas-doc-view', 'pre'], ['atlas-doc-empty', 'div'], ['apikey-modal', 'div'],
    ['apikey-status-list', 'div'], ['apikey-form', 'form'], ['apikey-provider', 'select'],
    ['apikey-input', 'input'], ['btn-close-apikey', 'button'], ['btn-clear-apikey', 'button'],
    ['btn-cancel-apikey', 'button']
  ]) {
    getEl(id, tag);
  }
  getEl('apikey-modal').classList.add('hidden');

  const posted = [];
  const winListeners = {};
  const sandbox = {
    acquireVsCodeApi: () => ({
      postMessage: (m) => posted.push(m),
      getState: () => null,
      setState: () => {}
    }),
    document: {
      visibilityState: 'hidden',
      activeElement: null,
      body: new MockElement('body'),
      getElementById: (id) => byId.get(id) || null,
      querySelector: () => null,
      querySelectorAll: () => [],
      createElement: (tag) => new MockElement(tag),
      createElementNS: (_ns, tag) => new MockElement(tag),
      addEventListener: () => {}
    },
    window: {
      addEventListener: (type, fn) => {
        if (!winListeners[type]) winListeners[type] = [];
        winListeners[type].push(fn);
      }
    },
    setTimeout,
    clearTimeout,
    Date,
    Math,
    Array,
    Object,
    Map,
    Set,
    String,
    Number,
    Boolean
  };

  const benchCode = fs.readFileSync(path.resolve(__dirname, '../media/bench.js'), 'utf8');
  vm.runInNewContext(benchCode, sandbox);
  const emitMsg = (data) => {
    for (const fn of (winListeners.message || [])) fn({ data });
  };

  // Build a session already at the 500-message cap
  const msgs500 = [];
  for (let i = 0; i < 500; i += 1) {
    msgs500.push({
      role: i % 2 === 0 ? 'user' : 'assistant',
      content: `msg-${i}`,
      timestamp: `2026-12-30T00:00:${String(i % 60).padStart(2, '0')}.${String(i).padStart(3, '0')}Z`
    });
  }

  const makeState = (sessions, busySessions = []) => ({
    projects: [{ id: 'p1', name: 'P1', scope: { inScope: [], outOfScope: [] }, rooms: [{ id: 'r1', name: 'Room 1', sessions }] }],
    activeProjectId: 'p1',
    activeRoomId: 'r1',
    busySessions,
    containers: [{ name: 'aits-kali', status: 'running' }],
    providers: { ollama: { name: 'Ollama', isLocal: true, defaultModel: 'llama3.1' } },
    modes: ['plan', 'ask', 'auto', 'bypass'],
    personas: { operator: { name: 'Operator', description: 'Direct' } },
    oracle: { configured: false, enabled: true, judgeEnabled: false, posture: 'STANDALONE', noiseScore: 0, coverageStatus: 'STANDALONE' }
  });

  emitMsg({
    type: 'stateUpdate',
    state: makeState([{ id: 's1', title: 'S1', provider: 'ollama', model: 'llama3.1', mode: 'ask', persona: 'operator', container: 'aits-kali', messages: msgs500.slice() }])
  });

  const grid = byId.get('session-grid');
  const pane = grid.querySelector('.session-pane');
  assert.ok(pane);
  const composerForm = pane.querySelector('.session-composer');
  const textarea = pane.querySelector('.session-input');
  const firstSelect = pane.querySelector('.session-select');

  // User types a prompt and submits at 500 messages -> optimisticBusy engages
  textarea.value = 'whoami';
  composerForm.requestSubmit();
  let feed = pane.querySelector('.session-messages');
  assert.ok(feed.querySelector('.session-busy'), 'optimisticBusy must show PROCESSING... on submit');

  // Draft in textarea + DOM instances of pane/textarea/select survive incremental update
  textarea.value = 'draft in progress';
  const shifted500 = msgs500.slice(2).concat([
    { role: 'user', content: 'whoami', timestamp: '2026-12-30T00:10:00.000Z' },
    { role: 'assistant', content: '```bash\nwhoami\n```', timestamp: '2026-12-30T00:10:01.000Z' }
  ]);
  emitMsg({
    type: 'stateUpdate',
    state: makeState([{ id: 's1', title: 'S1', provider: 'ollama', model: 'llama3.1', mode: 'auto', persona: 'operator', container: 'aits-kali', messages: shifted500 }])
  });

  assert.equal(grid.querySelector('.session-pane'), pane, 'Existing .session-pane must be reused in place');
  assert.equal(pane.querySelector('.session-input'), textarea, '<textarea> must NOT be recreated');
  assert.equal(pane.querySelector('.session-select'), firstSelect, '<select> must NOT be recreated');
  assert.equal(textarea.value, 'draft in progress', 'Unsent draft text in <textarea> must be preserved');
  assert.equal(feed.querySelector('.session-busy'), null, 'optimisticBusy must clear at 500 messages when assistant reply arrives');
  assert.equal(feed.querySelectorAll('.msg-card').length, 500);
});
