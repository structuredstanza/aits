// @ts-check
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const PORT_LIST_RE = /(?:-p|--ports?)\s+([0-9,]+)\b/i;

/**
 * Computes a /24 subnet label for an IPv4 address (or 'DOMAIN / EXTERNAL' for non-IPv4 targets).
 * @param {string} ip
 * @returns {string}
 */
function inferSubnet(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || '').trim());
  if (!m) return 'EXTERNAL / HOSTNAMES';
  return `${m[1]}.${m[2]}.${m[3]}.0/24`;
}

/**
 * Safely reads a JSON file; returns null on failure.
 * @param {string} filePath
 * @returns {any}
 */
function readJsonSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (_) {
    return null;
  }
}

/**
 * Safely reads an NDJSON file (one JSON object per line), skipping invalid lines.
 * @param {string} filePath
 * @param {number} [maxLines]
 * @returns {any[]}
 */
function readNdjsonSafe(filePath, maxLines = 400) {
  try {
    if (!fs.existsSync(filePath)) return [];
    const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/).filter((l) => l.trim());
    const slice = lines.slice(-maxLines);
    const out = [];
    for (const line of slice) {
      try {
        const parsed = JSON.parse(line);
        if (parsed && typeof parsed === 'object') out.push(parsed);
      } catch (_) {
        // skip malformed line
      }
    }
    return out;
  } catch (_) {
    return [];
  }
}

/**
 * Discovers candidate `.aits-history.json` files from workspace + `~/.aits/workspaces/*`.
 * @param {string} [workspaceDir]
 * @param {string} [aitsHome]
 * @returns {string[]}
 */
function discoverHistoryPaths(workspaceDir, aitsHome) {
  const home = aitsHome || path.join(os.homedir(), '.aits');
  /** @type {Set<string>} */
  const candidates = new Set();

  if (workspaceDir) {
    candidates.add(path.join(workspaceDir, '.aits-history.json'));
  }
  candidates.add(path.join(home, '.aits-history.json'));
  candidates.add('/workspace/.aits-history.json');

  const wsRoot = path.join(home, 'workspaces');
  try {
    if (fs.existsSync(wsRoot) && fs.statSync(wsRoot).isDirectory()) {
      for (const entry of fs.readdirSync(wsRoot)) {
        const p = path.join(wsRoot, entry, '.aits-history.json');
        if (fs.existsSync(p)) candidates.add(p);
      }
    }
  } catch (_) {
    // ignore permission errors
  }

  return Array.from(candidates).filter((p) => {
    try {
      return fs.existsSync(p) && fs.statSync(p).isFile();
    } catch (_) {
      return false;
    }
  });
}

/**
 * Discovers `logs.json` files written by AITS Trace (`~/.aits/sentinel/<session>/logs.json`).
 * @param {string} [aitsHome]
 * @returns {string[]}
 */
function discoverTraceLogPaths(aitsHome) {
  const home = aitsHome || path.join(os.homedir(), '.aits');
  const sentinelDir = path.join(home, 'sentinel');
  /** @type {string[]} */
  const paths = [];
  try {
    if (fs.existsSync(sentinelDir) && fs.statSync(sentinelDir).isDirectory()) {
      for (const entry of fs.readdirSync(sentinelDir)) {
        const p = path.join(sentinelDir, entry, 'logs.json');
        if (fs.existsSync(p) && fs.statSync(p).isFile()) {
          paths.push(p);
        }
      }
    }
  } catch (_) {
    // ignore
  }
  return paths;
}

/**
 * Infers a host's compromise posture from its kill-chain stages and creds.
 * @param {Set<string>} stages
 * @param {number} credCount
 * @returns {'discovered'|'enumerated'|'foothold'|'compromised'|'blocked'}
 */
function deriveHostStatus(stages, credCount, lastVerdict) {
  if (stages.has('domain-dominance') || stages.has('privilege-escalation')) return 'compromised';
  if (stages.has('initial-access') || stages.has('execution') || stages.has('lateral-movement')) return 'foothold';
  if (credCount > 0 || stages.has('credential-access')) return 'compromised';
  if (lastVerdict === 'DENY' && stages.size === 0) return 'blocked';
  if (stages.has('recon')) return 'enumerated';
  return 'discovered';
}

/**
 * Builds a unified Target Environment Map from:
 * 1. `aits-hist` stores (`.aits-history.json` hosts & credentials)
 * 2. Project-stored manual targets (`projectTargets`)
 * 3. Active project's Kill-Chain nodes (`killChain`)
 * 4. AITS Trace command logs (`~/.aits/sentinel/<session>/logs.json`)
 * 5. AITS Oracle audit receipts (`~/.aits/opsec-audit.ndjson`)
 *
 * Strictly represents the TARGET environment (target subnets, hosts, open ports/services,
 * credentials, pivot edges, and Oracle noise/verdict telemetry) — never local containers.
 *
 * @param {object} [opts]
 * @param {string} [opts.workspaceDir]
 * @param {string} [opts.aitsHome]
 * @param {string[]} [opts.historyPaths]
 * @param {string[]} [opts.traceLogPaths]
 * @param {string} [opts.auditLogPath]
 * @param {any[]} [opts.killChain]
 * @param {any[]} [opts.projectTargets]
 * @param {{ inScope?: string[], outOfScope?: string[] } | null} [opts.scope]
 */
function buildTargetEnvironment(opts = {}) {
  const aitsHome = opts.aitsHome || path.join(os.homedir(), '.aits');
  const historyPaths = Array.isArray(opts.historyPaths)
    ? opts.historyPaths
    : discoverHistoryPaths(opts.workspaceDir, aitsHome);
  const traceLogPaths = Array.isArray(opts.traceLogPaths)
    ? opts.traceLogPaths
    : discoverTraceLogPaths(aitsHome);
  const auditLogPath = opts.auditLogPath || path.join(aitsHome, 'opsec-audit.ndjson');

  // 1. Index Oracle receipts by decision_id so Trace events get verdict + MITRE tags
  /** @type {Map<string, any>} */
  const receiptByDecision = new Map();
  const auditEntries = readNdjsonSafe(auditLogPath, 500);
  for (const r of auditEntries) {
    if (r && r.decision_id) {
      receiptByDecision.set(String(r.decision_id), r);
    }
  }

  /** @type {Map<string, any>} */
  const hostMap = new Map();
  /** @type {any[]} */
  const creds = [];
  /** @type {Set<string>} */
  const seenCredKeys = new Set();

  /**
   * Ensures a host entry exists and returns it.
   * @param {string} key
   * @param {Record<string, any>} [defaults]
   */
  function ensureHost(key, defaults = {}) {
    const cleanKey = String(key || '').trim().toLowerCase();
    if (!cleanKey) return null;
    let host = hostMap.get(cleanKey);
    if (!host) {
      const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(cleanKey);
      host = {
        id: defaults.id || `host_${cleanKey.replace(/[^a-z0-9]+/g, '_')}`,
        ip: isIp ? cleanKey : String(defaults.ip || '').trim(),
        hostname: isIp ? String(defaults.hostname || '').trim() : (defaults.hostname || key),
        subnet: inferSubnet(isIp ? cleanKey : defaults.ip || ''),
        role: String(defaults.role || '').trim(),
        os: String(defaults.os || '').trim(),
        domain: String(defaults.domain || '').trim(),
        notes: String(defaults.notes || '').trim(),
        ports: new Set(),
        services: new Set(),
        stages: new Set(),
        mitre: new Set(),
        sources: new Set(),
        maxNoise: 0,
        lastVerdict: '',
        lastSeen: '',
        activity: [],
        credsCount: 0,
        status: String(defaults.status || 'discovered')
      };
      hostMap.set(cleanKey, host);
    } else {
      if (defaults.hostname && !host.hostname) host.hostname = String(defaults.hostname).trim();
      if (defaults.ip && !host.ip) {
        host.ip = String(defaults.ip).trim();
        host.subnet = inferSubnet(host.ip);
      }
      if (defaults.role && !host.role) host.role = String(defaults.role).trim();
      if (defaults.os && !host.os) host.os = String(defaults.os).trim();
      if (defaults.domain && !host.domain) host.domain = String(defaults.domain).trim();
      if (defaults.notes && !host.notes) host.notes = String(defaults.notes).trim();
      if (defaults.status && defaults.status !== 'discovered') host.status = String(defaults.status);
    }
    if (defaults.source) host.sources.add(defaults.source);
    if (Array.isArray(defaults.ports)) {
      for (const p of defaults.ports) {
        if (p) host.ports.add(String(p).trim());
      }
    }
    return host;
  }

  // 2. Load `.aits-history.json` hosts & creds
  for (const hp of historyPaths) {
    const data = readJsonSafe(hp);
    if (!data || typeof data !== 'object') continue;
    const hList = Array.isArray(data.hosts) ? data.hosts : [];
    for (const h of hList) {
      if (!h || (!h.ip && !h.hostname)) continue;
      const host = ensureHost(h.ip || h.hostname, {
        id: h.id,
        ip: h.ip,
        hostname: h.hostname,
        role: h.role,
        os: h.os,
        notes: h.notes,
        source: 'aits-hist'
      });
      if (host && h.created_at) host.lastSeen = h.created_at;
    }
    const cList = Array.isArray(data.creds) ? data.creds : [];
    for (const c of cList) {
      if (!c || !c.username) continue;
      const dedupeKey = `${c.domain || ''}|${c.username}|${c.service || ''}|${Boolean(c.password)}|${Boolean(c.nt_hash)}`;
      if (seenCredKeys.has(dedupeKey)) continue;
      seenCredKeys.add(dedupeKey);
      creds.push({
        id: c.id || `cred_${creds.length + 1}`,
        username: String(c.username || ''),
        domain: String(c.domain || ''),
        service: String(c.service || ''),
        notes: String(c.notes || ''),
        hasPassword: Boolean(c.password),
        hasNtHash: Boolean(c.nt_hash),
        secretPreview: c.password
          ? maskSecret(String(c.password))
          : (c.nt_hash ? `NT:${maskSecret(String(c.nt_hash))}` : ''),
        secretRaw: c.password ? String(c.password) : (c.nt_hash ? String(c.nt_hash) : ''),
        source: 'aits-hist',
        createdAt: c.created_at || ''
      });
    }
  }

  // 3. Load manually added project targets
  const projectTargets = Array.isArray(opts.projectTargets) ? opts.projectTargets : [];
  for (const t of projectTargets) {
    if (!t || (!t.ip && !t.hostname)) continue;
    const host = ensureHost(t.ip || t.hostname, {
      id: t.id,
      ip: t.ip,
      hostname: t.hostname,
      role: t.role,
      os: t.os,
      domain: t.domain,
      notes: t.notes,
      ports: t.ports,
      status: t.status,
      source: 'bench'
    });
    if (host && t.updatedAt) host.lastSeen = t.updatedAt;
  }

  // 4. Merge Kill-Chain nodes (target IPs, hostnames, stages, pivot relationships)
  const killChain = Array.isArray(opts.killChain) ? opts.killChain : [];
  /** @type {Array<{ from: string, to: string, label: string, kind: string }>} */
  const edges = [];
  const edgeKeys = new Set();
  /** @type {Map<string, string>} */
  const kcIdToHostKey = new Map();

  for (const node of killChain) {
    if (!node) continue;
    const combined = `${node.target || ''} ${node.title || ''} ${node.detail || ''}`;
    const ips = combined.match(IPV4_RE) || [];
    let targetKey = ips[0] || String(node.target || '').trim();
    if (!targetKey && node.title) {
      const hostMatch = /\b([A-Za-z][A-Za-z0-9_-]{1,20}(?:\.[A-Za-z0-9_-]+)*)\b/.exec(node.title);
      if (hostMatch) targetKey = hostMatch[1];
    }
    if (!targetKey) continue;

    const host = ensureHost(targetKey, {
      hostname: ips[0] ? '' : targetKey,
      ip: ips[0] || '',
      notes: node.detail || '',
      source: 'kill-chain'
    });
    if (!host) continue;
    if (node.stage) host.stages.add(String(node.stage).toLowerCase());
    if (node.timestamp && (!host.lastSeen || node.timestamp > host.lastSeen)) {
      host.lastSeen = node.timestamp;
    }
    host.activity.push({
      kind: 'kill-chain',
      stage: node.stage || 'recon',
      summary: node.title || '',
      detail: node.detail || '',
      timestamp: node.timestamp || ''
    });
    if (node.id) kcIdToHostKey.set(node.id, host.id);

    if (Array.isArray(node.parentIds)) {
      for (const pid of node.parentIds) {
        const parentHostId = kcIdToHostKey.get(pid);
        if (parentHostId && parentHostId !== host.id) {
          const ek = `${parentHostId}->${host.id}`;
          if (!edgeKeys.has(ek)) {
            edgeKeys.add(ek);
            edges.push({
              from: parentHostId,
              to: host.id,
              label: String(node.stage || 'pivot').toUpperCase(),
              kind: 'pivot'
            });
          }
        }
      }
    }
  }

  // 5. Merge AITS Trace command logs + AITS Oracle receipts
  for (const tp of traceLogPaths) {
    const events = readNdjsonSafe(tp, 300);
    for (const ev of events) {
      if (!ev || !ev.raw_command) continue;
      const cmd = String(ev.raw_command);
      const ips = cmd.match(IPV4_RE) || [];
      const receipt = ev.opsec_decision_id ? receiptByDecision.get(String(ev.opsec_decision_id)) : null;
      const noise = typeof ev.opsec_noise_score === 'number'
        ? ev.opsec_noise_score
        : (receipt && typeof receipt.noise_score === 'number' ? receipt.noise_score : 0);
      const verdict = receipt && receipt.verdict ? String(receipt.verdict) : '';
      const mitreIds = receipt && Array.isArray(receipt.mitre_ids) ? receipt.mitre_ids : [];
      const portMatch = PORT_LIST_RE.exec(cmd);
      const ports = portMatch ? portMatch[1].split(',').filter(Boolean) : [];
      const serviceGuess = inferServiceFromCommand(cmd);

      // Extract domain\user or domain/user from impacket / netexec commands
      const domMatch = /\b([a-z0-9-]+\.(?:local|lan|corp|internal|ad|lab))\b/i.exec(cmd);

      for (const ip of Array.from(new Set(ips))) {
        if (ip === '127.0.0.1' || ip === '0.0.0.0') continue;
        const host = ensureHost(ip, {
          ip,
          domain: domMatch ? domMatch[1] : '',
          ports,
          source: 'aits-trace'
        });
        if (!host) continue;
        if (serviceGuess) host.services.add(serviceGuess);
        if (noise > host.maxNoise) host.maxNoise = noise;
        if (verdict) host.lastVerdict = verdict;
        for (const m of mitreIds) host.mitre.add(String(m));
        const ts = ev.timestamp_start || ev.timestamp_end || '';
        if (ts && (!host.lastSeen || ts > host.lastSeen)) host.lastSeen = ts;
        host.activity.push({
          kind: 'trace',
          command: cmd,
          noise,
          verdict: verdict || 'RECORDED',
          exitCode: typeof ev.exit_code === 'number' ? ev.exit_code : null,
          decisionId: ev.opsec_decision_id || '',
          timestamp: ts
        });
      }
    }
  }

  // Link credentials to hosts by domain/notes/service match
  for (const cred of creds) {
    for (const host of hostMap.values()) {
      const domMatch = cred.domain && host.domain && cred.domain.toLowerCase() === host.domain.toLowerCase();
      const noteMatch = cred.notes && ((host.ip && cred.notes.includes(host.ip)) || (host.hostname && cred.notes.toLowerCase().includes(host.hostname.toLowerCase())));
      if (domMatch || noteMatch) {
        host.credsCount += 1;
      }
    }
  }

  // Finalize normalized hosts & subnets
  /** @type {any[]} */
  const hosts = [];
  /** @type {Map<string, any[]>} */
  const subnetGroups = new Map();

  for (const h of hostMap.values()) {
    const derived = h.status && h.status !== 'discovered'
      ? h.status
      : deriveHostStatus(h.stages, h.credsCount, h.lastVerdict);
    const normalized = {
      id: h.id,
      ip: h.ip,
      hostname: h.hostname,
      label: h.hostname ? (h.ip ? `${h.hostname} (${h.ip})` : h.hostname) : h.ip,
      subnet: h.subnet,
      role: h.role,
      os: h.os,
      domain: h.domain,
      notes: h.notes,
      ports: Array.from(h.ports).sort((a, b) => Number(a) - Number(b)),
      services: Array.from(h.services).sort(),
      stages: Array.from(h.stages),
      mitre: Array.from(h.mitre).sort(),
      sources: Array.from(h.sources).sort(),
      maxNoise: h.maxNoise,
      lastVerdict: h.lastVerdict,
      lastSeen: h.lastSeen,
      credsCount: h.credsCount,
      status: derived,
      activity: h.activity.slice(-12).reverse()
    };
    hosts.push(normalized);

    if (!subnetGroups.has(normalized.subnet)) {
      subnetGroups.set(normalized.subnet, []);
    }
    subnetGroups.get(normalized.subnet).push(normalized);
  }

  hosts.sort((a, b) => (a.ip || a.hostname).localeCompare(b.ip || b.hostname));

  // Connect egress entry node -> discovered target hosts that have no incoming pivot edge
  const hasIncoming = new Set(edges.map((e) => e.to));
  for (const h of hosts) {
    if (!hasIncoming.has(h.id)) {
      edges.push({
        from: 'attacker_egress',
        to: h.id,
        label: h.lastVerdict === 'DENY' ? 'BLOCKED' : (h.services[0] || (h.ports[0] ? `:${h.ports[0]}` : 'REACH')),
        kind: h.lastVerdict === 'DENY' ? 'blocked' : 'direct'
      });
    }
  }

  const subnets = Array.from(subnetGroups.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([cidr, members]) => ({
      cidr,
      hosts: members
    }));

  return {
    generatedAt: new Date().toISOString(),
    scope: opts.scope || { inScope: [], outOfScope: [] },
    subnets,
    hosts,
    edges,
    creds,
    stats: {
      subnetCount: subnets.length,
      hostCount: hosts.length,
      credCount: creds.length,
      compromisedCount: hosts.filter((h) => h.status === 'compromised' || h.status === 'foothold').length,
      blockedCount: hosts.filter((h) => h.lastVerdict === 'DENY').length,
      maxNoise: hosts.reduce((acc, h) => Math.max(acc, h.maxNoise || 0), 0)
    }
  };
}

/**
 * @param {string} cmd
 * @returns {string}
 */
function inferServiceFromCommand(cmd) {
  const low = cmd.toLowerCase();
  if (/\b(?:smb|netexec\s+smb|smbclient|impacket-secretsdump|impacket-psexec)\b/.test(low)) return 'SMB';
  if (/\b(?:ldap|bloodhound|ldapsearch)\b/.test(low)) return 'LDAP';
  if (/\b(?:kerberoast|getuserspns|getnpusers|rubeus|kinit)\b/.test(low)) return 'KERBEROS';
  if (/\b(?:http|https|curl|ffuf|feroxbuster|gobuster|nuclei|nikto|sqlmap)\b/.test(low)) return 'HTTP';
  if (/\b(?:ssh|hydra.*ssh)\b/.test(low)) return 'SSH';
  if (/\b(?:rdp|xfreerdp)\b/.test(low)) return 'RDP';
  if (/\b(?:winrm|evil-winrm)\b/.test(low)) return 'WINRM';
  if (/\b(?:nmap|masscan|rustscan)\b/.test(low)) return 'SCAN';
  return '';
}

/**
 * Masks secret text while leaving length hint visible.
 * @param {string} s
 * @returns {string}
 */
function maskSecret(s) {
  if (!s) return '';
  if (s.length <= 4) return '••••';
  return `${s.slice(0, 2)}${'•'.repeat(Math.min(10, s.length - 2))}`;
}

module.exports = {
  buildTargetEnvironment,
  discoverHistoryPaths,
  discoverTraceLogPaths,
  inferSubnet
};
