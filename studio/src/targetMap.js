// @ts-check
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const PORT_LIST_RE = /(?:-p|--ports?)(?:\s+|=)([0-9,-]+)\b/i;
const NDJSON_TAIL_BYTES = 256 * 1024;

/**
 * Escapes regex metacharacters in a literal string.
 * @param {string} s
 * @returns {string}
 */
function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Parses a `-p`/`--ports` port spec (single ports and `start-end` ranges) without truncating ranges.
 * @param {string} spec
 * @returns {string[]}
 */
function parsePortSpec(spec) {
  const out = [];
  for (const part of String(spec || '').split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const rangeMatch = /^(\d{1,5})-(\d{1,5})$/.exec(trimmed);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      if (start >= 1 && end <= 65535 && start <= end) {
        out.push(`${start}-${end}`);
      }
      continue;
    }
    if (/^\d{1,5}$/.test(trimmed)) {
      const port = Number(trimmed);
      if (port >= 1 && port <= 65535) {
        out.push(String(port));
      }
    }
  }
  return out;
}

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
 * Safely reads the tail of an NDJSON file (up to 256 KiB), skipping partial first and invalid lines.
 * @param {string} filePath
 * @param {number} [maxLines]
 * @returns {any[]}
 */
function readNdjsonSafe(filePath, maxLines = 400) {
  let fd = null;
  try {
    if (!fs.existsSync(filePath)) return [];
    fd = fs.openSync(filePath, 'r');
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size === 0) return [];
    const bytesToRead = Math.min(stat.size, NDJSON_TAIL_BYTES);
    const offset = stat.size - bytesToRead;
    const buf = Buffer.allocUnsafe(bytesToRead);
    let totalRead = 0;
    while (totalRead < bytesToRead) {
      const n = fs.readSync(fd, buf, totalRead, bytesToRead - totalRead, offset + totalRead);
      if (n <= 0) break;
      totalRead += n;
    }
    let text = buf.subarray(0, totalRead).toString('utf8');
    if (offset > 0) {
      const firstNl = text.indexOf('\n');
      text = firstNl === -1 ? '' : text.slice(firstNl + 1);
    }
    const lines = text.split(/\r?\n/).filter((l) => l.trim());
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
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch (_) {
        // ignore close error
      }
    }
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

  /** @type {any[]} */
  const hostList = [];
  /** @type {Map<string, any>} */
  const hostByKey = new Map();
  /** @type {any[]} */
  const creds = [];

  /**
   * Ensures a host entry exists, matching by IP or hostname before creating a new entry.
   * @param {string} key
   * @param {Record<string, any>} [defaults]
   */
  function ensureHost(key, defaults = {}) {
    const cleanKey = String(key || '').trim().toLowerCase();
    const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(cleanKey);
    const ipVal = isIp ? cleanKey : String(defaults.ip || '').trim();
    const hostnameVal = isIp ? String(defaults.hostname || '').trim() : String(defaults.hostname || key || '').trim();
    const ipKey = ipVal.toLowerCase();
    const hostKey = hostnameVal.toLowerCase();
    if (!cleanKey && !ipKey && !hostKey) return null;

    let host = (cleanKey && hostByKey.get(cleanKey))
      || (ipKey && hostByKey.get(ipKey))
      || (hostKey && hostByKey.get(hostKey))
      || null;

    if (!host) {
      const primaryKey = ipKey || hostKey || cleanKey;
      host = {
        id: defaults.id || `host_${primaryKey.replace(/[^a-z0-9]+/g, '_')}`,
        ip: ipVal,
        hostname: hostnameVal,
        subnet: inferSubnet(ipVal),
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
      hostList.push(host);
    } else {
      if (hostnameVal && !host.hostname) host.hostname = hostnameVal;
      if (ipVal && !host.ip) {
        host.ip = ipVal;
        host.subnet = inferSubnet(host.ip);
      }
      if (defaults.role && !host.role) host.role = String(defaults.role).trim();
      if (defaults.os && !host.os) host.os = String(defaults.os).trim();
      if (defaults.domain && !host.domain) host.domain = String(defaults.domain).trim();
      if (defaults.notes && !host.notes) host.notes = String(defaults.notes).trim();
      if (defaults.status && defaults.status !== 'discovered') host.status = String(defaults.status);
    }
    if (cleanKey) hostByKey.set(cleanKey, host);
    if (host.ip) hostByKey.set(host.ip.toLowerCase(), host);
    if (host.hostname) hostByKey.set(host.hostname.toLowerCase(), host);
    if (defaults.source) host.sources.add(defaults.source);
    if (Array.isArray(defaults.ports)) {
      for (const p of defaults.ports) {
        if (p) host.ports.add(String(p).trim());
      }
    }
    return host;
  }

  // 2. Load `.aits-history.json` hosts & creds (masked only — never include plaintext secrets)
  /** @type {any[]} */
  const parsedHistories = [];
  for (const hp of historyPaths) {
    const data = readJsonSafe(hp);
    if (!data || typeof data !== 'object') continue;
    parsedHistories.push(data);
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
  }
  for (const { record } of collectHistoryCreds(parsedHistories)) {
    creds.push(record);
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
    let targetKey = '';
    let ip = '';
    let hostname = '';
    const rawTarget = String(node.target || '').trim();
    if (rawTarget) {
      const targetIps = rawTarget.match(IPV4_RE) || [];
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(rawTarget)) {
        targetKey = rawTarget;
        ip = rawTarget;
      } else if (targetIps[0]) {
        targetKey = targetIps[0];
        ip = targetIps[0];
      } else {
        targetKey = rawTarget;
        hostname = rawTarget;
      }
    } else {
      const fallbackText = `${node.title || ''} ${node.detail || ''}`;
      const ips = fallbackText.match(IPV4_RE) || [];
      if (ips[0]) {
        targetKey = ips[0];
        ip = ips[0];
      } else if (node.title) {
        const hostMatch = /\b([A-Za-z][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9-]{1,63})+)\b/.exec(node.title);
        if (hostMatch) {
          const tld = hostMatch[1].slice(hostMatch[1].lastIndexOf('.') + 1);
          if (!/^\d+$/.test(tld) && tld.length >= 2) {
            targetKey = hostMatch[1];
            hostname = hostMatch[1];
          }
        }
      }
    }
    if (!targetKey) continue;

    const host = ensureHost(targetKey, {
      hostname,
      ip,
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
      const isDeniedOrFailed = verdict.toUpperCase() === 'DENY' || (typeof ev.exit_code === 'number' && ev.exit_code !== 0);
      const mitreIds = receipt && Array.isArray(receipt.mitre_ids) ? receipt.mitre_ids : [];
      const portMatch = !isDeniedOrFailed ? PORT_LIST_RE.exec(cmd) : null;
      const ports = portMatch ? parsePortSpec(portMatch[1]) : [];
      const serviceGuess = !isDeniedOrFailed ? inferServiceFromCommand(cmd) : '';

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
    const notesText = String(cred.notes || '');
    const notesLow = notesText.toLowerCase();
    for (const host of hostList) {
      const domMatch = cred.domain && host.domain && cred.domain.toLowerCase() === host.domain.toLowerCase();
      const ipMatch = Boolean(
        notesText &&
        host.ip &&
        new RegExp(`(?<![0-9.])${escapeRegex(host.ip)}(?![0-9.])`).test(notesText)
      );
      const hostMatch = Boolean(
        notesLow &&
        host.hostname &&
        new RegExp(`(?<![a-z0-9.-])${escapeRegex(host.hostname.toLowerCase())}(?![a-z0-9.-])`).test(notesLow)
      );
      if (domMatch || ipMatch || hostMatch) {
        host.credsCount += 1;
      }
    }
  }

  // Finalize normalized hosts & subnets
  /** @type {any[]} */
  const hosts = [];
  /** @type {Map<string, any[]>} */
  const subnetGroups = new Map();

  for (const h of hostList) {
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
      ports: Array.from(h.ports).sort((a, b) => parseInt(a, 10) - parseInt(b, 10) || a.localeCompare(b)),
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

/**
 * Collects deduplicated credential records (masked) alongside their raw secrets from history objects or file paths.
 * Raw secrets are never returned by `buildTargetEnvironment`; use `revealCredentialSecret` on demand.
 * @param {Array<string | Record<string, any>>} historyEntries
 * @returns {Array<{ record: any, secret: string }>}
 */
function collectHistoryCreds(historyEntries) {
  /** @type {Array<{ record: any, secret: string }>} */
  const entries = [];
  /** @type {Set<string>} */
  const seenCredKeys = new Set();
  for (const item of historyEntries) {
    const data = typeof item === 'string' ? readJsonSafe(item) : item;
    if (!data || typeof data !== 'object') continue;
    const cList = Array.isArray(data.creds) ? data.creds : [];
    for (const c of cList) {
      if (!c || !c.username) continue;
      const secretDisc = crypto
        .createHash('sha256')
        .update(`${c.password || ''}\0${c.nt_hash || ''}`)
        .digest('hex')
        .slice(0, 16);
      const dedupeKey = `${c.domain || ''}|${c.username}|${c.service || ''}|${Boolean(c.password)}|${Boolean(c.nt_hash)}|${secretDisc}`;
      if (seenCredKeys.has(dedupeKey)) continue;
      seenCredKeys.add(dedupeKey);
      const secret = c.password ? String(c.password) : (c.nt_hash ? String(c.nt_hash) : '');
      entries.push({
        secret,
        record: {
          id: c.id || `cred_${entries.length + 1}`,
          username: String(c.username || ''),
          domain: String(c.domain || ''),
          service: String(c.service || ''),
          notes: String(c.notes || ''),
          hasPassword: Boolean(c.password),
          hasNtHash: Boolean(c.nt_hash),
          secretPreview: c.password
            ? maskSecret(String(c.password))
            : (c.nt_hash ? `NT:${maskSecret(String(c.nt_hash))}` : ''),
          source: 'aits-hist',
          createdAt: c.created_at || ''
        }
      });
    }
  }
  return entries;
}

/**
 * Looks up a single credential's plaintext secret on demand from `.aits-history.json`.
 * @param {string} credId
 * @param {{ workspaceDir?: string, aitsHome?: string, historyPaths?: string[] }} [opts]
 * @returns {string}
 */
function revealCredentialSecret(credId, opts = {}) {
  const id = String(credId || '').trim();
  if (!id) return '';
  const aitsHome = opts.aitsHome || path.join(os.homedir(), '.aits');
  const historyPaths = Array.isArray(opts.historyPaths)
    ? opts.historyPaths
    : discoverHistoryPaths(opts.workspaceDir, aitsHome);
  for (const entry of collectHistoryCreds(historyPaths)) {
    if (entry.record.id === id) {
      return entry.secret;
    }
  }
  return '';
}

module.exports = {
  buildTargetEnvironment,
  revealCredentialSecret,
  readNdjsonSafe,
  inferSubnet
};
