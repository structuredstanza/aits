// @ts-check
'use strict';

const net = require('node:net');

/** @type {Readonly<{ PLAN: 'plan', ASK: 'ask', AUTO: 'auto', BYPASS: 'bypass' }>} */
const MODES = Object.freeze({
  PLAN: 'plan',
  ASK: 'ask',
  AUTO: 'auto',
  BYPASS: 'bypass'
});

const VALID_MODES = new Set(Object.values(MODES));

/**
 * Non-bypassable hard safety floor blocking host-escape attempts and catastrophic disk/container destruction.
 * Enforced in ALL modes including `bypass`.
 * @type {Array<{ id: string, pattern: RegExp, reason: string }>}
 */
const HARD_SAFETY_FLOOR = [
  {
    id: 'host-escape-nsenter',
    pattern: /\bnsenter\b/i,
    reason: 'Blocked by hard safety floor: nsenter host namespace escape is prohibited.'
  },
  {
    id: 'host-escape-docker-sock',
    pattern: /docker\.sock\b/i,
    reason: 'Blocked by hard safety floor: accessing docker.sock is prohibited.'
  },
  {
    id: 'host-escape-podman-sock',
    pattern: /podman\.sock\b/i,
    reason: 'Blocked by hard safety floor: accessing podman.sock is prohibited.'
  },
  {
    id: 'host-escape-privileged',
    pattern: /--privileged\b/i,
    reason: 'Blocked by hard safety floor: --privileged container escalation is prohibited.'
  },
  {
    id: 'host-escape-proc-ns',
    pattern: /\/proc\/1\/(?:ns|root)\b/i,
    reason: 'Blocked by hard safety floor: accessing /proc/1 namespace or root is prohibited.'
  },
  {
    id: 'destructive-rm-root',
    pattern: /\brm\b(?=[^\n;&|]*(?:--recursive\b|-[a-zA-Z]*[rR]))(?=[^\n;&|]*(?:--force\b|-[a-zA-Z]*f))[^\n;&|]*\s+['"]?\/+(?:\.{1,2}\/+)*(?:\.{1,2}|\*)?['"]?(?:\s|;|&|\||$)/i,
    reason: 'Blocked by hard safety floor: recursive deletion of root filesystem is prohibited.'
  },
  {
    id: 'destructive-rm-no-preserve-root',
    pattern: /\brm\b[^\n;&|]*--no-preserve-root\b/i,
    reason: 'Blocked by hard safety floor: rm --no-preserve-root is prohibited.'
  },
  {
    id: 'destructive-fork-bomb',
    pattern: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
    reason: 'Blocked by hard safety floor: fork bomb detected.'
  },
  {
    id: 'destructive-mkfs',
    pattern: /\bmkfs(?:\.[a-z0-9]+)?\b[^\n;&|]*\/dev\//i,
    reason: 'Blocked by hard safety floor: formatting raw block devices with mkfs is prohibited.'
  },
  {
    id: 'destructive-dd-raw-disk',
    pattern: /\bdd\b[\s\S]*?\bof=\/dev\/(?:sd|nvme|vd|hd|xvd|mmcblk|disk|dm-|mapper\/)/i,
    reason: 'Blocked by hard safety floor: writing raw block devices with dd is prohibited.'
  },
  {
    id: 'destructive-redirect-raw-disk',
    pattern: />\s*\/dev\/(?:sd|nvme|vd|hd|xvd|mmcblk|dm-|mapper\/)\S*/i,
    reason: 'Blocked by hard safety floor: redirecting output to raw block device is prohibited.'
  },
  {
    id: 'host-escape-unshare',
    pattern: /\bunshare\b/i,
    reason: 'Blocked by hard safety floor: unshare namespace manipulation is prohibited.'
  },
  {
    id: 'host-escape-chroot-host',
    pattern: /\bchroot\s+\/host(?:\/|\b)/i,
    reason: 'Blocked by hard safety floor: chroot /host container escape is prohibited.'
  },
  {
    id: 'destructive-sysrq-trigger',
    pattern: /\/proc\/sysrq-trigger\b/i,
    reason: 'Blocked by hard safety floor: writing to /proc/sysrq-trigger is prohibited.'
  },
  {
    id: 'host-escape-cgroups-release-agent',
    pattern: /\b(?:release_agent|notify_on_release)\b/i,
    reason: 'Blocked by hard safety floor: cgroup release_agent/notify_on_release escape is prohibited.'
  },
  {
    id: 'destructive-wipefs-shred',
    pattern: /\b(?:wipefs|shred)\b/i,
    reason: 'Blocked by hard safety floor: wipefs/shred destructive wipe is prohibited.'
  }
];

const IGNORED_EXTENSIONS = new Set([
  'txt', 'md', 'json', 'yaml', 'yml', 'xml', 'html', 'htm', 'css', 'js', 'ts', 'mjs', 'cjs',
  'py', 'rb', 'go', 'rs', 'c', 'h', 'cpp', 'sh', 'bash', 'zsh', 'ps1', 'bat', 'exe', 'dll', 'so',
  'zip', 'tar', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar', 'log', 'conf', 'cfg', 'ini', 'nmap', 'gnmap',
  'csv', 'tsv', 'pdf', 'png', 'jpg', 'jpeg', 'svg', 'pem', 'key', 'crt', 'pfx', 'kirbi', 'ccache',
  'bin', 'elf', 'jar', 'war', 'php', 'asp', 'aspx', 'jsp', 'sql', 'db', 'sqlite'
]);

/**
 * @typedef {object} ScopeDefinition
 * @property {string[]} [inScope]
 * @property {string[]} [outOfScope]
 */

/**
 * @typedef {object} EvaluationResult
 * @property {boolean} allowed
 * @property {boolean} requiresApproval
 * @property {boolean} blockedBySafetyFloor
 * @property {boolean} outOfScope
 * @property {string} reason
 */

/**
 * Evaluates a command against the non-bypassable hard safety floor, engagement scope, and execution mode.
 * @param {object} params
 * @param {string} params.command
 * @param {string} [params.mode]
 * @param {ScopeDefinition} [params.scope]
 * @returns {EvaluationResult}
 */
function evaluateCommand({ command, mode = MODES.ASK, scope = {} }) {
  const cmd = String(command || '').trim();
  const normalizedMode = VALID_MODES.has(/** @type {any} */ (mode)) ? mode : MODES.ASK;

  if (!cmd) {
    return {
      allowed: false,
      requiresApproval: false,
      blockedBySafetyFloor: false,
      outOfScope: false,
      reason: 'Command is empty.'
    };
  }

  // 1. Non-bypassable hard safety floor (applies in ALL modes including bypass).
  const normalizedCmd = cmd.replace(/\\\r?\n/g, ' ');
  const dequotedCmd = normalizedCmd.replace(/\\([^\s])/g, '$1').replace(/['"]/g, '');
  for (const rule of HARD_SAFETY_FLOOR) {
    if (rule.pattern.test(normalizedCmd) || rule.pattern.test(dequotedCmd)) {
      return {
        allowed: false,
        requiresApproval: false,
        blockedBySafetyFloor: true,
        outOfScope: false,
        reason: rule.reason
      };
    }
  }

  // 2. Engagement scope inspection (IPs, CIDRs, domains).
  const scopeCheck = checkCommandScope(cmd, scope);
  if (scopeCheck.outOfScope) {
    if (normalizedMode === MODES.BYPASS) {
      return {
        allowed: true,
        requiresApproval: false,
        blockedBySafetyFloor: false,
        outOfScope: true,
        reason: `Out-of-scope target detected (${scopeCheck.violatingTargets.join(', ')}); allowed only because Bypass mode is active.`
      };
    }
    return {
      allowed: false,
      requiresApproval: true,
      blockedBySafetyFloor: false,
      outOfScope: true,
      reason: `Out-of-scope target detected (${scopeCheck.violatingTargets.join(', ')}); explicit operator approval required.`
    };
  }

  // 3. Mode-based execution gate.
  if (normalizedMode === MODES.PLAN) {
    return {
      allowed: false,
      requiresApproval: true,
      blockedBySafetyFloor: false,
      outOfScope: false,
      reason: 'Plan mode does not execute commands automatically; operator approval or mode switch required.'
    };
  }

  if (normalizedMode === MODES.ASK) {
    return {
      allowed: false,
      requiresApproval: true,
      blockedBySafetyFloor: false,
      outOfScope: false,
      reason: 'Ask mode requires operator approval before executing commands.'
    };
  }

  if (normalizedMode === MODES.AUTO) {
    return {
      allowed: true,
      requiresApproval: false,
      blockedBySafetyFloor: false,
      outOfScope: false,
      reason: 'Allowed in Auto mode within engagement scope.'
    };
  }

  return {
    allowed: true,
    requiresApproval: false,
    blockedBySafetyFloor: false,
    outOfScope: false,
    reason: 'Allowed in Bypass mode (hard safety floor enforced).'
  };
}

/**
 * Extracts target IPs and domains from a command string and checks them against scope.
 * @param {string} command
 * @param {ScopeDefinition} [scope]
 * @returns {{ outOfScope: boolean, targets: string[], violatingTargets: string[] }}
 */
function checkCommandScope(command, scope) {
  const inScope = Array.isArray(scope?.inScope) ? scope.inScope.filter(Boolean) : [];
  const outOfScope = Array.isArray(scope?.outOfScope) ? scope.outOfScope.filter(Boolean) : [];

  if (inScope.length === 0 && outOfScope.length === 0) {
    return { outOfScope: false, targets: [], violatingTargets: [] };
  }

  const targets = extractTargets(command);
  /** @type {string[]} */
  const violatingTargets = [];

  for (const target of targets) {
    const explicitlyDenied = outOfScope.some((rule) => matchesScopeRule(target, rule) || cidrsOverlap(target, rule));
    if (explicitlyDenied) {
      violatingTargets.push(target);
      continue;
    }
    if (inScope.length > 0) {
      const allowedByRule = inScope.some((rule) => matchesScopeRule(target, rule));
      if (!allowedByRule) {
        violatingTargets.push(target);
      }
    }
  }

  return {
    outOfScope: violatingTargets.length > 0,
    targets,
    violatingTargets
  };
}

/**
 * Extracts IPv4 addresses/CIDRs/ranges, IPv6 literals, URL hosts, and domain names from a shell command.
 * @param {string} command
 * @returns {string[]}
 */
function extractTargets(command) {
  /** @type {Set<string>} */
  const found = new Set();

  // 1. Extract IPv4 addresses (optionally with CIDR or dash range: 10.10.10.2-254, 10.10.10.2-10.10.10.254)
  const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2}|-(?:\d{1,3}\.){3}\d{1,3}|-\d{1,3})?\b/g;
  let m;
  while ((m = ipRegex.exec(command)) !== null) {
    const raw = m[0];
    if (parseIpv4Range(raw)) {
      found.add(raw);
    } else {
      const baseIp = raw.split(/[/-]/)[0];
      if (isValidIPv4(baseIp)) {
        found.add(baseIp);
      }
    }
  }

  // 2. Extract bracketed IPv6 literals (e.g. http://[2001:db8::1]:8080 or [::1])
  const bracketIpv6Re = /\[([0-9a-fA-F:.]+)(?:%[^\]]+)?\]/g;
  while ((m = bracketIpv6Re.exec(command)) !== null) {
    const v6 = m[1].toLowerCase();
    if (net.isIPv6(v6)) {
      found.add(v6);
    }
  }

  // 3. Extract hostnames/IPs from generic scheme://host URLs (http, ws, wss, postgresql, mysql, redis, sftp, socks5, etc.)
  const urlRegex = /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/(?:[^\s/@]+@)?(?:\[([0-9a-fA-F:.]+)(?:%[^\]]+)?\]|([a-zA-Z0-9.-]+))/gi;
  while ((m = urlRegex.exec(command)) !== null) {
    if (m[1]) {
      const v6 = m[1].toLowerCase();
      if (net.isIPv6(v6)) found.add(v6);
    } else if (m[2]) {
      const host = m[2].toLowerCase();
      if (isValidIPv4(host)) {
        found.add(host);
      } else if (host && host.includes('.')) {
        found.add(host);
      }
    }
  }

  // 4. Extract bare IPv6, bare domains, scheme-less host/path, user@host, and concatenated short flags (-HHost:evil.com)
  const tokens = command.split(/[\s'"`;&|()<>]+/);
  for (const rawTok of tokens) {
    if (!rawTok) continue;
    let tok = rawTok;
    if (/^--?[a-zA-Z0-9_-]+=/.test(tok)) {
      tok = tok.replace(/^--?[a-zA-Z0-9_-]+=/, '');
    } else if (/^[a-zA-Z0-9_-]+=/.test(tok)) {
      tok = tok.replace(/^[a-zA-Z0-9_-]+=/, '');
    } else if (/^-[a-zA-Z].+/.test(tok) && !tok.startsWith('--')) {
      tok = tok.slice(2);
    } else if (tok.startsWith('-')) {
      continue;
    }

    tok = tok.toLowerCase();
    if (!tok || tok.includes('://')) {
      continue;
    }

    // Bare IPv6 literal with optional /prefix or %zone
    const v6Candidate = tok.replace(/^[^@]+@/, '').replace(/^\[|\]$/g, '');
    if (v6Candidate.includes(':')) {
      const slashIdx = v6Candidate.indexOf('/');
      const v6Addr = (slashIdx !== -1 ? v6Candidate.slice(0, slashIdx) : v6Candidate).split('%')[0];
      const v6Prefix = slashIdx !== -1 ? v6Candidate.slice(slashIdx + 1) : '';
      if (net.isIPv6(v6Addr)) {
        if (v6Prefix && /^\d{1,3}$/.test(v6Prefix) && Number(v6Prefix) >= 0 && Number(v6Prefix) <= 128) {
          found.add(`${v6Addr}/${v6Prefix}`);
        } else {
          found.add(v6Addr);
        }
        continue;
      }
    }

    // Skip filesystem paths
    if (tok.startsWith('/') || tok.startsWith('./') || tok.startsWith('../') || tok.startsWith('~/') || tok.includes('\\')) {
      continue;
    }

    if (tok.includes('@')) {
      tok = tok.slice(tok.lastIndexOf('@') + 1);
      const colonIdx = tok.indexOf(':');
      if (colonIdx !== -1) {
        tok = tok.slice(0, colonIdx);
      }
    } else {
      // Handle scheme-less host/path (e.g. curl outofscope.com/admin)
      const slashIdx = tok.indexOf('/');
      if (slashIdx !== -1) {
        tok = tok.slice(0, slashIdx);
      }
      tok = tok.replace(/:\d+$/, '');
      // Handle header-like prefix (e.g. Host:evil.com from -HHost:evil.com or --header=Host:evil.com)
      const headerMatch = /^[a-z0-9-]+:([^:\s]+)$/.exec(tok);
      if (headerMatch && headerMatch[1].includes('.')) {
        tok = headerMatch[1];
      }
    }

    const postSlash = tok.indexOf('/');
    if (postSlash !== -1) {
      tok = tok.slice(0, postSlash);
    }

    if (!tok || isValidIPv4(tok) || parseIpv4Range(tok)) {
      continue;
    }
    if (/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(tok)) {
      const tld = tok.slice(tok.lastIndexOf('.') + 1);
      if (!IGNORED_EXTENSIONS.has(tld) && !/^\d+$/.test(tld) && tld.length >= 2) {
        found.add(tok);
      }
    }
  }

  return Array.from(found);
}

/**
 * Parses an IPv4 address, CIDR block, or dash range (e.g. 10.10.10.2-254) into uint32 bounds.
 * @param {string} value
 * @returns {{ start: number, end: number, bits: number } | null}
 */
function parseIpv4Range(value) {
  if (value.includes('-')) {
    const dashIdx = value.indexOf('-');
    const left = value.slice(0, dashIdx);
    const right = value.slice(dashIdx + 1);
    if (!isValidIPv4(left)) return null;
    const start = ipv4ToUint32(left);
    if (isValidIPv4(right)) {
      const end = ipv4ToUint32(right);
      return start <= end ? { start, end, bits: 32 } : null;
    }
    if (/^\d{1,3}$/.test(right)) {
      const endOctet = Number(right);
      const octets = left.split('.').map(Number);
      if (endOctet >= octets[3] && endOctet <= 255) {
        const end = ipv4ToUint32(`${octets[0]}.${octets[1]}.${octets[2]}.${endOctet}`);
        return { start, end, bits: 32 };
      }
    }
    return null;
  }

  const parts = value.split('/');
  if (parts.length > 2) return null;
  const ip = parts[0];
  if (!isValidIPv4(ip)) return null;
  let bits = 32;
  if (parts.length === 2) {
    if (!/^\d{1,2}$/.test(parts[1])) return null;
    bits = Number(parts[1]);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  }
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const start = (ipv4ToUint32(ip) & mask) >>> 0;
  const end = (start | (~mask >>> 0)) >>> 0;
  return { start, end, bits };
}

/**
 * Converts a valid IPv6 string to a 128-bit BigInt.
 * @param {string} ip
 * @returns {bigint | null}
 */
function ipv6ToBigInt(ip) {
  if (!net.isIPv6(ip)) return null;
  let addr = ip.toLowerCase();
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.') && isValidIPv4(tail)) {
    const u = ipv4ToUint32(tail);
    const hi = ((u >>> 16) & 0xffff).toString(16);
    const lo = (u & 0xffff).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  let result = 0n;
  for (const g of groups) {
    result = (result << 16n) | BigInt(parseInt(g || '0', 16));
  }
  return result;
}

/**
 * Parses an IPv6 address or CIDR block into 128-bit BigInt bounds.
 * @param {string} value
 * @returns {{ start: bigint, end: bigint, bits: number } | null}
 */
function parseIpv6Cidr(value) {
  const parts = value.split('/');
  if (parts.length > 2) return null;
  const base = ipv6ToBigInt(parts[0]);
  if (base === null) return null;
  let bits = 128;
  if (parts.length === 2) {
    if (!/^\d{1,3}$/.test(parts[1])) return null;
    bits = Number(parts[1]);
    if (!Number.isInteger(bits) || bits < 0 || bits > 128) return null;
  }
  const allOnes = (1n << 128n) - 1n;
  const shift = BigInt(128 - bits);
  const mask = bits === 0 ? 0n : (allOnes << shift) & allOnes;
  const start = base & mask;
  const end = start | (~mask & allOnes);
  return { start, end, bits };
}

/**
 * Checks whether two IPv4/CIDR/dash-range or IPv6/CIDR ranges overlap (used for out-of-scope deny checks).
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function cidrsOverlap(a, b) {
  const ca = parseIpv4Range(a.trim().toLowerCase());
  const cb = parseIpv4Range(b.trim().toLowerCase());
  if (ca && cb) {
    return ca.start <= cb.end && cb.start <= ca.end;
  }
  const v6a = parseIpv6Cidr(a.trim().toLowerCase());
  const v6b = parseIpv6Cidr(b.trim().toLowerCase());
  if (v6a && v6b) {
    return v6a.start <= v6b.end && v6b.start <= v6a.end;
  }
  return false;
}

/**
 * Checks whether a target IP, CIDR, range, IPv6, or domain matches a scope rule.
 * @param {string} target
 * @param {string} rule
 * @returns {boolean}
 */
function matchesScopeRule(target, rule) {
  const t = target.trim().toLowerCase();
  const r = rule.trim().toLowerCase();
  if (!t || !r) return false;
  if (t === r) return true;

  // IPv4 / CIDR / dash-range containment matching
  const targetV4 = parseIpv4Range(t);
  if (targetV4) {
    const ruleV4 = parseIpv4Range(r);
    if (!ruleV4) return false;
    return targetV4.start >= ruleV4.start && targetV4.end <= ruleV4.end;
  }

  // IPv6 / CIDR containment matching
  const targetV6 = parseIpv6Cidr(t);
  if (targetV6) {
    const ruleV6 = parseIpv6Cidr(r);
    if (!ruleV6) return false;
    return targetV6.start >= ruleV6.start && targetV6.end <= ruleV6.end;
  }

  // Domain / wildcard domain matching
  if (r.startsWith('*.')) {
    const suffix = r.slice(2);
    return t === suffix || t.endsWith('.' + suffix);
  }
  return t === r || t.endsWith('.' + r);
}

/**
 * @param {string} ip
 * @returns {boolean}
 */
function isValidIPv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

/**
 * @param {string} ip
 * @returns {number}
 */
function ipv4ToUint32(ip) {
  const parts = ip.split('.').map(Number);
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

/**
 * Evaluates a command against local guardrails and, when configured & enabled, the AITS Oracle over UDS.
 * Fail-closed: unreachable Oracle -> DENY; ASK -> strict block with decision_id; DENY -> block with reason/alternatives.
 * @param {object} params
 * @param {string} params.command
 * @param {string} [params.mode]
 * @param {ScopeDefinition} [params.scope]
 * @param {string} [params.container]
 * @param {string} [params.tool]
 * @param {string[]} [params.targetHosts]
 * @param {string} [params.agentId]
 * @param {string[]} [params.taintIds]
 * @param {string} [params.approvalId]
 * @param {any} [params.opsecClient]
 * @param {boolean} [params.oracleEnabled]
 * @param {boolean} [params.halted]
 * @param {string} [params.haltReason]
 * @returns {Promise<EvaluationResult & { oracleBlocked?: boolean, oracleAsk?: boolean, oracleVerdict?: string, decisionId?: string, oracleDecisionId?: string, tainted?: boolean, saferAlternatives?: string[], noiseScore?: number, posture?: string, coverageStatus?: string }>}
 */
async function evaluateCommandWithOracle({
  command,
  mode = MODES.ASK,
  scope = {},
  container = '',
  tool = 'exec_command',
  targetHosts,
  agentId,
  taintIds,
  approvalId,
  opsecClient,
  oracleEnabled = true,
  halted = false,
  haltReason = ''
}) {
  if (halted) {
    return {
      allowed: false,
      requiresApproval: false,
      blockedBySafetyFloor: false,
      outOfScope: false,
      oracleBlocked: true,
      oracleVerdict: 'DENY',
      reason: haltReason ? `DENY · EMERGENCY HALT ACTIVE: ${haltReason}` : 'DENY · EMERGENCY HALT ACTIVE'
    };
  }

  const base = evaluateCommand({ command, mode, scope });
  if (base.blockedBySafetyFloor || !String(command || '').trim()) {
    return base;
  }

  const shouldUseOracle = Boolean(
    oracleEnabled !== false &&
    opsecClient &&
    typeof opsecClient.isConfigured === 'function' &&
    opsecClient.isConfigured()
  );
  if (!shouldUseOracle) {
    return base;
  }

  let oracleRes;
  try {
    /** @type {any} */
    const evalPayload = {
      caller: 'aits-bench',
      container: container || '',
      command: String(command).trim(),
      tool: tool || 'exec_command',
      target_hosts: Array.isArray(targetHosts) ? targetHosts : extractTargets(String(command)),
      mode
    };
    if (agentId) evalPayload.agent_id = String(agentId);
    if (Array.isArray(taintIds) && taintIds.length > 0) evalPayload.taint_ids = taintIds;
    if (approvalId) evalPayload.approval_id = String(approvalId);
    oracleRes = await opsecClient.evaluate(evalPayload);
  } catch (err) {
    const failDecisionId = `dec-failclosed-${Date.now()}`;
    return {
      allowed: false,
      requiresApproval: false,
      blockedBySafetyFloor: false,
      outOfScope: base.outOfScope,
      oracleBlocked: true,
      oracleVerdict: 'DENY',
      decisionId: failDecisionId,
      oracleDecisionId: failDecisionId,
      tainted: false,
      saferAlternatives: [],
      reason: `OPSEC Oracle fail-closed: ${err && err.message ? err.message : String(err)}`
    };
  }

  const verdict = String((oracleRes && oracleRes.verdict) || 'DENY').toUpperCase();
  const decisionId = (oracleRes && oracleRes.decision_id) || '';
  const tainted = Boolean(oracleRes && oracleRes.tainted);
  const saferAlternatives = Array.isArray(oracleRes && oracleRes.safer_alternatives)
    ? oracleRes.safer_alternatives
    : [];
  const noiseScore = typeof (oracleRes && oracleRes.noise_score) === 'number' ? oracleRes.noise_score : undefined;
  const posture = (oracleRes && oracleRes.posture) || undefined;
  const coverageStatus = (oracleRes && oracleRes.coverage_status) || undefined;

  if (verdict === 'ALLOW') {
    return Object.assign({}, base, {
      oracleBlocked: false,
      oracleVerdict: 'ALLOW',
      decisionId,
      oracleDecisionId: decisionId,
      tainted,
      saferAlternatives,
      noiseScore,
      posture,
      coverageStatus
    });
  }

  if (verdict === 'ASK') {
    const baseReason = (oracleRes && oracleRes.reason) || 'OPSEC Oracle requires explicit elevation (ASK verdict).';
    const altSuffix = saferAlternatives.length > 0 ? ` Safer alternatives: ${saferAlternatives.join('; ')}` : '';
    return {
      allowed: false,
      requiresApproval: true,
      blockedBySafetyFloor: false,
      outOfScope: base.outOfScope,
      oracleBlocked: false,
      oracleAsk: true,
      oracleVerdict: 'ASK',
      decisionId,
      oracleDecisionId: decisionId,
      tainted,
      saferAlternatives,
      noiseScore,
      posture,
      coverageStatus,
      reason: `OPSEC Oracle ASK (decision_id: ${decisionId || 'unknown'}): ${baseReason}${altSuffix}`
    };
  }

  // DENY or any unrecognized verdict fails closed
  const denyReason = (oracleRes && oracleRes.reason) || 'Blocked by OPSEC Oracle policy.';
  const altSuffix = saferAlternatives.length > 0 ? ` Safer alternatives: ${saferAlternatives.join('; ')}` : '';
  return {
    allowed: false,
    requiresApproval: false,
    blockedBySafetyFloor: false,
    outOfScope: base.outOfScope,
    oracleBlocked: true,
    oracleVerdict: 'DENY',
    decisionId,
    oracleDecisionId: decisionId,
    tainted,
    saferAlternatives,
    noiseScore,
    posture,
    coverageStatus,
    reason: `OPSEC Oracle DENY${decisionId ? ` (${decisionId})` : ''}: ${denyReason}${altSuffix}`
  };
}

module.exports = {
  MODES,
  evaluateCommand,
  evaluateCommandWithOracle
};
