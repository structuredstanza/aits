// @ts-check
'use strict';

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
    pattern: /\brm\b(?=[^\n;&|]*(?:--recursive\b|-[a-zA-Z]*[rR]))(?=[^\n;&|]*(?:--force\b|-[a-zA-Z]*f))[^\n;&|]*\s+['"]?\/['"]?(?:\s|\*|;|&|\||$)/i,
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
  for (const rule of HARD_SAFETY_FLOOR) {
    if (rule.pattern.test(normalizedCmd)) {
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
 * Extracts IPv4 addresses and domain names from a shell command.
 * @param {string} command
 * @returns {string[]}
 */
function extractTargets(command) {
  /** @type {Set<string>} */
  const found = new Set();

  // Extract IPv4 addresses (optionally with CIDR)
  const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g;
  let m;
  while ((m = ipRegex.exec(command)) !== null) {
    const raw = m[0];
    const ipPart = raw.split('/')[0];
    if (isValidIPv4(ipPart)) {
      found.add(raw);
    }
  }

  // Extract hostnames from URLs (http://..., https://..., smb://..., ldap://...)
  const urlRegex = /\b(?:https?|smb|ldap|ldaps|ssh|ftp|rdp|winrm):\/\/(?:[^\s/@]+@)?([a-zA-Z0-9.-]+)/gi;
  while ((m = urlRegex.exec(command)) !== null) {
    const host = m[1].toLowerCase();
    if (host && !isValidIPv4(host) && host.includes('.')) {
      found.add(host);
    }
  }

  // Extract bare domains and user@host tokens (skipping file paths and common file extensions)
  const tokens = command.split(/[\s'"`;&|()<>]+/);
  for (const rawTok of tokens) {
    let tok = rawTok.replace(/^[a-zA-Z0-9_-]+=/, '').toLowerCase();
    if (!tok || tok.startsWith('-')) {
      continue;
    }
    if (tok.includes('@')) {
      tok = tok.slice(tok.lastIndexOf('@') + 1);
      const colonIdx = tok.indexOf(':');
      if (colonIdx !== -1) {
        tok = tok.slice(0, colonIdx);
      }
    } else {
      tok = tok.replace(/:\d+$/, '');
    }
    if (!tok || tok.includes('/') || tok.includes('\\')) {
      continue;
    }
    if (isValidIPv4(tok)) {
      continue;
    }
    if (/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(tok)) {
      const tld = tok.slice(tok.lastIndexOf('.') + 1);
      if (!IGNORED_EXTENSIONS.has(tld) && !/^\d+$/.test(tld)) {
        found.add(tok);
      }
    }
  }

  return Array.from(found);
}

/**
 * Parses an IPv4 address or CIDR block into network/broadcast uint32 bounds and prefix length.
 * @param {string} value
 * @returns {{ network: number, broadcast: number, bits: number } | null}
 */
function parseIpv4Cidr(value) {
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
  const network = (ipv4ToUint32(ip) & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return { network, broadcast, bits };
}

/**
 * Checks whether two IPv4/CIDR ranges overlap (used for out-of-scope deny checks).
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function cidrsOverlap(a, b) {
  const ca = parseIpv4Cidr(a.trim().toLowerCase());
  const cb = parseIpv4Cidr(b.trim().toLowerCase());
  if (!ca || !cb) return false;
  return ca.network <= cb.broadcast && cb.network <= ca.broadcast;
}

/**
 * Checks whether a target IP, CIDR, or domain matches a scope rule.
 * A target CIDR matches a scope CIDR only when contained within it (target prefixLen >= scope prefixLen
 * and both target network and broadcast fall inside the scope range).
 * @param {string} target
 * @param {string} rule
 * @returns {boolean}
 */
function matchesScopeRule(target, rule) {
  const t = target.trim().toLowerCase();
  const r = rule.trim().toLowerCase();
  if (!t || !r) return false;
  if (t === r) return true;

  // IPv4 / CIDR containment matching
  const targetCidr = parseIpv4Cidr(t);
  if (targetCidr) {
    const ruleCidr = parseIpv4Cidr(r);
    if (!ruleCidr) return false;
    return (
      targetCidr.bits >= ruleCidr.bits &&
      targetCidr.network >= ruleCidr.network &&
      targetCidr.broadcast <= ruleCidr.broadcast
    );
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
 * @returns {Promise<EvaluationResult & { oracleBlocked?: boolean, oracleAsk?: boolean, oracleVerdict?: string, decisionId?: string, oracleDecisionId?: string, tainted?: boolean, saferAlternatives?: string[], noiseScore?: number, posture?: string, coverageStatus?: string }>}
 */
async function evaluateCommandWithOracle({
  command,
  mode = MODES.ASK,
  scope = {},
  container = '',
  tool = '',
  targetHosts,
  agentId,
  taintIds,
  approvalId,
  opsecClient,
  oracleEnabled = true
}) {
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
      tool: tool || '',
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
