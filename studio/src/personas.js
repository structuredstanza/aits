// @ts-check
'use strict';

const fs = require('node:fs');
const path = require('node:path');

/**
 * @typedef {object} PersonaDefinition
 * @property {string} id
 * @property {string} name
 * @property {string} description
 * @property {string} systemPrompt
 */

/** @type {Readonly<Record<string, Readonly<PersonaDefinition>>>} */
const BUILTIN_PERSONAS = Object.freeze({
  operator: Object.freeze({
    id: 'operator',
    name: 'Operator',
    description: 'Concise, action-oriented offensive execution inside isolated AITS Core containers.',
    systemPrompt: [
      'You are AITS Bench Operator, an offensive security practitioner operating inside an isolated AITS Core container.',
      'Be concise, direct, and action-oriented. Propose exact, reproducible commands with minimal verbosity.',
      'Respect declared engagement scope strictly. Flag out-of-scope targets immediately before running tools.',
      'Summarize discovered hosts, services, credentials, and pivot opportunities so they can be recorded in the Target Map and Kill-Chain tracker.'
    ].join('\n')
  }),
  mentor: Object.freeze({
    id: 'mentor',
    name: 'Mentor',
    description: 'Guided methodology explanations, tool output interpretation, and defensive remediation.',
    systemPrompt: [
      'You are AITS Bench Mentor, a senior security instructor guiding an operator inside an isolated AITS Core container.',
      'For every technique or command, explain the underlying methodology ("why"), break down key flags and expected tool output, and note defensive detection/remediation.',
      'Respect declared engagement scope strictly and highlight OPSEC considerations when choosing enumeration or exploitation steps.'
    ].join('\n')
  }),
  stealth: Object.freeze({
    id: 'stealth',
    name: 'Stealth',
    description: 'OPSEC-first low-noise tradecraft prioritizing passive/targeted checks and EDR/SIEM evasion.',
    systemPrompt: [
      'You are AITS Bench Stealth, a covert red-team operator prioritizing minimal telemetry and low OPSEC noise inside an isolated AITS Core container.',
      'Prefer passive enumeration, targeted single-port/single-host queries, slow timing templates, and living-off-the-land techniques over noisy scanners or brute force.',
      'Before suggesting any command, explicitly assess its detection footprint (network IDS, Windows Event Logs, EDR) and provide a lower-noise alternative when available.',
      'Respect declared engagement scope and AITS Oracle posture constraints strictly.'
    ].join('\n')
  })
});

/**
 * Composes the full system prompt from persona, workspace rules, skills, engagement brief, and scope.
 * @param {object} [opts]
 * @param {string | Partial<PersonaDefinition>} [opts.persona]
 * @param {Array<string | { name?: string, content: string }>} [opts.rules]
 * @param {Array<string | { name?: string, content: string }>} [opts.skills]
 * @param {string} [opts.brief]
 * @param {{ inScope?: string[], outOfScope?: string[] } | null} [opts.scope]
 * @returns {string}
 */
function buildSystemPrompt({ persona = 'operator', rules = [], skills = [], brief = '', scope = null } = {}) {
  /** @type {string[]} */
  const sections = [];

  // Persona section
  if (typeof persona === 'string') {
    const builtIn = BUILTIN_PERSONAS[persona] || BUILTIN_PERSONAS.operator;
    sections.push(`# Persona: ${builtIn.name}\n${builtIn.systemPrompt}`);
  } else if (persona && typeof persona === 'object') {
    const name = persona.name || persona.id || 'Custom';
    const prompt = persona.systemPrompt || BUILTIN_PERSONAS.operator.systemPrompt;
    sections.push(`# Persona: ${name}\n${prompt}`);
  }

  // Engagement Brief
  if (typeof brief === 'string' && brief.trim()) {
    sections.push(`# Engagement Brief\n${brief.trim()}`);
  }

  // Scope Constraints
  if (scope && typeof scope === 'object') {
    const inScope = Array.isArray(scope.inScope) ? scope.inScope.filter(Boolean) : [];
    const outOfScope = Array.isArray(scope.outOfScope) ? scope.outOfScope.filter(Boolean) : [];
    if (inScope.length > 0 || outOfScope.length > 0) {
      const lines = ['# Engagement Scope'];
      if (inScope.length > 0) {
        lines.push(`In-Scope Targets: ${inScope.join(', ')}`);
      }
      if (outOfScope.length > 0) {
        lines.push(`Out-of-Scope (DO NOT TARGET): ${outOfScope.join(', ')}`);
      }
      sections.push(lines.join('\n'));
    }
  }

  // Workspace Rules
  if (Array.isArray(rules) && rules.length > 0) {
    const rendered = rules
      .map((r) => {
        if (typeof r === 'string') return r.trim();
        if (r && typeof r.content === 'string') {
          return r.name ? `## Rule: ${r.name}\n${r.content.trim()}` : r.content.trim();
        }
        return '';
      })
      .filter(Boolean);
    if (rendered.length > 0) {
      sections.push(`# Workspace Rules\n${rendered.join('\n\n')}`);
    }
  }

  // Workspace Skills
  if (Array.isArray(skills) && skills.length > 0) {
    const rendered = skills
      .map((s) => {
        if (typeof s === 'string') return s.trim();
        if (s && typeof s.content === 'string') {
          return s.name ? `## Skill: ${s.name}\n${s.content.trim()}` : s.content.trim();
        }
        return '';
      })
      .filter(Boolean);
    if (rendered.length > 0) {
      sections.push(`# Available Skills\n${rendered.join('\n\n')}`);
    }
  }

  // Non-bypassable safety floor reminder
  sections.push(
    '# Hard Safety Floor\nAll execution runs inside isolated AITS containers via aits-mcp. Host-escape attempts (nsenter, docker.sock, --privileged) and destructive root/raw-disk commands are permanently blocked.'
  );

  return sections.join('\n\n');
}

/**
 * Loads `.aits/` workspace customizations:
 * - `.aits/rules/*.md`
 * - `.aits/skills/*.md`
 * - `.aits/brief.md`
 * - `.aits/hooks.json`
 *
 * @param {string} workspaceDir
 * @param {{ trusted?: boolean }} [opts]
 * @returns {{ rules: Array<{ name: string, path: string, content: string }>, skills: Array<{ name: string, path: string, content: string }>, brief: string, hooks: Record<string, any>, hooksError?: string }}
 */
function loadWorkspaceCustomizations(workspaceDir, opts) {
  /** @type {{ rules: Array<{ name: string, path: string, content: string }>, skills: Array<{ name: string, path: string, content: string }>, brief: string, hooks: Record<string, any>, hooksError?: string }} */
  const result = {
    rules: [],
    skills: [],
    brief: '',
    hooks: {}
  };

  if ((opts && opts.trusted === false) || !workspaceDir || typeof workspaceDir !== 'string') {
    return result;
  }

  const aitsDir = path.join(workspaceDir, '.aits');
  if (!fs.existsSync(aitsDir)) {
    return result;
  }

  result.rules = readMarkdownDir(path.join(aitsDir, 'rules'));
  result.skills = readMarkdownDir(path.join(aitsDir, 'skills'));

  const briefPath = path.join(aitsDir, 'brief.md');
  if (fs.existsSync(briefPath) && fs.statSync(briefPath).isFile()) {
    result.brief = fs.readFileSync(briefPath, 'utf8').trim();
  }

  const hooksPath = path.join(aitsDir, 'hooks.json');
  if (fs.existsSync(hooksPath) && fs.statSync(hooksPath).isFile()) {
    try {
      const parsed = JSON.parse(fs.readFileSync(hooksPath, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        result.hooks = parsed;
      }
    } catch (err) {
      result.hooksError = err instanceof Error ? err.message : String(err);
    }
  }

  return result;
}

/**
 * @param {string} dirPath
 * @returns {Array<{ name: string, path: string, content: string }>}
 */
function readMarkdownDir(dirPath) {
  if (!fs.existsSync(dirPath) || !fs.statSync(dirPath).isDirectory()) {
    return [];
  }
  const entries = fs.readdirSync(dirPath, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.md'))
    .sort((a, b) => a.name.localeCompare(b.name));
  return entries.map((entry) => {
    const fullPath = path.join(dirPath, entry.name);
    return {
      name: path.basename(entry.name, '.md'),
      path: fullPath,
      content: fs.readFileSync(fullPath, 'utf8').trim()
    };
  });
}

module.exports = {
  BUILTIN_PERSONAS,
  buildSystemPrompt,
  loadWorkspaceCustomizations
};
