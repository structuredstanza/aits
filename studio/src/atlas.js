// @ts-check
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const DEFAULT_ATLAS_DIR = path.join(__dirname, '..', 'atlas');

/**
 * Expands a leading `~` or `~/` to the current user's home directory.
 * @param {string} dirPath
 * @returns {string}
 */
function expandTilde(dirPath) {
  const trimmed = String(dirPath || '').trim();
  if (trimmed === '~') {
    return os.homedir();
  }
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return path.join(os.homedir(), trimmed.slice(2));
  }
  return trimmed;
}

const STOP_WORDS = new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'for', 'from', 'has', 'have',
  'in', 'is', 'it', 'of', 'on', 'or', 'that', 'the', 'to', 'use', 'using', 'with', 'this', 'can'
]);

/**
 * @typedef {object} AtlasChunk
 * @property {string} id
 * @property {string} docId
 * @property {string} title
 * @property {string} section
 * @property {string} filePath
 * @property {string} content
 * @property {string[]} tokens
 * @property {Map<string, number>} termFreq
 */

/**
 * @typedef {object} AtlasDocument
 * @property {string} id
 * @property {string} title
 * @property {string} filePath
 * @property {string} content
 * @property {string[]} chunkIds
 */

/**
 * @typedef {object} AtlasSearchResult
 * @property {string} id
 * @property {string} docId
 * @property {string} title
 * @property {string} section
 * @property {number} score
 * @property {string} snippet
 * @property {string} filePath
 * @property {string} content
 */

/**
 * Offline Markdown chunker and BM25 keyword search index for the AITS Bench Atlas knowledge base.
 * Zero external dependencies — runs completely air-gapped.
 */
class AtlasIndex {
  /**
   * @param {string | string[]} [dirs]
   */
  constructor(dirs) {
    if (typeof dirs === 'string' && dirs.trim()) {
      this.dirs = [expandTilde(dirs)];
    } else if (Array.isArray(dirs) && dirs.length > 0) {
      this.dirs = dirs.filter((d) => typeof d === 'string' && d.trim()).map(expandTilde);
    } else {
      this.dirs = [DEFAULT_ATLAS_DIR];
    }

    /** @type {Map<string, AtlasDocument>} */
    this._documents = new Map();
    /** @type {Map<string, AtlasChunk>} */
    this._chunks = new Map();
    /** @type {Map<string, Set<string>>} */
    this._inverted = new Map();
    this._avgDocLen = 0;
    this._built = false;
  }

  /**
   * Indexes all `.md` files across configured directories into heading-delimited chunks with BM25 statistics.
   * @returns {{ documentCount: number, chunkCount: number }}
   */
  build() {
    this._documents.clear();
    this._chunks.clear();
    this._inverted.clear();

    let totalTokens = 0;

    for (const rawDir of this.dirs) {
      const dir = expandTilde(rawDir);
      let exists = false;
      try {
        exists = Boolean(dir) && fs.existsSync(dir);
      } catch (_) {
        exists = false;
      }
      if (!exists) {
        continue;
      }
      const files = collectMarkdownFiles(dir);
      for (const filePath of files) {
        let raw;
        try {
          raw = fs.readFileSync(filePath, 'utf8');
        } catch (_) {
          continue;
        }
        const relPath = path.relative(dir, filePath).replace(/\.md$/i, '').split(path.sep).join('/');
        let docId = relPath || path.basename(filePath, '.md');
        if (this._documents.has(docId)) {
          let suffix = 2;
          while (this._documents.has(`${docId}~${suffix}`)) {
            suffix += 1;
          }
          docId = `${docId}~${suffix}`;
        }
        const title = extractDocumentTitle(raw, path.basename(filePath, '.md'));
        const rawChunks = chunkMarkdown(raw, title);
        /** @type {string[]} */
        const chunkIds = [];

        rawChunks.forEach((part, idx) => {
          const chunkId = `${docId}#${idx}`;
          const combinedText = `${title} ${part.section} ${part.content}`;
          const tokens = tokenize(combinedText);
          /** @type {Map<string, number>} */
          const termFreq = new Map();
          for (const tok of tokens) {
            termFreq.set(tok, (termFreq.get(tok) || 0) + 1);
          }

          /** @type {AtlasChunk} */
          const chunk = {
            id: chunkId,
            docId,
            title,
            section: part.section,
            filePath,
            content: part.content,
            tokens,
            termFreq
          };

          this._chunks.set(chunkId, chunk);
          chunkIds.push(chunkId);
          totalTokens += tokens.length;

          for (const tok of termFreq.keys()) {
            let postings = this._inverted.get(tok);
            if (!postings) {
              postings = new Set();
              this._inverted.set(tok, postings);
            }
            postings.add(chunkId);
          }
        });

        this._documents.set(docId, {
          id: docId,
          title,
          filePath,
          content: raw,
          chunkIds
        });
      }
    }

    this._avgDocLen = this._chunks.size > 0 ? totalTokens / this._chunks.size : 0;
    this._built = true;
    return {
      documentCount: this._documents.size,
      chunkCount: this._chunks.size
    };
  }

  /**
   * Searches the offline index using BM25 + heading boost.
   * @param {string} query
   * @param {number} [limit=5]
   * @returns {AtlasSearchResult[]}
   */
  search(query, limit = 5) {
    if (!this._built) {
      this.build();
    }
    const qTokens = tokenize(String(query || ''));
    if (qTokens.length === 0 || this._chunks.size === 0) {
      return [];
    }

    const N = this._chunks.size;
    const avgdl = this._avgDocLen || 1;
    const k1 = 1.5;
    const b = 0.75;

    /** @type {Map<string, number>} */
    const scores = new Map();

    for (const term of new Set(qTokens)) {
      const postings = this._inverted.get(term);
      if (!postings) continue;
      const df = postings.size;
      const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));

      for (const chunkId of postings) {
        const chunk = this._chunks.get(chunkId);
        if (!chunk) continue;
        const tf = chunk.termFreq.get(term) || 0;
        const dl = chunk.tokens.length || 1;
        let bm25 = idf * ((tf * (k1 + 1)) / (tf + k1 * (1 - b + b * (dl / avgdl))));

        // Boost matches appearing directly in the document title or section heading.
        const headingText = `${chunk.title} ${chunk.section}`.toLowerCase();
        if (headingText.includes(term)) {
          bm25 *= 1.5;
        }

        scores.set(chunkId, (scores.get(chunkId) || 0) + bm25);
      }
    }

    /** @type {AtlasSearchResult[]} */
    const results = [];
    for (const [chunkId, score] of scores.entries()) {
      const chunk = this._chunks.get(chunkId);
      if (!chunk) continue;
      results.push({
        id: chunk.id,
        docId: chunk.docId,
        title: chunk.title,
        section: chunk.section,
        score: Number(score.toFixed(4)),
        snippet: buildSnippet(chunk.content, qTokens),
        filePath: chunk.filePath,
        content: chunk.content
      });
    }

    results.sort((a, bResult) => bResult.score - a.score || a.id.localeCompare(bResult.id));
    const maxResults = typeof limit === 'number' && limit > 0 ? Math.floor(limit) : 5;
    return results.slice(0, maxResults);
  }

  /**
   * Retrieves a full document by `docId` or a specific chunk by `chunkId`.
   * @param {string} id
   * @returns {AtlasDocument | AtlasChunk | null}
   */
  getDocument(id) {
    if (!this._built) {
      this.build();
    }
    if (!id) return null;
    if (this._documents.has(id)) {
      return this._documents.get(id) || null;
    }
    if (this._chunks.has(id)) {
      return this._chunks.get(id) || null;
    }
    return null;
  }
}

/**
 * Recursively collects all `.md` files in a directory.
 * @param {string} dir
 * @returns {string[]}
 */
function collectMarkdownFiles(dir) {
  /** @type {string[]} */
  const out = [];
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch (_) {
    return out;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectMarkdownFiles(full));
    } else if (entry.isFile() && entry.name.endsWith('.md')) {
      out.push(full);
    }
  }
  return out;
}

/**
 * @param {string} md
 * @param {string} fallback
 * @returns {string}
 */
function extractDocumentTitle(md, fallback) {
  const lines = md.split(/\r?\n/);
  let fence = null;
  for (const line of lines) {
    const fenceMatch = line.match(/^\s*(`{3,}|~{3,})(.*)$/);
    if (fenceMatch) {
      const marker = fenceMatch[1];
      const info = fenceMatch[2] || '';
      if (!fence) {
        fence = { ch: marker[0], len: marker.length };
      } else if (marker[0] === fence.ch && marker.length >= fence.len && info.trim() === '') {
        fence = null;
      }
      continue;
    }
    if (!fence) {
      const match = line.match(/^#\s+(.+)$/);
      if (match) return match[1].trim();
    }
  }
  return fallback;
}

/**
 * Splits a markdown file into heading-based sections (`##` / `###`), ignoring headings inside fenced code blocks.
 * @param {string} md
 * @param {string} docTitle
 * @returns {Array<{ section: string, content: string }>}
 */
function chunkMarkdown(md, docTitle) {
  const lines = md.split(/\r?\n/);
  /** @type {Array<{ section: string, content: string }>} */
  const chunks = [];
  let currentSection = docTitle;
  /** @type {string[]} */
  let currentLines = [];
  /** @type {{ ch: string, len: number } | null} */
  let fence = null;

  const flush = () => {
    const body = currentLines.join('\n').trim();
    if (body) {
      chunks.push({ section: currentSection, content: body });
    }
    currentLines = [];
  };

  for (const line of lines) {
    const fenceMatch = line.match(/^\s*(`{3,}|~{3,})(.*)$/);
    if (fenceMatch) {
      const marker = fenceMatch[1];
      const info = fenceMatch[2] || '';
      if (!fence) {
        fence = { ch: marker[0], len: marker.length };
      } else if (marker[0] === fence.ch && marker.length >= fence.len && info.trim() === '') {
        fence = null;
      }
      currentLines.push(line);
      continue;
    }
    const headingMatch = !fence ? line.match(/^#{2,3}\s+(.+)$/) : null;
    if (headingMatch) {
      flush();
      currentSection = headingMatch[1].trim();
    } else {
      currentLines.push(line);
    }
  }
  flush();

  return chunks;
}

/**
 * Tokenizes text into normalized search terms while preserving security identifiers.
 * @param {string} text
 * @returns {string[]}
 */
function tokenize(text) {
  const raw = text
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, ' ')
    .split(/\s+/)
    .filter(Boolean);

  /** @type {string[]} */
  const tokens = [];
  for (const word of raw) {
    const cleaned = word.replace(/^[._-]+|[._-]+$/g, '');
    if (cleaned.length >= 2 && !STOP_WORDS.has(cleaned)) {
      tokens.push(cleaned);
      // Also split hyphenated/dotted security terms (e.g. "ligolo-ng" -> "ligolo", "ng")
      if (cleaned.includes('-') || cleaned.includes('_') || cleaned.includes('.')) {
        for (const sub of cleaned.split(/[-_.]+/)) {
          if (sub.length >= 2 && !STOP_WORDS.has(sub)) {
            tokens.push(sub);
          }
        }
      }
    }
  }
  return tokens;
}

/**
 * Builds a concise snippet around the first matching query term.
 * @param {string} content
 * @param {string[]} qTokens
 * @returns {string}
 */
function buildSnippet(content, qTokens) {
  const flat = content.replace(/\s+/g, ' ').trim();
  if (flat.length <= 220) {
    return flat;
  }
  const lower = flat.toLowerCase();
  let bestIdx = 0;
  for (const tok of qTokens) {
    const idx = lower.indexOf(tok);
    if (idx !== -1) {
      bestIdx = Math.max(0, idx - 60);
      break;
    }
  }
  const slice = flat.slice(bestIdx, bestIdx + 220).trim();
  return (bestIdx > 0 ? '...' : '') + slice + (bestIdx + 220 < flat.length ? '...' : '');
}

module.exports = {
  AtlasIndex,
  DEFAULT_ATLAS_DIR,
  expandTilde
};
