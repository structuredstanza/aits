// @ts-check
'use strict';

/**
 * @typedef {object} ProviderConfig
 * @property {string} id
 * @property {string} name
 * @property {boolean} isLocal
 * @property {string} defaultModel
 * @property {string} baseUrl
 * @property {boolean} requiresApiKey
 */

/** @type {Readonly<Record<string, Readonly<ProviderConfig>>>} */
const PROVIDERS = Object.freeze({
  anthropic: Object.freeze({
    id: 'anthropic',
    name: 'Anthropic Claude',
    isLocal: false,
    defaultModel: 'claude-3-5-sonnet-latest',
    baseUrl: 'https://api.anthropic.com',
    requiresApiKey: true
  }),
  openai: Object.freeze({
    id: 'openai',
    name: 'OpenAI',
    isLocal: false,
    defaultModel: 'gpt-4o',
    baseUrl: 'https://api.openai.com',
    requiresApiKey: true
  }),
  gemini: Object.freeze({
    id: 'gemini',
    name: 'Google Gemini',
    isLocal: false,
    defaultModel: 'gemini-2.0-flash',
    baseUrl: 'https://generativelanguage.googleapis.com',
    requiresApiKey: true
  }),
  openrouter: Object.freeze({
    id: 'openrouter',
    name: 'OpenRouter',
    isLocal: false,
    defaultModel: 'anthropic/claude-3.5-sonnet',
    baseUrl: 'https://openrouter.ai/api',
    requiresApiKey: true
  }),
  ollama: Object.freeze({
    id: 'ollama',
    name: 'Ollama (Local)',
    isLocal: true,
    defaultModel: 'llama3.1',
    baseUrl: 'http://127.0.0.1:11434',
    requiresApiKey: false
  }),
  lmstudio: Object.freeze({
    id: 'lmstudio',
    name: 'LM Studio (Local)',
    isLocal: true,
    defaultModel: 'local-model',
    baseUrl: 'http://127.0.0.1:1234',
    requiresApiKey: false
  })
});

/** @type {Array<{ pattern: RegExp, replacement: string }>} */
const REDACTION_RULES = [
  {
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED:PRIVATE_KEY]'
  },
  {
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED:AWS_KEY]'
  },
  {
    pattern: /\bsk-(?:ant|or|proj)-[A-Za-z0-9_-]{16,}\b/g,
    replacement: '[REDACTED:API_KEY]'
  },
  {
    pattern: /\bsk-[A-Za-z0-9]{20,}\b/g,
    replacement: '[REDACTED:API_KEY]'
  },
  {
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
    replacement: '[REDACTED:GITHUB_TOKEN]'
  },
  {
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replacement: '[REDACTED:GOOGLE_API_KEY]'
  },
  {
    pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b/gi,
    replacement: 'Bearer [REDACTED:TOKEN]'
  },
  {
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replacement: '[REDACTED:JWT]'
  },
  {
    pattern: /\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b/g,
    replacement: '[REDACTED:NTLM_HASH]'
  },
  {
    pattern: /(\b(?:password|passwd|secret|api_key|apikey|token)\s*[:=]\s*)(?:"(?:\\.|[^"\\\r\n]){4,}"|'(?:\\.|[^'\\\r\n]){4,}'|[^\s"';,]{4,})/gi,
    replacement: '$1[REDACTED:SECRET]'
  }
];

const DEFAULT_CHAT_TIMEOUT_MS = 120000;

/**
 * Normalizes chat messages for provider APIs: drops empty messages, merges adjacent same-role turns,
 * and optionally strips leading non-user messages (required by Anthropic and Gemini).
 * @param {ChatMessage[]} messages
 * @param {{ dropLeadingNonUser?: boolean }} [opts]
 * @returns {ChatMessage[]}
 */
function normalizeChatMessages(messages, opts = {}) {
  /** @type {ChatMessage[]} */
  const merged = [];
  for (const m of messages || []) {
    if (!m) continue;
    const content = String(m.content || '');
    if (!content.trim()) continue;
    const role = m.role;
    if (merged.length > 0 && merged[merged.length - 1].role === role) {
      merged[merged.length - 1] = {
        role,
        content: `${merged[merged.length - 1].content}\n\n${content}`
      };
    } else {
      merged.push({ role, content });
    }
  }
  if (opts.dropLeadingNonUser) {
    while (merged.length > 0 && merged[0].role !== 'user') {
      merged.shift();
    }
  }
  return merged;
}

/**
 * Redacts private keys, API keys, JWTs, NTLM hashes, bearer tokens, and inline secrets.
 * @param {string} text
 * @returns {string}
 */
function redactSensitive(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return text || '';
  }
  let out = text;
  for (const rule of REDACTION_RULES) {
    out = out.replace(rule.pattern, rule.replacement);
  }
  return out;
}

/**
 * @typedef {object} SecretStoreLike
 * @property {(key: string) => Promise<string | undefined>} get
 */

/**
 * @typedef {object} LLMRouterOptions
 * @property {SecretStoreLike} [secretStore]
 * @property {typeof fetch} [fetchImpl]
 * @property {boolean} [redactCloud]
 * @property {string} [ollamaUrl]
 * @property {string} [lmStudioUrl]
 * @property {any} [opsecClient]
 * @property {boolean} [oracleEnabled]
 */

/**
 * @typedef {object} ChatMessage
 * @property {'user'|'assistant'|'system'} role
 * @property {string} content
 */

/**
 * Routes chat completions to cloud or local/self-hosted LLM providers.
 * API keys are read strictly from `secretStore.get('aits.key.' + provider)` and never persisted to disk.
 */
class LLMRouter {
  /**
   * @param {LLMRouterOptions} [opts]
   */
  constructor(opts = {}) {
    this.secretStore = opts.secretStore || null;
    this.fetchImpl = opts.fetchImpl || globalThis.fetch;
    this.redactCloud = opts.redactCloud !== undefined ? Boolean(opts.redactCloud) : true;
    this.ollamaUrl = opts.ollamaUrl || PROVIDERS.ollama.baseUrl;
    this.lmStudioUrl = opts.lmStudioUrl || PROVIDERS.lmstudio.baseUrl;
    this.opsecClient = opts.opsecClient || null;
    this.oracleEnabled = opts.oracleEnabled !== undefined ? Boolean(opts.oracleEnabled) : true;
    this.chatTimeoutMs = typeof opts.chatTimeoutMs === 'number' && opts.chatTimeoutMs > 0
      ? opts.chatTimeoutMs
      : DEFAULT_CHAT_TIMEOUT_MS;
  }

  /**
   * @param {any} client
   */
  setOpsecClient(client) {
    this.opsecClient = client || null;
  }

  /**
   * @param {boolean} enabled
   */
  setOracleEnabled(enabled) {
    this.oracleEnabled = Boolean(enabled);
  }

  /**
   * Screens untrusted tool output (e.g. for indirect_prompt_injection) via OPSEC Oracle when configured & enabled.
   * Fails closed if Oracle blocks or is unreachable.
   * @param {string} toolOutput
   * @param {string} [head]
   * @returns {Promise<{ blocked: boolean, verdict?: string, reason?: string, findings?: any[] }>}
   */
  async screenToolOutput(toolOutput, head = 'indirect_prompt_injection') {
    const useOracle = Boolean(
      this.oracleEnabled &&
      this.opsecClient &&
      typeof this.opsecClient.isConfigured === 'function' &&
      this.opsecClient.isConfigured()
    );
    if (!useOracle) {
      return { blocked: false, verdict: 'ALLOW', reason: 'standalone' };
    }
    return this.opsecClient.screen(head, String(toolOutput || ''));
  }

  /**
   * Returns true if the provider executes locally without sending data to a third-party cloud API.
   * @param {string} provider
   * @returns {boolean}
   */
  isLocalProvider(provider) {
    const cfg = PROVIDERS[provider];
    return Boolean(cfg && cfg.isLocal);
  }

  /**
   * Probes live models available from a provider's API (local or cloud).
   * @param {string} provider
   * @param {{ apiKey?: string, baseUrl?: string, timeoutMs?: number }} [opts]
   * @returns {Promise<{ provider: string, models: string[], live: boolean, error?: string }>}
   */
  async listModels(provider, opts = {}) {
    const cfg = PROVIDERS[provider];
    if (!cfg) {
      return { provider, models: [], live: false, error: `Unknown provider "${provider}"` };
    }
    let apiKey = opts.apiKey;
    if (!apiKey && cfg.requiresApiKey && this.secretStore && typeof this.secretStore.get === 'function') {
      apiKey = await this.secretStore.get(`aits.key.${provider}`);
    }
    const baseUrl =
      opts.baseUrl ||
      (provider === 'ollama'
        ? this.ollamaUrl
        : provider === 'lmstudio'
          ? this.lmStudioUrl
          : cfg.baseUrl);
    return listProviderModels(provider, {
      apiKey,
      baseUrl,
      fetchImpl: this.fetchImpl,
      timeoutMs: opts.timeoutMs
    });
  }

  /**
   * Sends a chat completion request to the specified provider.
   * @param {object} params
   * @param {string} params.provider
   * @param {string} [params.model]
   * @param {ChatMessage[]} params.messages
   * @param {string} [params.systemPrompt]
   * @param {number} [params.temperature]
   * @param {number} [params.maxTokens]
   * @param {number} [params.timeoutMs]
   * @returns {Promise<{ content: string, provider: string, model: string, isLocal: boolean, redacted: boolean, usage?: any }>}
   */
  async chat({ provider, model, messages, systemPrompt = '', temperature, maxTokens, timeoutMs }) {
    const cfg = PROVIDERS[provider];
    if (!cfg) {
      throw new Error(`Unknown LLM provider: "${provider}"`);
    }
    if (!Array.isArray(messages) || messages.length === 0) {
      throw new Error('messages must be a non-empty array');
    }
    if (typeof this.fetchImpl !== 'function') {
      throw new Error('fetch implementation is not available');
    }

    const isLocal = cfg.isLocal;
    const resolvedModel = model || cfg.defaultModel;
    const shouldRedact = !isLocal && this.redactCloud;

    /** @type {string | undefined} */
    let apiKey;
    if (cfg.requiresApiKey) {
      if (!this.secretStore || typeof this.secretStore.get !== 'function') {
        throw new Error(`SecretStorage is required for cloud provider "${provider}"`);
      }
      apiKey = await this.secretStore.get(`aits.key.${provider}`);
      if (!apiKey) {
        throw new Error(`Missing API key for "${provider}". Run "AITS Bench: Set Provider API Key" to store it in SecretStorage.`);
      }
    }

    let safeSystem = shouldRedact ? redactSensitive(systemPrompt) : systemPrompt;
    const safeMessages = messages.map((m) => ({
      role: m.role,
      content: shouldRedact ? redactSensitive(String(m.content || '')) : String(m.content || '')
    }));

    const useOracle = Boolean(
      !isLocal &&
      this.oracleEnabled &&
      this.opsecClient &&
      typeof this.opsecClient.isConfigured === 'function' &&
      this.opsecClient.isConfigured()
    );

    if (useOracle) {
      if (safeSystem) {
        const sysScrub = await this.opsecClient.scrub(safeSystem);
        if (!sysScrub || sysScrub.blocked) {
          throw new Error(`OPSEC Oracle blocked outbound system prompt: ${(sysScrub && sysScrub.reason) || 'blocked'}`);
        }
        safeSystem = sysScrub.scrubbed;
      }
      for (let i = 0; i < safeMessages.length; i += 1) {
        const msgScrub = await this.opsecClient.scrub(safeMessages[i].content);
        if (!msgScrub || msgScrub.blocked) {
          throw new Error(`OPSEC Oracle blocked outbound message: ${(msgScrub && msgScrub.reason) || 'blocked'}`);
        }
        safeMessages[i].content = msgScrub.scrubbed;
      }
    }

    const effectiveTimeoutMs = typeof timeoutMs === 'number' && timeoutMs > 0 ? timeoutMs : this.chatTimeoutMs;
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), effectiveTimeoutMs) : null;
    if (timer && typeof timer.unref === 'function') timer.unref();
    const signal = controller ? controller.signal : undefined;

    let result;
    try {
      if (provider === 'anthropic') {
        result = await this._callAnthropic({
          baseUrl: cfg.baseUrl,
          apiKey: /** @type {string} */ (apiKey),
          model: resolvedModel,
          messages: safeMessages,
          systemPrompt: safeSystem,
          temperature,
          maxTokens,
          signal
        });
      } else if (provider === 'gemini') {
        result = await this._callGemini({
          baseUrl: cfg.baseUrl,
          apiKey: /** @type {string} */ (apiKey),
          model: resolvedModel,
          messages: safeMessages,
          systemPrompt: safeSystem,
          temperature,
          maxTokens,
          signal
        });
      } else if (provider === 'ollama') {
        result = await this._callOllama({
          baseUrl: this.ollamaUrl,
          model: resolvedModel,
          messages: safeMessages,
          systemPrompt: safeSystem,
          temperature,
          signal
        });
      } else {
        const baseUrl = provider === 'lmstudio' ? this.lmStudioUrl : cfg.baseUrl;
        result = await this._callOpenAICompatible({
          baseUrl,
          apiKey,
          model: resolvedModel,
          messages: safeMessages,
          systemPrompt: safeSystem,
          temperature,
          maxTokens,
          signal
        });
      }
    } catch (err) {
      if (err && err.name === 'AbortError') {
        throw new Error(`Provider "${provider}" timed out after ${effectiveTimeoutMs}ms`);
      }
      throw err;
    } finally {
      if (timer) clearTimeout(timer);
    }

    let finalContent = result.content;
    if (useOracle && finalContent) {
      finalContent = await this.opsecClient.rehydrate(finalContent);
    }

    return {
      content: finalContent,
      provider,
      model: resolvedModel,
      isLocal,
      redacted: shouldRedact || useOracle,
      oracleScrubbed: useOracle,
      usage: result.usage
    };
  }

  /**
   * @param {object} p
   * @param {string} p.baseUrl
   * @param {string} p.apiKey
   * @param {string} p.model
   * @param {ChatMessage[]} p.messages
   * @param {string} p.systemPrompt
   * @param {number} [p.temperature]
   * @param {number} [p.maxTokens]
   * @param {AbortSignal} [p.signal]
   */
  async _callAnthropic({ baseUrl, apiKey, model, messages, systemPrompt, temperature, maxTokens, signal }) {
    const normalized = normalizeChatMessages(
      messages.filter((m) => m.role !== 'system'),
      { dropLeadingNonUser: true }
    );
    if (normalized.length === 0) {
      throw new Error('messages must contain at least one non-empty user message');
    }
    /** @type {Record<string, any>} */
    const body = {
      model,
      max_tokens: maxTokens || 2048,
      messages: normalized
    };
    if (systemPrompt) {
      body.system = systemPrompt;
    }
    if (typeof temperature === 'number') {
      body.temperature = temperature;
    }

    const resp = await this.fetchImpl(`${trimSlash(baseUrl)}/v1/messages`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01'
      },
      body: JSON.stringify(body),
      signal
    });

    const data = await parseJsonResponse(resp, 'anthropic');
    const text = Array.isArray(data.content)
      ? data.content.filter((b) => b && b.type === 'text').map((b) => b.text).join('\n')
      : '';
    return { content: text, usage: data.usage };
  }

  /**
   * @param {object} p
   * @param {string} p.baseUrl
   * @param {string} [p.apiKey]
   * @param {string} p.model
   * @param {ChatMessage[]} p.messages
   * @param {string} p.systemPrompt
   * @param {number} [p.temperature]
   * @param {number} [p.maxTokens]
   * @param {AbortSignal} [p.signal]
   */
  async _callOpenAICompatible({ baseUrl, apiKey, model, messages, systemPrompt, temperature, maxTokens, signal }) {
    const normalized = normalizeChatMessages(messages, { dropLeadingNonUser: false });
    /** @type {ChatMessage[]} */
    const fullMessages = [];
    if (systemPrompt) {
      fullMessages.push({ role: 'system', content: systemPrompt });
    }
    for (const m of normalized) {
      fullMessages.push(m);
    }

    /** @type {Record<string, any>} */
    const body = {
      model,
      messages: fullMessages
    };
    if (typeof temperature === 'number') {
      body.temperature = temperature;
    }
    if (typeof maxTokens === 'number') {
      body.max_tokens = maxTokens;
    }

    /** @type {Record<string, string>} */
    const headers = { 'content-type': 'application/json' };
    if (apiKey) {
      headers.authorization = `Bearer ${apiKey}`;
    }

    const resp = await this.fetchImpl(`${trimSlash(baseUrl)}/v1/chat/completions`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal
    });

    const data = await parseJsonResponse(resp, 'openai');
    const content = data?.choices?.[0]?.message?.content || '';
    return { content, usage: data.usage };
  }

  /**
   * @param {object} p
   * @param {string} p.baseUrl
   * @param {string} p.apiKey
   * @param {string} p.model
   * @param {ChatMessage[]} p.messages
   * @param {string} p.systemPrompt
   * @param {number} [p.temperature]
   * @param {number} [p.maxTokens]
   * @param {AbortSignal} [p.signal]
   */
  async _callGemini({ baseUrl, apiKey, model, messages, systemPrompt, temperature, maxTokens, signal }) {
    const normalized = normalizeChatMessages(
      messages.filter((m) => m.role !== 'system'),
      { dropLeadingNonUser: true }
    );
    if (normalized.length === 0) {
      throw new Error('messages must contain at least one non-empty user message');
    }
    /** @type {Record<string, any>} */
    const body = {
      contents: normalized.map((m) => ({
        role: m.role === 'assistant' ? 'model' : 'user',
        parts: [{ text: m.content }]
      }))
    };
    if (systemPrompt) {
      body.systemInstruction = { parts: [{ text: systemPrompt }] };
    }
    if (typeof temperature === 'number' || typeof maxTokens === 'number') {
      body.generationConfig = {};
      if (typeof temperature === 'number') body.generationConfig.temperature = temperature;
      if (typeof maxTokens === 'number') body.generationConfig.maxOutputTokens = maxTokens;
    }

    const url = `${trimSlash(baseUrl)}/v1beta/models/${encodeURIComponent(model)}:generateContent`;
    const resp = await this.fetchImpl(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-goog-api-key': apiKey
      },
      body: JSON.stringify(body),
      signal
    });

    const data = await parseJsonResponse(resp, 'gemini');
    const parts = data?.candidates?.[0]?.content?.parts || [];
    const content = parts.map((p) => p.text || '').join('\n');
    return { content, usage: data.usageMetadata };
  }

  /**
   * @param {object} p
   * @param {string} p.baseUrl
   * @param {string} p.model
   * @param {ChatMessage[]} p.messages
   * @param {string} p.systemPrompt
   * @param {number} [p.temperature]
   * @param {AbortSignal} [p.signal]
   */
  async _callOllama({ baseUrl, model, messages, systemPrompt, temperature, signal }) {
    const normalized = normalizeChatMessages(messages, { dropLeadingNonUser: false });
    /** @type {ChatMessage[]} */
    const fullMessages = [];
    if (systemPrompt) {
      fullMessages.push({ role: 'system', content: systemPrompt });
    }
    for (const m of normalized) {
      fullMessages.push(m);
    }

    /** @type {Record<string, any>} */
    const body = {
      model,
      messages: fullMessages,
      stream: false
    };
    if (typeof temperature === 'number') {
      body.options = { temperature };
    }

    const resp = await this.fetchImpl(`${trimSlash(baseUrl)}/api/chat`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal
    });

    const data = await parseJsonResponse(resp, 'ollama');
    const content = data?.message?.content || '';
    return {
      content,
      usage: {
        prompt_eval_count: data.prompt_eval_count,
        eval_count: data.eval_count
      }
    };
  }
}

/**
 * @param {string} url
 * @returns {string}
 */
function trimSlash(url) {
  return String(url || '').replace(/\/+$/, '');
}

/**
 * @param {Response} resp
 * @param {string} provider
 * @returns {Promise<any>}
 */
async function parseJsonResponse(resp, provider) {
  if (!resp.ok) {
    let detail = '';
    try {
      detail = await resp.text();
    } catch (_) {
      // ignore
    }
    throw new Error(`Provider "${provider}" HTTP ${resp.status}: ${detail || resp.statusText}`);
  }
  return resp.json();
}

/**
 * Probes live available models for a local or cloud LLM provider via its models endpoint.
 * Never throws on network/auth errors — returns `{ provider, models, live, error }` with safe defaults.
 * @param {string} provider
 * @param {{ apiKey?: string, baseUrl?: string, fetchImpl?: typeof fetch, timeoutMs?: number }} [opts]
 * @returns {Promise<{ provider: string, models: string[], live: boolean, error?: string }>}
 */
async function listProviderModels(provider, opts = {}) {
  const cfg = PROVIDERS[provider];
  if (!cfg) {
    return { provider, models: [], live: false, error: `Unknown provider "${provider}"` };
  }
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const fallback = cfg.defaultModel ? [cfg.defaultModel] : [];
  if (typeof fetchImpl !== 'function') {
    return { provider, models: fallback, live: false, error: 'fetch unavailable' };
  }

  const baseUrl = trimSlash(opts.baseUrl || cfg.baseUrl);
  const apiKey = typeof opts.apiKey === 'string' ? opts.apiKey.trim() : '';
  if (cfg.requiresApiKey && !apiKey) {
    return {
      provider,
      models: fallback,
      live: false,
      error: `Set ${cfg.name} API key to probe live models`
    };
  }

  const timeoutMs = typeof opts.timeoutMs === 'number' && opts.timeoutMs > 0 ? opts.timeoutMs : 6000;
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

  try {
    let url = '';
    /** @type {Record<string, string>} */
    const headers = { accept: 'application/json' };

    if (provider === 'anthropic') {
      url = `${baseUrl}/v1/models`;
      headers['x-api-key'] = apiKey;
      headers['anthropic-version'] = '2023-06-01';
    } else if (provider === 'openai') {
      url = `${baseUrl}/v1/models`;
      headers.authorization = `Bearer ${apiKey}`;
    } else if (provider === 'openrouter') {
      url = `${baseUrl}/v1/models`;
      headers.authorization = `Bearer ${apiKey}`;
    } else if (provider === 'gemini') {
      url = `${baseUrl}/v1beta/models`;
      headers['x-goog-api-key'] = apiKey;
    } else if (provider === 'ollama') {
      url = `${baseUrl}/api/tags`;
    } else if (provider === 'lmstudio') {
      url = `${baseUrl}/v1/models`;
    } else {
      return { provider, models: fallback, live: false, error: 'Unsupported provider' };
    }

    const resp = await fetchImpl(url, {
      method: 'GET',
      headers,
      signal: controller ? controller.signal : undefined
    });
    const data = await parseJsonResponse(resp, provider);

    /** @type {string[]} */
    let models = [];
    if (provider === 'ollama') {
      const list = Array.isArray(data && data.models) ? data.models : [];
      models = list.map((m) => String((m && (m.name || m.model)) || '').trim()).filter(Boolean);
    } else if (provider === 'gemini') {
      const list = Array.isArray(data && data.models) ? data.models : [];
      models = list
        .filter((m) => {
          const methods = Array.isArray(m && m.supportedGenerationMethods) ? m.supportedGenerationMethods : null;
          return !methods || methods.includes('generateContent');
        })
        .map((m) => String((m && m.name) || '').replace(/^models\//, '').trim())
        .filter(Boolean);
    } else {
      const list = Array.isArray(data && data.data) ? data.data : [];
      models = list.map((m) => String((m && m.id) || '').trim()).filter(Boolean);
      if (provider === 'openai') {
        const chatLike = models.filter((id) => /^(?:gpt-|o[1-9]|chatgpt-)/i.test(id));
        if (chatLike.length > 0) models = chatLike;
      }
    }

    const unique = Array.from(new Set(models)).sort((a, b) => a.localeCompare(b));
    if (unique.length === 0) {
      return { provider, models: fallback, live: true, error: 'No models returned by endpoint' };
    }
    return { provider, models: unique, live: true };
  } catch (err) {
    const msg = err && err.name === 'AbortError'
      ? `Timeout probing ${cfg.name} (${timeoutMs}ms)`
      : (err && err.message ? err.message : String(err));
    return { provider, models: fallback, live: false, error: msg };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

module.exports = {
  PROVIDERS,
  redactSensitive,
  normalizeChatMessages,
  listProviderModels,
  LLMRouter
};
