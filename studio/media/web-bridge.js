// @ts-check
'use strict';

(function initStandaloneWebBridge() {
  if (typeof window.acquireVsCodeApi === 'function') {
    return;
  }

  let savedState = null;
  const TOKEN_STORAGE_KEY = 'aitsBenchToken';

  function readSessionToken() {
    const meta = document.querySelector('meta[name="aits-bench-token"]');
    if (meta) {
      return String(meta.getAttribute('content') || '');
    }
    try {
      let stored = window.sessionStorage ? window.sessionStorage.getItem(TOKEN_STORAGE_KEY) : '';
      if (!stored) {
        const entered = window.prompt('Enter AITS Bench access token (printed at server startup):');
        stored = entered ? String(entered).trim() : '';
        if (stored && window.sessionStorage) {
          window.sessionStorage.setItem(TOKEN_STORAGE_KEY, stored);
        }
      }
      return stored || '';
    } catch (_) {
      return '';
    }
  }

  function emitToWebview(payload) {
    if (!payload) return;
    if (Array.isArray(payload)) {
      for (const item of payload) {
        window.dispatchEvent(new MessageEvent('message', { data: item }));
      }
      return;
    }
    window.dispatchEvent(new MessageEvent('message', { data: payload }));
  }

  window.acquireVsCodeApi = function acquireStandaloneApi() {
    return {
      postMessage(msg) {
        /** @type {Record<string, string>} */
        const headers = { 'content-type': 'application/json' };
        const token = readSessionToken();
        if (token) {
          headers['x-aits-token'] = token;
        }
        fetch('/api/message', {
          method: 'POST',
          headers,
          body: JSON.stringify(msg || {})
        })
          .then(async (r) => {
            let data = null;
            try {
              data = await r.json();
            } catch (_) {
              data = null;
            }
            if (!r.ok) {
              if (r.status === 401) {
                try {
                  if (window.sessionStorage) {
                    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
                  }
                } catch (_) {
                  // Ignore storage errors
                }
              }
              const errText = (data && data.error)
                ? String(data.error)
                : `HTTP ${r.status}${r.statusText ? ` ${r.statusText}` : ''}`;
              emitToWebview({ type: 'error', status: r.status, error: errText });
              emitToWebview({ type: 'notice', text: `HTTP ${r.status}: ${errText}` });
              return;
            }
            if (data && Array.isArray(data.messages)) {
              emitToWebview(data.messages);
            } else if (data) {
              emitToWebview(data);
            }
          })
          .catch((err) => {
            const errText = err && err.message ? err.message : String(err);
            emitToWebview({ type: 'error', error: errText });
            emitToWebview({
              type: 'notice',
              text: `BRIDGE ERROR: ${errText}`
            });
          });
      },
      getState() {
        return savedState;
      },
      setState(next) {
        savedState = next;
      }
    };
  };
})();
