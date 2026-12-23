// @ts-check
'use strict';

(function initStandaloneWebBridge() {
  if (typeof window.acquireVsCodeApi === 'function') {
    return;
  }

  let savedState = null;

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
        fetch('/api/message', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(msg || {})
        })
          .then((r) => r.json())
          .then((data) => {
            if (data && Array.isArray(data.messages)) {
              emitToWebview(data.messages);
            } else if (data) {
              emitToWebview(data);
            }
          })
          .catch((err) => {
            emitToWebview({
              type: 'notice',
              text: `BRIDGE ERROR: ${err && err.message ? err.message : String(err)}`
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
