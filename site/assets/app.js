/* ==========================================================================
   AITS Site Interactivity (app.js)
   Install Toggle, Suite Switcher, CLI Reference Tabs, Copy Actions, Mobile Nav
   ========================================================================== */
(function () {
  "use strict";

  var announceEl = document.getElementById("a11y-announce");

  function announce(msg) {
    if (announceEl) {
      announceEl.textContent = "";
      window.setTimeout(function () {
        announceEl.textContent = msg;
      }, 20);
    }
  }

  // Quick-install tabs in Hero
  var installCommands = {
    curl: "curl -fsSL https://exploit.computer/install.sh | bash",
    build: "git clone https://github.com/structuredstanza/aits.git && cd aits && ./install.sh --from-local .",
    launch: "aits-up && aits up client-acme ad --vpn ~/vpns/acme.ovpn"
  };

  var installCmdEl = document.getElementById("hero-install-cmd");
  var installPanelEl = document.getElementById("hero-install-panel");
  var qiTabs = document.querySelectorAll("[data-install-mode]");
  qiTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      var mode = tab.getAttribute("data-install-mode");
      if (!installCommands[mode] || !installCmdEl) return;
      installCmdEl.textContent = installCommands[mode];
      if (installPanelEl && tab.id) {
        installPanelEl.setAttribute("aria-labelledby", tab.id);
      }
      qiTabs.forEach(function (t) {
        var active = t === tab;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", active ? "true" : "false");
        t.setAttribute("tabindex", active ? "0" : "-1");
      });
    });
  });

  // Copy buttons (with mobile/non-HTTPS fallback)
  function copyText(text) {
    function fallbackCopy() {
      return new Promise(function (resolve, reject) {
        var ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        try {
          var ok = document.execCommand("copy");
          document.body.removeChild(ta);
          if (ok) {
            resolve();
          } else {
            reject(new Error("execCommand copy returned false"));
          }
        } catch (err) {
          document.body.removeChild(ta);
          reject(err);
        }
      });
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(fallbackCopy);
    }
    return fallbackCopy();
  }

  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    var origLabel = btn.getAttribute("data-copy-label") || btn.textContent;
    btn.setAttribute("data-copy-label", origLabel);
    var resetTimer = null;

    function showCopyStatus(label, announceMsg) {
      if (resetTimer) {
        window.clearTimeout(resetTimer);
      }
      btn.textContent = label;
      announce(announceMsg);
      resetTimer = window.setTimeout(function () {
        btn.textContent = btn.getAttribute("data-copy-label") || origLabel;
        resetTimer = null;
      }, 1500);
    }

    btn.addEventListener("click", function () {
      var targetId = btn.getAttribute("data-copy-target");
      var target = document.getElementById(targetId);
      if (!target) return;
      var text = target.textContent || "";
      copyText(text).then(function () {
        showCopyStatus("Copied", "Copied to clipboard");
      }).catch(function () {
        showCopyStatus("Copy failed", "Copy failed");
      });
    });
  });

  // Product Suite Switcher Tabs (Core / MCP / Trace / Bench / Oracle)
  var productTabs = document.querySelectorAll("[data-product-tab]");
  var productPanels = document.querySelectorAll("[data-product-panel]");
  productTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      var key = tab.getAttribute("data-product-tab");
      productTabs.forEach(function (t) {
        var active = t === tab;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", active ? "true" : "false");
        t.setAttribute("tabindex", active ? "0" : "-1");
      });
      productPanels.forEach(function (p) {
        var active = p.getAttribute("data-product-panel") === key;
        p.classList.toggle("is-active", active);
        p.hidden = !active;
      });
      if (tab.scrollIntoView) {
        var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        tab.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", inline: "nearest", block: "nearest" });
      }
    });
  });

  // CLI Reference Tabs
  var cliTabs = document.querySelectorAll("[data-cli-tab]");
  var cliPanels = document.querySelectorAll("[data-cli-panel]");
  cliTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      var key = tab.getAttribute("data-cli-tab");
      cliTabs.forEach(function (t) {
        var active = t === tab;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", active ? "true" : "false");
        t.setAttribute("tabindex", active ? "0" : "-1");
      });
      cliPanels.forEach(function (p) {
        var active = p.getAttribute("data-cli-panel") === key;
        p.classList.toggle("is-active", active);
        p.hidden = !active;
      });
    });
  });

  // WAI-ARIA Keyboard Navigation for all tablists (Left / Right / Home / End)
  document.querySelectorAll('[role="tablist"]').forEach(function (tablist) {
    tablist.addEventListener("keydown", function (e) {
      if (e.target && e.target.closest && e.target.closest('[role="tablist"]') !== tablist) {
        return;
      }
      var tabs = Array.prototype.slice.call(tablist.querySelectorAll('[role="tab"]'));
      if (!tabs.length) return;
      var current = tabs.indexOf(document.activeElement);
      if (current === -1) return;

      var next = current;
      if (e.key === "ArrowRight") {
        next = (current + 1) % tabs.length;
      } else if (e.key === "ArrowLeft") {
        next = (current - 1 + tabs.length) % tabs.length;
      } else if (e.key === "Home") {
        next = 0;
      } else if (e.key === "End") {
        next = tabs.length - 1;
      } else {
        return;
      }

      e.preventDefault();
      tabs[next].focus();
      tabs[next].click();
    });
  });

  // Mobile Navigation Toggle
  var navToggle = document.getElementById("nav-toggle");
  var primaryNav = document.getElementById("primary-nav");
  if (navToggle && primaryNav) {
    function closeNav() {
      primaryNav.classList.remove("is-open");
      navToggle.setAttribute("aria-expanded", "false");
    }

    navToggle.addEventListener("click", function (e) {
      e.stopPropagation();
      var open = primaryNav.classList.toggle("is-open");
      navToggle.setAttribute("aria-expanded", open ? "true" : "false");
    });

    primaryNav.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", closeNav);
    });

    document.addEventListener("click", function (e) {
      if (primaryNav.classList.contains("is-open") && !primaryNav.contains(e.target) && !navToggle.contains(e.target)) {
        closeNav();
      }
    });

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && primaryNav.classList.contains("is-open")) {
        closeNav();
        navToggle.focus();
      }
    });
  }
})();
