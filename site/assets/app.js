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
    build: "git clone https://github.com/structuredstanza/aits.git && cd aits && make build && make install",
    launch: "aits config init && make image-base && make image-ad && aits start client-acme --image ad --vpn ~/vpns/acme.ovpn --log"
  };

  var installCmdEl = document.getElementById("hero-install-cmd");
  var qiTabs = document.querySelectorAll("[data-install-mode]");
  qiTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      var mode = tab.getAttribute("data-install-mode");
      if (!installCommands[mode] || !installCmdEl) return;
      installCmdEl.textContent = installCommands[mode];
      qiTabs.forEach(function (t) {
        var active = t === tab;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", active ? "true" : "false");
      });
    });
  });

  // Copy buttons (with mobile/non-HTTPS fallback)
  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        document.body.removeChild(ta);
        resolve();
      } catch (err) {
        document.body.removeChild(ta);
        reject(err);
      }
    });
  }

  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var targetId = btn.getAttribute("data-copy-target");
      var target = document.getElementById(targetId);
      if (!target) return;
      var text = target.textContent || "";
      copyText(text).then(function () {
        var prev = btn.textContent;
        btn.textContent = "Copied";
        announce("Copied to clipboard");
        window.setTimeout(function () {
          btn.textContent = prev;
        }, 1500);
      }).catch(function () {});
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
      });
      productPanels.forEach(function (p) {
        p.classList.toggle("is-active", p.getAttribute("data-product-panel") === key);
      });
      if (tab.scrollIntoView) {
        tab.scrollIntoView({ behavior: "smooth", inline: "nearest", block: "nearest" });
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
      });
      cliPanels.forEach(function (p) {
        p.classList.toggle("is-active", p.getAttribute("data-cli-panel") === key);
      });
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
