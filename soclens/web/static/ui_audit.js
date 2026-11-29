(function () {
  "use strict";

  const SENSITIVE_FIELD_RE = /token|secret|password|passwd|passphrase|api[-_]?key|apikey|dsn|auth|credential|bearer|vault/i;
  const MAX_QUEUE = 100;
  const BATCH_SIZE = 25;
  const FLUSH_DELAY_MS = 250;

  const queue = [];
  let flushTimer = null;
  let flushing = false;
  let lastView = "";

  function isSensitiveElement(target) {
    if (!target || typeof target.getAttribute !== "function") return false;
    if (String(target.type || "").toLowerCase() === "password") return true;
    const attrs = [
      target.id,
      target.name,
      target.getAttribute("aria-label"),
      target.getAttribute("placeholder"),
      target.getAttribute("data-field"),
    ];
    return attrs.some(function (a) {
      return a && SENSITIVE_FIELD_RE.test(String(a));
    });
  }

  function safeText(raw, maxLen) {
    const s = String(raw == null ? "" : raw).replace(/\s+/g, " ").trim();
    if (!s) return "";
    return s.length > maxLen ? s.slice(0, maxLen) : s;
  }

  function getActiveView() {
    try {
      if (window.SOCLensShell && typeof window.SOCLensShell.getState === "function") {
        const st = window.SOCLensShell.getState();
        if (st && st.activeView) return String(st.activeView);
      }
    } catch (_err) {}
    const activeSec = document.querySelector(".view-page.active");
    return activeSec ? String(activeSec.getAttribute("data-view") || activeSec.id || "") : "";
  }

  function inferSection(target) {
    if (!target || typeof target.closest !== "function") return "";
    const modal = target.closest(".modal-backdrop.open");
    if (modal) {
      const mTitle = modal.querySelector(".close-modal-head strong");
      if (mTitle && mTitle.textContent) return safeText(mTitle.textContent, 80);
      return modal.id || "modal";
    }
    const pane = target.closest(".pane, .ff-sidebar, .ff-main, .setting-row-card, .logs-shell");
    if (pane) {
      const pTitle = pane.querySelector(".pane-title, strong");
      if (pTitle && pTitle.textContent) return safeText(pTitle.textContent, 80);
      if (pane.id) return pane.id;
    }
    return "";
  }

  function collectDataset(target) {
    const out = {};
    if (!target || !target.dataset) return out;
    for (const [k, v] of Object.entries(target.dataset)) {
      if (SENSITIVE_FIELD_RE.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = safeText(v, 160);
      }
    }
    return out;
  }

  function inferEventKey(target, dataset) {
    if (dataset && (dataset.eventKey || dataset.event_key)) {
      return String(dataset.eventKey || dataset.event_key);
    }
    if (target && typeof target.closest === "function") {
      const row = target.closest("[data-event-key], [data-id]");
      if (row) {
        return String(row.getAttribute("data-event-key") || row.getAttribute("data-id") || "");
      }
    }
    const badge = document.getElementById("boundTicketBadge");
    if (badge && badge.textContent && badge.textContent !== "No Finding Focused") {
      return safeText(badge.textContent, 160);
    }
    return "";
  }

  function track(eventType, data) {
    const payload = Object.assign(
      {
        event_type: String(eventType || "ui_click"),
        client_ts: new Date().toISOString(),
        view: getActiveView(),
      },
      data || {}
    );
    if (queue.length >= MAX_QUEUE) {
      queue.shift();
    }
    queue.push(payload);
    scheduleFlush();
  }

  function scheduleFlush() {
    if (flushTimer) return;
    flushTimer = setTimeout(function () {
      flushTimer = null;
      flush(false);
    }, FLUSH_DELAY_MS);
  }

  async function flush(useKeepalive) {
    if (flushing || !queue.length) return;
    const API = window.SOCLensAPI;
    if (!API || typeof API.apiFetch !== "function") return;
    flushing = true;
    try {
      while (queue.length > 0) {
        const batch = queue.splice(0, BATCH_SIZE);
        try {
          if (useKeepalive && typeof fetch === "function") {
            await fetch("/api/audit/ui", {
              method: "POST",
              credentials: "same-origin",
              keepalive: true,
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ events: batch }),
            });
          } else {
            await API.apiFetch("/api/audit/ui", {
              method: "POST",
              body: { events: batch },
            });
          }
        } catch (_err) {
          // Do not re-queue indefinitely on auth/network teardown
          break;
        }
      }
    } finally {
      flushing = false;
    }
  }

  function handleDocumentClick(ev) {
    const rawTarget = ev.target;
    if (!rawTarget || typeof rawTarget.closest !== "function") return;
    const target = rawTarget.closest(
      "button, [role='button'], a[href], input[type='checkbox'], input[type='radio'], " +
      ".nav-tab, .preset-chip, .src-toggle, .insp-tab, .ctx-menu-item, .view-tab, " +
      ".tab-btn, .chip, summary, [data-action], [data-view], [data-tab], [data-preset], " +
      "tr[data-id], tr[data-event-key], .ff-thread-item, .log-row, .know-row"
    );
    if (!target) return;

    const dataset = collectDataset(target);
    const elementId = safeText(target.id, 120);
    const label = safeText(
      target.getAttribute("aria-label") || target.getAttribute("title") || target.textContent,
      140
    );
    const tag = String(target.tagName || "").toLowerCase();
    const isNav = target.classList.contains("nav-tab") || Boolean(dataset.view);
    const isFilter = Boolean(
      target.classList.contains("src-toggle") ||
      target.closest(".filter-grid, .source-bar, .logs-filter-bar")
    );
    const evType = isNav ? "ui_navigation" : (isFilter ? "ui_filter" : "ui_click");

    let val = undefined;
    if (tag === "input" && (target.type === "checkbox" || target.type === "radio")) {
      val = Boolean(target.checked);
    }

    track(evType, {
      action: dataset.action || (isNav ? "navigate" : (isFilter ? "toggle_filter" : "click")),
      element_id: elementId,
      tag: tag,
      button_text: label,
      section: inferSection(target),
      event_key: inferEventKey(target, dataset),
      value: val,
      dataset: dataset,
      details: {
        classes: safeText(target.className, 160),
      },
    });
  }

  function handleDocumentChange(ev) {
    const target = ev.target;
    if (!target || !target.tagName) return;
    const tag = String(target.tagName).toLowerCase();
    const type = String(target.type || "").toLowerCase();
    if (tag !== "select" && type !== "search" && type !== "checkbox" && type !== "radio") {
      return;
    }

    const sensitive = isSensitiveElement(target);
    let val = "[REDACTED]";
    if (!sensitive) {
      if (type === "checkbox" || type === "radio") {
        val = Boolean(target.checked);
      } else if (tag === "select") {
        const opt = target.options && target.selectedIndex >= 0 ? target.options[target.selectedIndex] : null;
        val = safeText(opt ? (opt.value + " (" + opt.text + ")") : target.value, 160);
      } else {
        val = safeText(target.value, 160);
      }
    }

    const isFilter = Boolean(
      type === "search" ||
      target.closest(".filter-grid, .source-bar, .logs-filter-bar") ||
      /filter|search|level|stream|severity|tenant|verdict|state/i.test(String(target.id || ""))
    );

    track(isFilter ? "ui_filter" : "ui_action", {
      action: isFilter ? "filter_change" : "input_change",
      element_id: safeText(target.id, 120),
      tag: tag,
      button_text: safeText(target.getAttribute("aria-label") || target.id || tag, 120),
      section: inferSection(target),
      value: val,
      dataset: collectDataset(target),
    });
  }

  function handleDocumentSubmit(ev) {
    const form = ev.target;
    if (!form || !form.tagName) return;
    track("ui_action", {
      action: "form_submit",
      element_id: safeText(form.id, 120),
      tag: "form",
      button_text: safeText(form.getAttribute("aria-label") || form.id || "form", 120),
      section: inferSection(form),
    });
  }

  function handleKeydown(ev) {
    const key = String(ev.key || "");
    if (ev.altKey && !ev.ctrlKey && !ev.metaKey && /^[1-6]$/.test(key)) {
      track("ui_navigation", {
        action: "keyboard_shortcut",
        element_id: "Alt+" + key,
        button_text: "Alt+" + key,
        details: { shortcut: "Alt+" + key },
      });
    } else if ((ev.ctrlKey || ev.metaKey) && key === "Enter") {
      track("ui_click", {
        action: "keyboard_shortcut",
        element_id: "Ctrl+Enter",
        button_text: "Ctrl+Enter",
        details: { shortcut: "Ctrl+Enter" },
      });
    } else if (key === "Escape") {
      track("ui_click", {
        action: "keyboard_shortcut",
        element_id: "Escape",
        button_text: "Escape",
        details: { shortcut: "Escape" },
      });
    }
  }

  function install() {
    document.addEventListener("click", handleDocumentClick, true);
    document.addEventListener("change", handleDocumentChange, true);
    document.addEventListener("submit", handleDocumentSubmit, true);
    window.addEventListener("keydown", handleKeydown, true);

    window.addEventListener("error", function (ev) {
      track("ui_error", {
        action: "window_error",
        allowed: false,
        reason: safeText(ev && ev.message, 300),
        details: {
          filename: safeText(ev && ev.filename, 200),
          lineno: ev && ev.lineno,
          colno: ev && ev.colno,
        },
      });
    });

    window.addEventListener("unhandledrejection", function (ev) {
      const msg = ev && ev.reason ? (ev.reason.message || String(ev.reason)) : "Unhandled promise rejection";
      track("ui_error", {
        action: "unhandled_rejection",
        allowed: false,
        reason: safeText(msg, 300),
      });
    });

    document.addEventListener("visibilitychange", function () {
      if (document.visibilityState === "hidden") {
        flush(true);
      }
    });
    window.addEventListener("pagehide", function () {
      flush(true);
    });
    window.addEventListener("beforeunload", function () {
      flush(true);
    });
  }

  install();

  window.SOCLensUIAudit = {
    track: track,
    flush: flush,
    trackNavigation: function (toView, payload) {
      const fromView = lastView;
      lastView = String(toView || "");
      track("ui_navigation", {
        action: "switch_view",
        view: lastView,
        element_id: "view-" + lastView,
        button_text: lastView,
        details: {
          from_view: fromView,
          to_view: lastView,
          has_payload: Boolean(payload),
          payload_keys: payload && typeof payload === "object" ? Object.keys(payload) : [],
        },
      });
    },
  };
})();
