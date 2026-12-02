(function () {
  "use strict";

  let trayEl = null;
  let legacyTimer = null;

  function ensureTray() {
    if (trayEl && document.body.contains(trayEl)) return trayEl;
    trayEl = document.getElementById("slToastTray");
    if (!trayEl) {
      trayEl = document.createElement("div");
      trayEl.id = "slToastTray";
      trayEl.className = "sl-toast-tray";
      trayEl.setAttribute("aria-live", "polite");
      trayEl.setAttribute("aria-relevant", "additions");
      document.body.appendChild(trayEl);
    }
    return trayEl;
  }

  function inferSeverity(msg, explicit) {
    if (explicit && ["info", "ok", "warn", "error"].includes(explicit)) return explicit;
    const low = String(msg || "").toLowerCase();
    if (low.includes("failed") || low.includes("error") || low.includes("rejected") || low.includes("denied")) {
      return "error";
    }
    if (low.includes("warning") || low.includes("locked") || low.includes("engaged")) {
      return "warn";
    }
    if (low.includes("saved") || low.includes("complete") || low.includes("copied") || low.includes("unlocked") || low.includes("refreshed")) {
      return "ok";
    }
    return "info";
  }

  function show(msg, opts) {
    const text = String(msg || "");
    if (!text) return;
    const o = opts && typeof opts === "object" ? opts : {};
    const severity = inferSeverity(text, o.severity);

    // Keep legacy #toast element updated in DOM for compatibility
    const legacyEl = document.getElementById("toast");
    if (legacyEl) {
      legacyEl.textContent = text;
      legacyEl.classList.remove("show");
      clearTimeout(legacyTimer);
      legacyTimer = setTimeout(function () {
        legacyEl.classList.remove("show");
      }, 10);
    }

    const tray = ensureTray();
    const item = document.createElement("div");
    item.className = "sl-toast-item sev-" + severity;
    item.setAttribute("role", severity === "error" ? "alert" : "status");

    const msgSpan = document.createElement("span");
    msgSpan.className = "sl-toast-msg";
    msgSpan.textContent = text;
    item.appendChild(msgSpan);

    const actions = document.createElement("div");
    actions.className = "sl-toast-actions";

    if (severity === "error") {
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-xs btn-ghost";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", function () {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          navigator.clipboard.writeText(text).catch(function () {});
        }
      });
      actions.appendChild(copyBtn);
    }

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.className = "btn btn-xs btn-ghost";
    dismissBtn.textContent = "×";
    dismissBtn.setAttribute("aria-label", "Dismiss notification");
    dismissBtn.addEventListener("click", function () {
      item.remove();
    });
    actions.appendChild(dismissBtn);
    item.appendChild(actions);

    tray.appendChild(item);
    while (tray.children.length > 5) {
      tray.firstElementChild.remove();
    }

    const duration = typeof o.durationMs === "number"
      ? o.durationMs
      : (severity === "error" ? 9000 : (severity === "warn" ? 5000 : 3400));
    if (duration > 0) {
      setTimeout(function () {
        if (item.parentNode) item.remove();
      }, duration);
    }
  }

  window.SOCLensToastTray = {
    show: show,
  };
})();
