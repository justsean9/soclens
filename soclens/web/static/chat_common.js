(function () {
  "use strict";

  const COLON_SLASH_2 = ":" + "/" + "/";
  const SCHEME_LIVE_RE = new RegExp("\\b(https?)" + COLON_SLASH_2, "gi");
  const SCHEME_DEFANGED_RE = new RegExp("\\bhxxp(s?)(?:\\[:\\]|\\(:\\)|:)" + "\\/\\/", "gi");
  const HTTP_BRACKET_COLON_RE = new RegExp("\\b(https?)(?:\\[:\\]|\\(:\\))" + "\\/\\/", "gi");
  const IPV4_LIVE_RE = /\b((?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
  const DOMAIN_DOT_RE = /\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.([a-zA-Z]{2,24})\b/g;
  const DEFANGED_DOT_RE = /\[\.\]|\\\.\b|\(\.\)|\{\.\}/g;
  const DEFANGED_AT_RE = /\[@\]|\(@\)/g;
  const DEFANGED_COLON_RE = /\[:\]/g;
  const IOC_CANDIDATE_RE = new RegExp(
    "(?:\\b(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.|\\[\\.\\])){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b" +
      "|\\bCVE-\\d{4}-\\d{4,7}\\b" +
      "|\\b[a-fA-F0-9]{32,64}\\b" +
      "|\\b(?:hxxps?|https?)(?:\\[:\\]|:)\\/\\/[^\\s]+" +
      "|\\b(?:[a-zA-Z0-9-]+(?:\\.|\\[\\.\\]))+[a-zA-Z]{2,24}\\b",
    "i"
  );

  function defangText(raw) {
    const src = String(raw == null ? "" : raw);
    if (!src) return "";
    let out = src.replace(SCHEME_LIVE_RE, function (_m, scheme) {
      const s = String(scheme || "").toLowerCase() === "https" ? "hxxps" : "hxxp";
      return s + "[:]//";
    });
    out = out.replace(IPV4_LIVE_RE, function (ip) {
      const idx = ip.lastIndexOf(".");
      return idx > 0 ? (ip.slice(0, idx) + "[.]" + ip.slice(idx + 1)) : ip;
    });
    out = out.replace(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})\b/g, "[@]$1");
    out = out.replace(DOMAIN_DOT_RE, "$1[.]$2");
    return out;
  }

  function refangText(raw) {
    const src = String(raw == null ? "" : raw);
    if (!src) return "";
    let out = src.replace(SCHEME_DEFANGED_RE, function (_m, s) {
      const proto = String(s || "").toLowerCase() === "s" ? "https" : "http";
      return proto + COLON_SLASH_2;
    });
    out = out.replace(HTTP_BRACKET_COLON_RE, function (_m, proto) {
      return String(proto).toLowerCase() + COLON_SLASH_2;
    });
    out = out.replace(DEFANGED_DOT_RE, ".");
    out = out.replace(DEFANGED_AT_RE, "@");
    out = out.replace(DEFANGED_COLON_RE, ":");
    return out;
  }

  function hasDefangedIoc(raw) {
    const s = String(raw == null ? "" : raw);
    if (!s) return false;
    return /\bhxxps?(?:\[:\]|:)\/\/|\[\.\]|\(\.\)|\{\.\}|\[@\]|\[:\]/i.test(s);
  }

  function looksLikeIoc(raw) {
    const s = String(raw == null ? "" : raw).trim();
    if (!s || s.length > 2048) return false;
    return IOC_CANDIDATE_RE.test(s);
  }

  async function copyDefanged(raw, shell) {
    const defanged = defangText(String(raw == null ? "" : raw).trim());
    if (!defanged) return "";
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(defanged);
      }
    } catch (_err) {}
    const sh = shell || (typeof window !== "undefined" ? window.SOCLensShell : null);
    if (sh && typeof sh.showToast === "function") {
      const preview = defanged.length > 64 ? (defanged.slice(0, 61) + "...") : defanged;
      sh.showToast("Copied defanged IOC: " + preview);
    }
    return defanged;
  }

  function attachAutoRefangPaste(inputEl, opts) {
    if (!inputEl || inputEl.dataset.slRefangBound === "1") return;
    inputEl.dataset.slRefangBound = "1";
    const cfg = opts || {};
    inputEl.addEventListener("paste", function (ev) {
      if (!ev || !ev.clipboardData) return;
      const pasted = String(ev.clipboardData.getData("text/plain") || "");
      if (!pasted || !hasDefangedIoc(pasted)) return;
      const refanged = refangText(pasted);
      if (refanged === pasted) return;
      ev.preventDefault();
      const val = String(inputEl.value || "");
      const start = typeof inputEl.selectionStart === "number" ? inputEl.selectionStart : val.length;
      const end = typeof inputEl.selectionEnd === "number" ? inputEl.selectionEnd : val.length;
      inputEl.value = val.slice(0, start) + refanged + val.slice(end);
      const caret = start + refanged.length;
      try {
        inputEl.setSelectionRange(caret, caret);
      } catch (_ignored) {}
      inputEl.dispatchEvent(new Event("input", { bubbles: true }));
      if (typeof cfg.onRefang === "function") {
        cfg.onRefang(refanged, pasted);
      } else if (typeof window !== "undefined" && window.SOCLensShell && typeof window.SOCLensShell.showToast === "function") {
        window.SOCLensShell.showToast("Auto-refanged pasted IOC for live search");
      }
    });
  }

  function formatProviderModelBadge(provider, model) {
    return [String(provider || "").trim(), String(model || "").trim()].filter(Boolean).join(" • ") || "AI";
  }

  function buildActiveRunStatusLeft(info, elapsedText, timerId) {
    const d = info || {};
    const left = document.createElement("div");
    left.className = "ai-active-run-left";

    const dot = document.createElement("span");
    dot.className = "ai-run-pulse-dot";

    const lbl = document.createElement("strong");
    lbl.textContent = d.status === "cancelling" ? "STOPPING AI" : "AI RUNNING";

    const timer = document.createElement("span");
    if (timerId) timer.id = timerId;
    timer.className = "ai-active-run-timer";
    if (d.startedAt) {
      timer.setAttribute("data-run-started", String(d.startedAt));
    }
    timer.textContent = String(elapsedText || "0s");

    const provMod = document.createElement("span");
    provMod.className = "readonly-badge";
    provMod.textContent = formatProviderModelBadge(d.provider, d.model);

    const phase = document.createElement("span");
    phase.className = "ai-active-run-phase";
    phase.textContent = d.phase || "Running…";

    left.appendChild(dot);
    left.appendChild(lbl);
    left.appendChild(timer);
    if (provMod.textContent) left.appendChild(provMod);
    left.appendChild(phase);

    if (d.activeTool) {
      const toolPill = document.createElement("span");
      toolPill.className = "ai-run-badge";
      toolPill.textContent = "tool: " + d.activeTool;
      left.appendChild(toolPill);
    }
    if (Number(d.stepCount || 0) > 0) {
      const cnt = Number(d.stepCount);
      const stepPill = document.createElement("span");
      stepPill.className = "count-badge";
      stepPill.textContent = cnt + (cnt === 1 ? " step" : " steps");
      left.appendChild(stepPill);
    }
    return left;
  }

  window.SOCLensChatCommon = {
    defangText: defangText,
    refangText: refangText,
    hasDefangedIoc: hasDefangedIoc,
    looksLikeIoc: looksLikeIoc,
    copyDefanged: copyDefanged,
    attachAutoRefangPaste: attachAutoRefangPaste,
    formatProviderModelBadge: formatProviderModelBadge,
    buildActiveRunStatusLeft: buildActiveRunStatusLeft,
  };
})();
