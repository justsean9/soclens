(function () {
  "use strict";

  const API = window.SOCLensAPI;
  const Ctx = window.SOCLensCtxMenu;

  const VIEW_NAV_MAP = {
    "free-chat": { secId: "view-free-chat", navId: "navFreeChat", label: "AI Threat Hunt" },
    "queue-chat": { secId: "view-queue-chat", navId: "navQueueChat", label: "Queue & Closeout" },
    "settings": { secId: "view-settings", navId: "navSettings", label: "User Settings" },
    "admin": { secId: "view-admin", navId: "navAdmin", label: "Admin" },
    "logs": { secId: "view-logs", navId: "navLogs", label: "Expanded Logs" },
    "knowledge": { secId: "view-knowledge", navId: "navKnowledge", label: "Knowledge" },
  };

  const NAV_LAYOUT_STORAGE_KEY = "soclens.navLayout";
  const NAV_VERTICAL_OPEN_STORAGE_KEY = "soclens.navVerticalOpen";
  const ANALYST_THEME_STORAGE_KEY = "soclens.analystTheme";
  const CHAT_SHOW_THINKING_STORAGE_KEY = "soclens.chatShowThinking";
  const CHAT_SHOW_TOOLS_STORAGE_KEY = "soclens.chatShowTools";
  const CHAT_SHOW_MATCHED_STORAGE_KEY = "soclens.chatShowMatchedFindings";

  const CHAT_VISIBILITY_SPECS = [
    { stateKey: "chatShowThinking", propKey: "showThinking", prefKey: "chat_show_thinking", storageKey: CHAT_SHOW_THINKING_STORAGE_KEY },
    { stateKey: "chatShowTools", propKey: "showTools", prefKey: "chat_show_tools", storageKey: CHAT_SHOW_TOOLS_STORAGE_KEY },
    { stateKey: "chatShowMatchedFindings", propKey: "showMatchedFindings", prefKey: "chat_show_matched_findings", storageKey: CHAT_SHOW_MATCHED_STORAGE_KEY },
  ];

  function readStorage(key, fallback) {
    try {
      const val = window.localStorage ? window.localStorage.getItem(key) : null;
      return val !== null ? val : fallback;
    } catch (_err) {
      return fallback;
    }
  }

  function readBoolStorage(key, fallback) {
    const raw = readStorage(key, "");
    if (raw === "true") return true;
    if (raw === "false") return false;
    return Boolean(fallback);
  }

  function writeStorage(key, value) {
    try {
      if (window.localStorage) {
        window.localStorage.setItem(key, String(value));
      }
    } catch (_err) {}
  }

  const registry = new Map();
  const initializedViews = new Set();

  const shellState = {
    activeView: "free-chat",
    status: {},
    adminEnabled: false,
    tier2Enabled: false,
    dryRun: false,
    killSwitchActive: false,
    learningMode: "manual",
    profileName: "default",
    dialect: "sqlite",
    workstationId: "",
    version: "3.0.4",
    timezone: "America/New_York",
    timezoneLabel: "EST",
    timezoneIana: "America/New_York",
    timezoneOffsetMinutes: -300,
    timezoneChoices: [
      { value: "America/New_York", label: "US Eastern (America/New_York)" },
      { value: "UTC", label: "UTC (Coordinated Universal Time)" },
      { value: "local", label: "System Local Timezone" },
    ],
    analystId: "",
    analystCanonicalId: "",
    analystSource: "",
    isWindowsAd: false,
    analystAutoId: "",
    analystAutoSource: "",
    analystNeedsSetup: false,
    queueItems: [],
    navLayout: readStorage(NAV_LAYOUT_STORAGE_KEY, "horizontal") === "vertical" ? "vertical" : "horizontal",
    navVerticalOpen: readStorage(NAV_VERTICAL_OPEN_STORAGE_KEY, "false") === "true",
    chatShowThinking: readBoolStorage(CHAT_SHOW_THINKING_STORAGE_KEY, true),
    chatShowTools: readBoolStorage(CHAT_SHOW_TOOLS_STORAGE_KEY, true),
    chatShowMatchedFindings: readBoolStorage(CHAT_SHOW_MATCHED_STORAGE_KEY, true),
    aiRuns: [],
  };

  const TAB_CLIENT_ID = API.generateId("tab") + "-" + Date.now().toString(36);
  let clockTimerId = null;
  let aiRunTickerId = null;
  let aiPopoverOpen = false;
  let tzPopoverOpen = false;
  let analystPopoverOpen = false;
  let uiPrefsHydrated = false;

  function parseAnyTimestamp(raw) {
    if (raw === undefined || raw === null || raw === "") return null;
    if (raw instanceof Date) {
      return Number.isNaN(raw.getTime()) ? null : { date: raw };
    }
    if (typeof raw === "number") {
      if (!Number.isFinite(raw) || raw <= 0) return null;
      const d = new Date(raw > 1e12 ? raw : raw * 1000);
      return Number.isNaN(d.getTime()) ? null : { date: d };
    }
    const s = String(raw).trim();
    if (!s || s === "-" || s === "—") return null;
    if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
      return { dateOnly: s };
    }
    if (/^\d+(?:\.\d+)?$/.test(s)) {
      const n = Number(s);
      if (Number.isFinite(n) && n > 0) {
        const d = new Date(n > 1e12 ? n : n * 1000);
        if (!Number.isNaN(d.getTime())) return { date: d };
      }
    }
    let iso = s;
    if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(iso)) {
      iso = iso.replace(" ", "T") + "Z";
    } else if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(iso)) {
      iso = iso.replace(" ", "T");
    }
    const d = new Date(iso);
    if (!Number.isNaN(d.getTime())) return { date: d };
    return null;
  }

  function partsMapFromIntl(fmt, dateObj) {
    const out = {};
    for (const part of fmt.formatToParts(dateObj)) {
      out[part.type] = part.value;
    }
    return out;
  }

  function getTimezoneParts(dateObj) {
    const useLocal = shellState.timezone === "local";
    const iana = !useLocal ? String(shellState.timezoneIana || "") : "";
    const baseOpts = {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "numeric",
      minute: "2-digit",
      second: "2-digit",
      hour12: true,
      timeZoneName: "short",
    };
    if (useLocal || iana) {
      try {
        const opts = useLocal ? baseOpts : Object.assign({ timeZone: iana }, baseOpts);
        const fmt = new Intl.DateTimeFormat("en-US", opts);
        const p = partsMapFromIntl(fmt, dateObj);
        const hrNum = parseInt(p.hour || "12", 10);
        const dayPeriod = String(p.dayPeriod || "").toUpperCase() || "AM";
        let tzLbl = String(p.timeZoneName || shellState.timezoneLabel || "EST").trim();
        if (shellState.timezone === "UTC") tzLbl = "UTC";
        return {
          yyyy: p.year || "1970",
          mm: p.month || "01",
          dd: p.day || "01",
          hour12: String(Number.isFinite(hrNum) ? hrNum : 12),
          minute: p.minute || "00",
          second: p.second || "00",
          ampm: dayPeriod,
          tzLabel: tzLbl,
        };
      } catch (_err) {}
    }

    const offsetMin = Number.isFinite(shellState.timezoneOffsetMinutes) ? shellState.timezoneOffsetMinutes : -300;
    const shifted = new Date(dateObj.getTime() + offsetMin * 60000);
    const fmtUtc = new Intl.DateTimeFormat("en-US", Object.assign({ timeZone: "UTC" }, baseOpts));
    const p = partsMapFromIntl(fmtUtc, shifted);
    const hrNum = parseInt(p.hour || "12", 10);
    return {
      yyyy: p.year || "1970",
      mm: p.month || "01",
      dd: p.day || "01",
      hour12: String(Number.isFinite(hrNum) ? hrNum : 12),
      minute: p.minute || "00",
      second: p.second || "00",
      ampm: String(p.dayPeriod || "AM").toUpperCase(),
      tzLabel: shellState.timezoneLabel || shellState.timezone || "EST",
    };
  }

  function formatClockTime(dateObj) {
    const d = dateObj instanceof Date ? dateObj : new Date();
    const p = getTimezoneParts(d);
    const timeText = p.hour12 + ":" + p.minute + ":" + p.second + " " + p.ampm;
    return {
      timeText: timeText,
      tzLabel: p.tzLabel,
      fullTitle: p.yyyy + "-" + p.mm + "-" + p.dd + " " + timeText + " " + p.tzLabel + " (" + shellState.timezone + ") — Click to change timezone",
    };
  }

  function formatTimestamp(ts, opts) {
    const o = opts || {};
    const parsed = parseAnyTimestamp(ts);
    if (!parsed) return ts ? String(ts) : "—";
    if (parsed.dateOnly) return parsed.dateOnly;
    const p = getTimezoneParts(parsed.date);
    const tStr = p.hour12 + ":" + p.minute + (o.includeSeconds ? (":" + p.second) : "") + " " + p.ampm;
    if (o.timeOnly) {
      return o.includeTz === false ? tStr : (tStr + " " + p.tzLabel);
    }
    return p.yyyy + "-" + p.mm + "-" + p.dd + " " + tStr + (o.includeTz === false ? "" : (" " + p.tzLabel));
  }

  function formatTimeOnly(ts, includeSeconds) {
    return formatTimestamp(ts, { timeOnly: true, includeSeconds: Boolean(includeSeconds) });
  }

  function getTimezoneLabel() {
    try {
      return formatClockTime(new Date()).tzLabel || shellState.timezoneLabel || "EST";
    } catch (_err) {
      return shellState.timezoneLabel || "EST";
    }
  }

  function renderTopbarClock() {
    const timeEl = document.getElementById("topbarClockTime");
    const tzEl = document.getElementById("topbarClockTz");
    const btnEl = document.getElementById("topbarClockBtn");
    const info = formatClockTime(new Date());
    if (timeEl) timeEl.textContent = info.timeText;
    if (tzEl) tzEl.textContent = info.tzLabel;
    if (btnEl) btnEl.title = info.fullTitle;
    const popBadge = document.getElementById("tzPopCurrentBadge");
    if (popBadge) popBadge.textContent = shellState.timezone + " (" + info.tzLabel + ")";
  }

  function syncTzPopoverFields() {
    const sel = document.getElementById("tzPopSelect");
    const customInp = document.getElementById("tzPopCustom");
    const errEl = document.getElementById("tzPopError");
    if (errEl) {
      errEl.textContent = "";
      errEl.classList.add("sl-hidden");
    }
    if (sel) {
      const choices = Array.isArray(shellState.timezoneChoices) ? shellState.timezoneChoices : [];
      const curVal = String(shellState.timezone || "America/New_York");
      let hasCur = false;
      sel.innerHTML = "";
      for (const ch of choices) {
        if (!ch || !ch.value) continue;
        const opt = document.createElement("option");
        opt.value = ch.value;
        opt.textContent = ch.label || ch.value;
        if (ch.value === curVal) {
          opt.selected = true;
          hasCur = true;
        }
        sel.appendChild(opt);
      }
      if (!hasCur && curVal) {
        const custOpt = document.createElement("option");
        custOpt.value = curVal;
        custOpt.textContent = curVal + " (Current)";
        custOpt.selected = true;
        sel.insertBefore(custOpt, sel.firstChild);
      }
    }
    if (customInp) customInp.value = "";
    renderTopbarClock();
  }

  function setTzPopoverOpen(open) {
    tzPopoverOpen = Boolean(open);
    if (tzPopoverOpen && analystPopoverOpen) {
      setAnalystPopoverOpen(false);
    }
    const pop = document.getElementById("topbarTzPopover");
    if (!pop) return;
    if (tzPopoverOpen) {
      syncTzPopoverFields();
      pop.classList.remove("sl-hidden");
    } else {
      pop.classList.add("sl-hidden");
    }
  }

  async function setDisplayTimezone(tzName) {
    const res = await API.apiFetch("/api/timezone", {
      method: "POST",
      body: { timezone: String(tzName || "").trim(), persist: true },
    });
    applyStatusPayload(res);
    API.broadcastSync("view_sync", { kind: "timezone_updated", timezone: res.timezone });
    return res;
  }

  function setupTopbarClockControls() {
    const btn = document.getElementById("topbarClockBtn");
    const wrap = document.getElementById("topbarClockWrap");
    const pop = document.getElementById("topbarTzPopover");
    const estBtn = document.getElementById("tzPopEstBtn");
    const utcBtn = document.getElementById("tzPopUtcBtn");
    const settingsBtn = document.getElementById("tzPopSettingsBtn");
    const applyBtn = document.getElementById("tzPopApplyBtn");
    const selEl = document.getElementById("tzPopSelect");
    const customEl = document.getElementById("tzPopCustom");
    const errEl = document.getElementById("tzPopError");

    async function applyFromPopover(explicitTz) {
      const targetTz = explicitTz || ((customEl && customEl.value.trim()) || (selEl && selEl.value) || "America/New_York");
      if (errEl) {
        errEl.textContent = "";
        errEl.classList.add("sl-hidden");
      }
      try {
        const res = await setDisplayTimezone(targetTz);
        setTzPopoverOpen(false);
        showToast("Display timezone set to " + res.timezone + " (" + res.timezone_label + ")" + (res.persisted ? " • saved" : " • session"));
      } catch (err) {
        if (errEl) {
          errEl.textContent = err ? err.message : "Invalid timezone";
          errEl.classList.remove("sl-hidden");
        }
      }
    }

    if (btn) {
      btn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        setTzPopoverOpen(!tzPopoverOpen);
      });
    }
    if (pop) {
      pop.addEventListener("click", function (ev) { ev.stopPropagation(); });
    }
    if (estBtn) estBtn.addEventListener("click", function () { applyFromPopover("America/New_York"); });
    if (utcBtn) utcBtn.addEventListener("click", function () { applyFromPopover("UTC"); });
    if (settingsBtn) {
      settingsBtn.addEventListener("click", function () {
        setTzPopoverOpen(false);
        switchView("settings", { category: "workspace" });
      });
    }
    if (applyBtn) applyBtn.addEventListener("click", function () { applyFromPopover(""); });
    if (customEl) {
      customEl.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") applyFromPopover("");
      });
    }
    document.addEventListener("click", function (ev) {
      if (tzPopoverOpen && wrap && !wrap.contains(ev.target)) {
        setTzPopoverOpen(false);
      }
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && tzPopoverOpen) {
        setTzPopoverOpen(false);
      }
    });

    renderTopbarClock();
    if (!clockTimerId) {
      clockTimerId = setInterval(renderTopbarClock, 1000);
    }
  }

  function getAnalystIdentity() {
    return {
      analyst_id: shellState.analystId,
      canonical_id: shellState.analystCanonicalId,
      source: shellState.analystSource,
      is_windows_ad: Boolean(shellState.isWindowsAd),
      auto_detected_id: shellState.analystAutoId,
      auto_source: shellState.analystAutoSource,
      needs_manual_config: Boolean(shellState.analystNeedsSetup),
      workstation_id: shellState.workstationId,
    };
  }

  function renderTopbarAnalyst() {
    const btn = document.getElementById("topbarAnalystBtn");
    const txtEl = document.getElementById("topbarAnalystText");
    const badgeEl = document.getElementById("topbarAnalystModeBadge");
    const src = String(shellState.analystSource || "");
    const activeId = String(shellState.analystId || "").trim();
    const isConfigured = src === "settings" || src === "session" || src.startsWith("env:") || src === "storage_config";
    if (txtEl) {
      txtEl.textContent = activeId || "Set Analyst ID";
    }
    if (badgeEl) {
      if (shellState.isWindowsAd && !isConfigured) {
        badgeEl.textContent = "AD";
      } else if (isConfigured) {
        badgeEl.textContent = shellState.isWindowsAd ? "AD*" : "USER";
      } else {
        badgeEl.textContent = "SET ID";
      }
    }
    if (btn) {
      btn.classList.toggle("needs-setup", Boolean(shellState.analystNeedsSetup));
      btn.title = shellState.isWindowsAd
        ? ("Active Windows AD Analyst: " + (activeId || "—") + " (click to view/override)")
        : ("Active Analyst ID: " + (activeId || "unset") + " (" + (src || "os_user") + ") — click to set");
    }
  }

  function syncAnalystPopoverFields() {
    const badgeEl = document.getElementById("analystPopSourceBadge");
    const noteEl = document.getElementById("analystPopDetectNote");
    const inpEl = document.getElementById("analystPopInput");
    const errEl = document.getElementById("analystPopError");
    if (errEl) {
      errEl.textContent = "";
      errEl.classList.add("sl-hidden");
    }
    if (badgeEl) {
      badgeEl.textContent = shellState.isWindowsAd
        ? "Windows AD"
        : (shellState.analystSource === "settings" ? "Configured" : "OS Fallback");
    }
    if (noteEl) {
      if (shellState.isWindowsAd) {
        noteEl.textContent = "Auto-detected Windows AD account: " + (shellState.analystAutoId || "—")
          + ". Your private Free-Form chats are scoped to your active Analyst ID.";
      } else {
        noteEl.textContent = "Non-AD host (auto fallback: " + (shellState.analystAutoId || "os user")
          + "). Set your Analyst ID here or in Settings so your private Free-Form chats stay unique on shared PostgreSQL.";
      }
    }
    if (inpEl && document.activeElement !== inpEl) {
      inpEl.value = shellState.analystId || "";
    }
  }

  function setAnalystPopoverOpen(open) {
    analystPopoverOpen = Boolean(open);
    if (analystPopoverOpen && tzPopoverOpen) {
      setTzPopoverOpen(false);
    }
    const pop = document.getElementById("topbarAnalystPopover");
    if (!pop) return;
    if (analystPopoverOpen) {
      syncAnalystPopoverFields();
      pop.classList.remove("sl-hidden");
      const inpEl = document.getElementById("analystPopInput");
      if (inpEl) {
        setTimeout(function () { inpEl.focus(); inpEl.select(); }, 0);
      }
    } else {
      pop.classList.add("sl-hidden");
    }
  }

  async function setAnalystIdentity(analystId, opts) {
    const o = opts || {};
    const res = await API.apiFetch("/api/identity", {
      method: "POST",
      body: o.reset
        ? { reset: true, persist: true }
        : { analyst_id: String(analystId || "").trim(), persist: true },
    });
    applyStatusPayload(res);
    API.broadcastSync("view_sync", { kind: "identity_updated", analyst_id: res.analyst_id });
    return res;
  }

  function setupTopbarAnalystControls() {
    const btn = document.getElementById("topbarAnalystBtn");
    const wrap = document.getElementById("topbarAnalystWrap");
    const pop = document.getElementById("topbarAnalystPopover");
    const inpEl = document.getElementById("analystPopInput");
    const errEl = document.getElementById("analystPopError");
    const saveBtn = document.getElementById("analystPopSaveBtn");
    const resetBtn = document.getElementById("analystPopResetBtn");
    const settingsBtn = document.getElementById("analystPopSettingsBtn");

    async function applyFromPopover(doReset) {
      const val = inpEl ? inpEl.value.trim() : "";
      if (!doReset && !val) {
        if (errEl) {
          errEl.textContent = "Enter an Analyst ID or click Reset Auto.";
          errEl.classList.remove("sl-hidden");
        }
        return;
      }
      if (errEl) {
        errEl.textContent = "";
        errEl.classList.add("sl-hidden");
      }
      try {
        const res = await setAnalystIdentity(val, { reset: Boolean(doReset) });
        setAnalystPopoverOpen(false);
        showToast(res.message || ("Analyst identity: " + res.analyst_id));
      } catch (err) {
        if (errEl) {
          errEl.textContent = err ? err.message : "Failed to save Analyst ID";
          errEl.classList.remove("sl-hidden");
        }
      }
    }

    if (btn) {
      btn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        setAnalystPopoverOpen(!analystPopoverOpen);
      });
    }
    if (pop) {
      pop.addEventListener("click", function (ev) { ev.stopPropagation(); });
    }
    if (saveBtn) saveBtn.addEventListener("click", function () { applyFromPopover(false); });
    if (resetBtn) resetBtn.addEventListener("click", function () { applyFromPopover(true); });
    if (settingsBtn) {
      settingsBtn.addEventListener("click", function () {
        setAnalystPopoverOpen(false);
        switchView("settings", { category: "storage" });
      });
    }
    if (inpEl) {
      inpEl.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") applyFromPopover(false);
      });
    }
    document.addEventListener("click", function (ev) {
      if (analystPopoverOpen && wrap && !wrap.contains(ev.target)) {
        setAnalystPopoverOpen(false);
      }
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && analystPopoverOpen) {
        setAnalystPopoverOpen(false);
      }
    });
    renderTopbarAnalyst();
  }

  const pendingPivots = {};
  let closeModalHandler = null;
  let toastTimer = null;
  let confirmResolver = null;
  let confirmStep = 1;
  let confirmDangerLabel = "Confirm Action";

  function escapeHtml(str) {
    if (Ctx && typeof Ctx.escapeHtml === "function") {
      return Ctx.escapeHtml(str);
    }
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function renderSafeMarkdown(rawText) {
    const escaped = escapeHtml(rawText || "");
    const lines = escaped.split(/\r?\n/);
    const out = [];
    let inFence = false;
    let fenceBuf = [];
    let tableRows = [];

    function inlineFmt(line) {
      return line
        .replace(/`([^`]+)`/g, "<code>$1</code>")
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
        .replace(/(^|[^*])\*([^*]+)\*(?!\*)/g, "$1<em>$2</em>");
    }

    function flushTable() {
      if (tableRows.length === 0) return;
      let html = "<div class=\"md-table-wrap\"><table class=\"qd-mini-table\">";
      let startBody = 0;
      if (tableRows.length >= 2 && /^\s*\|?(\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$/.test(tableRows[1])) {
        const heads = tableRows[0].replace(/^\||\|$/g, "").split("|");
        html += "<thead><tr>" + heads.map(function (c) { return "<th>" + inlineFmt(c.trim()) + "</th>"; }).join("") + "</tr></thead>";
        startBody = 2;
      }
      html += "<tbody>";
      for (let i = startBody; i < tableRows.length; i++) {
        const cols = tableRows[i].replace(/^\||\|$/g, "").split("|");
        html += "<tr>" + cols.map(function (c) { return "<td>" + inlineFmt(c.trim()) + "</td>"; }).join("") + "</tr>";
      }
      html += "</tbody></table></div>";
      out.push(html);
      tableRows = [];
    }

    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed.startsWith("```")) {
        flushTable();
        if (inFence) {
          out.push("<pre class=\"md-code-block\">" + fenceBuf.join("\n") + "</pre>");
          fenceBuf = [];
          inFence = false;
        } else {
          inFence = true;
        }
        continue;
      }
      if (inFence) {
        fenceBuf.push(line);
        continue;
      }
      if (/^\|.*\|$/.test(trimmed) && trimmed.indexOf("|", 1) > 0) {
        tableRows.push(trimmed);
        continue;
      }
      flushTable();
      if (/^#{4}\s+/.test(trimmed)) {
        out.push("<div class=\"md-h4\">" + inlineFmt(trimmed.replace(/^#{4}\s+/, "")) + "</div>");
      } else if (trimmed.startsWith("### ")) {
        out.push("<div class=\"md-h3\">" + inlineFmt(trimmed.slice(4)) + "</div>");
      } else if (trimmed.startsWith("## ")) {
        out.push("<div class=\"md-h2\">" + inlineFmt(trimmed.slice(3)) + "</div>");
      } else if (trimmed.startsWith("# ")) {
        out.push("<div class=\"md-h1\">" + inlineFmt(trimmed.slice(2)) + "</div>");
      } else if (/^([-*_])\1{2,}$/.test(trimmed)) {
        out.push("<div class=\"md-hr\"></div>");
      } else if (/^[-*]\s+/.test(trimmed)) {
        out.push("<div class=\"md-li\">• " + inlineFmt(trimmed.replace(/^[-*]\s+/, "")) + "</div>");
      } else if (/^\d+[.)]\s+/.test(trimmed)) {
        const m = trimmed.match(/^(\d+[.)])\s+(.*)$/);
        if (m) {
          out.push("<div class=\"md-li\"><span class=\"md-ol-num\">" + m[1] + "</span> " + inlineFmt(m[2]) + "</div>");
        } else {
          out.push("<div>" + inlineFmt(line) + "</div>");
        }
      } else if (trimmed === "") {
        out.push("<div class=\"md-spacer\"></div>");
      } else {
        out.push("<div>" + inlineFmt(line) + "</div>");
      }
    }
    flushTable();
    if (inFence && fenceBuf.length) {
      out.push("<pre class=\"md-code-block\">" + fenceBuf.join("\n") + "</pre>");
    }
    return out.join("");
  }

  function showToast(msg) {
    const el = document.getElementById("toast");
    if (!el) return;
    el.textContent = String(msg || "");
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      el.classList.remove("show");
    }, 3100);
  }

  function copyText(txt) {
    const val = String(txt == null ? "" : txt);
    if (!val) return;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(val).catch(function () {});
    }
    if (window.SOCLensUIAudit && typeof window.SOCLensUIAudit.track === "function") {
      window.SOCLensUIAudit.track("ui_click", {
        action: "copy_to_clipboard",
        element_id: "clipboard",
        button_text: "Copy (" + val.length + " chars)",
        details: { char_length: val.length },
      });
    }
    showToast("Copied to clipboard");
  }

  function countLines(txt) {
    const c = String(txt || "").trim();
    if (!c) return 0;
    return c.split(/\r?\n/).filter(function (l) {
      return l.trim().length > 0;
    }).length;
  }

  const NAV_KEYBINDING_LABELS = {
    queueTabCount: "Alt+2",
    settingsTabCount: "Alt+3",
    logsTabCount: "Alt+5",
    knowledgeTabCount: "Alt+6",
  };

  function updateNavBadges(counts) {
    const c = counts || {};
    for (const [id, keybinding] of Object.entries(NAV_KEYBINDING_LABELS)) {
      const el = document.getElementById(id);
      if (el && el.textContent !== keybinding) {
        el.textContent = keybinding;
      }
    }
    if (typeof c.knowledgePending === "number") {
      const pill = document.getElementById("knowPendingNavPill");
      if (pill) {
        pill.textContent = c.knowledgePending > 0 ? c.knowledgePending + " PENDING" : "SYNCED";
        pill.style.background = c.knowledgePending > 0 ? "var(--warn-bg)" : "var(--ok-bg)";
        pill.style.borderColor = c.knowledgePending > 0
          ? "rgba(210, 153, 34, 0.6)"
          : "rgba(46, 160, 67, 0.6)";
        pill.style.color = c.knowledgePending > 0 ? "var(--warn-bright)" : "var(--ok-bright)";
      }
    }
  }

  function mixHexColors(hexA, hexB, weightB) {
    const mA = /^#([0-9a-f]{6})$/i.exec(String(hexA || "").trim());
    const mB = /^#([0-9a-f]{6})$/i.exec(String(hexB || "").trim());
    if (!mA || !mB) return String(hexA || "");
    const w = Math.max(0, Math.min(1, Number(weightB) || 0));
    const a = parseInt(mA[1], 16);
    const b = parseInt(mB[1], 16);
    const r = Math.round(((a >> 16) & 255) * (1 - w) + ((b >> 16) & 255) * w);
    const g = Math.round(((a >> 8) & 255) * (1 - w) + ((b >> 8) & 255) * w);
    const bl = Math.round((a & 255) * (1 - w) + (b & 255) * w);
    return "#" + ((1 << 24) | (r << 16) | (g << 8) | bl).toString(16).slice(1);
  }

  function applyBranding(branding) {
    if (!branding || typeof branding !== "object") return;
    shellState.branding = Object.assign({}, branding);

    const appTitle = String(branding.app_title || "SOCLens").trim() || "SOCLens";
    const subtitle = branding.subtitle !== undefined && branding.subtitle !== null
      ? String(branding.subtitle).trim()
      : "SOC Triage, Hunt & Governance Workbench";
    const logoText = String(branding.logo_text || "SL").trim() || "SL";
    const imgSrc = String(branding.logo_data_url || branding.logo_url || "").trim();

    const titleEl = document.getElementById("sl-brand-title");
    if (titleEl) {
      titleEl.textContent = appTitle;
      titleEl.title = subtitle || appTitle;
    }

    const verSuffix = shellState.version ? (" v" + shellState.version) : "";
    document.title = subtitle ? (appTitle + verSuffix + " — " + subtitle) : (appTitle + verSuffix);

    const logoEl = document.getElementById("sl-brand-logo");
    const logoImgEl = document.getElementById("sl-brand-logo-img");
    if (logoEl) {
      logoEl.textContent = logoText;
    }
    if (logoImgEl && logoEl) {
      if (imgSrc) {
        logoImgEl.onerror = function () {
          logoImgEl.classList.add("sl-hidden");
          logoEl.classList.remove("sl-hidden");
        };
        if (logoImgEl.getAttribute("src") !== imgSrc) {
          logoImgEl.src = imgSrc;
        }
        logoImgEl.alt = appTitle;
        logoImgEl.classList.remove("sl-hidden");
        logoEl.classList.add("sl-hidden");
      } else {
        logoImgEl.removeAttribute("src");
        logoImgEl.classList.add("sl-hidden");
        logoEl.classList.remove("sl-hidden");
      }
    }

    const verEl = document.getElementById("sl-version-badge");
    if (verEl) {
      verEl.classList.toggle("sl-hidden", branding.show_version_badge === false);
    }

    const bannerEl = document.getElementById("sl-brand-banner");
    if (bannerEl) {
      const bannerTxt = String(branding.banner_text || "").trim();
      const tone = String(branding.banner_tone || "info").trim().toLowerCase();
      if (bannerTxt) {
        bannerEl.textContent = bannerTxt;
        bannerEl.setAttribute("data-tone", tone || "info");
        bannerEl.title = bannerTxt;
        bannerEl.classList.remove("sl-hidden");
      } else {
        bannerEl.textContent = "";
        bannerEl.classList.add("sl-hidden");
      }
    }

    const rootStyle = document.documentElement.style;
    const activeThemeId = getAnalystTheme();
    const accent = /^#[0-9a-f]{6}$/i.test(String(branding.accent_color || "").trim())
      ? String(branding.accent_color).trim()
      : "";
    if (accent) {
      rootStyle.setProperty("--brand-accent", accent);
    } else {
      rootStyle.removeProperty("--brand-accent");
    }

    const accentSec = /^#[0-9a-f]{6}$/i.test(String(branding.accent_secondary || "").trim())
      ? String(branding.accent_secondary).trim()
      : "";
    if (accentSec) {
      rootStyle.setProperty("--brand-accent-secondary", accentSec);
    } else {
      rootStyle.removeProperty("--brand-accent-secondary");
    }

    if (activeThemeId === "default") {
      if (accent) {
        rootStyle.setProperty("--accent", accent);
        rootStyle.setProperty("--accent-bright", mixHexColors(accent, "#ffffff", 0.28));
        rootStyle.setProperty("--accent-soft", mixHexColors(accent, "#ffffff", 0.55));
      } else {
        rootStyle.removeProperty("--accent");
        rootStyle.removeProperty("--accent-bright");
        rootStyle.removeProperty("--accent-soft");
      }

      const headerBg = /^#[0-9a-f]{6}$/i.test(String(branding.header_bg || "").trim())
        ? String(branding.header_bg).trim()
        : "";
      if (headerBg) {
        rootStyle.setProperty("--bg-header", headerBg);
        rootStyle.setProperty("--bg-bar", mixHexColors(headerBg, "#ffffff", 0.04));
      } else {
        rootStyle.removeProperty("--bg-header");
        rootStyle.removeProperty("--bg-bar");
      }
    }
  }

  function getAnalystTheme() {
    const Themes = window.SOCLensThemes;
    const raw = readStorage(ANALYST_THEME_STORAGE_KEY, "default");
    if (Themes && typeof Themes.getTheme === "function") {
      return Themes.getTheme(raw).id;
    }
    return String(raw || "default");
  }

  function persistLocalUiPrefs(updates) {
    if (!API || typeof API.apiFetch !== "function") return;
    API.apiFetch("/api/ui-prefs", {
      method: "POST",
      body: updates || {},
    }).catch(function () {});
  }

  function getChatVisibilityPrefs() {
    return {
      showThinking: Boolean(shellState.chatShowThinking),
      showTools: Boolean(shellState.chatShowTools),
      showMatchedFindings: Boolean(shellState.chatShowMatchedFindings),
    };
  }

  function setChatVisibilityPrefs(updates, opts) {
    const u = updates && typeof updates === "object" ? updates : {};
    const o = opts || {};
    const persistBody = {};
    let changed = false;

    for (const spec of CHAT_VISIBILITY_SPECS) {
      const candidate = u[spec.propKey] !== undefined ? u[spec.propKey] : u[spec.prefKey];
      if (typeof candidate === "boolean") {
        if (shellState[spec.stateKey] !== candidate) changed = true;
        shellState[spec.stateKey] = candidate;
        writeStorage(spec.storageKey, candidate ? "true" : "false");
        persistBody[spec.prefKey] = candidate;
      }
    }

    const prefs = getChatVisibilityPrefs();
    if (!o.skipPersist && Object.keys(persistBody).length > 0) {
      persistLocalUiPrefs(persistBody);
    }
    if (!o.skipBroadcast && changed && API && typeof API.broadcastSync === "function") {
      API.broadcastSync("view_sync", {
        kind: "chat_visibility_updated",
        chat_show_thinking: prefs.showThinking,
        chat_show_tools: prefs.showTools,
        chat_show_matched_findings: prefs.showMatchedFindings,
      });
    }
    window.dispatchEvent(new CustomEvent("soclens:chat_visibility_updated", { detail: prefs }));
    for (const handler of registry.values()) {
      if (handler && typeof handler.onChatVisibilityChange === "function") {
        try {
          handler.onChatVisibilityChange(prefs);
        } catch (_err) {}
      }
    }
    return prefs;
  }

  function applyLocalUiPrefs(prefs) {
    if (!prefs || typeof prefs !== "object") return;
    if (typeof prefs.analyst_theme === "string" && prefs.analyst_theme) {
      setAnalystTheme(prefs.analyst_theme, { skipPersist: true });
    }
    if (prefs.nav_layout === "vertical" || prefs.nav_layout === "horizontal") {
      setNavLayout(prefs.nav_layout, { skipPersist: true });
    }
    if (typeof prefs.nav_vertical_open === "boolean") {
      shellState.navVerticalOpen = prefs.nav_vertical_open;
      writeStorage(NAV_VERTICAL_OPEN_STORAGE_KEY, prefs.nav_vertical_open ? "true" : "false");
      applyNavLayout();
    }
    setChatVisibilityPrefs(prefs, { skipPersist: true, skipBroadcast: true });
  }

  function setAnalystTheme(themeId, opts) {
    const Themes = window.SOCLensThemes;
    const resolvedId = (Themes && typeof Themes.getTheme === "function")
      ? Themes.getTheme(themeId).id
      : String(themeId || "default");
    writeStorage(ANALYST_THEME_STORAGE_KEY, resolvedId);
    if (Themes && typeof Themes.applyTheme === "function") {
      Themes.applyTheme(resolvedId);
    }
    if (shellState.branding) {
      applyBranding(shellState.branding);
    }
    if (!opts || !opts.skipPersist) {
      persistLocalUiPrefs({ analyst_theme: resolvedId });
    }
    return resolvedId;
  }

  function renderTopbarUserKeyPill(status) {
    const btn = document.getElementById("topbarUserKeyBtn");
    const txt = document.getElementById("topbarUserKeyText");
    if (!btn || !txt) return;
    const st = status || shellState.status || {};
    const unlocked = Boolean(st.user_unlocked);
    const runtimeUnlocked = Boolean(st.runtime_user_unlocked);
    const hasProfiles = Boolean(st.any_user_password_configured) || (Array.isArray(st.known_user_profiles) && st.known_user_profiles.length > 0);
    const uid = String(st.user_analyst_id || st.runtime_user_analyst_id || st.analyst_id || "").trim();
    const credsActive = st.personal_credentials_active || {};
    const activeCount = ["splunk_es", "sentinelone", "recorded_future"].filter(function (k) {
      return Boolean(credsActive[k]);
    }).length;

    btn.classList.remove("sl-hidden", "unlocked");
    if (unlocked || runtimeUnlocked) {
      btn.classList.add("unlocked");
      if (activeCount > 0) {
        txt.textContent = "Keys Active" + (uid ? (" (" + uid + ")") : "");
        btn.title = "Personal API keys unlocked and active (" + activeCount + "/3 platforms ready) — click to manage in User Settings (Alt+3).";
      } else {
        txt.textContent = "Profile Unlocked (0 Keys)";
        btn.title = "User Profile unlocked, but no personal API keys are active for this profile — click to add keys in User Settings (Alt+3).";
      }
      return;
    }
    if (hasProfiles) {
      txt.textContent = "Keys Locked • Unlock";
      btn.title = "Personal Splunk ES, SentinelOne, and Recorded Future keys are encrypted in DB. Click to unlock for this session.";
      return;
    }
    txt.textContent = "Set Personal Keys";
    btn.title = "Configure a User Profile and personal API keys for Assign to Self, Notes & Closing.";
  }

  function applyStatusPayload(status) {
    if (!status || typeof status !== "object") return;
    shellState.status = Object.assign({}, shellState.status, status);
    try { renderTopbarUserKeyPill(shellState.status); } catch (_err) {}

    if (typeof status.admin_enabled === "boolean") {
      shellState.adminEnabled = status.admin_enabled;
    }
    if (typeof status.tier2_enabled === "boolean") {
      shellState.tier2Enabled = status.tier2_enabled;
    }
    if (typeof status.dry_run === "boolean") {
      shellState.dryRun = status.dry_run;
    }
    if (typeof status.mock_isolation_active === "boolean") {
      shellState.mockIsolationActive = status.mock_isolation_active;
    }
    if (typeof status.ai_kill_switch_active === "boolean") {
      shellState.killSwitchActive = status.ai_kill_switch_active;
    }
    if (typeof status.learning_mode === "string" && status.learning_mode) {
      shellState.learningMode = status.learning_mode;
    }
    const prevProfileName = String(shellState.profileName || "");
    if (typeof status.profile_name === "string" && status.profile_name) {
      shellState.profileName = status.profile_name;
    }
    const profileChanged = Boolean(
      prevProfileName && shellState.profileName && prevProfileName !== shellState.profileName
    );
    if (typeof status.dialect === "string" && status.dialect) {
      shellState.dialect = status.dialect;
    }
    if (typeof status.workstation_id === "string") {
      shellState.workstationId = status.workstation_id;
    }
    if (typeof status.version === "string" && status.version) {
      shellState.version = status.version;
    }
    if (status.branding && typeof status.branding === "object") {
      applyBranding(status.branding);
    } else if (shellState.version) {
      document.title = "SOCLens v" + shellState.version + " — SOC Triage, Hunt & Governance Workbench";
    }
    if (!uiPrefsHydrated && status.ui_prefs && typeof status.ui_prefs === "object") {
      uiPrefsHydrated = true;
      applyLocalUiPrefs(status.ui_prefs);
    }

    const prevTzSig = shellState.timezone + "|" + shellState.timezoneIana + "|" + shellState.timezoneOffsetMinutes;
    if (typeof status.timezone === "string" && status.timezone) {
      shellState.timezone = status.timezone;
    }
    if (typeof status.timezone_label === "string" && status.timezone_label) {
      shellState.timezoneLabel = status.timezone_label;
    }
    if (typeof status.timezone_iana === "string") {
      shellState.timezoneIana = status.timezone_iana;
    }
    if (typeof status.timezone_offset_minutes === "number" && Number.isFinite(status.timezone_offset_minutes)) {
      shellState.timezoneOffsetMinutes = status.timezone_offset_minutes;
    }
    if (Array.isArray(status.timezone_choices) && status.timezone_choices.length > 0) {
      shellState.timezoneChoices = status.timezone_choices;
    }
    const nextTzSig = shellState.timezone + "|" + shellState.timezoneIana + "|" + shellState.timezoneOffsetMinutes;
    const tzChanged = nextTzSig !== prevTzSig;
    renderTopbarClock();

    const prevIdSig = shellState.analystId + "|" + shellState.analystCanonicalId + "|" + shellState.analystSource + "|" + String(shellState.isWindowsAd);
    if (typeof status.analyst_id === "string") {
      shellState.analystId = status.analyst_id;
    }
    if (typeof status.analyst_canonical_id === "string" || typeof status.canonical_id === "string") {
      shellState.analystCanonicalId = String(status.analyst_canonical_id != null ? status.analyst_canonical_id : status.canonical_id);
    }
    if (typeof status.analyst_source === "string" || typeof status.source === "string") {
      shellState.analystSource = String(status.analyst_source != null ? status.analyst_source : status.source);
    }
    if (typeof status.is_windows_ad === "boolean") {
      shellState.isWindowsAd = status.is_windows_ad;
    }
    if (typeof status.analyst_auto_id === "string" || typeof status.auto_detected_id === "string") {
      shellState.analystAutoId = String(status.analyst_auto_id != null ? status.analyst_auto_id : status.auto_detected_id);
    }
    if (typeof status.analyst_auto_source === "string" || typeof status.auto_source === "string") {
      shellState.analystAutoSource = String(status.analyst_auto_source != null ? status.analyst_auto_source : status.auto_source);
    }
    if (typeof status.analyst_needs_setup === "boolean" || typeof status.needs_manual_config === "boolean") {
      shellState.analystNeedsSetup = Boolean(status.analyst_needs_setup != null ? status.analyst_needs_setup : status.needs_manual_config);
    }
    const nextIdSig = shellState.analystId + "|" + shellState.analystCanonicalId + "|" + shellState.analystSource + "|" + String(shellState.isWindowsAd);
    const idChanged = nextIdSig !== prevIdSig;
    renderTopbarAnalyst();
    if (idChanged) {
      window.dispatchEvent(new CustomEvent("soclens:identity_updated", { detail: getAnalystIdentity() }));
    }
    if (profileChanged) {
      window.dispatchEvent(
        new CustomEvent("soclens:profile_changed", {
          detail: {
            previousProfile: prevProfileName,
            profileName: shellState.profileName,
            status: shellState.status,
          },
        })
      );
    }

    const verEl = document.getElementById("sl-version-badge");
    if (verEl) verEl.textContent = "v" + shellState.version;

    const profEl = document.getElementById("sl-profile-badge");
    if (profEl) {
      const dryTxt = shellState.dryRun ? " • DRY-RUN" : "";
      const mockTxt = shellState.mockIsolationActive ? " • MOCK LAB" : "";
      profEl.textContent = shellState.profileName + " • " + shellState.dialect + dryTxt + mockTxt;
    }

    const adminBadge = document.getElementById("adminNavBadge");
    if (adminBadge) {
      if (shellState.adminEnabled) {
        adminBadge.textContent = "ADMIN ON";
        adminBadge.classList.remove("off");
      } else if (shellState.tier2Enabled) {
        adminBadge.textContent = "TIER 2 ON";
        adminBadge.classList.remove("off");
      } else {
        adminBadge.textContent = "ADMIN LOCKED";
        adminBadge.classList.add("off");
      }
    }

    const navLogsBtn = document.getElementById("navLogs");
    if (navLogsBtn) {
      navLogsBtn.style.display = shellState.adminEnabled ? "" : "none";
    }
    if (!shellState.adminEnabled && shellState.activeView === "logs") {
      switchView("free-chat");
    }

    const ksBtn = document.getElementById("killSwitchBtn");
    if (ksBtn) {
      ksBtn.textContent = "AI Kill Switch: " + (shellState.killSwitchActive ? "ENGAGED" : "OFF");
      ksBtn.classList.toggle("engaged", shellState.killSwitchActive);
    }

    const ksBanner = document.getElementById("killSwitchBanner");
    if (ksBanner) {
      ksBanner.classList.toggle("visible", shellState.killSwitchActive);
    }
    const ksResumeBtn = document.getElementById("killSwitchResumeBtn");
    if (ksResumeBtn) {
      ksResumeBtn.disabled = !shellState.adminEnabled;
      ksResumeBtn.title = shellState.adminEnabled
        ? "Disengage AI Kill Switch and resume AI"
        : "Admin Mode required to resume AI";
    }

    if (typeof status.pending_knowledge_count === "number") {
      updateNavBadges({ knowledgePending: status.pending_knowledge_count });
    }

    for (const handler of registry.values()) {
      if (profileChanged && handler && typeof handler.onProfileChange === "function") {
        try {
          handler.onProfileChange(shellState.profileName, shellState.status);
        } catch (_err) {}
      }
      if (tzChanged && handler && typeof handler.onTimezoneChange === "function") {
        try {
          handler.onTimezoneChange(getTimezoneLabel(), shellState.status);
        } catch (_err) {}
      }
      if (idChanged && handler && typeof handler.onIdentityChange === "function") {
        try {
          handler.onIdentityChange(getAnalystIdentity(), shellState.status);
        } catch (_err) {}
      }
      if (handler && typeof handler.onStatus === "function") {
        try {
          handler.onStatus(shellState.status);
        } catch (_err) {}
      }
    }
  }

  function notifyViews(eventType, data) {
    for (const handler of registry.values()) {
      if (handler && typeof handler.onStreamEvent === "function") {
        try {
          handler.onStreamEvent(eventType, data);
        } catch (_err) {}
      }
    }
  }

  function ensureViewInit(viewId) {
    if (initializedViews.has(viewId)) return;
    const handler = registry.get(viewId);
    if (!handler) return;
    initializedViews.add(viewId);
    const fn = typeof handler.init === "function"
      ? handler.init
      : (typeof handler.mount === "function" ? handler.mount : null);
    if (fn) {
      try {
        fn.call(handler, window.SOCLensShell);
      } catch (_err) {}
    }
  }

  function applyNavLayout() {
    const shell = document.getElementById("slAppShell");
    const topbar = document.getElementById("sl-topbar");
    const appBody = document.getElementById("slAppBody");
    const appContent = document.getElementById("slAppContent");
    const mainNav = document.getElementById("slMainNav");
    const brandGroup = topbar ? topbar.querySelector(".brand-group") : null;
    const menuBtn = document.getElementById("navMenuToggleBtn");
    const orientBtn = document.getElementById("navOrientationToggleBtn");
    const orientLabel = document.getElementById("navOrientationLabel");
    const orientIcon = document.getElementById("navOrientationIcon");
    const activePill = document.getElementById("navActiveViewPill");

    const isVertical = shellState.navLayout === "vertical";
    const isOpen = isVertical && Boolean(shellState.navVerticalOpen);

    if (shell) {
      shell.classList.toggle("nav-vertical", isVertical);
      shell.classList.toggle("nav-vertical-open", isOpen);
    }

    if (mainNav) {
      if (isVertical && appBody && appContent && mainNav.parentElement !== appBody) {
        appBody.insertBefore(mainNav, appContent);
      } else if (!isVertical && topbar && brandGroup && mainNav.parentElement !== topbar) {
        topbar.insertBefore(mainNav, brandGroup.nextSibling);
      }
    }

    if (menuBtn) {
      menuBtn.classList.toggle("sl-hidden", !isVertical);
      menuBtn.classList.toggle("open", isOpen);
      menuBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");
      menuBtn.title = isOpen ? "Close navigation menu" : "Expand navigation menu";
    }

    if (activePill) {
      activePill.classList.toggle("sl-hidden", !isVertical);
      const viewMeta = VIEW_NAV_MAP[shellState.activeView];
      if (viewMeta && viewMeta.label) {
        activePill.textContent = viewMeta.label;
      }
    }

    if (orientLabel) {
      orientLabel.textContent = isVertical ? "Horizontal" : "Vertical";
    }
    if (orientBtn) {
      orientBtn.title = isVertical
        ? "Switch navigation tabs to Horizontal Top Bar"
        : "Switch navigation tabs to Collapsible Vertical Menu";
    }
    if (orientIcon) {
      orientIcon.innerHTML = isVertical
        ? '<rect x="1.5" y="2.5" width="13" height="11" rx="1.8" stroke="currentColor" stroke-width="1.4"/><path d="M1.5 6h13" stroke="currentColor" stroke-width="1.4"/>'
        : '<rect x="1.5" y="2.5" width="13" height="11" rx="1.8" stroke="currentColor" stroke-width="1.4"/><path d="M5.5 2.5v11" stroke="currentColor" stroke-width="1.4"/>';
    }
  }

  function setNavLayout(layout, opts) {
    const next = layout === "vertical" ? "vertical" : "horizontal";
    shellState.navLayout = next;
    writeStorage(NAV_LAYOUT_STORAGE_KEY, next);
    applyNavLayout();
    if (!opts || !opts.skipPersist) {
      persistLocalUiPrefs({ nav_layout: next });
    }
    window.dispatchEvent(new CustomEvent("soclens:nav_layout_updated", { detail: { navLayout: next } }));
  }

  function toggleVerticalNav(forceOpen) {
    if (shellState.navLayout !== "vertical") return;
    const next = typeof forceOpen === "boolean" ? forceOpen : !shellState.navVerticalOpen;
    shellState.navVerticalOpen = next;
    writeStorage(NAV_VERTICAL_OPEN_STORAGE_KEY, next ? "true" : "false");
    applyNavLayout();
    persistLocalUiPrefs({ nav_vertical_open: next });
  }

  const HASH_VIEW_ALIASES = {
    "free-chat": "free-chat",
    "chat": "free-chat",
    "hunt": "free-chat",
    "queue-chat": "queue-chat",
    "queue": "queue-chat",
    "settings": "settings",
    "admin": "admin",
    "logs": "logs",
    "knowledge": "knowledge",
  };

  function resolveViewFromHash() {
    const raw = String(window.location.hash || "").replace(/^#+/, "").trim();
    if (!raw || raw.includes("token=")) return "";
    if (HASH_VIEW_ALIASES[raw]) return HASH_VIEW_ALIASES[raw];
    try {
      const params = new URLSearchParams(raw);
      const v = String(params.get("view") || "").trim().toLowerCase();
      if (HASH_VIEW_ALIASES[v]) return HASH_VIEW_ALIASES[v];
    } catch (_err) {}
    return "";
  }

  function syncUrlHashForView(viewId) {
    try {
      if (window.history && typeof window.history.replaceState === "function") {
        const curHash = String(window.location.hash || "");
        if (curHash.includes("token=")) return;
        const nextHash = "#view=" + encodeURIComponent(viewId);
        if (curHash !== nextHash) {
          window.history.replaceState(null, "", window.location.pathname + window.location.search + nextHash);
        }
      }
    } catch (_err) {}
  }

  function switchView(viewId, payload) {
    if (!VIEW_NAV_MAP[viewId]) return;
    if (viewId === "logs" && !shellState.adminEnabled) {
      showToast("Expanded Logs is only available in Admin Mode.");
      return;
    }
    shellState.activeView = viewId;
    syncUrlHashForView(viewId);
    if (window.SOCLensUIAudit && typeof window.SOCLensUIAudit.trackNavigation === "function") {
      window.SOCLensUIAudit.trackNavigation(viewId, payload);
    }
    if (payload !== undefined && payload !== null) {
      pendingPivots[viewId] = payload;
    }

    for (const [k, ids] of Object.entries(VIEW_NAV_MAP)) {
      const sec = document.getElementById(ids.secId);
      const nav = document.getElementById(ids.navId);
      if (sec) sec.classList.toggle("active", k === viewId);
      if (nav) nav.classList.toggle("active", k === viewId);
    }

    const activePill = document.getElementById("navActiveViewPill");
    if (activePill && VIEW_NAV_MAP[viewId] && VIEW_NAV_MAP[viewId].label) {
      activePill.textContent = VIEW_NAV_MAP[viewId].label;
    }
    if (shellState.navLayout === "vertical" && shellState.navVerticalOpen && window.innerWidth <= 960) {
      toggleVerticalNav(false);
    }

    ensureViewInit(viewId);
    const handler = registry.get(viewId);
    if (handler) {
      const showFn = typeof handler.onShow === "function"
        ? handler.onShow
        : (typeof handler.activate === "function" ? handler.activate : null);
      if (showFn) {
        const pivotPayload = consumePendingPivot(viewId);
        try {
          showFn.call(handler, pivotPayload);
        } catch (_err) {}
      }
    }
  }

  function consumePendingPivot(viewId) {
    const p = Object.prototype.hasOwnProperty.call(pendingPivots, viewId)
      ? pendingPivots[viewId]
      : null;
    delete pendingPivots[viewId];
    return p;
  }

  function closeConfirmModal(accepted) {
    const bd = document.getElementById("slConfirmBackdrop");
    if (bd) bd.classList.remove("open");
    const resolve = confirmResolver;
    confirmResolver = null;
    confirmStep = 1;
    if (typeof resolve === "function") {
      resolve(Boolean(accepted));
    }
  }

  function confirmDouble(title, description, dangerLabel) {
    const bd = document.getElementById("slConfirmBackdrop");
    const titleEl = document.getElementById("slConfirmTitle");
    const bodyEl = document.getElementById("slConfirmBody");
    const stepBadge = document.getElementById("slConfirmStepBadge");
    const actBtn = document.getElementById("slConfirmActionBtn");
    const hintEl = document.getElementById("slConfirmHint");

    if (!bd || !titleEl || !bodyEl || !stepBadge || !actBtn) {
      return Promise.resolve(false);
    }

    if (typeof confirmResolver === "function") {
      confirmResolver(false);
    }

    confirmStep = 1;
    confirmDangerLabel = String(dangerLabel || "Confirm Action");
    titleEl.textContent = String(title || "Confirm High-Impact Action");
    bodyEl.textContent = String(description || "Proceed with this operation?");
    stepBadge.textContent = "STEP 1 / 2";
    stepBadge.className = "sev-pill sev-Medium";
    actBtn.textContent = "Continue (Step 1)";
    actBtn.className = "btn btn-sm btn-warn";
    if (hintEl) hintEl.textContent = "Step 1 of 2: Review action scope before final execution.";
    bd.classList.add("open");

    return new Promise(function (resolve) {
      confirmResolver = resolve;
    });
  }

  function setupConfirmModalListeners() {
    const bd = document.getElementById("slConfirmBackdrop");
    const closeBtn = document.getElementById("slConfirmCloseBtn");
    const cancelBtn = document.getElementById("slConfirmCancelBtn");
    const actBtn = document.getElementById("slConfirmActionBtn");
    const stepBadge = document.getElementById("slConfirmStepBadge");
    const hintEl = document.getElementById("slConfirmHint");

    if (bd) {
      bd.addEventListener("click", function (ev) {
        if (ev.target === bd) closeConfirmModal(false);
      });
    }
    if (closeBtn) closeBtn.addEventListener("click", function () { closeConfirmModal(false); });
    if (cancelBtn) cancelBtn.addEventListener("click", function () { closeConfirmModal(false); });
    if (actBtn) {
      actBtn.addEventListener("click", function () {
        if (confirmStep === 1) {
          confirmStep = 2;
          if (stepBadge) {
            stepBadge.textContent = "STEP 2 / 2";
            stepBadge.className = "sev-pill sev-Critical";
          }
          actBtn.textContent = confirmDangerLabel;
          actBtn.className = "btn btn-sm btn-danger";
          if (hintEl) hintEl.textContent = "Step 2 of 2: Click again to confirm execution.";
        } else {
          closeConfirmModal(true);
        }
      });
    }
  }

  let _userUnlockPendingSuccess = null;
  let _userUnlockPendingDismiss = null;
  let _userUnlockWired = false;

  function closeUserUnlockModal(dismissed) {
    const bd = document.getElementById("userUnlockBackdrop");
    if (bd) bd.classList.remove("open");
    const errEl = document.getElementById("userUnlockErrMsg");
    if (errEl) {
      errEl.textContent = "";
      errEl.classList.add("sl-hidden");
    }
    const pwInp = document.getElementById("userUnlockPassInp");
    if (pwInp) pwInp.value = "";
    const cb = _userUnlockPendingDismiss;
    _userUnlockPendingSuccess = null;
    _userUnlockPendingDismiss = null;
    if (dismissed && typeof cb === "function") {
      try { cb(); } catch (_err) {}
    }
  }

  async function submitUserUnlockModal() {
    const idInp = document.getElementById("userUnlockAnalystInp");
    const pwInp = document.getElementById("userUnlockPassInp");
    const errEl = document.getElementById("userUnlockErrMsg");
    const subBtn = document.getElementById("userUnlockSubmitBtn");
    const aid = String(idInp ? idInp.value : "").trim();
    const pw = String(pwInp ? pwInp.value : "");
    if (!aid || !pw) {
      if (errEl) {
        errEl.textContent = "Analyst ID and user password are required.";
        errEl.classList.remove("sl-hidden");
      }
      return;
    }
    if (subBtn) subBtn.disabled = true;
    if (errEl) errEl.classList.add("sl-hidden");
    try {
      const profRes = await API.apiFetch("/api/user/auth/unlock", {
        method: "POST",
        body: { analyst_id: aid, password: pw },
      });
      if (pwInp) pwInp.value = "";
      try {
        window.sessionStorage && window.sessionStorage.removeItem("soclens_user_unlock_dismissed");
      } catch (_err) {}
      const quickStatus = {
        user_unlocked: Boolean(profRes && profRes.user_unlocked !== undefined ? profRes.user_unlocked : true),
        user_analyst_id: (profRes && profRes.analyst_id) || aid,
        runtime_user_unlocked: Boolean(profRes && profRes.runtime_user_unlocked !== undefined ? profRes.runtime_user_unlocked : true),
        runtime_user_analyst_id: (profRes && profRes.runtime_user_analyst_id) || aid,
        analyst_id: (profRes && profRes.analyst_id) || aid,
        known_user_profiles: Array.isArray(profRes && profRes.known_user_profiles) ? profRes.known_user_profiles : undefined,
        any_user_password_configured: (profRes && typeof profRes.any_user_password_configured === "boolean") ? profRes.any_user_password_configured : undefined,
        personal_credentials_active: (profRes && profRes.personal_credentials_active) ? profRes.personal_credentials_active : undefined,
      };
      applyStatusPayload(quickStatus);
      const st = quickStatus;
      API.apiFetch("/api/status").then(applyStatusPayload).catch(function () {});
      try {
        window.dispatchEvent(new CustomEvent("soclens:user_unlocked", { detail: { analyst_id: aid, profile: profRes, status: st } }));
      } catch (_err) {}
      const activeCnt = profRes && profRes.personal_credentials_active
        ? Object.values(profRes.personal_credentials_active).filter(Boolean).length
        : 0;
      showToast("Unlocked personal keys for '" + aid + "'" + (activeCnt ? (" (" + activeCnt + " platform(s) active)") : "") + ".");
      const okCb = _userUnlockPendingSuccess;
      closeUserUnlockModal(false);
      if (typeof okCb === "function") {
        await okCb(profRes, st);
      }
    } catch (err) {
      if (errEl) {
        errEl.textContent = (err && err.message) ? err.message : "Failed to unlock User Profile.";
        errEl.classList.remove("sl-hidden");
      }
    } finally {
      if (subBtn) subBtn.disabled = false;
    }
  }

  function ensureUserUnlockModalWired() {
    if (_userUnlockWired) return;
    _userUnlockWired = true;
    const closeBtn = document.getElementById("userUnlockCloseBtn");
    const skipBtn = document.getElementById("userUnlockSkipBtn");
    const settingsBtn = document.getElementById("userUnlockOpenSettingsBtn");
    const subBtn = document.getElementById("userUnlockSubmitBtn");
    const pwInp = document.getElementById("userUnlockPassInp");
    const idInp = document.getElementById("userUnlockAnalystInp");
    const profSel = document.getElementById("userUnlockProfileSel");
    const bd = document.getElementById("userUnlockBackdrop");

    if (closeBtn) closeBtn.addEventListener("click", function () { closeUserUnlockModal(true); });
    if (skipBtn) skipBtn.addEventListener("click", function () { closeUserUnlockModal(true); });
    if (bd) {
      bd.addEventListener("click", function (ev) {
        if (ev.target === bd) closeUserUnlockModal(true);
      });
    }
    if (settingsBtn) {
      settingsBtn.addEventListener("click", function () {
        closeUserUnlockModal(false);
        switchView("settings", { category: "user_credentials" });
      });
    }
    if (profSel && idInp) {
      profSel.addEventListener("change", function () {
        if (profSel.value) idInp.value = profSel.value;
      });
    }
    if (subBtn) subBtn.addEventListener("click", submitUserUnlockModal);
    [idInp, pwInp].forEach(function (elItem) {
      if (elItem) {
        elItem.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter") {
            ev.preventDefault();
            submitUserUnlockModal();
          } else if (ev.key === "Escape") {
            ev.preventDefault();
            closeUserUnlockModal(true);
          }
        });
      }
    });
  }

  function promptUserUnlock(opts) {
    const o = opts || {};
    ensureUserUnlockModalWired();
    const st = shellState.status || {};
    const bd = document.getElementById("userUnlockBackdrop");
    if (!bd) {
      switchView("settings", { category: "user_credentials" });
      return;
    }
    _userUnlockPendingSuccess = typeof o.onSuccess === "function" ? o.onSuccess : null;
    _userUnlockPendingDismiss = typeof o.onDismiss === "function" ? o.onDismiss : null;

    const msgEl = document.getElementById("userUnlockContextMsg");
    if (msgEl) {
      msgEl.textContent = o.message
        || "Your personal Splunk ES, SentinelOne, and Recorded Future API tokens are encrypted in the database per session. Enter your user password to unlock and activate them for Assign to Self, Notes, and Closing.";
    }
    const errEl = document.getElementById("userUnlockErrMsg");
    if (errEl) {
      errEl.textContent = "";
      errEl.classList.add("sl-hidden");
    }

    const profiles = Array.isArray(st.known_user_profiles) ? st.known_user_profiles : [];
    const pickWrap = document.getElementById("userUnlockProfilePickerWrap");
    const profSel = document.getElementById("userUnlockProfileSel");
    const idInp = document.getElementById("userUnlockAnalystInp");
    const pwInp = document.getElementById("userUnlockPassInp");

    const curId = String(o.analystId || st.user_analyst_id || st.runtime_user_analyst_id || st.analyst_id || "").trim();
    const matchingCur = profiles.find(function (p) {
      return String(p.analyst_id || "").toLowerCase() === curId.toLowerCase();
    });
    const pwProfiles = profiles.filter(function (p) { return Boolean(p.password_configured); });
    const defaultId = (matchingCur && matchingCur.analyst_id)
      || (pwProfiles.length === 1 ? pwProfiles[0].analyst_id : "")
      || curId;

    if (pickWrap && profSel) {
      if (profiles.length > 0) {
        profSel.innerHTML = "";
        profiles.forEach(function (p) {
          const opt = document.createElement("option");
          opt.value = p.analyst_id;
          opt.textContent = p.analyst_id + (p.display_name ? (" — " + p.display_name) : "") + (p.password_configured ? "" : " (no password)");
          if (String(p.analyst_id || "").toLowerCase() === String(defaultId || "").toLowerCase()) {
            opt.selected = true;
          }
          profSel.appendChild(opt);
        });
        pickWrap.classList.remove("sl-hidden");
      } else {
        pickWrap.classList.add("sl-hidden");
      }
    }
    if (idInp) idInp.value = defaultId;
    if (pwInp) pwInp.value = "";
    bd.classList.add("open");
    setTimeout(function () {
      if (pwInp) pwInp.focus();
    }, 30);
  }

  function registerCloseModalHandler(fn) {
    closeModalHandler = typeof fn === "function" ? fn : null;
  }

  function openCloseModal(itemOrKey, bulkIds) {
    if (typeof closeModalHandler === "function") {
      closeModalHandler(itemOrKey, bulkIds);
      return;
    }
    showToast("Close modal is initializing...");
  }

  function setQueueItems(items) {
    shellState.queueItems = Array.isArray(items) ? items.slice() : [];
  }

  function getQueueItems() {
    return shellState.queueItems.slice();
  }

  function findQueueItem(idOrKey) {
    const needle = String(idOrKey || "").trim();
    if (!needle) return null;
    return shellState.queueItems.find(function (it) {
      return it.id === needle || it.event_key === needle || it.native_id === needle;
    }) || null;
  }

  async function toggleKillSwitch(targetActive) {
    const nextVal = typeof targetActive === "boolean" ? targetActive : !shellState.killSwitchActive;
    if (!nextVal && !shellState.adminEnabled) {
      showToast("Only Admins can disengage the AI Kill Switch and resume AI. Unlock Admin Mode (Alt+4).");
      return;
    }
    try {
      const res = await API.apiFetch("/api/ai/kill-switch", {
        method: "POST",
        body: { active: nextVal },
      });
      applyStatusPayload({ ai_kill_switch_active: Boolean(res.ai_kill_switch_active) });
      API.broadcastSync("kill_switch", {
        ai_kill_switch_active: Boolean(res.ai_kill_switch_active),
      });
      showToast(res.ai_kill_switch_active
        ? "AI Kill Switch ENGAGED — active AI runs halted."
        : "AI Kill Switch disengaged — AI tools resumed.");
    } catch (err) {
      showToast("Kill Switch update failed: " + err.message);
    }
  }

  let refreshInFlight = false;

  async function refreshCurrentView(opts) {
    const o = opts || {};
    if (o.fullReload) {
      window.location.reload();
      return;
    }
    if (refreshInFlight) return;
    refreshInFlight = true;
    const force = o.force !== false;
    const btn = document.getElementById("topbarRefreshBtn");
    const lbl = document.getElementById("topbarRefreshLabel");
    if (btn) {
      btn.disabled = true;
      btn.classList.add("is-refreshing");
    }
    if (lbl) lbl.textContent = "Refreshing...";
    try {
      try {
        const status = await API.apiFetch("/api/status");
        applyStatusPayload(status);
      } catch (_err) {}

      ensureViewInit(shellState.activeView);
      const handler = registry.get(shellState.activeView);
      if (handler && typeof handler.onRefresh === "function") {
        await handler.onRefresh({ force: force });
      } else if (handler && typeof handler.onShow === "function") {
        await handler.onShow(null);
      }
      const viewMeta = VIEW_NAV_MAP[shellState.activeView];
      const viewLabel = (viewMeta && viewMeta.label) || "Page";
      showToast("Refreshed " + viewLabel);
    } catch (err) {
      showToast("Refresh failed: " + (err && err.message ? err.message : String(err)));
    } finally {
      refreshInFlight = false;
      if (btn) {
        btn.disabled = false;
        btn.classList.remove("is-refreshing");
      }
      if (lbl) lbl.textContent = "Refresh";
    }
  }

  let cmdPaletteSelectedIndex = 0;
  let cmdPaletteCurrentItems = [];

  function isEditableElement(el) {
    if (!el || typeof el !== "object") return false;
    const tag = String(el.tagName || "").toUpperCase();
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
    return Boolean(el.isContentEditable);
  }

  function isAnyModalOpen() {
    for (const id of ["slCommandPaletteBackdrop", "slShortcutsBackdrop", "slConfirmBackdrop", "closeModalBackdrop", "userUnlockBackdrop", "msAuthModalBackdrop"]) {
      const bd = document.getElementById(id);
      if (bd && bd.classList.contains("open")) return true;
    }
    return false;
  }

  function buildCommandPaletteEntries() {
    const entries = [
      { cat: "View", label: "Go to AI Threat Hunt", shortcut: "Alt+1", action: function () { switchView("free-chat"); } },
      { cat: "View", label: "Go to Queue & Closeout", shortcut: "Alt+2", action: function () { switchView("queue-chat"); } },
      { cat: "View", label: "Go to User Settings", shortcut: "Alt+3", action: function () { switchView("settings"); } },
      { cat: "View", label: "Go to Admin Workbench", shortcut: "Alt+4", action: function () { switchView("admin"); } },
      { cat: "View", label: "Go to SOC Knowledge", shortcut: "Alt+6", action: function () { switchView("knowledge"); } },
      { cat: "Action", label: "Force Refresh Active View", shortcut: "F5", action: function () { refreshCurrentView({ force: true }); } },
      { cat: "Action", label: "Run SOCLens Doctor Self-Diagnostics", shortcut: "Health", action: async function () {
          try {
            const rep = await API.apiFetch("/api/doctor");
            showToast("SOCLens Doctor: " + (rep.ok ? "HEALTHY" : "DEGRADED") + " (schema v" + (rep.schema_version || 2) + ", warnings=" + (rep.warnings || 0) + ")");
          } catch (err) {
            showToast("Doctor check failed: " + (err.message || err));
          }
        }
      },
      { cat: "Action", label: "Keyboard Shortcut Cheat Sheet", shortcut: "?", action: function () { openShortcutsModal(); } },
      { cat: "Action", label: "Toggle Navigation Orientation (Horizontal / Vertical)", shortcut: "Layout", action: function () { setNavLayout(shellState.navLayout === "vertical" ? "horizontal" : "vertical"); } },
      { cat: "Action", label: "Toggle AI Kill Switch", shortcut: "Safety", action: function () { toggleKillSwitch(); } },
    ];
    if (shellState.adminEnabled) {
      entries.splice(4, 0, { cat: "View", label: "Go to Expanded Logs", shortcut: "Alt+5", action: function () { switchView("logs"); } });
    }
    const themes = window.SOCLensThemes && typeof window.SOCLensThemes.listThemes === "function"
      ? window.SOCLensThemes.listThemes()
      : [];
    for (const th of themes) {
      entries.push({
        cat: "Theme",
        label: "Theme: " + (th.label || th.id),
        shortcut: th.group || "",
        action: function () {
          setAnalystTheme(th.id);
          showToast("Applied theme: " + (th.label || th.id));
        },
      });
    }
    return entries;
  }

  function renderCommandPaletteList(filterText) {
    const listEl = document.getElementById("slCommandPaletteList");
    if (!listEl) return;
    const q = String(filterText || "").trim().toLowerCase();
    const all = buildCommandPaletteEntries();
    cmdPaletteCurrentItems = q
      ? all.filter(function (it) { return (it.label + " " + it.cat + " " + (it.shortcut || "")).toLowerCase().includes(q); })
      : all;
    if (cmdPaletteSelectedIndex >= cmdPaletteCurrentItems.length) {
      cmdPaletteSelectedIndex = 0;
    }
    listEl.innerHTML = "";
    if (!cmdPaletteCurrentItems.length) {
      const empty = document.createElement("div");
      empty.style.cssText = "padding:12px;font-size:12px;color:var(--text-muted);";
      empty.textContent = "No matching commands.";
      listEl.appendChild(empty);
      return;
    }
    cmdPaletteCurrentItems.slice(0, 40).forEach(function (item, idx) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cmd-palette-item" + (idx === cmdPaletteSelectedIndex ? " active" : "");
      const left = document.createElement("span");
      const cat = document.createElement("span");
      cat.className = "cmd-palette-cat";
      cat.textContent = item.cat;
      const lbl = document.createElement("span");
      lbl.textContent = item.label;
      left.appendChild(cat);
      left.appendChild(lbl);
      btn.appendChild(left);
      if (item.shortcut) {
        const kbd = document.createElement("span");
        kbd.className = "kbd";
        kbd.textContent = item.shortcut;
        btn.appendChild(kbd);
      }
      btn.addEventListener("click", function () {
        closeCommandPalette();
        item.action();
      });
      listEl.appendChild(btn);
    });
  }

  function openCommandPalette() {
    const bd = document.getElementById("slCommandPaletteBackdrop");
    const inp = document.getElementById("slCommandPaletteInput");
    if (!bd) return;
    cmdPaletteSelectedIndex = 0;
    bd.classList.add("open");
    if (inp) {
      inp.value = "";
      renderCommandPaletteList("");
      setTimeout(function () { inp.focus(); }, 10);
    } else {
      renderCommandPaletteList("");
    }
  }

  function closeCommandPalette() {
    const bd = document.getElementById("slCommandPaletteBackdrop");
    if (bd) bd.classList.remove("open");
  }

  function openShortcutsModal() {
    const bd = document.getElementById("slShortcutsBackdrop");
    if (bd) bd.classList.add("open");
  }

  function closeShortcutsModal() {
    const bd = document.getElementById("slShortcutsBackdrop");
    if (bd) bd.classList.remove("open");
  }

  function setupPaletteAndShortcutModals() {
    const cpBd = document.getElementById("slCommandPaletteBackdrop");
    const cpInp = document.getElementById("slCommandPaletteInput");
    const cpClose = document.getElementById("slCommandPaletteCloseBtn");
    if (cpBd) {
      cpBd.addEventListener("click", function (ev) {
        if (ev.target === cpBd) closeCommandPalette();
      });
    }
    if (cpClose) cpClose.addEventListener("click", closeCommandPalette);
    if (cpInp) {
      cpInp.addEventListener("input", function () {
        cmdPaletteSelectedIndex = 0;
        renderCommandPaletteList(cpInp.value);
      });
      cpInp.addEventListener("keydown", function (ev) {
        const visibleCount = Math.min(40, cmdPaletteCurrentItems.length);
        if (ev.key === "ArrowDown" && visibleCount > 0) {
          ev.preventDefault();
          cmdPaletteSelectedIndex = (cmdPaletteSelectedIndex + 1) % visibleCount;
          renderCommandPaletteList(cpInp.value);
        } else if (ev.key === "ArrowUp" && visibleCount > 0) {
          ev.preventDefault();
          cmdPaletteSelectedIndex = (cmdPaletteSelectedIndex - 1 + visibleCount) % visibleCount;
          renderCommandPaletteList(cpInp.value);
        } else if (ev.key === "Enter" && visibleCount > 0) {
          ev.preventDefault();
          const chosen = cmdPaletteCurrentItems[cmdPaletteSelectedIndex];
          closeCommandPalette();
          if (chosen && typeof chosen.action === "function") chosen.action();
        } else if (ev.key === "Escape") {
          ev.preventDefault();
          closeCommandPalette();
        }
      });
    }
    const scBd = document.getElementById("slShortcutsBackdrop");
    const scClose = document.getElementById("slShortcutsCloseBtn");
    if (scBd) {
      scBd.addEventListener("click", function (ev) {
        if (ev.target === scBd) closeShortcutsModal();
      });
    }
    if (scClose) scClose.addEventListener("click", closeShortcutsModal);

    const topCpBtn = document.getElementById("topbarCmdPaletteBtn");
    if (topCpBtn) topCpBtn.addEventListener("click", openCommandPalette);
    const topScBtn = document.getElementById("topbarShortcutsBtn");
    if (topScBtn) topScBtn.addEventListener("click", openShortcutsModal);
  }

  function setupKeyboardShortcuts() {
    window.addEventListener("keydown", function (ev) {
      const key = String(ev.key || "");
      const lowKey = key.toLowerCase();

      if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && lowKey === "k") {
        ev.preventDefault();
        const cpBd = document.getElementById("slCommandPaletteBackdrop");
        if (cpBd && cpBd.classList.contains("open")) closeCommandPalette();
        else openCommandPalette();
        return;
      }

      if ((key === "F5" || ((ev.ctrlKey || ev.metaKey) && lowKey === "r")) && !ev.altKey) {
        if (ev.shiftKey) {
          return;
        }
        ev.preventDefault();
        refreshCurrentView({ force: true });
        return;
      }

      if (ev.altKey && !ev.ctrlKey && !ev.metaKey) {
        if (key === "1") { ev.preventDefault(); switchView("free-chat"); return; }
        if (key === "2") { ev.preventDefault(); switchView("queue-chat"); return; }
        if (key === "3") { ev.preventDefault(); switchView("settings"); return; }
        if (key === "4") { ev.preventDefault(); switchView("admin"); return; }
        if (key === "5") {
          ev.preventDefault();
          if (!shellState.adminEnabled) {
            showToast("Expanded Logs is only available in Admin Mode.");
            return;
          }
          switchView("logs");
          return;
        }
        if (key === "6") { ev.preventDefault(); switchView("knowledge"); return; }
      }

      if ((ev.ctrlKey || ev.metaKey) && lowKey === "enter") {
        const confirmBd = document.getElementById("slConfirmBackdrop");
        if (confirmBd && confirmBd.classList.contains("open")) {
          ev.preventDefault();
          const actBtn = document.getElementById("slConfirmActionBtn");
          if (actBtn) actBtn.click();
          return;
        }
        const closeBd = document.getElementById("closeModalBackdrop");
        if (closeBd && closeBd.classList.contains("open")) {
          ev.preventDefault();
          const cmSubmit = document.getElementById("cmSubmitBtn");
          if (cmSubmit && !cmSubmit.disabled) cmSubmit.click();
          return;
        }
        const activeHandler = registry.get(shellState.activeView);
        if (activeHandler && typeof activeHandler.onCtrlEnter === "function") {
          activeHandler.onCtrlEnter(ev);
        }
        return;
      }

      if (key === "Escape") {
        if (Ctx && typeof Ctx.close === "function") {
          Ctx.close();
        }
        const cpBd = document.getElementById("slCommandPaletteBackdrop");
        if (cpBd && cpBd.classList.contains("open")) {
          ev.preventDefault();
          closeCommandPalette();
          return;
        }
        const scBd = document.getElementById("slShortcutsBackdrop");
        if (scBd && scBd.classList.contains("open")) {
          ev.preventDefault();
          closeShortcutsModal();
          return;
        }
        const confirmBd = document.getElementById("slConfirmBackdrop");
        if (confirmBd && confirmBd.classList.contains("open")) {
          ev.preventDefault();
          closeConfirmModal(false);
          return;
        }
        const closeBd = document.getElementById("closeModalBackdrop");
        if (closeBd && closeBd.classList.contains("open")) {
          ev.preventDefault();
          closeBd.classList.remove("open");
          return;
        }
        if (shellState.navLayout === "vertical" && shellState.navVerticalOpen) {
          ev.preventDefault();
          toggleVerticalNav(false);
          return;
        }
        const activeHandler = registry.get(shellState.activeView);
        if (activeHandler && typeof activeHandler.onEscape === "function") {
          activeHandler.onEscape(ev);
        }
        return;
      }

      if (!ev.ctrlKey && !ev.metaKey && !ev.altKey && !isEditableElement(ev.target)) {
        if (key === "?") {
          ev.preventDefault();
          const scBd = document.getElementById("slShortcutsBackdrop");
          if (scBd && scBd.classList.contains("open")) closeShortcutsModal();
          else openShortcutsModal();
          return;
        }
        if (!isAnyModalOpen()) {
          const activeHandler = registry.get(shellState.activeView);
          if (activeHandler && typeof activeHandler.onKeyDown === "function") {
            activeHandler.onKeyDown(ev);
          }
        }
      }
    });
  }

  function showAuthError(msg) {
    const banner = document.getElementById("authErrorBanner");
    const textEl = document.getElementById("authErrorText");
    if (textEl) textEl.textContent = String(msg || "Authentication failed.");
    if (banner) banner.classList.remove("sl-hidden");
    showToast(String(msg || "Authentication failed."));
  }

  function formatElapsedClock(startedAtSec, nowMs) {
    const startNum = Number(startedAtSec || 0);
    if (!Number.isFinite(startNum) || startNum <= 0) return "00:00";
    const startMs = startNum > 1e12 ? startNum : startNum * 1000;
    const refMs = Number.isFinite(nowMs) ? nowMs : Date.now();
    const totalSec = Math.max(0, Math.floor((refMs - startMs) / 1000));
    const hrs = Math.floor(totalSec / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    const pad = function (n) { return (n < 10 ? "0" : "") + String(n); };
    return hrs > 0 ? (String(hrs) + ":" + pad(mins) + ":" + pad(secs)) : (pad(mins) + ":" + pad(secs));
  }

  function syncAiRunTicker() {
    const active = (shellState.aiRuns || []).filter(function (r) {
      return r && (r.is_active || r.status === "running" || r.status === "queued" || r.status === "cancelling");
    });
    if (active.length === 0) {
      if (aiRunTickerId !== null) {
        clearInterval(aiRunTickerId);
        aiRunTickerId = null;
      }
      return;
    }
    if (aiRunTickerId === null) {
      aiRunTickerId = setInterval(function () {
        if (aiPopoverOpen) renderTopbarActiveAi();
      }, 1000);
      if (aiRunTickerId && typeof aiRunTickerId.unref === "function") {
        aiRunTickerId.unref();
      }
    }
  }

  async function stopAiRunById(runId) {
    const cleanId = String(runId || "").trim();
    if (!cleanId) return null;
    try {
      const res = await API.apiFetch("/api/ai/runs/" + encodeURIComponent(cleanId) + "/stop", {
        method: "POST",
      });
      await refreshActiveAiRuns();
      return res;
    } catch (err) {
      showToast("Failed to stop AI run: " + (err ? err.message : "Error"));
      return null;
    }
  }

  function jumpToAiRun(run) {
    if (!run || typeof run !== "object") return;
    aiPopoverOpen = false;
    renderTopbarActiveAi();
    const sType = String(run.scope_type || "freeform").toLowerCase();
    const sId = String(run.scope_id || "");
    const subId = String(run.sub_id || "default") || "default";
    if (sType === "queue") {
      switchView("queue-chat", { focusKey: sId, chatId: subId, openPopout: true });
    } else {
      switchView("free-chat", { threadId: sId });
    }
  }

  function renderTopbarActiveAi() {
    const wrap = document.getElementById("topbarActiveAiWrap");
    const btn = document.getElementById("topbarActiveAiBtn");
    const txt = document.getElementById("topbarActiveAiText");
    const pop = document.getElementById("topbarActiveAiPopover");
    if (!wrap || !btn || !txt) return;
    const active = (shellState.aiRuns || []).filter(function (r) {
      return r && (r.is_active || r.status === "running" || r.status === "queued" || r.status === "cancelling");
    });
    syncAiRunTicker();
    if (active.length === 0) {
      wrap.classList.add("sl-hidden");
      aiPopoverOpen = false;
      if (pop) pop.classList.add("sl-hidden");
      btn.setAttribute("aria-expanded", "false");
      return;
    }
    wrap.classList.remove("sl-hidden");
    txt.textContent = "AI Active (" + active.length + ")";
    btn.setAttribute("aria-expanded", aiPopoverOpen ? "true" : "false");
    if (!pop) return;
    pop.classList.toggle("sl-hidden", !aiPopoverOpen);
    if (!aiPopoverOpen) return;

    pop.innerHTML = "";
    const head = document.createElement("div");
    head.style.cssText = "display:flex;justify-content:space-between;align-items:center;font-size:11.5px;color:var(--text-bright);font-weight:700;";
    head.textContent = "Running AI Sessions (" + active.length + ")";
    pop.appendChild(head);

    for (const r of active) {
      const card = document.createElement("div");
      card.className = "ai-pop-run-card";
      const rHead = document.createElement("div");
      rHead.className = "ai-pop-run-head";
      const titleSp = document.createElement("strong");
      titleSp.style.cssText = "overflow:hidden;text-overflow:ellipsis;white-space:nowrap;";
      const surf = r.scope_type === "queue" ? "Queue" : "Hunt";
      titleSp.textContent = surf + ": " + (r.scope_title || r.scope_id || "AI Chat");
      const timerSp = document.createElement("span");
      timerSp.className = "ai-active-run-timer";
      timerSp.textContent = formatElapsedClock(r.started_at);
      rHead.appendChild(titleSp);
      rHead.appendChild(timerSp);
      card.appendChild(rHead);

      const phaseEl = document.createElement("div");
      phaseEl.className = "ai-pop-run-phase";
      phaseEl.textContent = (r.provider ? (r.provider + " • ") : "") + (r.phase || "Running…");
      card.appendChild(phaseEl);

      const actRow = document.createElement("div");
      actRow.className = "ai-pop-run-actions";
      const metaSp = document.createElement("span");
      metaSp.style.cssText = "font-size:10px;color:var(--text-dim);";
      metaSp.textContent = (r.actor_id || "analyst") + (r.active_tool ? (" • tool: " + r.active_tool) : "");
      const btns = document.createElement("div");
      btns.style.cssText = "display:flex;gap:5px;";
      const jumpBtn = document.createElement("button");
      jumpBtn.type = "button";
      jumpBtn.className = "btn btn-xs btn-cyan";
      jumpBtn.textContent = "Open →";
      jumpBtn.addEventListener("click", function () { jumpToAiRun(r); });
      const stopBtn = document.createElement("button");
      stopBtn.type = "button";
      stopBtn.className = "btn btn-xs btn-danger";
      stopBtn.disabled = r.status === "cancelling";
      stopBtn.textContent = r.status === "cancelling" ? "Stopping…" : "Stop";
      stopBtn.addEventListener("click", function () { stopAiRunById(r.run_id); });
      btns.appendChild(jumpBtn);
      btns.appendChild(stopBtn);
      actRow.appendChild(metaSp);
      actRow.appendChild(btns);
      card.appendChild(actRow);
      pop.appendChild(card);
    }
  }

  let aiRunsRefreshInFlight = null;
  let aiRunsRefreshTimer = null;

  function applyAiRunStreamEvent(ev) {
    const raw = (ev && ev.run && typeof ev.run === "object") ? ev.run : ev;
    if (!raw || typeof raw !== "object") {
      scheduleRefreshActiveAiRuns();
      return;
    }
    const rProf = raw.profile_name ? String(raw.profile_name).trim() : "";
    if (rProf && shellState.profileName && rProf !== shellState.profileName) return;
    const rid = String(raw.run_id || "").trim();
    if (!rid) {
      scheduleRefreshActiveAiRuns();
      return;
    }
    const isActive = raw.action !== "deleted" && (
      typeof raw.is_active === "boolean"
        ? raw.is_active
        : (raw.status === "running" || raw.status === "queued" || raw.status === "cancelling")
    );
    const prevList = Array.isArray(shellState.aiRuns) ? shellState.aiRuns : [];
    const existing = prevList.find(function (x) { return x && String(x.run_id || "") === rid; }) || null;
    const nextList = prevList.filter(function (x) { return x && String(x.run_id || "") !== rid; });
    let needHydrateTitle = false;
    if (isActive) {
      const merged = Object.assign({}, existing || {}, raw, { is_active: true });
      if (!merged.scope_title) needHydrateTitle = true;
      nextList.unshift(merged);
    }
    shellState.aiRuns = nextList;
    renderTopbarActiveAi();
    if (needHydrateTitle) {
      scheduleRefreshActiveAiRuns();
    }
  }

  function scheduleRefreshActiveAiRuns() {
    if (aiRunsRefreshTimer !== null) return;
    aiRunsRefreshTimer = setTimeout(function () {
      aiRunsRefreshTimer = null;
      refreshActiveAiRuns();
    }, 300);
    if (aiRunsRefreshTimer && typeof aiRunsRefreshTimer.unref === "function") {
      aiRunsRefreshTimer.unref();
    }
  }

  async function refreshActiveAiRuns() {
    if (aiRunsRefreshInFlight) return aiRunsRefreshInFlight;
    aiRunsRefreshInFlight = (async function () {
      try {
        const res = await API.apiFetch("/api/ai/runs?active_only=1");
        if (res && res.ok && Array.isArray(res.runs)) {
          shellState.aiRuns = res.runs;
          renderTopbarActiveAi();
        }
      } catch (_err) {}
      return shellState.aiRuns;
    })();
    try {
      return await aiRunsRefreshInFlight;
    } finally {
      aiRunsRefreshInFlight = null;
    }
  }

  window.SOCLensViews = {
    register: function (id, handler) {
      if (!id || !handler) return;
      registry.set(String(id), handler);
    },
    get: function (id) {
      return registry.get(String(id)) || null;
    },
    list: function () {
      return Array.from(registry.keys());
    },
  };

  window.SOCLensShell = {
    getState: function () {
      return {
        activeView: shellState.activeView,
        status: Object.assign({}, shellState.status),
        adminEnabled: shellState.adminEnabled,
        tier2Enabled: shellState.tier2Enabled,
        dryRun: shellState.dryRun,
        killSwitchActive: shellState.killSwitchActive,
        learningMode: shellState.learningMode,
        profileName: shellState.profileName,
        dialect: shellState.dialect,
        workstationId: shellState.workstationId,
        version: shellState.version,
        timezone: shellState.timezone,
        timezoneLabel: getTimezoneLabel(),
        navLayout: shellState.navLayout,
        navVerticalOpen: shellState.navVerticalOpen,
        chatShowThinking: shellState.chatShowThinking,
        chatShowTools: shellState.chatShowTools,
        chatShowMatchedFindings: shellState.chatShowMatchedFindings,
      };
    },
    getStatus: function () {
      return Object.assign({}, shellState.status);
    },
    isKillSwitchActive: function () {
      return shellState.killSwitchActive;
    },
    isDryRun: function () {
      return shellState.dryRun;
    },
    isAdminEnabled: function () {
      return shellState.adminEnabled;
    },
    switchView: switchView,
    refreshCurrentView: refreshCurrentView,
    pendingPivots: pendingPivots,
    consumePendingPivot: consumePendingPivot,
    showToast: showToast,
    escapeHtml: escapeHtml,
    renderSafeMarkdown: renderSafeMarkdown,
    copyText: copyText,
    countLines: countLines,
    confirmDouble: confirmDouble,
    openCloseModal: openCloseModal,
    registerCloseModalHandler: registerCloseModalHandler,
    promptUserUnlock: promptUserUnlock,
    setQueueItems: setQueueItems,
    getQueueItems: getQueueItems,
    findQueueItem: findQueueItem,
    updateNavBadges: updateNavBadges,
    applyStatusPayload: applyStatusPayload,
    toggleKillSwitch: toggleKillSwitch,
    formatTimestamp: formatTimestamp,
    formatTimeOnly: formatTimeOnly,
    getTimezoneLabel: getTimezoneLabel,
    setDisplayTimezone: setDisplayTimezone,
    getAnalystIdentity: getAnalystIdentity,
    setAnalystIdentity: setAnalystIdentity,
    setNavLayout: setNavLayout,
    toggleVerticalNav: toggleVerticalNav,
    getAnalystTheme: getAnalystTheme,
    setAnalystTheme: setAnalystTheme,
    getChatVisibilityPrefs: getChatVisibilityPrefs,
    setChatVisibilityPrefs: setChatVisibilityPrefs,
    formatElapsedClock: formatElapsedClock,
    openCommandPalette: openCommandPalette,
    closeCommandPalette: closeCommandPalette,
    openShortcutsModal: openShortcutsModal,
    closeShortcutsModal: closeShortcutsModal,
    getActiveAiRuns: function () { return (shellState.aiRuns || []).slice(); },
    refreshAiRuns: refreshActiveAiRuns,
    stopAiRun: stopAiRunById,
    jumpToAiRun: jumpToAiRun,
    listThemes: function () {
      return window.SOCLensThemes ? window.SOCLensThemes.listThemes() : [];
    },
    getTabClientId: function () { return TAB_CLIENT_ID; },
  };

  async function bootstrap() {
    const initialHashView = resolveViewFromHash();
    setAnalystTheme(getAnalystTheme());
    setupConfirmModalListeners();
    setupPaletteAndShortcutModals();
    setupKeyboardShortcuts();
    window.addEventListener("hashchange", function () {
      const hv = resolveViewFromHash();
      if (hv && hv !== shellState.activeView) {
        switchView(hv);
      }
    });
    setupTopbarClockControls();
    setupTopbarAnalystControls();
    applyNavLayout();

    const orientBtn = document.getElementById("navOrientationToggleBtn");
    if (orientBtn) {
      orientBtn.addEventListener("click", function () {
        setNavLayout(shellState.navLayout === "vertical" ? "horizontal" : "vertical");
      });
    }
    const menuBtn = document.getElementById("navMenuToggleBtn");
    if (menuBtn) {
      menuBtn.addEventListener("click", function () {
        toggleVerticalNav();
      });
    }
    const vCloseBtn = document.getElementById("navVerticalCloseBtn");
    if (vCloseBtn) {
      vCloseBtn.addEventListener("click", function () {
        toggleVerticalNav(false);
      });
    }
    const vBackdrop = document.getElementById("verticalNavBackdrop");
    if (vBackdrop) {
      vBackdrop.addEventListener("click", function () {
        toggleVerticalNav(false);
      });
    }

    for (const [viewId, ids] of Object.entries(VIEW_NAV_MAP)) {
      const navBtn = document.getElementById(ids.navId);
      if (navBtn) {
        navBtn.addEventListener("click", function () {
          switchView(viewId);
        });
      }
    }

    const ksBtn = document.getElementById("killSwitchBtn");
    if (ksBtn) {
      ksBtn.addEventListener("click", function () {
        toggleKillSwitch();
      });
    }
    const topbarRefreshBtn = document.getElementById("topbarRefreshBtn");
    if (topbarRefreshBtn) {
      topbarRefreshBtn.addEventListener("click", function (ev) {
        refreshCurrentView({ force: true, fullReload: Boolean(ev && ev.shiftKey) });
      });
    }
    const ksResumeBtn = document.getElementById("killSwitchResumeBtn");
    if (ksResumeBtn) {
      ksResumeBtn.addEventListener("click", function () {
        toggleKillSwitch(false);
      });
    }

    try {
      const authData = await API.initAuth();
      if (authData && typeof authData.version === "string" && authData.version) {
        shellState.version = authData.version;
        const verEl = document.getElementById("sl-version-badge");
        if (verEl) verEl.textContent = "v" + authData.version;
      }
    } catch (err) {
      showAuthError("Session authentication failed: " + err.message);
      return;
    }

    try {
      const status = await API.apiFetch("/api/status");
      applyStatusPayload(status);
    } catch (err) {
      showToast("Status load warning: " + err.message);
    }

    const userKeyBtn = document.getElementById("topbarUserKeyBtn");
    const topAiBtn = document.getElementById("topbarActiveAiBtn");
    const topAiWrap = document.getElementById("topbarActiveAiWrap");
    if (topAiBtn) {
      topAiBtn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        aiPopoverOpen = !aiPopoverOpen;
        renderTopbarActiveAi();
      });
      document.addEventListener("click", function (ev) {
        if (aiPopoverOpen && topAiWrap && !topAiWrap.contains(ev.target)) {
          aiPopoverOpen = false;
          renderTopbarActiveAi();
        }
      });
    }
    if (userKeyBtn) {
      userKeyBtn.addEventListener("click", function () {
        const st = shellState.status || {};
        if (st.user_unlocked || st.runtime_user_unlocked) {
          switchView("settings", { category: "user_credentials" });
          return;
        }
        const hasProfiles = Boolean(st.any_user_password_configured) || (Array.isArray(st.known_user_profiles) && st.known_user_profiles.length > 0);
        if (hasProfiles) {
          promptUserUnlock();
        } else {
          switchView("settings", { category: "user_credentials" });
        }
      });
    }
    await checkAndLaunchOnboardingWizard();
    try {
      const st = shellState.status || {};
      renderTopbarUserKeyPill(st);
      const needsAutoUnlock = Boolean(
        st.storage_ok
        && st.any_user_password_configured
        && !st.user_unlocked
        && !st.runtime_user_unlocked
      );
      let dismissedOnce = false;
      try {
        dismissedOnce = window.sessionStorage && window.sessionStorage.getItem("soclens_user_unlock_dismissed") === "1";
      } catch (_err) {}
      if (needsAutoUnlock && !dismissedOnce) {
        promptUserUnlock({
          onDismiss: function () {
            try {
              window.sessionStorage && window.sessionStorage.setItem("soclens_user_unlock_dismissed", "1");
            } catch (_err) {}
          },
        });
      }
    } catch (_err) {}
    checkExpiringUserTokens();

    for (const viewId of registry.keys()) {
      ensureViewInit(viewId);
    }
    const targetInitialView = (initialHashView && VIEW_NAV_MAP[initialHashView] && (initialHashView !== "logs" || shellState.adminEnabled))
      ? initialHashView
      : "free-chat";
    switchView(targetInitialView);

    API.onStreamEvent("status", function (ev) {
      if (ev && typeof ev === "object" && !ev.cli_admin_flag) {
        const copy = Object.assign({}, ev);
        if (copy.admin_enabled === false) delete copy.admin_enabled;
        if (copy.tier2_enabled === false) delete copy.tier2_enabled;
        applyStatusPayload(copy);
        return;
      }
      applyStatusPayload(ev);
    });
    API.onStreamEvent("ai_policy_updated", function (ev) {
      applyStatusPayload(ev);
      notifyViews("ai_policy_updated", ev);
    });
    API.onStreamEvent("settings_updated", function (ev) {
      if (ev && typeof ev === "object") {
        if (ev.kind === "profile_switched" || ev.kind === "mock_profile_switched") {
          API.apiFetch("/api/status").then(applyStatusPayload).catch(function () {});
        }
      }
      notifyViews("settings_updated", ev);
    });
    API.onStreamEvent("triage_update", function (ev) {
      notifyViews("triage_update", ev);
    });
    API.onStreamEvent("tool_event", function (ev) {
      notifyViews("tool_event", ev);
    });
    API.onStreamEvent("queue_chat_updated", function (ev) {
      notifyViews("queue_chat_updated", ev);
    });
    API.onStreamEvent("freeform_thread_updated", function (ev) {
      notifyViews("freeform_thread_updated", ev);
    });
    API.onStreamEvent("chat_live_state", function (ev) {
      notifyViews("chat_live_state", ev);
    });
    API.onStreamEvent("ai_run_updated", function (ev) {
      applyAiRunStreamEvent(ev);
      notifyViews("ai_run_updated", ev);
    });
    refreshActiveAiRuns();
    API.onStreamEvent("cache_updated", function (ev) {
      notifyViews("cache_updated", ev);
    });
    API.onStreamEvent("sync_status", function (ev) {
      notifyViews("sync_status", ev);
    });
    API.onStreamEvent("log", function (ev) {
      notifyViews("log", ev);
    });
    API.onStreamEvent("brand_sync_progress", function (ev) {
      notifyViews("brand_sync_progress", ev);
    });
    API.onStreamEvent("sse_state", function (ev) {
      const banner = document.getElementById("sseDisconnectBanner");
      const txt = document.getElementById("sseDisconnectText");
      if (banner && ev) {
        if (ev.state === "connected") {
          banner.classList.add("sl-hidden");
        } else if (ev.state === "error") {
          if (txt) txt.textContent = "Real-time event stream disconnected — attempting reconnect...";
          banner.classList.remove("sl-hidden");
        } else if (ev.state === "shutdown") {
          if (txt) txt.textContent = "SOCLens local server has shut down.";
          banner.classList.remove("sl-hidden");
        }
      }
      notifyViews("sse_state", ev);
    });
    API.onStreamEvent("shutdown", function (ev) {
      showToast("SOCLens local server shut down.");
      notifyViews("shutdown", ev);
    });

    API.onBroadcastSync(function (msg) {
      if (!msg || !msg.type) return;
      if (msg.type === "kill_switch" && msg.payload) {
        applyStatusPayload(msg.payload);
      } else if (msg.type === "view_sync") {
        if (
          msg.payload &&
          (
            msg.payload.kind === "timezone_updated" ||
            msg.payload.kind === "identity_updated" ||
            msg.payload.kind === "profile_switched" ||
            msg.payload.kind === "mock_profile_switched"
          )
        ) {
          API.apiFetch("/api/status").then(applyStatusPayload).catch(function () {});
        } else if (msg.payload && msg.payload.kind === "chat_visibility_updated") {
          setChatVisibilityPrefs(msg.payload, { skipPersist: true, skipBroadcast: true });
        }
        notifyViews("broadcast", msg.payload);
      }
    });

    API.connectEventStream();
  }

  async function checkExpiringUserTokens() {
    try {
      const up = await API.apiFetch("/api/user/profile");
      if (up && Array.isArray(up.expiring_alerts) && up.expiring_alerts.length > 0) {
        const expired = up.expiring_alerts.filter(function (a) { return a.expiry_status === "expired"; }).length;
        const soon = up.expiring_alerts.length - expired;
        const parts = [];
        if (expired > 0) parts.push(expired + " expired");
        if (soon > 0) parts.push(soon + " expiring soon");
        showToast("API Token Alert: " + parts.join(", ") + " — update in Settings -> User Profile & Credentials.");
      }
    } catch (_err) {}
  }

  async function checkAndLaunchOnboardingWizard() {
    let obStatus = null;
    try {
      obStatus = await API.apiFetch("/api/onboarding/status");
    } catch (_err) {
      return;
    }
    if (!obStatus || !obStatus.needs_onboarding) return;

    await new Promise(function (resolve) {
      const backdrop = document.createElement("div");
      backdrop.id = "soclensOnboardingBackdrop";
      backdrop.style.cssText = "position:fixed;inset:0;z-index:9999;background:rgba(10,14,22,0.86);display:flex;align-items:center;justify-content:center;padding:16px;";

      const card = document.createElement("div");
      card.className = "es-context-card";
      card.style.cssText = "width:100%;max-width:620px;max-height:90vh;overflow:auto;padding:18px;background:var(--bg-surface);border:1px solid var(--border);border-radius:10px;box-shadow:0 20px 60px rgba(0,0,0,0.55);";
      backdrop.appendChild(card);
      document.body.appendChild(backdrop);

      const state = {
        step: "choose_mode",
        mode: "local",
        backend: "postgresql",
        host: "",
        port: "5432",
        name: "soclens",
        user: "soclens",
        password: "",
        dsn: "",
        sslMode: "prefer",
        sqlitePath: "",
        dbPasswordConfigured: Boolean(obStatus.db_password_configured),
        isAdmin: false,
        adminPw: "",
        adminPwConfirm: "",
        userAnalystId: "",
        userDisplayName: "",
        userSplunkEs: "",
        userWarnDays: "14",
        userTimezone: "UTC",
        userProfile: obStatus.profile_name || "default",
        availableProfiles: Array.isArray(obStatus.profiles) ? obStatus.profiles : ["default"],
        userPw: "",
        userPwConfirm: "",
        userProfilePayload: null,
        credDrafts: {},
        pendingStatusPatch: null,
        error: "",
        info: "",
        busy: false,
      };

      function closeWizard(statusPatch) {
        if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
        if (statusPatch) applyStatusPayload(statusPatch);
        resolve();
      }

      function renderWizard() {
        card.innerHTML = "";
        const h = document.createElement("div");
        h.style.cssText = "display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;";
        const title = document.createElement("strong");
        title.style.cssText = "font-size:15px;color:var(--text-bright);";
        title.textContent = "SOCLens Initial Setup Wizard";
        const pill = document.createElement("span");
        pill.className = "sev-pill sev-Medium";
        pill.textContent = "0 SETTINGS ON DISK";
        h.appendChild(title);
        h.appendChild(pill);
        card.appendChild(h);

        if (state.error) {
          const errBox = document.createElement("div");
          errBox.style.cssText = "padding:8px 10px;margin-bottom:10px;border-radius:6px;background:rgba(248,81,73,0.14);border:1px solid rgba(248,81,73,0.5);color:var(--danger-bright);font-size:12px;";
          errBox.textContent = state.error;
          card.appendChild(errBox);
        }
        if (state.info) {
          const infoBox = document.createElement("div");
          infoBox.style.cssText = "padding:8px 10px;margin-bottom:10px;border-radius:6px;background:rgba(46,160,67,0.14);border:1px solid rgba(46,160,67,0.5);color:var(--ok-bright);font-size:12px;";
          infoBox.textContent = state.info;
          card.appendChild(infoBox);
        }

        function mkField(labelTxt, inputEl) {
          const fg = document.createElement("div");
          fg.className = "field-group";
          fg.style.marginBottom = "8px";
          const lbl = document.createElement("label");
          lbl.className = "field-label";
          lbl.textContent = labelTxt;
          fg.appendChild(lbl);
          fg.appendChild(inputEl);
          return fg;
        }

        if (state.step === "choose_mode") {
          const desc = document.createElement("div");
          desc.style.cssText = "color:var(--text-muted);font-size:12px;margin-bottom:12px;";
          desc.textContent = "No local settings were found on disk. Choose whether to run with a Local embedded database (SQLite — single-user Admin) or connect to a Hosted team database (PostgreSQL / MySQL / Custom DSN).";
          card.appendChild(desc);

          const btnRow = document.createElement("div");
          btnRow.style.cssText = "display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;";

          const localBtn = document.createElement("button");
          localBtn.type = "button";
          localBtn.className = "btn btn-primary";
          localBtn.style.cssText = "padding:12px 14px;text-align:left;display:flex;flex-direction:column;align-items:flex-start;gap:4px;white-space:normal;line-height:1.35;min-width:0;height:auto;";
          localBtn.innerHTML = "<strong>Local DB (SQLite)</strong><span style='font-size:11px;font-weight:400;opacity:0.9;'>Single-machine embedded DB. Automatically grants Admin Mode.</span>";
          localBtn.addEventListener("click", async function () {
            state.busy = true;
            state.error = "";
            renderWizard();
            try {
              const res = await API.apiFetch("/api/onboarding/configure-db", {
                method: "POST",
                body: { mode: "local", db_backend: "sqlite" },
              });
              state.busy = false;
              state.pendingStatusPatch = { admin_enabled: Boolean(res.admin_enabled), dialect: res.storage_dialect };
              state.step = "user_setup";
              state.info = "Local SQLite DB initialized. Now create your individual user profile & password.";
              renderWizard();
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });

          const hostedBtn = document.createElement("button");
          hostedBtn.type = "button";
          hostedBtn.className = "btn btn-cyan";
          hostedBtn.style.cssText = "padding:12px 14px;text-align:left;display:flex;flex-direction:column;align-items:flex-start;gap:4px;white-space:normal;line-height:1.35;min-width:0;height:auto;";
          hostedBtn.innerHTML = "<strong>Hosted DB (Team / Enterprise)</strong><span style='font-size:11px;font-weight:400;opacity:0.9;'>PostgreSQL, MySQL, or Custom DSN with Admin Password governance.</span>";
          hostedBtn.addEventListener("click", function () {
            state.mode = "hosted";
            state.step = "hosted_db";
            state.error = "";
            renderWizard();
          });

          btnRow.appendChild(localBtn);
          btnRow.appendChild(hostedBtn);
          card.appendChild(btnRow);
          return;
        }

        if (state.step === "hosted_db") {
          const sel = document.createElement("select");
          sel.className = "select";
          for (const [val, lbl] of [["postgresql", "PostgreSQL (pg8000)"], ["mysql", "MySQL / MariaDB (PyMySQL)"], ["custom", "Custom SQLAlchemy DSN"]]) {
            const opt = document.createElement("option");
            opt.value = val;
            opt.textContent = lbl;
            opt.selected = state.backend === val;
            sel.appendChild(opt);
          }
          sel.addEventListener("change", function () {
            state.backend = sel.value;
            if (state.backend === "postgresql" && state.port === "3306") state.port = "5432";
            if (state.backend === "mysql" && state.port === "5432") state.port = "3306";
            renderWizard();
          });
          card.appendChild(mkField("Hosted Database Type", sel));

          if (state.backend === "custom") {
            const dsnInp = document.createElement("input");
            dsnInp.type = "text";
            dsnInp.className = "input";
            dsnInp.placeholder = "postgresql+pg8000://user:pass@host:5432/soclens";
            dsnInp.value = state.dsn;
            dsnInp.addEventListener("input", function () { state.dsn = dsnInp.value; });
            card.appendChild(mkField("SQLAlchemy DSN", dsnInp));
          } else {
            const grid = document.createElement("div");
            grid.className = "form-2col";
            function addText(lbl, val, ph, onChg, isPw) {
              const inp = document.createElement("input");
              inp.type = isPw ? "password" : "text";
              inp.className = "input";
              inp.placeholder = ph;
              inp.value = val;
              inp.addEventListener("input", function () { onChg(inp.value); });
              grid.appendChild(mkField(lbl, inp));
            }
            addText("Host", state.host, "db.example.internal", function (v) { state.host = v; }, false);
            addText("Port", state.port, state.backend === "mysql" ? "3306" : "5432", function (v) { state.port = v; }, false);
            addText("Database Name", state.name, "soclens", function (v) { state.name = v; }, false);
            addText("Username", state.user, "soclens", function (v) { state.user = v; }, false);
            addText("Password", state.password, "Database password", function (v) { state.password = v; }, true);

            const sslSel = document.createElement("select");
            sslSel.className = "select";
            for (const m of ["disable", "prefer", "require", "verify-ca", "verify-full"]) {
              const o = document.createElement("option");
              o.value = m;
              o.textContent = m;
              o.selected = state.sslMode === m;
              sslSel.appendChild(o);
            }
            sslSel.addEventListener("change", function () { state.sslMode = sslSel.value; });
            grid.appendChild(mkField("SSL / TLS Mode", sslSel));
            card.appendChild(grid);
          }

          const acts = document.createElement("div");
          acts.style.cssText = "display:flex;justify-content:space-between;gap:8px;margin-top:12px;";
          const backBtn = document.createElement("button");
          backBtn.type = "button";
          backBtn.className = "btn btn-ghost";
          backBtn.textContent = "<- Back";
          backBtn.addEventListener("click", function () { state.step = "choose_mode"; state.error = ""; renderWizard(); });

          const rightBtns = document.createElement("div");
          rightBtns.style.cssText = "display:flex;gap:8px;";
          const testBtn = document.createElement("button");
          testBtn.type = "button";
          testBtn.className = "btn btn-cyan";
          testBtn.textContent = "Test Connection";
          testBtn.addEventListener("click", async function () {
            state.error = "";
            state.info = "";
            try {
              const res = await API.apiFetch("/api/settings/test-db", {
                method: "POST",
                body: {
                  db_backend: state.backend,
                  db_host: state.host,
                  db_port: state.port,
                  db_name: state.name,
                  db_user: state.user,
                  db_password: state.password,
                  db_dsn: state.dsn,
                  db_ssl_mode: state.sslMode,
                },
              });
              state.info = res.ok ? ("Connection succeeded (" + (res.dialect || state.backend) + ").") : (res.error || "Connection failed.");
              if (!res.ok) state.error = state.info;
            } catch (err) {
              state.error = err.message || String(err);
            }
            renderWizard();
          });

          const nextBtn = document.createElement("button");
          nextBtn.type = "button";
          nextBtn.className = "btn btn-ok";
          nextBtn.textContent = state.busy ? "Connecting..." : "Connect & Continue ->";
          nextBtn.disabled = state.busy;
          nextBtn.addEventListener("click", async function () {
            state.busy = true;
            state.error = "";
            state.info = "";
            renderWizard();
            try {
              const res = await API.apiFetch("/api/onboarding/configure-db", {
                method: "POST",
                body: {
                  mode: "hosted",
                  db_backend: state.backend,
                  db_host: state.host,
                  db_port: state.port,
                  db_name: state.name,
                  db_user: state.user,
                  db_password: state.password,
                  db_dsn: state.dsn,
                  db_ssl_mode: state.sslMode,
                },
              });
              state.busy = false;
              state.dbPasswordConfigured = Boolean(res.db_password_configured);
              state.step = state.dbPasswordConfigured ? "existing_db_role" : "admin_setup";
              renderWizard();
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });
          rightBtns.appendChild(testBtn);
          rightBtns.appendChild(nextBtn);
          acts.appendChild(backBtn);
          acts.appendChild(rightBtns);
          card.appendChild(acts);
          return;
        }

        if (state.step === "admin_setup") {
          const desc = document.createElement("div");
          desc.style.cssText = "color:var(--text-muted);font-size:12px;margin-bottom:10px;";
          desc.textContent = "This database is not set up yet. Configure the Admin Password (minimum 20 characters) to initialize Admin Mode.";
          card.appendChild(desc);

          const p1 = document.createElement("input");
          p1.type = "password";
          p1.className = "input";
          p1.placeholder = "Admin Password (minimum 20 characters)...";
          p1.value = state.adminPw;
          p1.addEventListener("input", function () { state.adminPw = p1.value; });

          const p2 = document.createElement("input");
          p2.type = "password";
          p2.className = "input";
          p2.placeholder = "Confirm Admin Password...";
          p2.value = state.adminPwConfirm;
          p2.addEventListener("input", function () { state.adminPwConfirm = p2.value; });

          card.appendChild(mkField("Admin Password (min 20 chars)", p1));
          card.appendChild(mkField("Confirm Admin Password", p2));

          const finishBtn = document.createElement("button");
          finishBtn.type = "button";
          finishBtn.className = "btn btn-ok";
          finishBtn.textContent = state.busy ? "Initializing..." : "Initialize Admin & Complete Setup";
          finishBtn.disabled = state.busy;
          finishBtn.addEventListener("click", async function () {
            if (state.adminPw.trim().length < 20) {
              state.error = "Admin password must be at least 20 characters.";
              renderWizard();
              return;
            }
            if (state.adminPw !== state.adminPwConfirm) {
              state.error = "Passwords do not match.";
              renderWizard();
              return;
            }
            state.busy = true;
            state.error = "";
            renderWizard();
            try {
              const res = await API.apiFetch("/api/onboarding/setup-admin", {
                method: "POST",
                body: { password: state.adminPw, confirm_password: state.adminPwConfirm },
              });
              state.busy = false;
              state.pendingStatusPatch = { admin_enabled: Boolean(res.admin_enabled) };
              state.step = "user_setup";
              state.info = "Database Admin initialized. Now create your individual user profile & password.";
              renderWizard();
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });
          card.appendChild(finishBtn);
          return;
        }

        if (state.step === "existing_db_role") {
          const desc = document.createElement("div");
          desc.style.cssText = "color:var(--text-muted);font-size:12px;margin-bottom:10px;";
          desc.textContent = "This database is already configured. Are you an Admin with the Admin Password, or a standard Analyst?";
          card.appendChild(desc);

          const chkLbl = document.createElement("label");
          chkLbl.style.cssText = "display:flex;align-items:center;gap:8px;margin-bottom:10px;cursor:pointer;";
          const chk = document.createElement("input");
          chk.type = "checkbox";
          chk.checked = state.isAdmin;
          chk.addEventListener("change", function () { state.isAdmin = chk.checked; renderWizard(); });
          chkLbl.appendChild(chk);
          chkLbl.appendChild(document.createTextNode("I am an Admin and have the Admin Password"));
          card.appendChild(chkLbl);

          if (state.isAdmin) {
            const pInp = document.createElement("input");
            pInp.type = "password";
            pInp.className = "input";
            pInp.placeholder = "Enter DB Admin Password...";
            pInp.value = state.adminPw;
            pInp.addEventListener("input", function () { state.adminPw = pInp.value; });
            card.appendChild(mkField("Admin Password", pInp));
          }

          const goBtn = document.createElement("button");
          goBtn.type = "button";
          goBtn.className = "btn btn-primary";
          goBtn.textContent = state.busy ? "Rehydrating..." : "Rehydrate Settings & Continue";
          goBtn.disabled = state.busy;
          goBtn.addEventListener("click", async function () {
            state.busy = true;
            state.error = "";
            renderWizard();
            try {
              const res = await API.apiFetch("/api/onboarding/complete", {
                method: "POST",
                body: { is_admin: state.isAdmin, password: state.adminPw },
              });
              state.busy = false;
              state.pendingStatusPatch = { admin_enabled: Boolean(res.admin_enabled) };
              state.step = "user_setup";
              state.info = "Rehydrated " + (res.rehydrated_count || 0) + " DB setting(s). Now create or unlock your user profile.";
              renderWizard();
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });
          card.appendChild(goBtn);
          return;
        }

        if (state.step === "user_setup") {
          const desc = document.createElement("div");
          desc.style.cssText = "color:var(--text-muted);font-size:12px;margin-bottom:10px;";
          desc.textContent = "Configure your individual user profile, preferences, and password (min 12 chars). Your password encrypts and stores your personal S1, Splunk, and RF API keys in the database. Existing users can enter their username & password to rehydrate.";
          card.appendChild(desc);

          const grid = document.createElement("div");
          grid.className = "form-2col";

          const uId = document.createElement("input");
          uId.type = "text";
          uId.className = "input";
          uId.placeholder = "Username / Analyst ID (e.g. jdoe)...";
          uId.value = state.userAnalystId;
          uId.addEventListener("input", function () { state.userAnalystId = uId.value; });

          const uDisp = document.createElement("input");
          uDisp.type = "text";
          uDisp.className = "input";
          uDisp.placeholder = "Display Name (optional)...";
          uDisp.value = state.userDisplayName;
          uDisp.addEventListener("input", function () { state.userDisplayName = uDisp.value; });

          const uEs = document.createElement("input");
          uEs.type = "text";
          uEs.className = "input";
          uEs.placeholder = "Splunk ES Username (for alert ownership)...";
          uEs.value = state.userSplunkEs;
          uEs.addEventListener("input", function () { state.userSplunkEs = uEs.value; });

          const uWarn = document.createElement("input");
          uWarn.type = "number";
          uWarn.min = "1";
          uWarn.max = "365";
          uWarn.className = "input";
          uWarn.value = state.userWarnDays;
          uWarn.addEventListener("input", function () { state.userWarnDays = uWarn.value; });

          const tzSel = document.createElement("select");
          tzSel.className = "select";
          for (const tz of ["UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "Europe/London", "Europe/Berlin", "Asia/Tokyo"]) {
            const o = document.createElement("option");
            o.value = tz;
            o.textContent = tz;
            o.selected = state.userTimezone === tz;
            tzSel.appendChild(o);
          }
          tzSel.addEventListener("change", function () { state.userTimezone = tzSel.value; });

          const profSel = document.createElement("select");
          profSel.className = "select";
          for (const p of (state.availableProfiles || ["default"])) {
            const o = document.createElement("option");
            o.value = p;
            o.textContent = p;
            o.selected = state.userProfile === p;
            profSel.appendChild(o);
          }
          profSel.addEventListener("change", function () { state.userProfile = profSel.value; });

          const uPw1 = document.createElement("input");
          uPw1.type = "password";
          uPw1.className = "input";
          uPw1.placeholder = "User Password (min 12 characters)...";
          uPw1.value = state.userPw;
          uPw1.addEventListener("input", function () { state.userPw = uPw1.value; });

          const uPw2 = document.createElement("input");
          uPw2.type = "password";
          uPw2.className = "input";
          uPw2.placeholder = "Confirm User Password (new profiles)...";
          uPw2.value = state.userPwConfirm;
          uPw2.addEventListener("input", function () { state.userPwConfirm = uPw2.value; });

          grid.appendChild(mkField("Username / Analyst ID", uId));
          grid.appendChild(mkField("Display Name", uDisp));
          grid.appendChild(mkField("Splunk ES User Profile", uEs));
          grid.appendChild(mkField("Token Expiry Warning (Days)", uWarn));
          grid.appendChild(mkField("Display Timezone", tzSel));
          grid.appendChild(mkField("Tenant Profile", profSel));
          grid.appendChild(mkField("User Password (min 12 chars)", uPw1));
          grid.appendChild(mkField("Confirm User Password", uPw2));
          card.appendChild(grid);

          const nextUserBtn = document.createElement("button");
          nextUserBtn.type = "button";
          nextUserBtn.className = "btn btn-ok";
          nextUserBtn.style.marginTop = "10px";
          nextUserBtn.textContent = state.busy ? "Saving..." : "Save Profile & Configure API Keys ->";
          nextUserBtn.disabled = state.busy;
          nextUserBtn.addEventListener("click", async function () {
            if (!state.userAnalystId.trim()) {
              state.error = "Username / Analyst ID is required.";
              renderWizard();
              return;
            }
            if (state.userPw.trim().length < 12) {
              state.error = "User password must be at least 12 characters.";
              renderWizard();
              return;
            }
            if (state.userPwConfirm && state.userPw !== state.userPwConfirm) {
              state.error = "User passwords do not match.";
              renderWizard();
              return;
            }
            state.busy = true;
            state.error = "";
            renderWizard();
            try {
              const res = await API.apiFetch("/api/onboarding/setup-user", {
                method: "POST",
                body: {
                  analyst_id: state.userAnalystId.trim(),
                  display_name: state.userDisplayName.trim(),
                  splunk_es_user: state.userSplunkEs.trim(),
                  token_expiry_warn_days: Number(state.userWarnDays || 14),
                  soclens_timezone: state.userTimezone,
                  active_profile: state.userProfile,
                  password: state.userPw,
                  confirm_password: state.userPwConfirm || state.userPw,
                },
              });
              state.pendingStatusPatch = Object.assign({}, state.pendingStatusPatch || {}, {
                admin_enabled: Boolean(res.admin_enabled),
                user_unlocked: Boolean(res.user_unlocked),
                user_analyst_id: res.analyst_id,
                runtime_user_unlocked: Boolean(res.user_unlocked),
                runtime_user_analyst_id: res.analyst_id,
              });
              try {
                state.userProfilePayload = await API.apiFetch("/api/user/profile");
              } catch (_e) {
                state.userProfilePayload = null;
              }
              state.busy = false;
              state.info = res.rehydrated_credentials
                ? ("Rehydrated " + res.rehydrated_credentials + " personal credential(s) for '" + res.analyst_id + "'.")
                : ("Profile ready for '" + res.analyst_id + "'. Enter your personal API tokens below or skip for now.");
              state.step = "user_credentials";
              renderWizard();
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });
          card.appendChild(nextUserBtn);
          return;
        }

        if (state.step === "user_credentials") {
          const slots = (state.userProfilePayload && state.userProfilePayload.slots) || {};
          const ssMeta = (state.userProfilePayload && state.userProfilePayload.secret_store) || {};
          const allGroups = [
            ["sentinelone", "SentinelOne Personal API Tokens", slots.sentinelone || []],
            ["splunk", "Splunk / Splunk ES Personal Credentials", slots.splunk || []],
            ["recorded_future", "Recorded Future Personal API Keys", slots.recorded_future || []],
          ];
          const desc = document.createElement("div");
          desc.style.cssText = "color:var(--text-muted);font-size:12px;margin-bottom:8px;";
          desc.textContent = "Enter your personal API credentials for profile '" + state.userProfile + "' (optional — you can also add or update these anytime in User Settings -> 0. User Profile & API Keys).";
          card.appendChild(desc);

          if (ssMeta.enabled) {
            const pamGrp = document.createElement("div");
            pamGrp.style.cssText = "border:1px solid var(--border);border-radius:6px;padding:8px;margin-bottom:8px;";
            const pamTitle = document.createElement("strong");
            pamTitle.style.cssText = "font-size:12px;color:var(--warn-bright);display:block;margin-bottom:4px;";
            pamTitle.textContent = "Secret Management (" + String(ssMeta.provider || "pam").toUpperCase() + " • " + String(ssMeta.auth_mode || "") + ")";
            pamGrp.appendChild(pamTitle);
            const pamGrid = document.createElement("div");
            pamGrid.className = "form-2col";
            const pamInputs = {};
            for (const rf of (ssMeta.required_fields || [])) {
              const pInp = document.createElement("input");
              pInp.type = rf.type === "password" ? "password" : "text";
              pInp.className = "input";
              pInp.placeholder = rf.placeholder || "";
              pamInputs[rf.key] = pInp;
              pamGrid.appendChild(mkField(rf.label || rf.key, pInp));
            }
            pamGrp.appendChild(pamGrid);
            const pamHydBtn = document.createElement("button");
            pamHydBtn.type = "button";
            pamHydBtn.className = "btn btn-xs btn-purple";
            pamHydBtn.style.marginTop = "6px";
            pamHydBtn.textContent = "Authenticate & Hydrate from PAM";
            pamHydBtn.addEventListener("click", async function () {
              const pBody = {};
              for (const k of Object.keys(pamInputs)) {
                if (pamInputs[k].value.trim()) pBody[k] = pamInputs[k].value.trim();
              }
              try {
                state.userProfilePayload = await API.apiFetch("/api/user/hydrate-secrets", { method: "POST", body: pBody });
                state.info = state.userProfilePayload.message || "Hydrated personal keys from PAM.";
                state.error = "";
                renderWizard();
              } catch (err) {
                state.error = err.message || String(err);
                renderWizard();
              }
            });
            pamGrp.appendChild(pamHydBtn);
            card.appendChild(pamGrp);
          }

          for (const [svcKey, svcTitle, svcSlots] of allGroups) {
            if (!svcSlots.length) continue;
            const grp = document.createElement("div");
            grp.style.cssText = "border:1px solid var(--border);border-radius:6px;padding:8px;margin-bottom:8px;";
            const hLbl = document.createElement("strong");
            hLbl.style.cssText = "font-size:12px;color:var(--warn-bright);display:block;margin-bottom:4px;";
            hLbl.textContent = svcTitle;
            grp.appendChild(hLbl);
            for (const sl of svcSlots) {
              const isPam = Boolean(sl.pam_managed || (sl.credential && sl.credential.pam_managed));
              const draftKey = svcKey + "::" + sl.instance_id;
              if (!state.credDrafts[draftKey]) state.credDrafts[draftKey] = { service: svcKey, instance_id: sl.instance_id, pam_managed: isPam };
              const d = state.credDrafts[draftKey];
              const sub = document.createElement("div");
              sub.style.cssText = "font-size:11px;color:var(--text-bright);margin-top:4px;";
              sub.textContent = sl.label + (sl.url ? (" (" + sl.url + ")") : "") + (isPam ? " [MANAGED BY PAM]" : "") + (sl.credential && sl.credential.cred_configured ? " [SET]" : "");
              grp.appendChild(sub);
              if (isPam) continue;
              const row = document.createElement("div");
              row.className = "form-2col";
              row.style.marginTop = "4px";
              if (svcKey === "splunk") {
                const uI = document.createElement("input");
                uI.type = "text";
                uI.className = "input";
                uI.placeholder = "Username";
                uI.value = d.username || (sl.credential && sl.credential.username) || "";
                uI.addEventListener("input", function () { d.username = uI.value; });
                const tI = document.createElement("input");
                tI.type = "password";
                tI.className = "input";
                tI.placeholder = "Bearer Token (opt.)";
                tI.value = d.token || "";
                tI.addEventListener("input", function () { d.token = tI.value; });
                const pwI = document.createElement("input");
                pwI.type = "password";
                pwI.className = "input";
                pwI.placeholder = "Password (opt. if no token)";
                pwI.value = d.password || "";
                pwI.addEventListener("input", function () { d.password = pwI.value; });
                row.appendChild(uI);
                row.appendChild(tI);
                row.appendChild(pwI);
              } else {
                const tI = document.createElement("input");
                tI.type = "password";
                tI.className = "input";
                tI.placeholder = "Personal API Token";
                tI.addEventListener("input", function () { d.api_token = tI.value; });
                row.appendChild(tI);
              }
              const eI = document.createElement("input");
              eI.type = "date";
              eI.className = "input";
              eI.title = "Optional expiration date";
              eI.addEventListener("input", function () { d.expires_at = eI.value; });
              row.appendChild(eI);
              grp.appendChild(row);
            }
            card.appendChild(grp);
          }

          const btnRow = document.createElement("div");
          btnRow.style.cssText = "display:flex;justify-content:flex-end;gap:8px;margin-top:10px;";
          const skipBtn = document.createElement("button");
          skipBtn.type = "button";
          skipBtn.className = "btn btn-ghost";
          skipBtn.textContent = "Skip / Finish";
          skipBtn.addEventListener("click", function () {
            showToast("Setup complete for '" + state.userAnalystId.trim() + "'.");
            closeWizard(state.pendingStatusPatch);
          });
          const saveCredsBtn = document.createElement("button");
          saveCredsBtn.type = "button";
          saveCredsBtn.className = "btn btn-ok";
          saveCredsBtn.textContent = state.busy ? "Saving..." : "Save Credentials & Finish";
          saveCredsBtn.disabled = state.busy;
          saveCredsBtn.addEventListener("click", async function () {
            state.busy = true;
            state.error = "";
            renderWizard();
            try {
              let savedCnt = 0;
              for (const k of Object.keys(state.credDrafts)) {
                const d = state.credDrafts[k];
                const hasAny = Boolean(
                  (d.api_token && d.api_token.trim())
                  || (d.token && d.token.trim())
                  || (d.password && d.password.trim())
                  || (d.username && d.username.trim())
                );
                if (!hasAny) continue;
                const payload = { service: d.service, instance_id: d.instance_id };
                if (d.api_token && d.api_token.trim()) payload.api_token = d.api_token.trim();
                if (d.token && d.token.trim()) payload.token = d.token.trim();
                if (d.password && d.password.trim()) payload.password = d.password.trim();
                if (d.username && d.username.trim()) payload.username = d.username.trim();
                if (d.expires_at) payload.expires_at = d.expires_at;
                const credRes = await API.apiFetch("/api/user/credentials", { method: "POST", body: payload });
                if (credRes && credRes.personal_credentials_active) {
                  state.pendingStatusPatch = Object.assign({}, state.pendingStatusPatch || {}, {
                    personal_credentials_active: credRes.personal_credentials_active,
                  });
                }
                savedCnt += 1;
              }
              showToast("Setup complete! Saved " + savedCnt + " personal credential(s).");
              closeWizard(state.pendingStatusPatch);
            } catch (err) {
              state.busy = false;
              state.error = err.message || String(err);
              renderWizard();
            }
          });
          btnRow.appendChild(skipBtn);
          btnRow.appendChild(saveCredsBtn);
          card.appendChild(btnRow);
        }
      }

      renderWizard();
    });
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
