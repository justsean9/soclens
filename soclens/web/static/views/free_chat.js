(function () {
  "use strict";

  const Views = window.SOCLensViews;
  const API = window.SOCLensAPI;
  const Ctx = window.SOCLensCtxMenu;
  if (!Views || !API) return;

  const PRESET_PROMPTS = {
    "ioc-203": "We got IOC 203.0.113.88 from this site, can you review our data in the last 7 days?",
    "find-spn": "Search our open findings for j.miller or service ticket spikes and bring me to them in the UI.",
    "general-osint": "Do general threat research on domain brand-check.example and check 7-day DNS telemetry.",
    "detailed-ir": "Give me a detailed incident report for our top open critical findings.",
    "slash-learn": "/learn Treat nightly SVC-BACKUP-01 Rubrik snapshots at 02:00Z on SRV-BACKUP-* as authorized benign backup activity",
  };

  const MANUAL_MODEL_VALUE = "__manual__";
  const MODEL_SENTINELS = new Set(["", "default", "models/default", "auto", "none", "null"]);

  let shell = null;
  let initialized = false;
  let firstShowPending = true;
  let ffScrollCtrl = null;
  let ffStreamRaf = null;
  let threadsBackendSupported = true;
  let threads = [];
  let threadsLoadPromise = null;
  let activeThreadId = "";
  let renderedThreadId = "";
  let editingThreadId = "";
  const activeStreamsByThread = new Map();
  const pendingLearnByThread = new Map();
  const threadUiStateById = new Map();
  const aiRunsByThread = new Map();
  const completedUnreadThreads = new Set();
  let ffRunTimerId = null;
  let lastProfileResetSig = "";
  let lastProfileResetAt = 0;

  function currentProfileName() {
    const raw = shell && typeof shell.getState === "function" ? shell.getState().profileName : "";
    return String(raw || "default").trim() || "default";
  }
  let scopeFilter = "all";
  let profileShareUsers = [];
  const liveStatesByThread = new Map();
  let typingClearTimer = null;
  let lastTypingPingAt = 0;
  let lastTypingThreadId = "";
  let ffSyncInFlight = false;
  let manualModelSaveTimer = null;

  function formatRunElapsed(startedAtSec) {
    if (shell && typeof shell.formatElapsedClock === "function") {
      return shell.formatElapsedClock(startedAtSec);
    }
    const num = Number(startedAtSec || 0);
    if (!Number.isFinite(num) || num <= 0) return "00:00";
    const ms = num > 1e12 ? num : num * 1000;
    const total = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    const m = Math.floor(total / 60);
    const s = total % 60;
    return (m < 10 ? "0" : "") + m + ":" + (s < 10 ? "0" : "") + s;
  }

  function getEffectiveFreeformRunInfo(threadId) {
    const tid = String(threadId || "").trim();
    if (!tid) return null;
    const localEntry = activeStreamsByThread.get(tid) || null;
    const serverRun = aiRunsByThread.get(tid) || null;
    const serverActive = Boolean(
      serverRun && (serverRun.is_active || serverRun.status === "running" || serverRun.status === "queued" || serverRun.status === "cancelling")
    );
    const liveList = liveStatesByThread.get(tid) || [];
    const liveStream = liveList.find(function (s) {
      return s && s.kind === "stream" && s.payload && (s.payload.status === "running" || s.payload.status === "cancelling");
    }) || null;

    if (!localEntry && !serverActive && !liveStream) return null;
    const lp = (liveStream && liveStream.payload) ? liveStream.payload : {};
    const tObj = threads.find(function (x) { return x.id === tid; }) || null;
    let msgToolCount = 0;
    let msgStepCount = 0;
    if (localEntry && tObj) {
      const m = (tObj.messages || []).find(function (x) { return x && x.id === localEntry.assistantMsgId; });
      if (m) {
        msgToolCount = Array.isArray(m.tools) ? m.tools.length : 0;
        msgStepCount = Array.isArray(m.thinking) ? m.thinking.length : 0;
      }
    }
    return {
      threadId: tid,
      active: true,
      hasLocal: Boolean(localEntry),
      runId: (localEntry && localEntry.runId) || (serverActive && serverRun.run_id) || String(lp.run_id || ""),
      status: (localEntry && localEntry.status) || (serverActive && serverRun.status) || String(lp.status || "running"),
      provider: (localEntry && localEntry.provider) || (serverActive && serverRun.provider) || String(lp.provider || ""),
      model: (localEntry && localEntry.model) || (serverActive && serverRun.model) || String(lp.model || ""),
      phase: (localEntry && localEntry.phase) || (serverActive && serverRun.phase) || String(lp.phase || "Running AI Threat Hunt…"),
      activeTool: (localEntry && localEntry.activeTool) || (serverActive && serverRun.active_tool) || String(lp.active_tool || ""),
      startedAt: (localEntry && localEntry.startedAt) || (serverActive && serverRun.started_at) || Number(lp.started_at || 0),
      stepCount: Math.max(
        msgToolCount + msgStepCount,
        serverActive ? Number(serverRun.step_count || 0) : 0,
        Number(lp.step_count || 0)
      ),
      actorId: (serverActive && serverRun.actor_id) || (liveStream && liveStream.actor_id) || currentAnalystId(),
      clientId: (serverActive && serverRun.client_id) || (liveStream && liveStream.client_id) || "",
      serverRun: serverActive ? serverRun : null,
    };
  }

  function isThreadStreaming(threadId) {
    const tid = String(threadId || "").trim();
    if (!tid) return false;
    if (activeStreamsByThread.has(tid)) return true;
    const info = getEffectiveFreeformRunInfo(tid);
    return Boolean(info && info.active);
  }

  function anyFreeformRunActive() {
    if (activeStreamsByThread.size > 0) return true;
    for (const tid of aiRunsByThread.keys()) {
      const r = aiRunsByThread.get(tid);
      if (r && (r.is_active || r.status === "running" || r.status === "queued" || r.status === "cancelling")) {
        return true;
      }
    }
    for (const states of liveStatesByThread.values()) {
      if (Array.isArray(states) && states.some(function (s) {
        return s && s.kind === "stream" && s.payload && s.payload.status === "running";
      })) {
        return true;
      }
    }
    return false;
  }

  function syncFfRunTimer() {
    if (!anyFreeformRunActive()) {
      if (ffRunTimerId !== null) {
        clearInterval(ffRunTimerId);
        ffRunTimerId = null;
      }
      return;
    }
    if (ffRunTimerId === null) {
      ffRunTimerId = setInterval(function () {
        if (!anyFreeformRunActive()) {
          syncFfRunTimer();
          return;
        }
        const timerEl = document.getElementById("ffActiveRunTimer");
        if (timerEl) {
          const startedAttr = Number(timerEl.getAttribute("data-run-started") || 0);
          if (startedAttr > 0) {
            timerEl.textContent = formatRunElapsed(startedAttr);
          }
        } else {
          renderActiveRunBanner();
        }
        const bgBar = document.getElementById("ffBackgroundRunsBar");
        if (bgBar && typeof bgBar.querySelectorAll === "function") {
          const chips = bgBar.querySelectorAll(".ff-bg-run-chip[data-run-started]");
          for (const chip of chips) {
            const cStarted = Number(chip.getAttribute("data-run-started") || 0);
            const cTitle = chip.getAttribute("data-thread-title") || "Thread";
            if (cStarted > 0) {
              chip.textContent = "⏳ " + cTitle + " (" + formatRunElapsed(cStarted) + ") →";
            }
          }
        }
      }, 1000);
      if (ffRunTimerId && typeof ffRunTimerId.unref === "function") {
        ffRunTimerId.unref();
      }
    }
  }

  async function stopThreadRun(threadId, explicitRunId) {
    const tid = String(threadId || "").trim();
    if (!tid) return;
    const entry = activeStreamsByThread.get(tid) || null;
    const info = getEffectiveFreeformRunInfo(tid);
    const runId = String(explicitRunId || (entry && entry.runId) || (info && info.runId) || "").trim();
    if (runId) {
      if (entry) {
        entry.status = "cancelling";
        entry.phase = "Stopping AI run…";
      }
      const curRun = aiRunsByThread.get(tid);
      if (curRun) {
        curRun.status = "cancelling";
        curRun.phase = "Stopping AI run…";
      }
      renderActiveRunBanner();
      try {
        await API.apiFetch("/api/ai/runs/" + encodeURIComponent(runId) + "/stop", {
          method: "POST",
        });
        if (shell && typeof shell.refreshAiRuns === "function") shell.refreshAiRuns();
      } catch (err) {
        if (entry && entry.controller) {
          try { entry.controller.abort(); } catch (_err) {}
        } else if (shell) {
          shell.showToast("Stop failed: " + (err ? err.message : "Error"));
        }
      }
      return;
    }
    if (entry && entry.controller) {
      try { entry.controller.abort(); } catch (_err) {}
    }
  }

  function renderBackgroundRunsBar() {
    const bar = document.getElementById("ffBackgroundRunsBar");
    if (!bar) return;
    const activeOthers = [];
    for (const t of threads) {
      if (!t || t.id === activeThreadId) continue;
      const info = getEffectiveFreeformRunInfo(t.id);
      if (info && info.active) {
        activeOthers.push({ thread: t, info: info });
      }
    }
    if (activeOthers.length === 0) {
      bar.innerHTML = "";
      bar.classList.add("sl-hidden");
      return;
    }
    bar.innerHTML = "";
    bar.classList.remove("sl-hidden");
    for (const pair of activeOthers.slice(0, 4)) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "ff-bg-run-chip";
      chip.setAttribute("data-run-started", String(pair.info.startedAt || 0));
      chip.setAttribute("data-thread-title", pair.thread.title || "Thread");
      chip.title = "Active AI Hunt (" + (pair.info.phase || "Running") + ") — click to switch";
      chip.textContent = "⏳ " + (pair.thread.title || "Thread") + " (" + formatRunElapsed(pair.info.startedAt) + ") →";
      chip.addEventListener("click", function () {
        selectThread(pair.thread.id);
      });
      bar.appendChild(chip);
    }
  }

  function renderActiveRunBanner() {
    const banner = document.getElementById("ffActiveRunBanner");
    if (!banner) return;
    const info = activeThreadId ? getEffectiveFreeformRunInfo(activeThreadId) : null;
    syncFfRunTimer();
    if (!info || !info.active) {
      banner.innerHTML = "";
      banner.classList.add("sl-hidden");
      return;
    }
    banner.innerHTML = "";
    banner.classList.remove("sl-hidden");

    const ChatCommon = window.SOCLensChatCommon;
    const left = (ChatCommon && typeof ChatCommon.buildActiveRunStatusLeft === "function")
      ? ChatCommon.buildActiveRunStatusLeft(info, formatRunElapsed(info.startedAt), "ffActiveRunTimer")
      : (function () {
          const fallbackLeft = document.createElement("div");
          fallbackLeft.className = "ai-active-run-left";
          fallbackLeft.textContent = info.phase || "AI RUNNING";
          return fallbackLeft;
        })();

    const right = document.createElement("div");
    right.className = "ai-active-run-right";
    const stopBtn = document.createElement("button");
    stopBtn.type = "button";
    stopBtn.className = "btn btn-xs btn-danger ff-banner-stop-btn";
    stopBtn.disabled = info.status === "cancelling";
    stopBtn.textContent = info.status === "cancelling" ? "Stopping…" : "Stop AI";
    stopBtn.addEventListener("click", function () {
      stopThreadRun(info.threadId, info.runId);
    });
    right.appendChild(stopBtn);

    banner.appendChild(left);
    banner.appendChild(right);
  }

  let ffRunsRefreshTimer = null;
  function scheduleLoadFreeformAiRuns() {
    if (ffRunsRefreshTimer !== null) return;
    ffRunsRefreshTimer = setTimeout(function () {
      ffRunsRefreshTimer = null;
      loadFreeformAiRuns();
    }, 300);
    if (ffRunsRefreshTimer && typeof ffRunsRefreshTimer.unref === "function") {
      ffRunsRefreshTimer.unref();
    }
  }

  async function loadFreeformAiRuns() {
    try {
      const res = await API.apiFetch("/api/ai/runs?scope_type=freeform&include_recent_seconds=180");
      if (!res || !res.ok || !Array.isArray(res.runs)) return;
      const prevActiveIds = new Set();
      for (const [tid, r] of aiRunsByThread.entries()) {
        if (r && r.is_active) prevActiveIds.add(tid);
      }
      const nextByThread = new Map();
      for (const r of res.runs) {
        if (!r || !r.scope_id) continue;
        const tid = String(r.scope_id);
        const cur = nextByThread.get(tid);
        if (!cur || (r.is_active && !cur.is_active) || Number(r.started_at || 0) > Number(cur.started_at || 0)) {
          nextByThread.set(tid, r);
        }
      }
      aiRunsByThread.clear();
      for (const [tid, r] of nextByThread.entries()) {
        aiRunsByThread.set(tid, r);
        if (prevActiveIds.has(tid) && !r.is_active && tid !== activeThreadId && r.status === "completed") {
          completedUnreadThreads.add(tid);
        }
        if (r.is_active && !activeStreamsByThread.has(tid) && !liveStatesByThread.has(tid)) {
          refreshLivePresenceForThread(tid);
        }
      }
      renderSidebar();
      renderBackgroundRunsBar();
      renderActiveRunBanner();
      syncStreamingControlsForActiveThread();
    } catch (_err) {}
  }

  function abortAllActiveStreams() {
    for (const [tid, entry] of activeStreamsByThread.entries()) {
      stopThreadRun(tid, entry ? entry.runId : "");
    }
  }

  function getDefaultProviderName() {
    const providers = Array.isArray(modelInventory.providers) ? modelInventory.providers : [];
    if (modelInventory.default_provider && (!providers.length || providers.includes(modelInventory.default_provider))) {
      return String(modelInventory.default_provider);
    }
    return providers[0] || getSelectedProvider() || "";
  }

  function getDefaultModelForProvider(providerName) {
    const prov = String(providerName || "").trim().toLowerCase();
    const provDefaults = modelInventory.provider_defaults || {};
    if (prov && provDefaults[prov]) {
      return normalizeModelName(provDefaults[prov]);
    }
    if (prov && prov === String(modelInventory.default_provider || "").trim().toLowerCase()) {
      return normalizeModelName(modelInventory.default_model);
    }
    return "";
  }

  function getThreadUiState(threadId, threadObj) {
    const tid = String(threadId || "").trim();
    const t = threadObj || (tid ? threads.find(function (x) { return x.id === tid; }) : null) || null;
    if (!tid) {
      return {
        draft: "",
        scrollTop: 0,
        lastRunId: "",
        provider: getDefaultProviderName(),
        model: "",
        manualModel: "",
        template: "freeform",
        lookback: "7d",
        enableTools: true,
        hasCustomProvider: false,
        hasCustomModel: false,
      };
    }
    let st = threadUiStateById.get(tid);
    if (!st) {
      const tProv = t && t.provider ? String(t.provider).trim() : "";
      const tMod = t ? normalizeModelName(t.model) : "";
      st = {
        draft: "",
        scrollTop: 0,
        lastRunId: "",
        provider: tProv || getDefaultProviderName(),
        model: tMod,
        manualModel: "",
        template: "freeform",
        lookback: "7d",
        enableTools: true,
        hasCustomProvider: Boolean(tProv),
        hasCustomModel: Boolean(tMod),
      };
      threadUiStateById.set(tid, st);
    } else if (t) {
      if (!st.hasCustomProvider && t.provider) {
        st.provider = String(t.provider).trim();
        st.hasCustomProvider = true;
      }
      if (!st.hasCustomModel && t.model) {
        st.model = normalizeModelName(t.model);
        st.hasCustomModel = Boolean(st.model);
      }
    }
    return st;
  }

  function syncLearnBarEditsToStore(targetThreadId) {
    const bar = document.getElementById("ffLearnConfirmBar");
    if (!bar || !bar._learnInputs) return;
    const inputs = bar._learnInputs;
    const tid = String(targetThreadId || inputs.threadId || "").trim();
    if (!tid || inputs.threadId !== tid) return;
    const entry = pendingLearnByThread.get(tid);
    if (!entry) return;
    if (inputs.catSel) entry.category = inputs.catSel.value;
    if (inputs.titleInp) entry.title = inputs.titleInp.value;
    if (inputs.tagsInp) {
      entry.tags = inputs.tagsInp.value.split(",").map(function (t) { return t.trim(); }).filter(Boolean);
    }
    if (inputs.contentArea) entry.content = inputs.contentArea.value;
    if (inputs.refineInp) entry.refineDraft = inputs.refineInp.value;
  }

  function saveRenderedThreadUiState() {
    const prevTid = String(renderedThreadId || "").trim();
    if (!prevTid) return;
    const st = getThreadUiState(prevTid);
    const inp = document.getElementById("ffInput");
    if (inp) st.draft = String(inp.value || "");
    const streamEl = document.getElementById("ffStream");
    if (streamEl) st.scrollTop = Number(streamEl.scrollTop || 0);
    const provSel = document.getElementById("ffProviderSelect");
    if (provSel && provSel.value) {
      st.provider = String(provSel.value);
    }
    const modSel = document.getElementById("ffModelSelect");
    const manInp = document.getElementById("ffManualModelInput");
    if (modSel) {
      if (modSel.value === MANUAL_MODEL_VALUE) {
        const manVal = manInp ? normalizeModelName(manInp.value) : "";
        st.model = manVal;
        st.manualModel = manVal;
      } else {
        st.model = normalizeModelName(modSel.value);
        st.manualModel = "";
      }
    }
    const tmplSel = document.getElementById("ffTemplateSelect");
    if (tmplSel && tmplSel.value) st.template = String(tmplSel.value);
    const lbSel = document.getElementById("ffLookback");
    if (lbSel && lbSel.value) st.lookback = String(lbSel.value);
    const toolsChk = document.getElementById("chkEnableTools");
    if (toolsChk) st.enableTools = Boolean(toolsChk.checked);
    syncLearnBarEditsToStore(prevTid);
  }

  function persistThreadModelPatch(thread, patchObj) {
    if (!thread || !thread.id || !threadsBackendSupported || !isOwnerOf(thread)) return;
    API.apiFetch("/api/ai/threads/" + encodeURIComponent(thread.id), {
      method: "PATCH",
      body: patchObj,
    }).catch(function () {});
  }

  function getTabClientId() {
    return (shell && typeof shell.getTabClientId === "function") ? String(shell.getTabClientId() || "") : "";
  }

  function currentAnalystId() {
    const info = (shell && typeof shell.getAnalystIdentity === "function") ? shell.getAnalystIdentity() : null;
    return info && info.analyst_id ? String(info.analyst_id).trim() : "";
  }

  function isOwnerOf(t) {
    if (!t) return true;
    if (typeof t.is_owner === "boolean") return t.is_owner;
    const cur = currentAnalystId().toLowerCase();
    const own = String(t.owner_id || "").trim().toLowerCase();
    if (!own || !cur) return true;
    return own === cur;
  }

  function syncScopeUi() {
    const bar = document.getElementById("ffScopeTabs");
    if (bar) {
      bar.querySelectorAll(".ff-scope-btn").forEach(function (btn) {
        btn.classList.toggle("active", (btn.getAttribute("data-scope") || "all") === scopeFilter);
      });
    }
    const hintEl = document.getElementById("ffScopeIdentityHint");
    if (hintEl) {
      const aid = currentAnalystId();
      hintEl.textContent = aid ? ("User: " + aid) : "Per-User • Shareable";
    }
  }
  let modelInventory = {
    default_provider: "",
    default_model: "",
    provider_defaults: {},
    providers: [],
    templates: [],
    discovered: [],
  };
  const discoveredByProvider = new Map();
  let modelsProbing = false;
  let modelsRequestSeq = 0;
  let modelStatusInfo = { state: "idle", text: "Models: cached", detail: "", provider: "" };
  let policyState = {
    totalTools: 32,
    disabledTools: [],
  };

  function normalizeModelName(raw) {
    if (raw == null) return "";
    const cleaned = String(raw).trim();
    if (!cleaned || MODEL_SENTINELS.has(cleaned.toLowerCase())) return "";
    return cleaned;
  }

  function esc(v) {
    return shell ? shell.escapeHtml(v) : (Ctx ? Ctx.escapeHtml(v) : String(v == null ? "" : v));
  }

  function formatChatTime(rawTs, fallback) {
    if (rawTs && shell && typeof shell.formatTimeOnly === "function") {
      return shell.formatTimeOnly(rawTs);
    }
    if (rawTs) {
      const s = String(rawTs).trim();
      if (s.includes("T") && s.length >= 16) return s.slice(11, 16);
      return s;
    }
    return fallback || nowHHMM();
  }

  function nowHHMM() {
    if (shell && typeof shell.formatTimeOnly === "function") {
      return shell.formatTimeOnly(new Date().toISOString());
    }
    return new Date().toTimeString().slice(0, 5);
  }

  function domSafeId(raw) {
    return String(raw || "id").replace(/[^A-Za-z0-9_-]/g, "_");
  }

  function renderSafeMarkdown(rawText) {
    if (shell && typeof shell.renderSafeMarkdown === "function") {
      return shell.renderSafeMarkdown(rawText);
    }
    return esc(rawText || "");
  }

  function createWelcomeMessage() {
    const nowIso = new Date().toISOString();
    return {
      id: "msg-welcome-" + Date.now(),
      _isWelcome: true,
      role: "assistant",
      createdAt: nowIso,
      time: formatChatTime(nowIso),
      run_id: "",
      model: getSelectedModel() || "soclens-agent",
      thinking: [
        "Initialized fresh Free-Form Hunt thread with 0 ticket or case bindings.",
      ],
      tools: [],
      content: "Fresh Unbound Chat Ready (0 Ticket Connections). Paste any IOC to sweep telemetry across the configured lookback window, search open findings to jump straight to them in Unified Queue, or type `/learn <lesson>` to teach SOC Knowledge.",
      matched_findings: [],
      short_note: "",
      detailed_report: "",
    };
  }

  function getActiveThread() {
    if (!activeThreadId) return threads[0] || null;
    return threads.find(function (t) { return t.id === activeThreadId; }) || threads[0] || null;
  }

  function getSelectedProvider() {
    const el = document.getElementById("ffProviderSelect");
    return el ? String(el.value || "") : "";
  }

  function getSelectedModel() {
    const el = document.getElementById("ffModelSelect");
    if (!el) return "";
    if (el.value === MANUAL_MODEL_VALUE) {
      const manInp = document.getElementById("ffManualModelInput");
      return manInp ? normalizeModelName(manInp.value) : "";
    }
    return normalizeModelName(el.value);
  }

  function syncManualInputVisibility(focusInput) {
    const modSel = document.getElementById("ffModelSelect");
    const manInp = document.getElementById("ffManualModelInput");
    if (!modSel || !manInp) return;
    const isManual = modSel.value === MANUAL_MODEL_VALUE;
    manInp.classList.toggle("sl-hidden", !isManual);
    if (isManual && focusInput) {
      manInp.focus();
    }
  }

  function renderModelStatusBadge() {
    const badge = document.getElementById("ffModelStatusBadge");
    const btn = document.getElementById("ffRefreshModelsBtn");
    if (btn) {
      btn.disabled = modelsProbing;
      btn.textContent = modelsProbing ? "Probing..." : "Refresh Models";
    }
    if (!badge) return;

    const activeProv = getSelectedProvider().toLowerCase();
    const entry = activeProv ? discoveredByProvider.get(activeProv) : null;
    let state = modelStatusInfo.state;
    let text = modelStatusInfo.text;
    let detail = modelStatusInfo.detail;

    if (modelsProbing) {
      state = "warn";
      text = "Probing " + (activeProv || "AI") + "...";
      detail = "Querying provider model discovery";
    } else if (
      modelStatusInfo.state === "err" &&
      (!modelStatusInfo.provider || modelStatusInfo.provider === activeProv)
    ) {
      state = "err";
      text = modelStatusInfo.text || "Probe failed";
      detail = modelStatusInfo.detail || "";
    } else if (entry) {
      if (entry.ok === false && entry.error) {
        state = "err";
        text = activeProv + ": error";
        detail = String(entry.error);
      } else {
        const cnt = Array.isArray(entry.models) ? entry.models.length : 0;
        state = cnt > 0 ? "ok" : "warn";
        text = activeProv + ": " + cnt + " model" + (cnt === 1 ? "" : "s");
        detail = String(entry.base_url || ("Discovered " + cnt + " model(s)"));
      }
    } else if (modelInventory.default_model) {
      state = "idle";
      text = "Default: " + modelInventory.default_model;
      detail = "Click Refresh Models to probe provider";
    } else {
      state = "idle";
      text = "Models: cached";
      detail = "Click Refresh Models to probe provider";
    }

    badge.className = "status-pill"
      + (state === "ok" ? " ff-model-status-ok" : (state === "err" ? " ff-model-status-err" : (state === "warn" ? " ff-model-status-warn" : "")));
    badge.textContent = text;
    badge.title = detail || text;
  }

  let ffMsAuthSeq = 0;

  function syncFreeChatMsAuthBtn(providerArg) {
    const btn = document.getElementById("ffMsAuthBtn");
    if (!btn) return;
    const prov = String(providerArg || getSelectedProvider() || "").trim().toLowerCase();
    if (!API.microsoftAuth || !API.microsoftAuth.isMicrosoftProvider(prov)) {
      btn.classList.add("sl-hidden");
      return;
    }
    btn.classList.remove("sl-hidden");
    const seq = ++ffMsAuthSeq;
    API.microsoftAuth.fetchStatus(prov).then(function (st) {
      if (seq !== ffMsAuthSeq) return;
      if (st && st.signed_in) {
        btn.className = "btn btn-xs btn-ok";
        btn.textContent = "MS: " + (st.upn ? String(st.upn).split("@")[0] : "Signed In");
        btn.title = "Microsoft Entra ID ready: " + API.microsoftAuth.formatExpiresSummary(st);
      } else {
        btn.className = "btn btn-xs btn-warn";
        btn.textContent = "MS Sign-In";
        btn.title = "Sign in with Microsoft Entra ID for " + API.microsoftAuth.formatProviderLabel(prov);
      }
    }).catch(function () {});
  }

  function getSelectedTemplate() {
    const el = document.getElementById("ffTemplateSelect");
    return el ? String(el.value || "freeform") : "freeform";
  }

  function getSelectedLookback() {
    const el = document.getElementById("ffLookback");
    return el ? String(el.value || "7d") : "7d";
  }

  function isToolsEnabled() {
    const el = document.getElementById("chkEnableTools");
    return el ? Boolean(el.checked) : true;
  }

  function normalizeThread(raw) {
    const id = String(raw.id || raw.thread_id || ("ff-" + Date.now()));
    const updIso = String(raw.updated_at || raw.updatedAt || "");
    const ownerId = String(raw.owner_id || "");
    const isShared = Boolean(raw.is_shared);
    return {
      id: id,
      title: String(raw.title || "Unbound Hunt"),
      subtitle: String(raw.subtitle || (raw.message_count != null ? (raw.message_count + " msgs • 0 ticket links") : "0 ticket links")),
      updatedAt: updIso,
      updated: formatChatTime(updIso, raw.updated || nowHHMM()),
      pinned: Boolean(raw.pinned),
      provider: String(raw.provider || ""),
      model: String(raw.model || ""),
      owner_id: ownerId,
      owner_workstation: String(raw.owner_workstation || ""),
      is_shared: isShared,
      shared_at: String(raw.shared_at || ""),
      shared_with: Array.isArray(raw.shared_with) ? raw.shared_with.slice() : [],
      is_owner: raw.is_owner !== undefined ? Boolean(raw.is_owner) : undefined,
      can_unshare: raw.can_unshare !== undefined ? Boolean(raw.can_unshare) : undefined,
      can_delete: raw.can_delete !== undefined ? Boolean(raw.can_delete) : undefined,
      messagesLoaded: Array.isArray(raw.messages),
      messages: Array.isArray(raw.messages) ? raw.messages.map(normalizeMessage) : [],
    };
  }

  function normalizeMessage(raw) {
    const thinkingRaw = raw.thinking_steps || raw.thinking || [];
    const toolsRaw = raw.tool_calls || raw.tools || [];
    const matchedRaw = raw.matched_findings || [];
    const crIso = String(raw.created_at || raw.createdAt || "");
    return {
      id: String(raw.id || API.generateId("msg")),
      role: raw.role === "user" ? "user" : "assistant",
      author_id: String(raw.author_id || ""),
      createdAt: crIso,
      time: formatChatTime(crIso, raw.time || nowHHMM()),
      run_id: String(raw.run_id || ""),
      provider: String(raw.provider || ""),
      model: String(raw.model || ""),
      content: String(raw.content || raw.text || ""),
      thinking: Array.isArray(thinkingRaw) ? thinkingRaw.map(function (s) {
        return typeof s === "string" ? s : String((s && (s.text || s.step || s.message)) || JSON.stringify(s));
      }) : [],
      tools: Array.isArray(toolsRaw) ? toolsRaw.map(normalizeToolCall) : [],
      matched_findings: Array.isArray(matchedRaw) ? matchedRaw : [],
      short_note: String(raw.short_note || raw.shortNote || ""),
      detailed_report: String(raw.detailed_report || raw.detailedReport || ""),
      error: String(raw.error || ""),
      learn_saved_id: String(raw.learn_saved_id || ""),
    };
  }

  function normalizeToolCall(t, idx) {
    const argsVal = t.arguments != null ? t.arguments : t.args;
    const argsStr = typeof argsVal === "string" ? argsVal : JSON.stringify(argsVal || {}, null, 2);
    const outVal = t.output != null ? t.output : (t.result != null ? t.result : t.summary);
    const outStr = typeof outVal === "string" ? outVal : JSON.stringify(outVal || {}, null, 2);
    return {
      id: String(t.id || t.call_id || ("tool-" + idx + "-" + Date.now())),
      name: String(t.tool_name || t.name || "readonly_tool"),
      args: argsStr,
      summary: String(t.summary || (t.ok === false ? (t.error || "Failed") : "Completed")),
      output: outStr,
      latency: String(t.latency || (t.duration_ms != null ? (t.duration_ms + "ms") : "")),
      blocked: Boolean(t.blocked || t.kind === "tool_blocked"),
      status: String(t.status || (t.blocked ? "blocked" : (t.ok === false ? "error" : "ok"))),
    };
  }

  async function loadPolicy() {
    try {
      const data = await API.apiFetch("/api/ai/policy");
      const readonlyTools = Array.isArray(data.readonly_tools) ? data.readonly_tools : [];
      const disabled = data.policy && Array.isArray(data.policy.disabled_tools) ? data.policy.disabled_tools : [];
      policyState.totalTools = readonlyTools.length || 32;
      policyState.disabledTools = disabled;
      updateToolsBadge();
    } catch (_err) {
      updateToolsBadge();
    }
  }

  function updateToolsBadge() {
    const badge = document.getElementById("ffEnabledToolsBadge");
    if (!badge) return;
    const total = policyState.totalTools || 32;
    const disabledCnt = Array.isArray(policyState.disabledTools) ? policyState.disabledTools.length : 0;
    const enabled = Math.max(0, total - disabledCnt);
    badge.textContent = enabled + " / " + total + " TOOLS";
  }

  async function loadModels(opts) {
    const o = opts || {};
    const reqSeq = ++modelsRequestSeq;
    const targetProvForReq = normalizeModelName(o.provider).toLowerCase();
    const params = new URLSearchParams();
    if (o.probe) params.set("probe", "1");
    if (o.provider) params.set("provider", String(o.provider));
    const qs = params.toString();
    modelsProbing = true;
    renderModelStatusBadge();
    try {
      const data = await API.apiFetch("/api/ai/models" + (qs ? "?" + qs : ""));
      if (reqSeq !== modelsRequestSeq) return;
      const rawDiscovered = Array.isArray(data.discovered) ? data.discovered : [];
      for (const entry of rawDiscovered) {
        if (entry && entry.provider) {
          discoveredByProvider.set(String(entry.provider).trim().toLowerCase(), entry);
        }
      }
      modelInventory = {
        default_provider: String(data.default_provider || ""),
        default_model: normalizeModelName(data.default_model),
        provider_defaults: (data.provider_defaults && typeof data.provider_defaults === "object")
          ? data.provider_defaults
          : {},
        providers: Array.isArray(data.providers) ? data.providers : [],
        templates: Array.isArray(data.templates) ? data.templates : [],
        discovered: rawDiscovered,
      };
      const preserveProvider = (o.preserveProvider !== undefined)
        ? Boolean(o.preserveProvider)
        : Boolean(o.preserveSelection);
      const preserveModel = (o.preserveModel !== undefined)
        ? Boolean(o.preserveModel)
        : Boolean(o.preserveSelection);
      populateModelSelectors({ preserveProvider: preserveProvider, preserveModel: preserveModel });

      const activeProv = (targetProvForReq || getSelectedProvider() || modelInventory.default_provider || "").toLowerCase();
      const probedEntry = activeProv ? discoveredByProvider.get(activeProv) : null;
      const curDomProv = getSelectedProvider().toLowerCase();
      if (!targetProvForReq || !curDomProv || targetProvForReq === curDomProv) {
        if (o.probe && probedEntry) {
          if (probedEntry.ok === false && probedEntry.error) {
            modelStatusInfo = {
              state: "err",
              text: activeProv + ": error",
              detail: String(probedEntry.error),
              provider: activeProv,
            };
            if (o.userTriggered && shell) {
              shell.showToast("Model probe (" + activeProv + ") failed: " + probedEntry.error);
            }
          } else {
            const cnt = Array.isArray(probedEntry.models) ? probedEntry.models.length : 0;
            modelStatusInfo = {
              state: cnt > 0 ? "ok" : "warn",
              text: activeProv + ": " + cnt + " model" + (cnt === 1 ? "" : "s"),
              detail: probedEntry.base_url || "",
              provider: activeProv,
            };
            if (o.userTriggered && shell) {
              shell.showToast("Discovered " + cnt + " model(s) for " + activeProv + ".");
            }
          }
        } else {
          modelStatusInfo = {
            state: "idle",
            text: "Models: ready",
            detail: "",
            provider: activeProv,
          };
        }
      }
    } catch (err) {
      if (reqSeq !== modelsRequestSeq) return;
      const preserveProvider = (o.preserveProvider !== undefined)
        ? Boolean(o.preserveProvider)
        : Boolean(o.preserveSelection);
      const preserveModel = (o.preserveModel !== undefined)
        ? Boolean(o.preserveModel)
        : Boolean(o.preserveSelection);
      populateModelSelectors({ preserveProvider: preserveProvider, preserveModel: preserveModel });
      const failedProv = (targetProvForReq || getSelectedProvider() || modelInventory.default_provider || "").toLowerCase();
      if (!targetProvForReq || failedProv === getSelectedProvider().toLowerCase()) {
        modelStatusInfo = {
          state: "err",
          text: "Probe failed",
          detail: err ? err.message : "Error",
          provider: failedProv,
        };
      }
      if (o.userTriggered && shell) {
        shell.showToast("Failed to probe AI models: " + (err ? err.message : "Unknown error"));
      }
    } finally {
      if (reqSeq === modelsRequestSeq) {
        modelsProbing = false;
        renderModelStatusBadge();
      }
    }
  }

  function populateModelSelectors(opts) {
    const o = opts || {};
    const provSel = document.getElementById("ffProviderSelect");
    const modSel = document.getElementById("ffModelSelect");
    const manInp = document.getElementById("ffManualModelInput");
    const tmplSel = document.getElementById("ffTemplateSelect");

    const preserveProvider = (o.preserveProvider !== undefined)
      ? Boolean(o.preserveProvider)
      : Boolean(o.preserveSelection);
    const preserveModel = (o.preserveModel !== undefined)
      ? Boolean(o.preserveModel)
      : Boolean(o.preserveSelection);

    const activeThread = getActiveThread();
    const activeUi = activeThread ? getThreadUiState(activeThread.id, activeThread) : null;

    const prevProv = o.explicitProvider !== undefined
      ? String(o.explicitProvider || "")
      : ((preserveProvider && provSel && provSel.value)
          ? String(provSel.value || "")
          : ((activeUi && activeUi.hasCustomProvider && activeUi.provider) ? activeUi.provider : ""));
    const prevWasManual = o.explicitModel !== undefined
      ? false
      : Boolean(preserveModel && modSel && modSel.value === MANUAL_MODEL_VALUE);
    const prevModel = o.explicitModel !== undefined
      ? normalizeModelName(o.explicitModel)
      : (preserveModel
          ? getSelectedModel()
          : ((activeUi && activeUi.hasCustomModel && activeUi.model) ? activeUi.model : ""));

    if (provSel) {
      const providers = modelInventory.providers.length ? modelInventory.providers : ["gemini", "ollama", "openai"];
      const targetProv = (prevProv && providers.includes(prevProv))
        ? prevProv
        : (providers.includes(modelInventory.default_provider) ? modelInventory.default_provider : providers[0]);
      provSel.innerHTML = "";
      for (const p of providers) {
        const opt = document.createElement("option");
        opt.value = p;
        const disp = (API.microsoftAuth && typeof API.microsoftAuth.formatProviderLabel === "function")
          ? API.microsoftAuth.formatProviderLabel(p)
          : p;
        opt.textContent = "Provider: " + disp;
        if (p === targetProv) opt.selected = true;
        provSel.appendChild(opt);
      }
      if (targetProv) provSel.value = targetProv;
    }

    const activeProvider = getSelectedProvider().toLowerCase();
    syncFreeChatMsAuthBtn(activeProvider);
    if (modSel) {
      modSel.innerHTML = "";
      const provDefaults = modelInventory.provider_defaults || {};
      const provDefault = normalizeModelName(
        provDefaults[activeProvider] || (activeProvider === String(modelInventory.default_provider || "").toLowerCase() ? modelInventory.default_model : "")
      );
      const autoOpt = document.createElement("option");
      autoOpt.value = "";
      autoOpt.textContent = "Auto (" + (provDefault || "Provider/Settings Default") + ")";
      modSel.appendChild(autoOpt);

      const seen = new Set();
      const validModels = [];
      const provEntry = discoveredByProvider.get(activeProvider);
      if (provEntry && Array.isArray(provEntry.models)) {
        for (const rawM of provEntry.models) {
          const m = normalizeModelName(rawM);
          if (!m || seen.has(m)) continue;
          seen.add(m);
          validModels.push(m);
        }
      }
      if (
        activeProvider === String(modelInventory.default_provider || "").toLowerCase() &&
        modelInventory.default_model &&
        !seen.has(modelInventory.default_model)
      ) {
        seen.add(modelInventory.default_model);
        validModels.push(modelInventory.default_model);
      }

      for (const m of validModels) {
        const opt = document.createElement("option");
        opt.value = m;
        opt.textContent = "Model: " + m;
        modSel.appendChild(opt);
      }

      const manOpt = document.createElement("option");
      manOpt.value = MANUAL_MODEL_VALUE;
      manOpt.textContent = "(Custom / Manual Model...)";
      modSel.appendChild(manOpt);

      let targetVal = "";
      const wantModel = Boolean(o.explicitModel !== undefined || preserveModel || (activeUi && activeUi.hasCustomModel));
      if (wantModel) {
        if (prevWasManual && prevModel) {
          targetVal = MANUAL_MODEL_VALUE;
        } else if (prevModel && validModels.includes(prevModel)) {
          targetVal = prevModel;
        } else if (prevModel) {
          targetVal = MANUAL_MODEL_VALUE;
          if (manInp) manInp.value = prevModel;
        } else if (activeProvider === String(modelInventory.default_provider || "").toLowerCase() && modelInventory.default_model && validModels.includes(modelInventory.default_model)) {
          targetVal = modelInventory.default_model;
        }
      } else if (
        activeProvider === String(modelInventory.default_provider || "").toLowerCase() &&
        modelInventory.default_model &&
        validModels.includes(modelInventory.default_model)
      ) {
        targetVal = modelInventory.default_model;
      }

      modSel.value = targetVal;
      if (targetVal !== MANUAL_MODEL_VALUE && manInp && o.explicitModel !== undefined) {
        manInp.value = "";
      }
      syncManualInputVisibility(false);
    }

    if (tmplSel) {
      const templates = modelInventory.templates.length
        ? modelInventory.templates
        : [
            { id: "freeform", label: "Free-Form Hunt" },
            { id: "ioc_7d_hunt", label: "7-Day IOC Sweep" },
            { id: "concise_ticket_note", label: "3-4 Line Ticket Note" },
            { id: "detailed_incident_report", label: "Detailed Incident Report" },
          ];
      const prev = (activeUi && activeUi.template) ? activeUi.template : (tmplSel.value || "freeform");
      tmplSel.innerHTML = "";
      for (const t of templates) {
        const opt = document.createElement("option");
        opt.value = t.id;
        opt.textContent = t.label || t.id;
        if (t.id === prev || (prev === "freeform" && t.id === "freeform")) opt.selected = true;
        tmplSel.appendChild(opt);
      }
    }
    renderModelStatusBadge();
  }

  function restoreThreadUiState(thread) {
    const tid = thread && thread.id ? String(thread.id) : "";
    renderedThreadId = tid;
    const st = getThreadUiState(tid, thread);
    const inp = document.getElementById("ffInput");
    if (inp) {
      inp.disabled = !thread;
      const targetDraft = thread ? String(st.draft || "") : "";
      if (inp.value !== targetDraft) {
        inp.value = targetDraft;
      }
      manualInputHeight = null;
      setComposerFullscreen(false);
      autoResizeInput();
    }
    const tmplSel = document.getElementById("ffTemplateSelect");
    if (tmplSel && st.template) {
      const hasOpt = Array.from(tmplSel.options || []).some(function (op) { return op.value === st.template; });
      if (hasOpt) tmplSel.value = st.template;
    }
    const lbSel = document.getElementById("ffLookback");
    if (lbSel && st.lookback) {
      lbSel.value = st.lookback;
    }
    const toolsChk = document.getElementById("chkEnableTools");
    if (toolsChk) {
      toolsChk.checked = Boolean(st.enableTools);
    }
    if (thread) {
      const targetProv = st.provider || getDefaultProviderName();
      const targetMod = st.hasCustomModel ? (st.model || "") : normalizeModelName(thread.model || st.model || "");
      const provSel = document.getElementById("ffProviderSelect");
      if (provSel && provSel.options && provSel.options.length > 0) {
        populateModelSelectors({
          preserveProvider: true,
          preserveModel: false,
          explicitProvider: targetProv,
          explicitModel: targetMod,
        });
      }
      const lowerProv = String(targetProv || "").trim().toLowerCase();
      if (lowerProv && modelInventory.providers.length > 0 && !discoveredByProvider.has(lowerProv)) {
        loadModels({
          probe: true,
          provider: lowerProv,
          preserveProvider: true,
          preserveModel: true,
          userTriggered: false,
        });
      }
    }
    syncStreamingControlsForActiveThread();
    renderLearnConfirmBar();
    renderActiveRunBanner();
    renderBackgroundRunsBar();
  }

  async function loadThreads() {
    syncScopeUi();
    const reqProfile = currentProfileName();
    try {
      const data = await API.apiFetch(
        "/api/ai/threads?scope=" +
          encodeURIComponent(scopeFilter || "all") +
          "&profile_name=" +
          encodeURIComponent(reqProfile)
      );
      if (reqProfile !== currentProfileName()) {
        return;
      }
      threadsBackendSupported = true;
      if (Array.isArray(data.share_users)) {
        profileShareUsers = data.share_users;
      }
      const list = Array.isArray(data.threads) ? data.threads.map(normalizeThread) : [];
      if (list.length === 0) {
        if (scopeFilter === "all") {
          await createThread("AI Threat Hunt #1");
          return;
        }
        saveRenderedThreadUiState();
        threads = [];
        activeThreadId = "";
        restoreThreadUiState(null);
        renderSidebar();
        renderStream();
        return;
      }
      threads = list;
      if (!activeThreadId || !threads.some(function (t) { return t.id === activeThreadId; })) {
        activeThreadId = threads[0].id;
      }
      loadFreeformAiRuns();
      await selectThread(activeThreadId);
    } catch (err) {
      if (err && (err.status === 404 || err.status === 405)) {
        threadsBackendSupported = false;
      }
      if (threads.length === 0) {
        const defThread = normalizeThread({
          id: "ff-local-1",
          title: "Unbound Hunt #1",
          subtitle: "0 ticket links • Ready",
          updated: nowHHMM(),
          owner_id: currentAnalystId(),
          is_shared: false,
          is_owner: true,
          can_unshare: true,
          can_delete: true,
          messages: [createWelcomeMessage()],
        });
        defThread.messagesLoaded = true;
        threads = [defThread];
        activeThreadId = defThread.id;
      }
      restoreThreadUiState(getActiveThread());
      renderSidebar();
      renderStream();
    }
  }

  async function selectThread(threadId) {
    if (renderedThreadId && renderedThreadId !== threadId) {
      emitFreeformTyping({ id: renderedThreadId }, false);
      saveRenderedThreadUiState();
    }
    completedUnreadThreads.delete(threadId);
    activeThreadId = threadId;
    const t = getActiveThread();
    restoreThreadUiState(t);
    renderSidebar();
    if (t && threadsBackendSupported && !t.messagesLoaded) {
      try {
        const data = await API.apiFetch("/api/ai/threads/" + encodeURIComponent(threadId));
        const threadObj = (data && data.thread && typeof data.thread === "object") ? data.thread : null;
        const msgs = (threadObj && Array.isArray(threadObj.messages))
          ? threadObj.messages
          : (data && Array.isArray(data.messages) ? data.messages : null);
        if (threadObj) {
          if (threadObj.title) t.title = String(threadObj.title);
          if (threadObj.provider !== undefined) t.provider = String(threadObj.provider || "");
          if (threadObj.model !== undefined) t.model = normalizeModelName(threadObj.model);
          if (threadObj.pinned !== undefined) t.pinned = Boolean(threadObj.pinned);
          if (threadObj.owner_id !== undefined) t.owner_id = String(threadObj.owner_id || "");
          if (threadObj.owner_workstation !== undefined) t.owner_workstation = String(threadObj.owner_workstation || "");
          if (threadObj.is_shared !== undefined) t.is_shared = Boolean(threadObj.is_shared);
          if (threadObj.shared_at !== undefined) t.shared_at = String(threadObj.shared_at || "");
          if (Array.isArray(threadObj.shared_with)) t.shared_with = threadObj.shared_with.slice();
          if (threadObj.is_owner !== undefined) t.is_owner = Boolean(threadObj.is_owner);
          if (threadObj.can_unshare !== undefined) t.can_unshare = Boolean(threadObj.can_unshare);
          if (threadObj.can_delete !== undefined) t.can_delete = Boolean(threadObj.can_delete);
        }
        if (Array.isArray(msgs)) {
          t.messages = msgs.map(normalizeMessage);
          if (t.messages.length === 0) {
            t.messages.push(createWelcomeMessage());
          }
          t.messagesLoaded = true;
        }
      } catch (err) {
        if (err && err.status === 403) {
          if (shell) shell.showToast("Private chat access denied (" + (err.message || "owned by another analyst") + ").");
          await loadThreads();
          return;
        }
        if (err && (err.status === 404 || err.status === 405)) {
          threadsBackendSupported = false;
        }
        if (t.messages.length === 0) {
          t.messages.push(createWelcomeMessage());
        }
        t.messagesLoaded = true;
      }
    } else if (t && t.messages.length === 0) {
      t.messages.push(createWelcomeMessage());
      t.messagesLoaded = true;
    }
    if (activeThreadId !== threadId) return;
    restoreThreadUiState(t);
    renderSidebar();
    renderStream({ restoreScroll: true });
    refreshLivePresenceForThread(threadId);
  }

  async function refreshLivePresenceForThread(threadId) {
    if (!threadsBackendSupported || !threadId) return;
    try {
      const res = await API.apiFetch(
        "/api/chat/presence?scope_type=freeform&scope_id=" + encodeURIComponent(threadId)
      );
      if (res && Array.isArray(res.states)) {
        liveStatesByThread.set(threadId, res.states);
        if (threadId === activeThreadId) {
          renderLivePresenceBar();
          renderActiveRunBanner();
          if (!activeStreamsByThread.has(threadId)) renderStream();
        }
      }
    } catch (_err) {}
  }

  function emitFreeformTyping(thread, isTyping) {
    if (!threadsBackendSupported) return;
    const tid = thread && thread.id ? String(thread.id) : "";
    const myCid = getTabClientId();
    if (!isTyping) {
      if (typingClearTimer) {
        clearTimeout(typingClearTimer);
        typingClearTimer = null;
      }
      const targetTid = tid || lastTypingThreadId;
      if (!targetTid) return;
      lastTypingThreadId = "";
      lastTypingPingAt = 0;
      API.apiFetch("/api/chat/presence", {
        method: "POST",
        body: { scope_type: "freeform", scope_id: targetTid, client_id: myCid, typing: false },
      }).catch(function () {});
      return;
    }
    if (!tid || !thread.is_shared) return;
    const now = Date.now();
    if (typingClearTimer) clearTimeout(typingClearTimer);
    typingClearTimer = setTimeout(function () {
      emitFreeformTyping({ id: tid }, false);
    }, 3500);
    if (lastTypingThreadId === tid && (now - lastTypingPingAt) < 2000) return;
    lastTypingThreadId = tid;
    lastTypingPingAt = now;
    API.apiFetch("/api/chat/presence", {
      method: "POST",
      body: { scope_type: "freeform", scope_id: tid, client_id: myCid, typing: true },
    }).catch(function () {});
  }

  function renderLivePresenceBar() {
    const bar = document.getElementById("ffLivePresenceBar");
    if (!bar) return;
    const states = liveStatesByThread.get(activeThreadId) || [];
    const myCid = getTabClientId();
    const others = states.filter(function (s) {
      return s && (!myCid || s.client_id !== myCid);
    });
    if (others.length === 0) {
      bar.innerHTML = "";
      bar.classList.add("sl-hidden");
      return;
    }
    const typers = [];
    const streamers = [];
    for (const st of others) {
      const who = st.actor_id || "Teammate";
      if (st.kind === "stream") {
        if (!streamers.includes(who)) streamers.push(who);
      } else if (st.kind === "typing") {
        if (!typers.includes(who)) typers.push(who);
      }
    }
    const parts = [];
    if (typers.length > 0) {
      parts.push(typers.join(", ") + (typers.length === 1 ? " is typing…" : " are typing…"));
    }
    if (streamers.length > 0) {
      parts.push(streamers.join(", ") + " streaming AI response live…");
    }
    if (parts.length === 0) {
      bar.innerHTML = "";
      bar.classList.add("sl-hidden");
      return;
    }
    bar.innerHTML = "";
    const dot = document.createElement("span");
    dot.className = "live-presence-dot";
    const txt = document.createElement("span");
    txt.textContent = parts.join(" • ");
    bar.appendChild(dot);
    bar.appendChild(txt);
    bar.classList.remove("sl-hidden");
  }

  async function syncActiveThreadLive(updatedThreadId) {
    if (!threadsBackendSupported || ffSyncInFlight) return;
    ffSyncInFlight = true;
    try {
      const data = await API.apiFetch("/api/ai/threads?scope=" + encodeURIComponent(scopeFilter || "all"));
      const freshList = Array.isArray(data.threads) ? data.threads.map(normalizeThread) : [];
      const oldById = new Map(threads.map(function (t) { return [t.id, t]; }));
      for (const ft of freshList) {
        const old = oldById.get(ft.id);
        if (
          old &&
          old.messagesLoaded &&
          (isThreadStreaming(ft.id) || (old.updatedAt === ft.updatedAt && old.title === ft.title && ft.id !== updatedThreadId))
        ) {
          ft.messages = old.messages;
          ft.messagesLoaded = true;
        }
      }
      threads = freshList;
      if (activeThreadId && !threads.some(function (t) { return t.id === activeThreadId; })) {
        if (threads.length > 0) {
          const nextId = threads[0].id;
          await selectThread(nextId);
        } else {
          saveRenderedThreadUiState();
          activeThreadId = "";
          restoreThreadUiState(null);
          renderSidebar();
          renderStream();
        }
        return;
      }
      const active = getActiveThread();
      if (active && !isThreadStreaming(active.id) && (updatedThreadId === active.id || !active.messagesLoaded)) {
        const det = await API.apiFetch("/api/ai/threads/" + encodeURIComponent(active.id));
        const thObj = det && det.thread ? det.thread : null;
        if (thObj && active.id === activeThreadId && !isThreadStreaming(active.id)) {
          const norm = normalizeThread(thObj);
          if (norm.messages.length === 0) norm.messages.push(createWelcomeMessage());
          norm.messagesLoaded = true;
          const idx = threads.findIndex(function (x) { return x.id === active.id; });
          if (idx >= 0) threads[idx] = norm;
        }
      }
      renderSidebar();
      renderStream();
    } catch (_err) {
    } finally {
      ffSyncInFlight = false;
    }
  }

  async function createThread(customTitle) {
    if (renderedThreadId) {
      emitFreeformTyping({ id: renderedThreadId }, false);
      saveRenderedThreadUiState();
    }
    if (scopeFilter === "shared") {
      scopeFilter = "all";
      syncScopeUi();
    }
    const n = threads.length + 1;
    const title = customTitle || ("AI Threat Hunt #" + n);
    const defaultProv = getDefaultProviderName();
    const defaultMod = getDefaultModelForProvider(defaultProv);
    if (threadsBackendSupported) {
      const targetProfile = currentProfileName();
      try {
        const res = await API.apiFetch("/api/ai/threads", {
          method: "POST",
          body: {
            title: title,
            profile_name: targetProfile,
            is_shared: false,
            provider: defaultProv,
            model: defaultMod,
          },
        });
        if (res && res.thread) {
          const created = normalizeThread(res.thread);
          if (created.messages.length === 0) {
            created.messages.push(createWelcomeMessage());
          }
          created.messagesLoaded = true;
          threads.unshift(created);
          activeThreadId = created.id;
          restoreThreadUiState(created);
          renderSidebar();
          renderStream();
          focusInput();
          return;
        }
      } catch (err) {
        if (err && (err.status === 404 || err.status === 405)) {
          threadsBackendSupported = false;
        } else if (shell) {
          shell.showToast("Thread create warning: " + err.message);
        }
      }
    }
    const localThread = normalizeThread({
      id: "ff-" + Date.now(),
      title: title,
      subtitle: "0 ticket links • Local session",
      updated: nowHHMM(),
      provider: defaultProv,
      model: defaultMod,
      owner_id: currentAnalystId(),
      is_shared: false,
      is_owner: true,
      can_unshare: true,
      can_delete: true,
      messages: [createWelcomeMessage()],
    });
    localThread.messagesLoaded = true;
    threads.unshift(localThread);
    activeThreadId = localThread.id;
    restoreThreadUiState(localThread);
    renderSidebar();
    renderStream();
    focusInput();
  }

  async function renameThread(threadId, newTitle) {
    const clean = String(newTitle || "").trim();
    const t = threads.find(function (x) { return x.id === threadId; });
    editingThreadId = "";
    if (!t || !clean) {
      renderSidebar();
      return;
    }
    if (!isOwnerOf(t)) {
      if (shell) shell.showToast("Only the original owner (" + (t.owner_id || "owner") + ") can rename this chat.");
      renderSidebar();
      return;
    }
    const prevTitle = t.title;
    t.title = clean;
    if (threadsBackendSupported) {
      try {
        await API.apiFetch("/api/ai/threads/" + encodeURIComponent(threadId), {
          method: "PATCH",
          body: { title: clean },
        });
      } catch (err) {
        if (err && err.status === 403) {
          t.title = prevTitle;
          if (shell) shell.showToast(err.message || "Permission denied.");
        } else if (err && (err.status === 404 || err.status === 405)) {
          threadsBackendSupported = false;
        }
      }
    }
    renderSidebar();
    renderStream();
  }

  async function togglePinThread(threadId) {
    const t = threads.find(function (x) { return x.id === threadId; });
    if (!t) return;
    if (!isOwnerOf(t)) {
      if (shell) shell.showToast("Only original owner can pin or unpin this chat.");
      return;
    }
    t.pinned = !t.pinned;
    if (threadsBackendSupported) {
      try {
        await API.apiFetch("/api/ai/threads/" + encodeURIComponent(threadId), {
          method: "PATCH",
          body: { pinned: t.pinned },
        });
      } catch (err) {
        if (err && err.status === 403) {
          t.pinned = !t.pinned;
          if (shell) shell.showToast(err.message || "Permission denied.");
        } else if (err && (err.status === 404 || err.status === 405)) {
          threadsBackendSupported = false;
        }
      }
    }
    renderSidebar();
  }

  async function applyThreadShareSettings(threadId, isShared, sharedWithList) {
    const t = threads.find(function (x) { return x.id === threadId; });
    if (!t) return;
    if (threadsBackendSupported) {
      try {
        const res = await API.apiFetch("/api/ai/threads/" + encodeURIComponent(threadId), {
          method: "PATCH",
          body: {
            is_shared: Boolean(isShared),
            shared_with: Array.isArray(sharedWithList) ? sharedWithList : [],
          },
        });
        if (res && res.thread) {
          Object.assign(t, normalizeThread(Object.assign({}, t, res.thread, { messages: t.messages })));
        } else {
          t.is_shared = Boolean(isShared);
          t.shared_with = Array.isArray(sharedWithList) ? sharedWithList.slice() : [];
        }
        if (shell) {
          if (!t.is_shared) {
            shell.showToast("Hunt set back to Private (visible only to you).");
          } else if (t.shared_with && t.shared_with.length > 0) {
            shell.showToast("Hunt shared with " + t.shared_with.join(", ") + ".");
          } else {
            shell.showToast("Hunt shared with everyone in this profile.");
          }
        }
      } catch (err) {
        if (err && (err.status === 404 || err.status === 405)) {
          threadsBackendSupported = false;
          t.is_shared = Boolean(isShared);
          t.shared_with = Array.isArray(sharedWithList) ? sharedWithList.slice() : [];
        } else {
          if (shell) shell.showToast(err ? err.message : "Share update failed.");
          return;
        }
      }
    } else {
      t.is_shared = Boolean(isShared);
      t.shared_with = Array.isArray(sharedWithList) ? sharedWithList.slice() : [];
    }
    renderSidebar();
    renderStream();
  }

  function toggleShareThread(threadId) {
    const t = threads.find(function (x) { return x.id === threadId; });
    if (!t) return;
    if (!isOwnerOf(t)) {
      if (shell) {
        shell.showToast("Only original owner (" + (t.owner_id || "owner") + ") can manage sharing for this hunt.");
      }
      return;
    }

    const existingModal = document.getElementById("ffShareModalBackdrop");
    if (existingModal && existingModal.parentNode) existingModal.parentNode.removeChild(existingModal);

    const backdrop = document.createElement("div");
    backdrop.id = "ffShareModalBackdrop";
    backdrop.style.cssText = "position:fixed;inset:0;z-index:9998;background:rgba(10,14,22,0.78);display:flex;align-items:center;justify-content:center;padding:16px;";

    const card = document.createElement("div");
    card.className = "es-context-card";
    card.style.cssText = "width:100%;max-width:440px;padding:16px;background:var(--bg-surface);border:1px solid var(--border);border-radius:10px;box-shadow:0 16px 48px rgba(0,0,0,0.5);";
    backdrop.appendChild(card);

    const title = document.createElement("strong");
    title.style.cssText = "font-size:14px;color:var(--text-bright);display:block;margin-bottom:8px;";
    title.textContent = "Share AI Threat Hunt: " + (t.title || "Untitled");
    card.appendChild(title);

    const curSw = Array.isArray(t.shared_with) ? t.shared_with : [];
    let mode = !t.is_shared ? "private" : (curSw.length > 0 ? "users" : "all");
    const selectedSet = new Set(curSw.map(function (u) { return String(u).toLowerCase(); }));

    const modeWrap = document.createElement("div");
    modeWrap.style.cssText = "display:flex;flex-direction:column;gap:6px;margin-bottom:10px;";
    for (const [val, lbl] of [
      ["private", "Private (Only me)"],
      ["all", "Share with Everyone in Profile"],
      ["users", "Share with Specific Users in Profile"],
    ]) {
      const lblEl = document.createElement("label");
      lblEl.style.cssText = "display:flex;align-items:center;gap:8px;cursor:pointer;font-size:12.5px;";
      const r = document.createElement("input");
      r.type = "radio";
      r.name = "ffShareMode";
      r.value = val;
      r.checked = mode === val;
      r.addEventListener("change", function () {
        mode = val;
        usersBox.style.display = mode === "users" ? "" : "none";
      });
      lblEl.appendChild(r);
      lblEl.appendChild(document.createTextNode(lbl));
      modeWrap.appendChild(lblEl);
    }
    card.appendChild(modeWrap);

    const usersBox = document.createElement("div");
    usersBox.style.cssText = "border:1px solid var(--border);border-radius:6px;padding:8px;margin-bottom:10px;max-height:180px;overflow:auto;display:" + (mode === "users" ? "block" : "none") + ";";
    const me = currentAnalystId().toLowerCase();
    const candidates = (profileShareUsers || []).filter(function (u) {
      return u && u.analyst_id && String(u.analyst_id).toLowerCase() !== me;
    });
    if (candidates.length > 0) {
      for (const u of candidates) {
        const aid = String(u.analyst_id).trim();
        const uLbl = document.createElement("label");
        uLbl.style.cssText = "display:flex;align-items:center;gap:8px;padding:3px 0;cursor:pointer;font-size:12px;";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = selectedSet.has(aid.toLowerCase());
        cb.addEventListener("change", function () {
          if (cb.checked) selectedSet.add(aid.toLowerCase());
          else selectedSet.delete(aid.toLowerCase());
        });
        uLbl.appendChild(cb);
        uLbl.appendChild(document.createTextNode(u.display_name ? (u.display_name + " (" + aid + ")") : aid));
        usersBox.appendChild(uLbl);
      }
    } else {
      const emptyNote = document.createElement("div");
      emptyNote.style.cssText = "font-size:11.5px;color:var(--text-muted);margin-bottom:6px;";
      emptyNote.textContent = "No other users registered in this profile yet. Enter analyst IDs below:";
      usersBox.appendChild(emptyNote);
    }
    const extraInp = document.createElement("input");
    extraInp.type = "text";
    extraInp.className = "input";
    extraInp.style.marginTop = "6px";
    extraInp.placeholder = "Additional analyst IDs (comma-separated)...";
    usersBox.appendChild(extraInp);
    card.appendChild(usersBox);

    const btnRow = document.createElement("div");
    btnRow.style.cssText = "display:flex;justify-content:flex-end;gap:8px;";
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-xs btn-ghost";
    cancelBtn.textContent = "Cancel";
    cancelBtn.addEventListener("click", function () {
      if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
    });
    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "btn btn-xs btn-ok";
    saveBtn.textContent = "Save Sharing";
    saveBtn.addEventListener("click", async function () {
      let nextShared = false;
      let nextUsers = [];
      if (mode === "all") {
        nextShared = true;
      } else if (mode === "users") {
        const extra = extraInp.value.split(",").map(function (s) { return s.trim().toLowerCase(); }).filter(Boolean);
        nextUsers = Array.from(new Set(Array.from(selectedSet).concat(extra)));
        if (nextUsers.length === 0) {
          if (shell) shell.showToast("Select at least one user or choose Everyone / Private.");
          return;
        }
        nextShared = true;
      }
      if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
      await applyThreadShareSettings(threadId, nextShared, nextUsers);
    });
    btnRow.appendChild(cancelBtn);
    btnRow.appendChild(saveBtn);
    card.appendChild(btnRow);

    backdrop.addEventListener("click", function (ev) {
      if (ev.target === backdrop && backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
    });
    document.body.appendChild(backdrop);
  }

  function cloneMessageForDuplicate(m) {
    return Object.assign({}, m, {
      thinking: Array.isArray(m.thinking) ? m.thinking.slice() : [],
      tools: Array.isArray(m.tools) ? m.tools.map(function (t) { return Object.assign({}, t); }) : [],
      matched_findings: Array.isArray(m.matched_findings) ? m.matched_findings.slice() : [],
      _thinkingBuffer: undefined,
    });
  }

  async function duplicateThread(threadId) {
    const src = threads.find(function (x) { return x.id === threadId; });
    if (!src) return;
    if (renderedThreadId) {
      emitFreeformTyping({ id: renderedThreadId }, false);
      saveRenderedThreadUiState();
    }
    const srcUi = getThreadUiState(src.id, src);
    const copyTitle = src.title + " (Copy)";
    if (threadsBackendSupported) {
      try {
        const res = await API.apiFetch("/api/ai/threads", {
          method: "POST",
          body: {
            title: copyTitle,
            provider: src.provider || srcUi.provider || getDefaultProviderName(),
            model: src.model || srcUi.model || "",
          },
        });
        if (res && res.thread) {
          const dup = normalizeThread(res.thread);
          dup.messages = src.messages.map(cloneMessageForDuplicate);
          dup.messagesLoaded = true;
          threads.unshift(dup);
          activeThreadId = dup.id;
          restoreThreadUiState(dup);
          renderSidebar();
          renderStream();
          if (shell) shell.showToast("Duplicated thread: " + src.title);
          return;
        }
      } catch (err) {
        if (err && (err.status === 404 || err.status === 405)) threadsBackendSupported = false;
      }
    }
    const localDup = normalizeThread({
      id: "ff-" + Date.now(),
      title: copyTitle,
      subtitle: src.subtitle,
      updated: nowHHMM(),
      provider: src.provider || srcUi.provider || "",
      model: src.model || srcUi.model || "",
      messages: src.messages.map(cloneMessageForDuplicate),
    });
    localDup.messagesLoaded = true;
    threads.unshift(localDup);
    activeThreadId = localDup.id;
    restoreThreadUiState(localDup);
    renderSidebar();
    renderStream();
    if (shell) shell.showToast("Duplicated thread: " + src.title);
  }

  async function deleteThread(threadId) {
    const target = threads.find(function (x) { return x.id === threadId; });
    if (!target || threads.length <= 1) return;
    if (!isOwnerOf(target) || target.can_delete === false) {
      if (shell) shell.showToast("Only original owner (" + (target.owner_id || "owner") + ") can delete this chat.");
      return;
    }
    const running = activeStreamsByThread.get(threadId);
    if (running && running.controller) {
      try { running.controller.abort(); } catch (_err) {}
    }
    activeStreamsByThread.delete(threadId);
    pendingLearnByThread.delete(threadId);
    threadUiStateById.delete(threadId);
    liveStatesByThread.delete(threadId);
    if (threadsBackendSupported) {
      try {
        await API.apiFetch("/api/ai/threads/" + encodeURIComponent(threadId), {
          method: "DELETE",
        });
      } catch (err) {
        if (err && err.status === 403) {
          if (shell) shell.showToast(err.message || "Permission denied.");
          return;
        }
        if (err && (err.status === 404 || err.status === 405)) threadsBackendSupported = false;
      }
    }
    threads = threads.filter(function (x) { return x.id !== threadId; });
    if (renderedThreadId === threadId) renderedThreadId = "";
    if (activeThreadId === threadId && threads.length > 0) {
      await selectThread(threads[0].id);
    } else {
      renderSidebar();
    }
    if (shell) shell.showToast("Deleted unbound thread");
  }

  function buildThreadMenu(thread) {
    const owned = isOwnerOf(thread);
    const canUnshare = owned && thread.can_unshare !== false;
    return {
      title: "Free-Form Hunt • " + thread.title,
      items: [
        {
          label: "Open Unbound Thread (0 Ticket Link)",
          shortcut: "Click",
          leftParity: true,
          onClick: function () { selectThread(thread.id); },
        },
        {
          label: thread.is_shared
            ? (canUnshare ? "Unshare (Make Private)" : "Shared by " + (thread.owner_id || "teammate") + " (Owner-Only)")
            : "Share Chat with Team",
          shortcut: thread.is_shared ? "Unshare" : "Share",
          disabled: thread.is_shared ? !canUnshare : !owned,
          onClick: function () { toggleShareThread(thread.id); },
        },
        {
          label: "Rename Thread",
          shortcut: "Edit",
          disabled: !owned,
          onClick: function () {
            editingThreadId = thread.id;
            renderSidebar();
          },
        },
        {
          label: thread.pinned ? "Unpin Thread" : "Pin Thread",
          shortcut: "Pin",
          disabled: !owned,
          onClick: function () { togglePinThread(thread.id); },
        },
        {
          label: "Duplicate Hunt Session (Private Copy)",
          shortcut: "Clone",
          onClick: function () { duplicateThread(thread.id); },
        },
        {
          label: "Copy Session Markdown",
          shortcut: "MD",
          onClick: function () {
            const md = (thread.messages || []).map(function (m) {
              const tStr = m.createdAt ? formatChatTime(m.createdAt, m.time) : (m.time || "");
              return "[" + m.role.toUpperCase() + " " + tStr + "] " + (m.content || m.short_note || "");
            }).join("\n\n");
            if (shell) shell.copyText(md);
          },
        },
        {
          label: "Inspect Run in Expanded Logs →",
          shortcut: "Alt+5",
          onClick: function () {
            const uiSt = getThreadUiState(thread.id, thread);
            const run = findLatestRunId(thread) || uiSt.lastRunId || "";
            if (shell) shell.switchView("logs", { search: run, stream: "AI_AUDIT" });
          },
        },
        { separator: true },
        {
          label: "Delete Unbound Thread",
          shortcut: "Del",
          danger: true,
          disabled: !owned || thread.can_delete === false || threads.length <= 1,
          onClick: function () { deleteThread(thread.id); },
        },
      ],
    };
  }

  function findLatestRunId(thread) {
    if (!thread || !Array.isArray(thread.messages)) return "";
    for (let i = thread.messages.length - 1; i >= 0; i--) {
      if (thread.messages[i].run_id) return thread.messages[i].run_id;
    }
    return "";
  }

  function renderSidebar() {
    syncScopeUi();
    const listEl = document.getElementById("ffThreadList");
    if (!listEl) return;
    const searchEl = document.getElementById("ffThreadSearch");
    const q = searchEl ? searchEl.value.trim().toLowerCase() : "";

    const sorted = threads.slice().sort(function (a, b) {
      if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
      return 0;
    }).filter(function (t) {
      if (!q) return true;
      return (t.title + " " + t.subtitle).toLowerCase().includes(q);
    });

    listEl.innerHTML = "";
    if (sorted.length === 0) {
      const empty = document.createElement("div");
      empty.style.padding = "12px";
      empty.style.color = "var(--text-dim)";
      empty.style.fontSize = "11px";
      empty.textContent = "No matching threads.";
      listEl.appendChild(empty);
      return;
    }

    for (const t of sorted) {
      const item = document.createElement("div");
      item.className = "ff-thread-item" + (t.id === activeThreadId ? " active" : "");
      item.setAttribute("role", "tab");
      item.setAttribute("aria-selected", t.id === activeThreadId ? "true" : "false");
      item.setAttribute("tabindex", "0");
      item.title = "Left-click to open • Right-click for thread actions";
      item.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectThread(t.id);
        }
      });

      const titleRow = document.createElement("div");
      titleRow.className = "ff-thread-title";

      if (editingThreadId === t.id) {
        const inp = document.createElement("input");
        inp.type = "text";
        inp.className = "input";
        inp.value = t.title;
        inp.style.padding = "2px 6px";
        inp.addEventListener("click", function (ev) { ev.stopPropagation(); });
        inp.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter") {
            ev.preventDefault();
            renameThread(t.id, inp.value);
          } else if (ev.key === "Escape") {
            editingThreadId = "";
            renderSidebar();
          }
        });
        inp.addEventListener("blur", function () {
          renameThread(t.id, inp.value);
        });
        titleRow.appendChild(inp);
        setTimeout(function () { inp.focus(); inp.select(); }, 0);
      } else {
        const titleSpan = document.createElement("span");
        titleSpan.style.overflow = "hidden";
        titleSpan.style.textOverflow = "ellipsis";
        titleSpan.style.whiteSpace = "nowrap";
        const runInfo = getEffectiveFreeformRunInfo(t.id);
        const isRunning = Boolean(runInfo && runInfo.active);
        const busyPrefix = isRunning ? "⏳ " : "";
        titleSpan.textContent = busyPrefix + (t.pinned ? "★ " : "") + t.title;
        titleRow.appendChild(titleSpan);

        if (isRunning) {
          const runPill = document.createElement("span");
          runPill.className = "ai-run-badge";
          runPill.textContent = "RUNNING " + formatRunElapsed(runInfo.startedAt);
          titleRow.appendChild(runPill);
        } else if (completedUnreadThreads.has(t.id)) {
          const donePill = document.createElement("span");
          donePill.className = "ai-done-badge";
          donePill.textContent = "DONE";
          titleRow.appendChild(donePill);
        }

        if (Ctx) {
          const parityBtn = Ctx.createParityButton(
            function () { return buildThreadMenu(t); },
            "⋯",
            "Thread actions"
          );
          titleRow.appendChild(parityBtn);
        }
      }

      const subRow = document.createElement("div");
      subRow.className = "ff-thread-sub";
      const subLeftWrap = document.createElement("span");
      subLeftWrap.style.display = "inline-flex";
      subLeftWrap.style.alignItems = "center";
      subLeftWrap.style.gap = "5px";
      const visBadge = document.createElement("span");
      const owned = isOwnerOf(t);
      const swCount = Array.isArray(t.shared_with) ? t.shared_with.length : 0;
      visBadge.className = "ff-vis-badge " + (t.is_shared ? "shared" : "private");
      visBadge.textContent = t.is_shared
        ? (swCount > 0 ? ("SHARED (" + swCount + " user" + (swCount === 1 ? "" : "s") + ")") : (owned ? "SHARED (Team)" : ("SHARED • " + (t.owner_id || "team"))))
        : "PRIVATE";
      subLeftWrap.appendChild(visBadge);
      const subRight = document.createElement("span");
      subRight.style.fontFamily = "var(--font-mono)";
      subRight.textContent = (t.updatedAt ? formatChatTime(t.updatedAt, t.updated) : t.updated) || "";
      subRow.appendChild(subLeftWrap);
      subRow.appendChild(subRight);

      item.appendChild(titleRow);
      item.appendChild(subRow);

      item.addEventListener("click", function () {
        if (editingThreadId !== t.id) selectThread(t.id);
      });
      if (Ctx) {
        Ctx.attachContextTrigger(item, function () {
          return buildThreadMenu(t);
        });
      }

      listEl.appendChild(item);
    }

    updateToolsBadge();
  }

  function normalizeSeverity(raw) {
    const s = String(raw || "").trim().toLowerCase();
    if (!s) return "Medium";
    if (s === "critical" || s === "urgent" || s === "very high" || s === "very_high" || s === "5") return "Critical";
    if (s === "high" || s === "malicious" || s === "4") return "High";
    if (s === "medium" || s === "moderate" || s === "suspicious" || s === "3") return "Medium";
    if (s === "low" || s === "informational" || s === "info" || s === "1" || s === "2") return "Low";
    return "Medium";
  }

  function resolveMatchedFindings(rawList, toolCalls) {
    const out = [];
    const seen = new Set();
    const queueItems = shell ? shell.getQueueItems() : [];

    function pushFinding(obj) {
      if (!obj) return;
      const key = String(obj.event_key || obj.id || obj.native_id || "");
      if (!key || seen.has(key)) return;
      seen.add(key);
      out.push(obj);
    }

    if (Array.isArray(rawList)) {
      for (const f of rawList) {
        if (typeof f === "string") {
          const found = shell ? shell.findQueueItem(f) : null;
          if (found) pushFinding(found);
          else pushFinding({ id: f, event_key: f, native_id: f, source: "SPLUNK", severity: "Medium", rule: f, host: "—", tenant: "default", platformStatus: "Matched" });
        } else if (f && typeof f === "object") {
          const existing = shell ? shell.findQueueItem(f.event_key || f.id || f.native_id) : null;
          if (existing) {
            pushFinding(existing);
          } else {
            const sk = String(f.source_kind || f.source || "splunk_es").toLowerCase();
            const src = sk.includes("s1") ? "S1" : (sk.includes("rf") ? "RF" : "SPLUNK");
            pushFinding({
              id: String(f.event_key || f.native_id || f.id || "finding"),
              event_key: String(f.event_key || f.id || ""),
              native_id: String(f.native_id || f.id || ""),
              source: src,
              source_kind: String(f.source_kind || ""),
              severity: normalizeSeverity(f.severity),
              rule: String(f.title || f.rule || f.native_id || "Matched Finding"),
              host: String(f.host || f.scope || "—"),
              tenant: String(f.scope || f.tenant || "default"),
              platformStatus: String(f.status || "Open"),
              lifecycle: /\b(closed|resolved|dismissed)\b/i.test(String(f.status || "")) ? "CLOSED" : "OPEN",
            });
          }
        }
      }
    }

    if (out.length === 0 && Array.isArray(toolCalls) && queueItems.length > 0) {
      const haystack = JSON.stringify(toolCalls).toLowerCase();
      for (const qItem of queueItems) {
        const nid = String(qItem.native_id || "").toLowerCase();
        const ek = String(qItem.event_key || "").toLowerCase();
        if ((nid && nid.length > 3 && haystack.includes(nid)) || (ek && haystack.includes(ek))) {
          pushFinding(qItem);
        }
        if (out.length >= 5) break;
      }
    }

    return out;
  }

  function buildToolMenu(tool) {
    return {
      title: "Read-Only Tool • " + tool.name + "()",
      items: [
        {
          label: "Toggle Raw JSON I/O Drawer",
          shortcut: "I/O",
          leftParity: true,
          onClick: function () {
            const el = document.getElementById("tout-" + domSafeId(tool.id));
            if (el) el.classList.toggle("open");
          },
        },
        {
          label: "Copy Tool Function Name",
          shortcut: "Name",
          onClick: function () {
            if (shell) shell.copyText(tool.name);
          },
        },
        {
          label: "Filter Expanded Logs for " + tool.name + " →",
          shortcut: "Alt+5",
          onClick: function () {
            if (shell) shell.switchView("logs", { search: tool.name, stream: "ALL" });
          },
        },
        {
          label: "Inspect in 32-Tool AI Policy →",
          shortcut: "Alt+3",
          onClick: function () {
            if (shell) shell.switchView("admin", { subtab: "ai_policy" });
          },
        },
      ],
    };
  }

  function buildFindingMenu(finding, shortNote) {
    const plat = finding.source === "S1"
      ? "S1 Case-Only"
      : (finding.source === "RF" ? "Recorded Future" : "Splunk ES");
    const primaryIoc = (finding.ip && finding.ip !== "—")
      ? finding.ip
      : (finding.host && finding.host !== "—" ? finding.host : "");

    return {
      title: (finding.native_id || finding.id) + " [" + finding.source + "]",
      items: [
        {
          label: "Jump to Finding in Unified Queue",
          shortcut: "Alt+2",
          leftParity: true,
          onClick: function () {
            if (shell) shell.switchView("queue-chat", { focusKey: finding.event_key || finding.id });
          },
        },
        {
          label: "Close in " + plat + "…",
          shortcut: "Close",
          leftParity: true,
          onClick: function () {
            if (shell) shell.openCloseModal(finding);
          },
        },
        {
          label: "Sweep Primary Entity (-7d) in Free-Form Chat",
          shortcut: "7d",
          disabled: !primaryIoc,
          onClick: function () {
            const inp = document.getElementById("ffInput");
            if (inp) {
              inp.value = "Review all telemetry and sightings for " + primaryIoc + " in the last 7 days.";
              sendMessage();
            }
          },
        },
        {
          label: "Place " + (primaryIoc || "IOC") + " on RF Watchlist…",
          shortcut: "Alt+4",
          disabled: !primaryIoc,
          onClick: function () {
            if (shell) {
              shell.switchView("admin", {
                subtab: "watchlists",
                action: "stage_ioc",
                ioc: primaryIoc,
                annotation: "Pivoted from Free-Form Chat (" + (finding.native_id || finding.id) + ")",
              });
            }
          },
        },
        {
          label: "Teach SOC Knowledge →",
          shortcut: "Alt+6",
          onClick: function () {
            if (shell) {
              shell.switchView("knowledge", {
                action: "stage_lesson",
                title: (finding.rule || "Finding") + " (" + (finding.host || "host") + ")",
                category: "takeaway",
                tags: [String(finding.source || "").toLowerCase(), finding.tenant || ""].filter(Boolean),
                content: shortNote || finding.summary || finding.rule || "",
              });
            }
          },
        },
        { separator: true },
        {
          label: "Copy 3–4 Line Note",
          shortcut: "Copy",
          disabled: !(shortNote || finding.shortNote),
          onClick: function () {
            if (shell) shell.copyText(shortNote || finding.shortNote);
          },
        },
      ],
    };
  }

  function syncVisibilityCheckboxesFromShell() {
    if (!shell || typeof shell.getChatVisibilityPrefs !== "function") return;
    const prefs = shell.getChatVisibilityPrefs();
    const chkThink = document.getElementById("chkShowThinking");
    const chkTools = document.getElementById("chkShowTools");
    const chkMatched = document.getElementById("chkShowMatchedFindings");
    if (chkThink) chkThink.checked = Boolean(prefs.showThinking);
    if (chkTools) chkTools.checked = Boolean(prefs.showTools);
    if (chkMatched) chkMatched.checked = Boolean(prefs.showMatchedFindings);
  }

  function handleVisibilityCheckboxChange() {
    const chkThink = document.getElementById("chkShowThinking");
    const chkTools = document.getElementById("chkShowTools");
    const chkMatched = document.getElementById("chkShowMatchedFindings");
    if (shell && typeof shell.setChatVisibilityPrefs === "function") {
      shell.setChatVisibilityPrefs({
        showThinking: chkThink ? Boolean(chkThink.checked) : true,
        showTools: chkTools ? Boolean(chkTools.checked) : true,
        showMatchedFindings: chkMatched ? Boolean(chkMatched.checked) : true,
      });
    }
    renderStream();
  }

  function renderStream(opts) {
    const o = opts || {};
    const thread = getActiveThread();
    const titleEl = document.getElementById("ffActiveTitle");
    const ownBadgeEl = document.getElementById("ffOwnershipBadge");
    const shareBtn = document.getElementById("ffShareToggleBtn");
    if (typeof window.SOCLensChatStream !== "undefined") {
      // Tag streaming bubble for in-place 60fps rAF patching
    }
    const streamEl = document.getElementById("ffStream");
    const composerEl = document.querySelector("#view-free-chat .ff-composer");
    if (!ffScrollCtrl && streamEl && window.SOCLensChatScroll) {
      ffScrollCtrl = window.SOCLensChatScroll.create(streamEl, composerEl);
    }
    if (o.streamingPatchOnly && activeStreamEntry && activeStreamEntry.assistantMsg) {
      const targetMsg = activeStreamEntry.assistantMsg;
      const existingBubble = streamEl.querySelector('.msg[data-streaming-msg-id="' + String(targetMsg.id || "") + '"]');
      if (existingBubble && window.SOCLensChatStream) {
        const showThinkingEl = document.getElementById("chkShowThinking");
        const showThinking = showThinkingEl ? showThinkingEl.checked : true;
        const bodyEl = existingBubble.querySelector(".ff-answer-body");
        if (bodyEl) {
          window.SOCLensChatStream.morphHtml(bodyEl, renderSafeMarkdown(targetMsg.content || ""));
        }
        let thinkBox = existingBubble.querySelector(".thinking-box");
        const thinkArr = Array.isArray(targetMsg.thinking) ? targetMsg.thinking : [];
        if (showThinking && thinkArr.length) {
          if (!thinkBox) {
            thinkBox = document.createElement("details");
            thinkBox.className = "thinking-box";
            thinkBox.open = true;
            const sum = document.createElement("summary");
            sum.textContent = "Live Reasoning (" + thinkArr.length + ")";
            const ol = document.createElement("ol");
            ol.className = "thinking-steps-list";
            thinkBox.appendChild(sum);
            thinkBox.appendChild(ol);
            existingBubble.insertBefore(thinkBox, bodyEl || null);
          }
          const sum = thinkBox.querySelector("summary");
          if (sum) sum.textContent = "Live Reasoning (" + thinkArr.length + ")";
          const ol = thinkBox.querySelector(".thinking-steps-list");
          if (ol) {
            ol.innerHTML = "";
            thinkArr.forEach(function (step) {
              const li = document.createElement("li");
              li.textContent = String(step || "");
              ol.appendChild(li);
            });
          }
        }
        if (ffScrollCtrl) ffScrollCtrl.maybeAutoScroll(true);
        return;
      }
    }
    if (!streamEl) return;

    if (!thread) {
      renderLivePresenceBar();
      renderLearnConfirmBar();
      syncStreamingControlsForActiveThread();
      if (titleEl) titleEl.textContent = "Unbound SOC Hunt";
      if (ownBadgeEl) {
        ownBadgeEl.className = "ff-vis-badge private";
        ownBadgeEl.textContent = "NO CHAT SELECTED";
      }
      if (shareBtn) {
        shareBtn.disabled = true;
        shareBtn.textContent = "Share with Team";
      }
      streamEl.innerHTML = "";
      const emptyBox = document.createElement("div");
      emptyBox.style.padding = "22px";
      emptyBox.style.color = "var(--text-muted)";
      emptyBox.textContent = "No threads in this scope filter. Switch back to 'All Visible' or click '+ New Free-Form Hunt / Chat'.";
      streamEl.appendChild(emptyBox);
      return;
    }

    const activeStreamEntry = activeStreamsByThread.get(thread.id) || null;
    const isStreamingActiveThread = Boolean(activeStreamEntry);

    const owned = isOwnerOf(thread);
    const canUnshare = owned && thread.can_unshare !== false;
    if (titleEl) titleEl.textContent = thread.title;
    if (ownBadgeEl) {
      ownBadgeEl.className = "ff-vis-badge " + (thread.is_shared ? "shared" : "private");
      if (thread.is_shared) {
        ownBadgeEl.textContent = owned
          ? ("SHARED BY YOU (" + (thread.owner_id || currentAnalystId() || "owner") + ")")
          : ("SHARED BY " + (thread.owner_id || "teammate"));
      } else {
        ownBadgeEl.textContent = "PRIVATE • " + (thread.owner_id || currentAnalystId() || "you");
      }
    }
    if (shareBtn) {
      const swLen = Array.isArray(thread.shared_with) ? thread.shared_with.length : 0;
      if (thread.is_shared) {
        shareBtn.textContent = canUnshare
          ? (swLen > 0 ? ("Shared (" + swLen + ")...") : "Shared (Team)...")
          : "Owner-Only Share";
        shareBtn.disabled = !canUnshare;
        shareBtn.title = canUnshare
          ? "Manage sharing (Private, specific users, or everyone in profile)"
          : ("Only original owner (" + (thread.owner_id || "owner") + ") can manage sharing");
      } else {
        shareBtn.textContent = "Share...";
        shareBtn.disabled = !owned;
        shareBtn.title = "Share this AI Threat Hunt with specific users or everyone in the profile";
      }
    }

    const shellVis = (shell && typeof shell.getChatVisibilityPrefs === "function")
      ? shell.getChatVisibilityPrefs()
      : { showThinking: true, showTools: true, showMatchedFindings: true };
    const showThinkingEl = document.getElementById("chkShowThinking");
    const showToolsEl = document.getElementById("chkShowTools");
    const showMatchedEl = document.getElementById("chkShowMatchedFindings");
    const showThinking = showThinkingEl ? showThinkingEl.checked : shellVis.showThinking;
    const showTools = showToolsEl ? showToolsEl.checked : shellVis.showTools;
    const showMatchedFindings = showMatchedEl ? showMatchedEl.checked : shellVis.showMatchedFindings;
    const wasNearBottom = (streamEl.scrollHeight - streamEl.scrollTop - streamEl.clientHeight) < 85;

    renderLivePresenceBar();
    streamEl.innerHTML = "";

    for (let idx = 0; idx < thread.messages.length; idx++) {
      const m = thread.messages[idx];
      const msgDiv = document.createElement("div");
      msgDiv.className = "ff-msg " + (m.role === "user" ? "user" : "assistant");

      if (m.role === "user") {
        const head = document.createElement("div");
        head.style.display = "flex";
        head.style.justifyContent = "space-between";
        head.style.alignItems = "center";
        head.style.gap = "6px";
        head.style.fontSize = "11px";
        head.style.color = "var(--accent-soft)";
        const uLeft = document.createElement("div");
        uLeft.style.display = "flex";
        uLeft.style.alignItems = "center";
        uLeft.style.gap = "6px";
        const strong = document.createElement("strong");
        strong.textContent = "Analyst • Free-Form Query (0 Ticket Context)";
        uLeft.appendChild(strong);
        if (m.author_id) {
          const authPill = document.createElement("span");
          authPill.className = "ff-author-pill";
          authPill.textContent = m.author_id;
          uLeft.appendChild(authPill);
        }
        const timeSpan = document.createElement("span");
        timeSpan.textContent = (m.createdAt ? formatChatTime(m.createdAt, m.time) : m.time) || "";
        head.appendChild(uLeft);
        head.appendChild(timeSpan);

        const body = document.createElement("div");
        body.style.fontSize = "12.5px";
        body.style.color = "var(--text-bright)";
        body.style.whiteSpace = "pre-wrap";
        body.textContent = m.content || "";

        msgDiv.appendChild(head);
        msgDiv.appendChild(body);
        streamEl.appendChild(msgDiv);
        continue;
      }

      // Assistant header
      const isStreamingThis = Boolean(
        activeStreamEntry &&
        m.role === "assistant" &&
        (activeStreamEntry.assistantMsgId ? m.id === activeStreamEntry.assistantMsgId : idx === thread.messages.length - 1)
      );
      if (isStreamingThis && m.id) {
        msgDiv.dataset.streamingMsgId = String(m.id);
      }
      const head = document.createElement("div");
      head.style.display = "flex";
      head.style.justifyContent = "space-between";
      head.style.alignItems = "center";
      head.style.flexWrap = "wrap";
      head.style.gap = "6px";
      head.style.fontSize = "11px";
      head.style.color = "var(--text-muted)";

      const leftMeta = document.createElement("div");
      leftMeta.style.display = "flex";
      leftMeta.style.alignItems = "center";
      leftMeta.style.gap = "7px";
      leftMeta.style.flexWrap = "wrap";

      const agentTitle = document.createElement("strong");
      agentTitle.style.color = isStreamingThis ? "var(--cyan-bright)" : "var(--text-bright)";
      agentTitle.style.fontSize = "12px";
      agentTitle.textContent = isStreamingThis
        ? "⏳ SOCLens Autonomous Research Agent — Streaming"
        : "SOCLens Autonomous Research Agent";
      leftMeta.appendChild(agentTitle);

      const badge = document.createElement("span");
      badge.className = "unbound-badge";
      badge.textContent = "0 TICKET LINK";
      leftMeta.appendChild(badge);

      if (m.model) {
        const modSpan = document.createElement("span");
        modSpan.textContent = m.model;
        leftMeta.appendChild(modSpan);
      }
      if (m.run_id) {
        const runSpan = document.createElement("span");
        runSpan.style.fontFamily = "var(--font-mono)";
        runSpan.style.fontSize = "10px";
        runSpan.style.color = "var(--accent-soft)";
        runSpan.textContent = "run=" + m.run_id;
        leftMeta.appendChild(runSpan);
      }

      const rightTime = document.createElement("span");
      rightTime.textContent = (m.createdAt ? formatChatTime(m.createdAt, m.time) : m.time) || "";
      head.appendChild(leftMeta);
      head.appendChild(rightTime);
      msgDiv.appendChild(head);

      // Thinking trace
      if (showThinking && Array.isArray(m.thinking) && m.thinking.length > 0) {
        const details = document.createElement("details");
        details.className = "thinking-box";
        details.open = true;

        const summary = document.createElement("summary");
        const sumLeft = document.createElement("span");
        sumLeft.textContent = isStreamingThis
          ? ("Live Reasoning (" + m.thinking.length + ")")
          : ("Reasoning / Thinking Steps (" + m.thinking.length + " steps)");
        const sumRight = document.createElement("span");
        sumRight.style.fontSize = "10.5px";
        sumRight.style.color = "var(--text-muted)";
        sumRight.textContent = "Click to Collapse / Expand";
        summary.appendChild(sumLeft);
        summary.appendChild(sumRight);
        details.appendChild(summary);

        const ol = document.createElement("ol");
        ol.className = "thinking-steps-list";
        for (const step of m.thinking) {
          const li = document.createElement("li");
          li.textContent = String(step || "");
          ol.appendChild(li);
        }
        details.appendChild(ol);
        msgDiv.appendChild(details);
      }

      // Tool usage trace
      if (showTools && Array.isArray(m.tools) && m.tools.length > 0) {
        const box = document.createElement("div");
        box.className = "tools-trace-box";

        const tHead = document.createElement("div");
        tHead.className = "tools-trace-head";
        const tTitle = document.createElement("span");
        tTitle.textContent = "All Tool Usage (" + m.tools.length + " Read-Only Calls)";
        const tBadge = document.createElement("span");
        tBadge.className = "readonly-badge";
        tBadge.textContent = "READ-ONLY ALLOWLIST";
        tHead.appendChild(tTitle);
        tHead.appendChild(tBadge);
        box.appendChild(tHead);

        const tList = document.createElement("div");
        tList.className = "tool-step-list";
        for (const t of m.tools) {
          const stepDiv = document.createElement("div");
          stepDiv.className = "tool-step-item";
          stepDiv.title = "Right-click or click Raw I/O / ⋯ for tool actions";

          const row = document.createElement("div");
          row.className = "tool-step-row";

          const rowLeft = document.createElement("div");
          rowLeft.style.display = "flex";
          rowLeft.style.alignItems = "center";
          rowLeft.style.gap = "7px";
          rowLeft.style.flexWrap = "wrap";

          const roBadge = document.createElement("span");
          roBadge.className = t.blocked ? "sev-pill sev-Critical" : "readonly-badge";
          roBadge.textContent = t.blocked ? "BLOCKED" : "READ-ONLY";
          rowLeft.appendChild(roBadge);

          const fnName = document.createElement("span");
          fnName.className = "tool-fn-name";
          fnName.textContent = t.name + "()";
          rowLeft.appendChild(fnName);

          const sumSpan = document.createElement("span");
          sumSpan.style.fontSize = "11px";
          sumSpan.style.color = "var(--text-bright)";
          sumSpan.textContent = "→ " + t.summary;
          rowLeft.appendChild(sumSpan);

          const rowRight = document.createElement("div");
          rowRight.style.display = "flex";
          rowRight.style.alignItems = "center";
          rowRight.style.gap = "6px";

          if (t.latency) {
            const lat = document.createElement("span");
            lat.style.fontFamily = "var(--font-mono)";
            lat.style.fontSize = "10.5px";
            lat.style.color = "var(--text-muted)";
            lat.textContent = t.latency;
            rowRight.appendChild(lat);
          }

          const rawBtn = document.createElement("button");
          rawBtn.type = "button";
          rawBtn.className = "btn btn-xs btn-ghost";
          rawBtn.textContent = "Raw I/O";
          rawBtn.addEventListener("click", function () {
            const drawer = document.getElementById("tout-" + domSafeId(t.id));
            if (drawer) drawer.classList.toggle("open");
          });
          rowRight.appendChild(rawBtn);

          if (Ctx) {
            rowRight.appendChild(Ctx.createParityButton(function () { return buildToolMenu(t); }, "⋯", "Tool trace actions"));
          }

          row.appendChild(rowLeft);
          row.appendChild(rowRight);

          const argsLine = document.createElement("div");
          argsLine.className = "tool-args-line";
          argsLine.textContent = t.args || "{}";

          const outDrawer = document.createElement("div");
          outDrawer.className = "tool-output-drawer";
          outDrawer.id = "tout-" + domSafeId(t.id);
          const rawText = t.output || t.summary || "";
          const rawLines = String(rawText).split("\n");
          const filterRow = document.createElement("div");
          filterRow.className = "raw-io-filter-row";
          const filterInp = document.createElement("input");
          filterInp.type = "search";
          filterInp.className = "input raw-io-filter-input";
          filterInp.placeholder = "Filter raw JSON...";
          filterInp.setAttribute("aria-label", "Filter raw JSON");
          const countSpan = document.createElement("span");
          countSpan.className = "raw-io-match-count";
          filterRow.appendChild(filterInp);
          filterRow.appendChild(countSpan);
          const outPre = document.createElement("pre");
          outPre.style.margin = "0";
          outPre.textContent = rawText;
          filterInp.addEventListener("input", function () {
            const fq = String(filterInp.value || "").trim().toLowerCase();
            if (!fq) {
              outPre.textContent = rawText;
              countSpan.textContent = "";
              return;
            }
            const matched = rawLines.filter(function (ln) { return ln.toLowerCase().includes(fq); });
            outPre.textContent = matched.length ? matched.join("\n") : "(No matching JSON lines)";
            countSpan.textContent = matched.length + " / " + rawLines.length;
          });
          outDrawer.appendChild(filterRow);
          outDrawer.appendChild(outPre);

          stepDiv.appendChild(row);
          stepDiv.appendChild(argsLine);
          stepDiv.appendChild(outDrawer);

          if (Ctx) {
            Ctx.attachContextTrigger(stepDiv, function () { return buildToolMenu(t); });
          }
          tList.appendChild(stepDiv);
        }
        box.appendChild(tList);
        msgDiv.appendChild(box);
      }

      // Error banner if present
      if (m.error) {
        const errDiv = document.createElement("div");
        errDiv.className = "guardrail-s1-banner";
        errDiv.style.color = "var(--danger-bright)";
        errDiv.textContent = "Error: " + m.error;
        msgDiv.appendChild(errDiv);
        if (API.microsoftAuth && API.microsoftAuth.isAuthRequiredMessage(m.error)) {
          msgDiv.appendChild(API.microsoftAuth.buildAuthActionBanner(m.error, {
            provider: m.provider || getSelectedProvider() || "copilot_studio",
            shell: shell,
            onAuthenticated: function () {
              syncFreeChatMsAuthBtn(getSelectedProvider());
              loadModels({ probe: true, provider: getSelectedProvider(), preserveSelection: true });
            },
          }));
        }
      }

      // Answer markdown body
      if (m.content) {
        const ansDiv = document.createElement("div");
        ansDiv.className = "ff-answer-body";
        ansDiv.innerHTML = renderSafeMarkdown(m.content);
        msgDiv.appendChild(ansDiv);
      } else if (isStreamingThis && !m.error) {
        const ansDiv = document.createElement("div");
        ansDiv.className = "ff-answer-body";
        ansDiv.innerHTML = renderSafeMarkdown(
          (Array.isArray(m.thinking) && m.thinking.length > 0)
            ? "*Reasoning in progress…*"
            : "*Streaming response in progress…*"
        );
        msgDiv.appendChild(ansDiv);
      }

      // Learn saved link
      if (m.learn_saved_id) {
        const lRow = document.createElement("div");
        lRow.style.display = "flex";
        lRow.style.alignItems = "center";
        lRow.style.gap = "8px";
        const lBadge = document.createElement("span");
        lBadge.className = "readonly-badge";
        lBadge.textContent = "SAVED TO KNOWLEDGE: " + m.learn_saved_id;
        const lBtn = document.createElement("button");
        lBtn.type = "button";
        lBtn.className = "btn btn-xs btn-cyan";
        lBtn.textContent = "Inspect in Knowledge Window (Alt+6) →";
        lBtn.addEventListener("click", function () {
          if (shell) shell.switchView("knowledge", { selectedId: m.learn_saved_id });
        });
        lRow.appendChild(lBadge);
        lRow.appendChild(lBtn);
        msgDiv.appendChild(lRow);
      }

      // Matched Findings
      const matched = showMatchedFindings ? resolveMatchedFindings(m.matched_findings, m.tools) : [];
      if (showMatchedFindings && matched.length > 0) {
        const strip = document.createElement("div");
        strip.className = "matched-findings-strip";

        const sHead = document.createElement("div");
        sHead.style.display = "flex";
        sHead.style.alignItems = "center";
        sHead.style.justifyContent = "space-between";
        const sTitle = document.createElement("strong");
        sTitle.style.fontSize = "11.5px";
        sTitle.style.color = "var(--accent-soft)";
        sTitle.textContent = "Matched SOCLens Findings (" + matched.length + ") — Jump to Queue or Close Directly:";
        sHead.appendChild(sTitle);
        strip.appendChild(sHead);

        for (const f of matched) {
          const card = document.createElement("div");
          card.className = "matched-finding-card";

          const leftInfo = document.createElement("div");
          leftInfo.style.display = "flex";
          leftInfo.style.alignItems = "center";
          leftInfo.style.gap = "7px";
          leftInfo.style.flexWrap = "wrap";

          const srcBadge = document.createElement("span");
          srcBadge.className = "src-badge src-" + f.source;
          srcBadge.textContent = f.source;
          leftInfo.appendChild(srcBadge);

          const sevLabel = normalizeSeverity(f.severity);
          const sevPill = document.createElement("span");
          sevPill.className = "sev-pill sev-" + sevLabel;
          sevPill.textContent = sevLabel;
          leftInfo.appendChild(sevPill);

          const ruleStrong = document.createElement("strong");
          ruleStrong.style.color = "var(--text-bright)";
          ruleStrong.textContent = (f.native_id || f.id) + ": " + (f.rule || "Finding");
          leftInfo.appendChild(ruleStrong);

          const scopeSpan = document.createElement("span");
          scopeSpan.style.fontFamily = "var(--font-mono)";
          scopeSpan.style.fontSize = "11px";
          scopeSpan.style.color = "var(--text-muted)";
          scopeSpan.textContent = "(" + (f.host || "—") + " • " + (f.tenant || "default") + ")";
          leftInfo.appendChild(scopeSpan);

          const stPill = document.createElement("span");
          stPill.className = "status-pill" + (f.lifecycle === "CLOSED" ? " closed" : "");
          stPill.textContent = f.platformStatus || "Open";
          leftInfo.appendChild(stPill);

          const btns = document.createElement("div");
          btns.style.display = "flex";
          btns.style.gap = "6px";
          btns.style.alignItems = "center";

          const jumpBtn = document.createElement("button");
          jumpBtn.type = "button";
          jumpBtn.className = "btn btn-xs btn-accent-outline";
          jumpBtn.textContent = "Jump to Queue ↗";
          jumpBtn.addEventListener("click", function () {
            if (shell) shell.switchView("queue-chat", { focusKey: f.event_key || f.id });
          });

          const closeBtn = document.createElement("button");
          closeBtn.type = "button";
          closeBtn.className = "btn btn-xs btn-ok";
          closeBtn.textContent = "Close Finding";
          closeBtn.addEventListener("click", function () {
            if (shell) shell.openCloseModal(f);
          });

          btns.appendChild(jumpBtn);
          btns.appendChild(closeBtn);
          if (Ctx) {
            btns.appendChild(Ctx.createParityButton(function () { return buildFindingMenu(f, m.short_note); }, "⋯", "Finding actions"));
            Ctx.attachContextTrigger(card, function () { return buildFindingMenu(f, m.short_note); });
          }

          card.appendChild(leftInfo);
          card.appendChild(btns);
          strip.appendChild(card);
        }
        msgDiv.appendChild(strip);
      }

      // 3-4 Line Note & Detailed Report
      if (m.short_note) {
        const noteBox = document.createElement("div");
        noteBox.className = "note-snippet-box";

        const nHead = document.createElement("div");
        nHead.style.display = "flex";
        nHead.style.alignItems = "center";
        nHead.style.justifyContent = "space-between";
        nHead.style.gap = "8px";
        nHead.style.flexWrap = "wrap";

        const nLeft = document.createElement("div");
        nLeft.style.display = "flex";
        nLeft.style.alignItems = "center";
        nLeft.style.gap = "7px";
        const nStrong = document.createElement("strong");
        nStrong.style.fontSize = "11.5px";
        nStrong.style.color = "var(--text-bright)";
        nStrong.textContent = "Suggested Ticket Note (3–4 Lines • Concise Default)";
        const nLines = document.createElement("span");
        nLines.className = "readonly-badge";
        const lineCnt = shell ? shell.countLines(m.short_note) : 3;
        nLines.textContent = lineCnt + " LINES";
        nLeft.appendChild(nStrong);
        nLeft.appendChild(nLines);

        const nRight = document.createElement("div");
        nRight.style.display = "flex";
        nRight.style.gap = "5px";
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "btn btn-xs btn-ghost";
        copyBtn.textContent = "Copy 3-Line Note";
        copyBtn.addEventListener("click", function () {
          if (shell) shell.copyText(m.short_note);
        });
        nRight.appendChild(copyBtn);

        const repId = domSafeId(thread.id + "-rep-" + idx);
        const detBtn = document.createElement("button");
        detBtn.type = "button";
        detBtn.className = "btn btn-xs btn-cyan";
        detBtn.textContent = m.detailed_report ? "Show / Hide Detailed Report" : "Ask Detailed Report";
        detBtn.addEventListener("click", function () {
          if (m.detailed_report) {
            const box = document.getElementById(repId);
            if (box) box.classList.toggle("open");
          } else {
            const promptText = "Generate a detailed incident report for the previous hunt findings.";
            sendMessage(promptText, "detailed_incident_report", { forceTools: true });
          }
        });
        nRight.appendChild(detBtn);

        nHead.appendChild(nLeft);
        nHead.appendChild(nRight);

        const pre = document.createElement("pre");
        pre.className = "note-lines-pre";
        pre.textContent = m.short_note;

        noteBox.appendChild(nHead);
        noteBox.appendChild(pre);

        if (m.detailed_report) {
          const detBox = document.createElement("div");
          detBox.className = "detailed-report-box";
          detBox.id = repId;
          detBox.textContent = m.detailed_report;
          noteBox.appendChild(detBox);
        }

        msgDiv.appendChild(noteBox);
      }

      streamEl.appendChild(msgDiv);
    }

    // Live streaming preview for teammate / cross-tab / reloaded active runs
    const liveStates = liveStatesByThread.get(thread.id) || [];
    const myCid = getTabClientId();
    const hasLocalStream = activeStreamsByThread.has(thread.id);
    let renderedLiveCards = 0;
    for (const ls of liveStates) {
      if (!ls || ls.kind !== "stream") continue;
      if (hasLocalStream && myCid && ls.client_id === myCid) continue;
      const p = ls.payload || {};
      if (p.status !== "running" && p.status !== "cancelling") continue;
      renderedLiveCards += 1;

      const qText = String(p.question || "").trim();
      if (qText) {
        const recentMsgs = thread.messages.slice(-4);
        const alreadyRendered = recentMsgs.some(function (m) {
          return m && m.role === "user" && String(m.content || "").trim() === qText;
        });
        if (!alreadyRendered) {
          const uCard = document.createElement("div");
          uCard.className = "ff-msg user";
          const uHead = document.createElement("div");
          uHead.style.fontSize = "11px";
          uHead.style.color = "var(--accent-soft)";
          uHead.textContent = "Analyst " + (ls.actor_id || "Teammate") + " • LIVE";
          const uBody = document.createElement("div");
          uBody.textContent = qText;
          uCard.appendChild(uHead);
          uCard.appendChild(uBody);
          streamEl.appendChild(uCard);
        }
      }

      const liveDiv = document.createElement("div");
      liveDiv.className = "ff-msg assistant live-preview";
      const lHead = document.createElement("div");
      lHead.style.display = "flex";
      lHead.style.justifyContent = "space-between";
      lHead.style.alignItems = "center";
      lHead.style.fontSize = "11px";
      const lLeft = document.createElement("div");
      lLeft.style.display = "flex";
      lLeft.style.alignItems = "center";
      lLeft.style.gap = "7px";
      const lStrong = document.createElement("strong");
      lStrong.style.color = "var(--cyan-bright)";
      lStrong.textContent = (!hasLocalStream && myCid && ls.client_id === myCid)
        ? ("⏳ " + (ls.actor_id || "You") + " — Reconnected Live AI Stream")
        : ("⏳ " + (ls.actor_id || "Teammate") + " — Live Shared AI Stream");
      const lBadge = document.createElement("span");
      lBadge.className = "ff-vis-badge shared";
      lBadge.textContent = "LIVE";
      lLeft.appendChild(lStrong);
      lLeft.appendChild(lBadge);
      const lRight = document.createElement("span");
      lRight.style.color = "var(--text-muted)";
      lRight.textContent = p.model || "";
      lHead.appendChild(lLeft);
      lHead.appendChild(lRight);
      liveDiv.appendChild(lHead);

      if (showThinking && Array.isArray(p.thinking) && p.thinking.length > 0) {
        const thBox = document.createElement("details");
        thBox.className = "thinking-box";
        thBox.open = true;
        const sum = document.createElement("summary");
        sum.textContent = "Live Reasoning (" + p.thinking.length + ")";
        thBox.appendChild(sum);
        const ol = document.createElement("ol");
        ol.className = "thinking-steps-list";
        for (const stp of p.thinking) {
          const li = document.createElement("li");
          li.textContent = String(stp || "");
          ol.appendChild(li);
        }
        thBox.appendChild(ol);
        liveDiv.appendChild(thBox);
      }

      if (showTools && Array.isArray(p.tools) && p.tools.length > 0) {
        const tLine = document.createElement("div");
        tLine.style.fontSize = "10.5px";
        tLine.style.color = "var(--accent-soft)";
        tLine.textContent = "Live tools (" + p.tools.length + "): " + p.tools.map(function (t) {
          return (t && (t.name || t.tool)) ? (t.name || t.tool) : "tool";
        }).join(", ");
        liveDiv.appendChild(tLine);
      }

      const lBody = document.createElement("div");
      lBody.className = "ff-answer-body";
      lBody.innerHTML = renderSafeMarkdown(
        p.content || ((Array.isArray(p.thinking) && p.thinking.length > 0)
          ? "*Reasoning in progress…*"
          : "*Streaming response in progress…*")
      );
      liveDiv.appendChild(lBody);
      streamEl.appendChild(liveDiv);
    }

    if (!hasLocalStream && renderedLiveCards === 0) {
      const fallbackRun = aiRunsByThread.get(thread.id);
      if (fallbackRun && fallbackRun.is_active) {
        const fbDiv = document.createElement("div");
        fbDiv.className = "ff-msg assistant live-preview";
        const fbHead = document.createElement("div");
        fbHead.style.display = "flex";
        fbHead.style.justifyContent = "space-between";
        fbHead.style.fontSize = "11px";
        const fbLeft = document.createElement("strong");
        fbLeft.style.color = "var(--cyan-bright)";
        fbLeft.textContent = "⏳ Reconnected Active AI Run — " + (fallbackRun.phase || "Running…");
        const fbRight = document.createElement("span");
        fbRight.style.color = "var(--text-muted)";
        fbRight.textContent = [fallbackRun.provider, fallbackRun.model].filter(Boolean).join(" • ");
        fbHead.appendChild(fbLeft);
        fbHead.appendChild(fbRight);
        fbDiv.appendChild(fbHead);
        const fbBody = document.createElement("div");
        fbBody.className = "ff-answer-body";
        fbBody.innerHTML = renderSafeMarkdown(
          fallbackRun.partial_content || ("*" + (fallbackRun.phase || "Running AI session in background…") + "*")
        );
        fbDiv.appendChild(fbBody);
        streamEl.appendChild(fbDiv);
      }
    }

    const uiSt = getThreadUiState(thread.id, thread);
    if (o.restoreScroll && !isStreamingActiveThread && uiSt.scrollTop > 0) {
      streamEl.scrollTop = uiSt.scrollTop;
      if (ffScrollCtrl) ffScrollCtrl.setPillVisible(false);
    } else if (ffScrollCtrl) {
      ffScrollCtrl.maybeAutoScroll(isStreamingActiveThread);
    } else if (wasNearBottom) {
      streamEl.scrollTop = streamEl.scrollHeight;
    }
  }

  function renderLearnConfirmBar() {
    const bar = document.getElementById("ffLearnConfirmBar");
    if (!bar) return;
    const thread = getActiveThread();
    const targetThreadId = thread && thread.id ? String(thread.id) : "";
    const pendingLearn = targetThreadId ? pendingLearnByThread.get(targetThreadId) : null;
    if (!pendingLearn) {
      bar._learnInputs = null;
      bar.classList.add("sl-hidden");
      bar.innerHTML = "";
      return;
    }
    const isRefining = isThreadStreaming(targetThreadId);
    bar.innerHTML = "";
    bar.classList.remove("sl-hidden");
    bar.style.flexDirection = "column";
    bar.style.alignItems = "stretch";
    bar.style.gap = "6px";

    const headerRow = document.createElement("div");
    headerRow.style.display = "flex";
    headerRow.style.justifyContent = "space-between";
    headerRow.style.alignItems = "center";
    headerRow.style.flexWrap = "wrap";
    headerRow.style.gap = "6px";

    const strong = document.createElement("strong");
    strong.style.color = "var(--ok-bright)";
    strong.textContent = (pendingLearn.ai_generated ? "AI-Generated Lesson Draft" : "Synthesized Lesson Draft") + " — Confirm or Adjust";
    headerRow.appendChild(strong);

    const catSel = document.createElement("select");
    catSel.className = "select";
    catSel.style.width = "168px";
    catSel.style.padding = "3px 6px";
    for (const c of ["environment_fact", "playbook", "escalation_rule", "benign_tool", "watchlist", "takeaway"]) {
      const opt = document.createElement("option");
      opt.value = c;
      opt.textContent = c;
      if (c === (pendingLearn.category || "environment_fact")) opt.selected = true;
      catSel.appendChild(opt);
    }
    headerRow.appendChild(catSel);
    bar.appendChild(headerRow);

    const fieldsGrid = document.createElement("div");
    fieldsGrid.style.display = "grid";
    fieldsGrid.style.gridTemplateColumns = "1.3fr 1fr";
    fieldsGrid.style.gap = "6px";

    const titleInp = document.createElement("input");
    titleInp.type = "text";
    titleInp.className = "input";
    titleInp.placeholder = "AI-generated title (editable)...";
    titleInp.value = String(pendingLearn.title || "");

    const tagsInp = document.createElement("input");
    tagsInp.type = "text";
    tagsInp.className = "input";
    tagsInp.placeholder = "AI-generated tags (comma-separated)...";
    tagsInp.value = Array.isArray(pendingLearn.tags) ? pendingLearn.tags.join(", ") : "";

    fieldsGrid.appendChild(titleInp);
    fieldsGrid.appendChild(tagsInp);
    bar.appendChild(fieldsGrid);

    const contentArea = document.createElement("textarea");
    contentArea.className = "textarea";
    contentArea.rows = 2;
    contentArea.style.minHeight = "48px";
    contentArea.value = String(pendingLearn.content || "");
    bar.appendChild(contentArea);

    const actions = document.createElement("div");
    actions.style.display = "flex";
    actions.style.alignItems = "center";
    actions.style.gap = "6px";
    actions.style.flexWrap = "wrap";

    const refineInp = document.createElement("input");
    refineInp.type = "text";
    refineInp.className = "input";
    refineInp.style.flex = "1 1 180px";
    refineInp.placeholder = "Optional adjustment for AI (e.g. 'treat as benign scanner only in staging')...";
    refineInp.value = String(pendingLearn.refineDraft || "");

    bar._learnInputs = {
      threadId: targetThreadId,
      catSel: catSel,
      titleInp: titleInp,
      tagsInp: tagsInp,
      contentArea: contentArea,
      refineInp: refineInp,
    };
    const syncDraftNow = function () {
      syncLearnBarEditsToStore(targetThreadId);
    };
    catSel.addEventListener("change", syncDraftNow);
    titleInp.addEventListener("input", syncDraftNow);
    tagsInp.addEventListener("input", syncDraftNow);
    contentArea.addEventListener("input", syncDraftNow);
    refineInp.addEventListener("input", syncDraftNow);

    const refineBtn = document.createElement("button");
    refineBtn.type = "button";
    refineBtn.className = "btn btn-xs btn-cyan";
    refineBtn.disabled = isRefining;
    refineBtn.textContent = isRefining ? "Refining..." : "Refine with AI";
    refineBtn.addEventListener("click", function () {
      syncLearnBarEditsToStore(targetThreadId);
      const curEntry = pendingLearnByThread.get(targetThreadId) || pendingLearn;
      const promptToSend = curEntry.originalPrompt;
      const curDraft = {
        title: titleInp.value.trim(),
        category: catSel.value,
        tags: tagsInp.value.split(",").map(function (t) { return t.trim(); }).filter(Boolean),
        content: contentArea.value.trim(),
      };
      const disp = curEntry.disposition || "";
      sendMessage(promptToSend, "freeform", {
        targetThreadId: targetThreadId,
        refinement: refineInp.value.trim() || "Make clearer and more specific for SOC analysts",
        previous_draft: curDraft,
        category: catSel.value,
        disposition: disp,
      });
    });

    const confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.className = "btn btn-xs btn-ok";
    confirmBtn.disabled = isRefining;
    confirmBtn.textContent = "Confirm Save to SOC Knowledge";
    confirmBtn.addEventListener("click", function () {
      const curEntry = pendingLearnByThread.get(targetThreadId) || pendingLearn;
      const promptToSend = curEntry.originalPrompt;
      const chosenCat = catSel.value;
      const chosenTitle = titleInp.value.trim();
      const chosenContent = contentArea.value.trim();
      const chosenTags = tagsInp.value.split(",").map(function (t) { return t.trim(); }).filter(Boolean);
      pendingLearnByThread.delete(targetThreadId);
      bar._learnInputs = null;
      renderLearnConfirmBar();
      sendMessage(promptToSend, "freeform", {
        targetThreadId: targetThreadId,
        confirm_learn: true,
        category: chosenCat,
        title: chosenTitle,
        content: chosenContent,
        tags: chosenTags,
      });
    });

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-xs btn-ghost";
    cancelBtn.textContent = "Dismiss";
    cancelBtn.addEventListener("click", function () {
      pendingLearnByThread.delete(targetThreadId);
      bar._learnInputs = null;
      renderLearnConfirmBar();
    });

    actions.appendChild(refineInp);
    actions.appendChild(refineBtn);
    actions.appendChild(confirmBtn);
    actions.appendChild(cancelBtn);
    bar.appendChild(actions);
  }

  function setStreamingControls(streaming) {
    const sendBtn = document.getElementById("ffSendBtn");
    const stopBtn = document.getElementById("ffStopBtn");
    const hasThread = Boolean(getActiveThread());
    if (sendBtn) sendBtn.disabled = Boolean(streaming || !hasThread);
    if (stopBtn) stopBtn.classList.toggle("sl-hidden", !streaming);
  }

  function syncStreamingControlsForActiveThread() {
    setStreamingControls(isThreadStreaming(activeThreadId));
  }

  async function sendMessage(overridePrompt, overrideTemplate, extraOpts) {
    if (shell && shell.isKillSwitchActive()) {
      shell.showToast("Blocked: AI Kill Switch is engaged.");
      return;
    }

    const opts = extraOpts || {};
    const targetThread = (
      opts.targetThreadId
        ? threads.find(function (t) { return t.id === opts.targetThreadId; })
        : null
    ) || getActiveThread();
    if (!targetThread) return;

    const targetThreadId = targetThread.id;
    const targetUi = getThreadUiState(targetThreadId, targetThread);
    const isViewingTarget = targetThreadId === activeThreadId;

    const inp = document.getElementById("ffInput");
    const text = String(overridePrompt != null ? overridePrompt : (inp ? inp.value : "")).trim();
    if (!text) return;

    if (overridePrompt == null) {
      targetUi.draft = "";
      if (inp && isViewingTarget) {
        inp.value = "";
        manualInputHeight = null;
        setComposerFullscreen(false);
        autoResizeInput();
      }
    }

    emitFreeformTyping(targetThread, false);

    const isSlashLearn = /^\/learn(\s|$)/i.test(text);
    const lookback = isViewingTarget ? getSelectedLookback() : (targetUi.lookback || "7d");
    const provider = isViewingTarget ? getSelectedProvider() : (targetUi.provider || targetThread.provider || "");
    const model = isViewingTarget ? getSelectedModel() : normalizeModelName(targetUi.model || targetThread.model || "");
    const template = overrideTemplate || (isViewingTarget ? getSelectedTemplate() : (targetUi.template || "freeform"));
    const useTools = (opts.forceTools !== undefined)
      ? Boolean(opts.forceTools)
      : (isViewingTarget ? isToolsEnabled() : Boolean(targetUi.enableTools));

    const history = (targetThread.messages || [])
      .filter(function (m) {
        return m && !m._isWelcome && !String(m.id || "").startsWith("msg-welcome-");
      })
      .slice(-10)
      .map(function (m) {
        return { role: m.role, content: m.content || "" };
      });

    const sendIso = new Date().toISOString();
    if (!opts.confirm_learn) {
      targetThread.messages.push({
        id: API.generateId("u"),
        role: "user",
        author_id: currentAnalystId(),
        createdAt: sendIso,
        time: formatChatTime(sendIso),
        content: text,
      });
    }

    const assistantMsg = normalizeMessage({
      id: API.generateId("a"),
      role: "assistant",
      author_id: currentAnalystId(),
      created_at: sendIso,
      model: model,
      provider: provider,
      content: "",
      thinking: [],
      tools: [],
      matched_findings: [],
      short_note: "",
      detailed_report: "",
    });
    targetThread.messages.push(assistantMsg);
    targetThread.updatedAt = sendIso;
    targetThread.updated = formatChatTime(sendIso);
    if (isOwnerOf(targetThread) && (targetThread.title.startsWith("AI Threat Hunt") || targetThread.title.startsWith("Unbound Hunt")) && !isSlashLearn) {
      targetThread.title = text.length > 48 ? text.slice(0, 45) + "..." : text;
    }

    const streamEntry = {
      controller: new AbortController(),
      assistantMsgId: assistantMsg.id,
      runId: "",
      status: "running",
      phase: "Starting AI Threat Hunt…",
      activeTool: "",
      provider: provider || "",
      model: model || "",
      startedAt: Date.now(),
    };
    activeStreamsByThread.set(targetThreadId, streamEntry);

    renderSidebar();
    renderBackgroundRunsBar();
    if (targetThreadId === activeThreadId) {
      syncStreamingControlsForActiveThread();
      renderActiveRunBanner();
      renderLearnConfirmBar();
      renderStream();
    }

    const payload = {
      prompt: text,
      thread_id: targetThreadId,
      session_id: targetThreadId,
      client_id: getTabClientId() || undefined,
      provider: provider || undefined,
      model: model || undefined,
      persona_id: (window.SOCLensPersonaPicker && window.SOCLensPersonaPicker.getSelected("freeform")) || undefined,
      template: template,
      enable_tools: useTools,
      mode: useTools ? "full_investigation" : "ask_only",
      lookback: lookback,
      history: history,
    };
    if (opts.confirm_learn) {
      payload.confirm_learn = true;
      payload.category = opts.category || "environment_fact";
      if (opts.title) payload.title = opts.title;
      if (opts.content) payload.content = opts.content;
      if (Array.isArray(opts.tags) && opts.tags.length) payload.tags = opts.tags;
    } else if (opts.refinement) {
      payload.refinement = opts.refinement;
      if (opts.previous_draft) payload.previous_draft = opts.previous_draft;
      if (opts.category) payload.category = opts.category;
      if (opts.disposition) payload.disposition = opts.disposition;
    }

    try {
      await API.streamSSEPost("/api/ai/chat/stream", payload, {
        signal: streamEntry.controller.signal,
        on_run_started: function (ev) {
          if (!ev || typeof ev !== "object") return;
          if (ev.run_id || ev.server_run_id) {
            streamEntry.runId = String(ev.run_id || ev.server_run_id);
          }
          if (ev.phase) streamEntry.phase = String(ev.phase);
          if (ev.provider) streamEntry.provider = String(ev.provider);
          if (ev.model) streamEntry.model = String(ev.model);
          if (ev.started_at) streamEntry.startedAt = Number(ev.started_at);
          if (targetThreadId === activeThreadId) {
            renderActiveRunBanner();
            syncStreamingControlsForActiveThread();
          }
          if (shell && typeof shell.refreshAiRuns === "function") shell.refreshAiRuns();
        },
        on_phase: function (ev) {
          if (!ev || typeof ev !== "object") return;
          if (ev.phase) streamEntry.phase = String(ev.phase);
          if (ev.active_tool !== undefined) streamEntry.activeTool = String(ev.active_tool || "");
          if (ev.reset_stream) {
            assistantMsg.content = "";
          }
          renderSidebar();
          if (targetThreadId === activeThreadId) {
            renderActiveRunBanner();
            if (ev.reset_stream) renderStream();
          }
        },
        on_thinking: function (ev) {
          if (!ev) return;
          if (typeof ev === "object" && Array.isArray(ev.steps)) {
            assistantMsg.thinking = ev.steps.map(function (s) { return String(s || ""); }).filter(Boolean);
            if (targetThreadId === activeThreadId) renderStream();
            return;
          }
          const hasDiscreteStep = typeof ev === "object" && Boolean(ev.step) && !ev.text;
          const stepText = typeof ev === "string"
            ? ev
            : String(ev.text || ev.step || ev.message || ev.content || "");
          if (!stepText) return;
          if (hasDiscreteStep) {
            assistantMsg.thinking.push(stepText);
          } else {
            assistantMsg._thinkingBuffer = (assistantMsg._thinkingBuffer || "") + stepText;
            const trimmed = assistantMsg._thinkingBuffer.trim();
            if (trimmed) {
              assistantMsg.thinking = [trimmed];
            }
          }
          if (targetThreadId === activeThreadId) {
            if (!ffStreamRaf && window.SOCLensChatStream) {
              ffStreamRaf = window.SOCLensChatStream.createRafPatcher(function () {
                renderStream({ streamingPatchOnly: true });
              });
            }
            if (ffStreamRaf) ffStreamRaf.schedule();
            else renderStream({ streamingPatchOnly: true });
          }
        },
        on_tool: function (ev) {
          if (!ev || typeof ev !== "object") return;
          const kind = String(ev.kind || "");
          const tName = String(ev.tool_name || ev.name || "readonly_tool");
          if (kind === "tool_start") {
            streamEntry.activeTool = tName;
            streamEntry.phase = "Executing read-only tool: " + tName + (ev.step ? (" (step " + ev.step + ")") : "") + "…";
            assistantMsg.tools.push({
              id: String(ev.call_id || ("t-" + assistantMsg.tools.length + "-" + Date.now())),
              name: tName,
              args: typeof ev.arguments === "string" ? ev.arguments : JSON.stringify(ev.arguments || {}, null, 2),
              summary: "Running...",
              output: "",
              latency: "",
              blocked: false,
              status: "running",
            });
          } else {
            let target = null;
            for (let i = assistantMsg.tools.length - 1; i >= 0; i--) {
              if (assistantMsg.tools[i].name === tName && assistantMsg.tools[i].status === "running") {
                target = assistantMsg.tools[i];
                break;
              }
            }
            if (!target) {
              target = {
                id: String(ev.call_id || ("t-" + assistantMsg.tools.length + "-" + Date.now())),
                name: tName,
                args: typeof ev.arguments === "string" ? ev.arguments : JSON.stringify(ev.arguments || {}, null, 2),
                summary: "",
                output: "",
                latency: "",
                blocked: false,
                status: "ok",
              };
              assistantMsg.tools.push(target);
            }
            if (kind === "tool_blocked") {
              target.blocked = true;
              target.status = "blocked";
              target.summary = "BLOCKED: " + String(ev.reason || ev.rule || "policy");
              target.output = JSON.stringify(ev, null, 2);
            } else {
              target.status = ev.ok === false ? "error" : "ok";
              target.summary = String(ev.summary || ev.error || "Completed");
              target.output = typeof ev.output === "string" ? ev.output : JSON.stringify(ev.output || ev, null, 2);
              if (ev.duration_ms != null) target.latency = ev.duration_ms + "ms";
            }
            if (streamEntry.activeTool === tName) streamEntry.activeTool = "";
          }
          if (targetThreadId === activeThreadId) {
            renderActiveRunBanner();
            renderStream();
          }
        },
        on_token: function (ev) {
          const tok = ev && typeof ev === "object" ? String(ev.token || "") : String(ev || "");
          if (tok) {
            assistantMsg.content += tok;
            if (targetThreadId === activeThreadId) {
              if (!ffStreamRaf && window.SOCLensChatStream) {
                ffStreamRaf = window.SOCLensChatStream.createRafPatcher(function () {
                  renderStream({ streamingPatchOnly: true });
                });
              }
              if (ffStreamRaf) ffStreamRaf.schedule();
              else renderStream({ streamingPatchOnly: true });
            }
          }
        },
        on_learn_preview: function (ev) {
          if (!ev || typeof ev !== "object") return;
          const destTid = String(ev.thread_id || targetThreadId || "").trim() || targetThreadId;
          pendingLearnByThread.set(destTid, {
            thread_id: destTid,
            title: String(ev.title || "Manual SOC Learning"),
            content: String(ev.content || text),
            category: String(ev.category || "environment_fact"),
            tags: Array.isArray(ev.tags) ? ev.tags : [],
            disposition: String(ev.disposition || ""),
            guard: ev.guard || null,
            ai_generated: Boolean(ev.ai_generated),
            originalPrompt: text,
            refineDraft: "",
          });
          if (destTid === activeThreadId) {
            renderLearnConfirmBar();
          }
        },
        on_learn_saved: function (ev) {
          const entry = ev && ev.entry ? ev.entry : null;
          if (entry && entry.id) {
            assistantMsg.learn_saved_id = String(entry.id);
          }
          const destTid = String((ev && ev.thread_id) || targetThreadId || "").trim() || targetThreadId;
          pendingLearnByThread.delete(destTid);
          if (shell) shell.showToast("Saved lesson to SOC Knowledge");
          if (destTid === activeThreadId) {
            renderLearnConfirmBar();
            renderStream();
          }
        },
        on_done: function (ev) {
          if (ev && typeof ev === "object") {
            if (ev.run_id) {
              assistantMsg.run_id = String(ev.run_id);
              targetUi.lastRunId = assistantMsg.run_id;
            }
            if (ev.content) {
              assistantMsg.content = String(ev.content);
            }
            if (Array.isArray(ev.matched_findings)) {
              assistantMsg.matched_findings = ev.matched_findings;
            }
            if (ev.short_note) {
              assistantMsg.short_note = String(ev.short_note);
            } else if (
              (template === "concise_ticket_note" || template === "draft_closing_note") &&
              ev.status !== "learn_preview" &&
              ev.ok !== false
            ) {
              const fallbackNote = String(ev.content || assistantMsg.content || "").trim();
              if (fallbackNote) {
                assistantMsg.short_note = fallbackNote;
              }
            }
            if (ev.detailed_report) {
              assistantMsg.detailed_report = String(ev.detailed_report);
            }
            if (Array.isArray(ev.tool_calls) && assistantMsg.tools.length === 0) {
              assistantMsg.tools = ev.tool_calls.map(normalizeToolCall);
            }
            if (Array.isArray(ev.thinking_steps) && ev.thinking_steps.length > 0) {
              assistantMsg.thinking = ev.thinking_steps.map(String);
              assistantMsg._thinkingBuffer = assistantMsg.thinking.join("\n");
            }
          }
          if (ev && typeof ev === "object" && ev.status !== "learn_preview" && targetThreadId !== activeThreadId) {
            completedUnreadThreads.add(targetThreadId);
          }
          renderSidebar();
          if (targetThreadId === activeThreadId) renderStream();
        },
        on_error: function (ev) {
          const errMsg = ev && typeof ev === "object" ? String(ev.error || "Chat request failed") : String(ev || "Error");
          assistantMsg.error = errMsg;
          if (shell) shell.showToast("AI Error: " + errMsg);
          if (targetThreadId === activeThreadId) renderStream();
        },
      });
    } catch (err) {
      if (err && err.name === "AbortError") {
        assistantMsg.error = "Stream cancelled.";
      } else {
        assistantMsg.error = err ? err.message : "Stream failed.";
      }
      if (targetThreadId === activeThreadId) renderStream();
    } finally {
      if (activeStreamsByThread.get(targetThreadId) === streamEntry) {
        activeStreamsByThread.delete(targetThreadId);
      }
      const trackedRun = aiRunsByThread.get(targetThreadId);
      if (trackedRun && (!streamEntry.runId || trackedRun.run_id === streamEntry.runId)) {
        trackedRun.is_active = false;
        trackedRun.status = "completed";
      }
      renderSidebar();
      renderBackgroundRunsBar();
      if (targetThreadId === activeThreadId) {
        syncStreamingControlsForActiveThread();
        renderActiveRunBanner();
        renderLearnConfirmBar();
        renderStream();
      }
      if (targetThreadId) {
        refreshLivePresenceForThread(targetThreadId);
      }
      loadFreeformAiRuns();
    }
  }

  function expandCollapseAllTraces(openState) {
    document.querySelectorAll("#ffStream details.thinking-box").forEach(function (d) {
      d.open = Boolean(openState);
    });
    document.querySelectorAll("#ffStream .tool-output-drawer").forEach(function (el) {
      el.classList.toggle("open", Boolean(openState));
    });
  }

  const FF_INPUT_MIN_HEIGHT = 50;
  const FF_INPUT_MAX_AUTO_HEIGHT = 220;
  let manualInputHeight = null;
  let composerFullscreen = false;

  const ICON_EXPAND = '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 2h4v4M14 2l-4.5 4.5M6 14H2v-4M2 14l4.5-4.5"/></svg>';
  const ICON_COLLAPSE = '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 6h-4V2M10 6l4.5-4.5M2 10h4v4M6 10l-4.5 4.5"/></svg>';

  function setComposerFullscreen(expanded) {
    composerFullscreen = Boolean(expanded);
    const ffMain = document.querySelector("#view-free-chat .ff-main");
    const btn = document.getElementById("ffExpandInputBtn");
    if (ffMain) {
      ffMain.classList.toggle("ff-composer-fullscreen", composerFullscreen);
    }
    if (btn) {
      btn.setAttribute("aria-pressed", composerFullscreen ? "true" : "false");
      btn.title = composerFullscreen ? "Collapse chat box (Esc)" : "Expand chat box to full height";
      btn.setAttribute("aria-label", btn.title);
      btn.innerHTML = composerFullscreen ? ICON_COLLAPSE : ICON_EXPAND;
    }
    if (!composerFullscreen) {
      autoResizeInput();
    }
  }

  function getMaxDragInputHeight() {
    return Math.max(260, Math.floor((window.innerHeight || 800) * 0.65));
  }

  function autoResizeInput() {
    const inp = document.getElementById("ffInput");
    if (!inp || composerFullscreen) return;
    const maxDrag = getMaxDragInputHeight();
    inp.style.height = FF_INPUT_MIN_HEIGHT + "px";
    const needed = Math.max(FF_INPUT_MIN_HEIGHT, inp.scrollHeight);
    const autoTarget = Math.min(needed, FF_INPUT_MAX_AUTO_HEIGHT);
    const target = manualInputHeight != null
      ? Math.max(Math.min(manualInputHeight, maxDrag), Math.min(needed, maxDrag))
      : autoTarget;
    inp.style.height = target + "px";
    inp.style.overflowY = inp.scrollHeight > target ? "auto" : "hidden";
  }

  function focusInput() {
    const inp = document.getElementById("ffInput");
    if (inp) inp.focus();
  }

  function bindEvents() {
    const newBtn = document.getElementById("ffNewThreadBtn");
    if (newBtn) newBtn.addEventListener("click", function () { createThread(); });

    const shareBtn = document.getElementById("ffShareToggleBtn");
    if (shareBtn) {
      shareBtn.addEventListener("click", function () {
        if (activeThreadId) toggleShareThread(activeThreadId);
      });
    }

    document.querySelectorAll("#ffScopeTabs .ff-scope-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const nextScope = btn.getAttribute("data-scope") || "all";
        if (nextScope === scopeFilter) return;
        if (renderedThreadId) {
          emitFreeformTyping({ id: renderedThreadId }, false);
          saveRenderedThreadUiState();
        }
        scopeFilter = nextScope;
        activeThreadId = "";
        renderedThreadId = "";
        syncScopeUi();
        loadThreads();
      });
    });

    const searchEl = document.getElementById("ffThreadSearch");
    if (searchEl) {
      let ffSearchTimer = null;
      searchEl.addEventListener("input", function () {
        clearTimeout(ffSearchTimer);
        ffSearchTimer = setTimeout(renderSidebar, 140);
      });
    }

    for (const visChkId of ["chkShowThinking", "chkShowTools", "chkShowMatchedFindings"]) {
      const visChk = document.getElementById(visChkId);
      if (visChk) visChk.addEventListener("change", handleVisibilityCheckboxChange);
    }

    const expandBtn = document.getElementById("ffExpandTracesBtn");
    if (expandBtn) expandBtn.addEventListener("click", function () { expandCollapseAllTraces(true); });

    const provSel = document.getElementById("ffProviderSelect");
    if (provSel) {
      provSel.addEventListener("change", function () {
        modelsRequestSeq += 1;
        modelsProbing = false;
        const newProv = getSelectedProvider().toLowerCase();
        const manInp = document.getElementById("ffManualModelInput");
        if (manInp) manInp.value = "";
        const curThread = getActiveThread();
        if (curThread) {
          const uiSt = getThreadUiState(curThread.id, curThread);
          uiSt.provider = getSelectedProvider();
          uiSt.hasCustomProvider = true;
          uiSt.model = "";
          uiSt.manualModel = "";
          uiSt.hasCustomModel = false;
          curThread.provider = uiSt.provider;
          curThread.model = "";
          persistThreadModelPatch(curThread, { provider: uiSt.provider, model: "" });
        }
        modelStatusInfo = { state: "idle", text: "Models: ready", detail: "", provider: newProv };
        populateModelSelectors({ preserveProvider: true, preserveModel: false });
        if (newProv && !discoveredByProvider.has(newProv)) {
          loadModels({
            probe: true,
            provider: newProv,
            preserveProvider: true,
            preserveModel: false,
            userTriggered: false,
          });
        } else {
          renderModelStatusBadge();
        }
      });
    }

    const modSel = document.getElementById("ffModelSelect");
    if (modSel) {
      modSel.addEventListener("change", function () {
        syncManualInputVisibility(modSel.value === MANUAL_MODEL_VALUE);
        const curThread = getActiveThread();
        if (curThread) {
          const chosenMod = getSelectedModel();
          const uiSt = getThreadUiState(curThread.id, curThread);
          uiSt.model = chosenMod;
          uiSt.manualModel = modSel.value === MANUAL_MODEL_VALUE ? chosenMod : "";
          uiSt.hasCustomModel = Boolean(chosenMod);
          curThread.model = chosenMod;
          if (modSel.value !== MANUAL_MODEL_VALUE || chosenMod) {
            persistThreadModelPatch(curThread, { provider: getSelectedProvider(), model: chosenMod });
          }
        }
      });
    }

    const manModInp = document.getElementById("ffManualModelInput");
    if (manModInp) {
      manModInp.addEventListener("input", function () {
        const curThread = getActiveThread();
        if (!curThread) return;
        const chosenMod = getSelectedModel();
        const uiSt = getThreadUiState(curThread.id, curThread);
        uiSt.model = chosenMod;
        uiSt.manualModel = chosenMod;
        uiSt.hasCustomModel = Boolean(chosenMod);
        curThread.model = chosenMod;
        if (manualModelSaveTimer) clearTimeout(manualModelSaveTimer);
        const targetT = curThread;
        const provAtEdit = getSelectedProvider();
        manualModelSaveTimer = setTimeout(function () {
          persistThreadModelPatch(targetT, { provider: provAtEdit, model: chosenMod });
        }, 450);
      });
    }

    const tmplSel = document.getElementById("ffTemplateSelect");
    if (tmplSel) {
      tmplSel.addEventListener("change", function () {
        const curThread = getActiveThread();
        if (curThread) {
          getThreadUiState(curThread.id, curThread).template = getSelectedTemplate();
        }
      });
    }

    const lookbackSel = document.getElementById("ffLookback");
    if (lookbackSel) {
      lookbackSel.addEventListener("change", function () {
        const curThread = getActiveThread();
        if (curThread) {
          getThreadUiState(curThread.id, curThread).lookback = getSelectedLookback();
        }
      });
    }

    const enableToolsChk = document.getElementById("chkEnableTools");
    if (enableToolsChk) {
      enableToolsChk.addEventListener("change", function () {
        const curThread = getActiveThread();
        if (curThread) {
          getThreadUiState(curThread.id, curThread).enableTools = isToolsEnabled();
        }
      });
    }

    const refreshModelsBtn = document.getElementById("ffRefreshModelsBtn");
    if (refreshModelsBtn) {
      refreshModelsBtn.addEventListener("click", function () {
        loadModels({
          probe: true,
          provider: getSelectedProvider(),
          preserveSelection: true,
          userTriggered: true,
        });
      });
    }

    const msAuthBtn = document.getElementById("ffMsAuthBtn");
    if (msAuthBtn && API.microsoftAuth) {
      msAuthBtn.addEventListener("click", function () {
        const prov = getSelectedProvider() || "copilot_studio";
        API.microsoftAuth.openSignInModal({
          provider: prov,
          shell: shell,
          onAuthenticated: function () {
            syncFreeChatMsAuthBtn(prov);
            loadModels({ probe: true, provider: prov, preserveSelection: true });
          },
        });
      });
    }

    if (typeof API.onStreamEvent === "function") {
      API.onStreamEvent("microsoft_auth_updated", function () {
        syncFreeChatMsAuthBtn(getSelectedProvider());
      });
    }

    window.addEventListener("soclens:settings_updated", function () {
      discoveredByProvider.clear();
      modelStatusInfo = { state: "idle", text: "Models: ready", detail: "", provider: "" };
      loadModels({ probe: false, preserveSelection: false });
    });

    const collapseBtn = document.getElementById("ffCollapseTracesBtn");
    if (collapseBtn) collapseBtn.addEventListener("click", function () { expandCollapseAllTraces(false); });

    const logsBtn = document.getElementById("ffInspectRunLogsBtn");
    if (logsBtn) {
      logsBtn.addEventListener("click", function () {
        const activeT = getActiveThread();
        const uiSt = activeT ? getThreadUiState(activeT.id, activeT) : null;
        const run = findLatestRunId(activeT) || (uiSt ? uiSt.lastRunId : "") || "";
        if (shell) shell.switchView("logs", { search: run, stream: "AI_AUDIT" });
      });
    }

    const sendBtn = document.getElementById("ffSendBtn");
    if (sendBtn) sendBtn.addEventListener("click", function () { sendMessage(); });

    const stopBtn = document.getElementById("ffStopBtn");
    if (stopBtn) {
      stopBtn.addEventListener("click", function () {
        if (activeThreadId) {
          stopThreadRun(activeThreadId);
        }
      });
    }

    const ffInput = document.getElementById("ffInput");
    if (ffInput) {
      autoResizeInput();
      ffInput.addEventListener("input", function () {
        autoResizeInput();
        const cur = getActiveThread();
        if (cur && cur.id) {
          getThreadUiState(cur.id, cur).draft = String(ffInput.value || "");
        }
        if (ffInput.value.trim()) {
          emitFreeformTyping(cur, true);
        } else {
          emitFreeformTyping(cur, false);
        }
      });
      if (window.SOCLensChatCommon && typeof window.SOCLensChatCommon.attachAutoRefangPaste === "function") {
        window.SOCLensChatCommon.attachAutoRefangPaste(ffInput);
      }
      ffInput.addEventListener("blur", function () {
        emitFreeformTyping(getActiveThread(), false);
      });
      ffInput.addEventListener("keydown", function (ev) {
        if (ev.key === "Escape" && composerFullscreen) {
          ev.preventDefault();
          setComposerFullscreen(false);
          return;
        }
        if (ev.key === "Enter" && !ev.shiftKey && !ev.ctrlKey && !ev.metaKey) {
          ev.preventDefault();
          sendMessage();
        }
      });
    }

    const ffExpandBtn = document.getElementById("ffExpandInputBtn");
    if (ffExpandBtn) {
      ffExpandBtn.addEventListener("click", function () {
        setComposerFullscreen(!composerFullscreen);
        focusInput();
      });
    }

    const ffResizer = document.getElementById("ffComposerResizer");
    if (ffResizer && ffInput) {
      ffResizer.addEventListener("mousedown", function (ev) {
        if (ev.button !== 0) return;
        ev.preventDefault();
        const startY = ev.clientY;
        const startHeight = ffInput.getBoundingClientRect().height || FF_INPUT_MIN_HEIGHT;
        ffResizer.classList.add("dragging");
        const prevUserSelect = document.body.style.userSelect;
        document.body.style.userSelect = "none";

        function onMouseMove(moveEv) {
          const deltaUp = startY - moveEv.clientY;
          const maxDrag = getMaxDragInputHeight();
          const nextHeight = Math.max(FF_INPUT_MIN_HEIGHT, Math.min(maxDrag, Math.round(startHeight + deltaUp)));
          manualInputHeight = nextHeight;
          ffInput.style.height = nextHeight + "px";
          ffInput.style.overflowY = ffInput.scrollHeight > nextHeight ? "auto" : "hidden";
        }

        function onMouseUp() {
          ffResizer.classList.remove("dragging");
          document.body.style.userSelect = prevUserSelect;
          document.removeEventListener("mousemove", onMouseMove);
          document.removeEventListener("mouseup", onMouseUp);
        }

        document.addEventListener("mousemove", onMouseMove);
        document.addEventListener("mouseup", onMouseUp);
      });

      ffResizer.addEventListener("dblclick", function () {
        manualInputHeight = null;
        autoResizeInput();
      });
    }

    document.querySelectorAll("#view-free-chat .preset-chip[data-preset]").forEach(function (chip) {
      chip.addEventListener("click", function () {
        const key = chip.getAttribute("data-preset") || "";
        const prompt = PRESET_PROMPTS[key] || "";
        if (!prompt) return;
        if (key === "detailed-ir") {
          sendMessage(prompt, "detailed_incident_report", { forceTools: true });
        } else {
          sendMessage(prompt);
        }
      });
    });
  }

  async function loadKnowledgeOverview() {
    const kpiGrid = document.getElementById("ffKnowKpiGrid");
    const pillsWrap = document.getElementById("ffTenantQuickPills");
    if (!kpiGrid && !pillsWrap) return;
    try {
      const ov = await API.apiFetch("/api/knowledge/tenants/overview");
      if (!ov || !ov.ok) return;
      const sum = ov.summary || {};
      if (kpiGrid) {
        kpiGrid.innerHTML = "";
        for (const [lbl, val] of [
          ["Tenants", sum.discovered_tenants_count || 0],
          ["Active", sum.active_entries || 0],
          ["Mapped", (sum.mapped_pct != null ? sum.mapped_pct : 100) + "%"],
          ["Pending", sum.pending_entries || 0],
        ]) {
          const sp = document.createElement("span");
          sp.className = "ff-know-kpi" + (lbl === "Pending" && Number(val) > 0 ? " warn" : "");
          sp.textContent = lbl + ": " + val;
          kpiGrid.appendChild(sp);
        }
      }
      if (pillsWrap) {
        pillsWrap.innerHTML = "";
        const tenants = Array.isArray(ov.tenants) ? ov.tenants : [];
        if (!tenants.length) {
          const hint = document.createElement("span");
          hint.style.cssText = "font-size:10px;color:var(--text-dim);";
          hint.textContent = "No tenants discovered yet — run Scan Env in Knowledge.";
          pillsWrap.appendChild(hint);
        } else {
          for (const t of tenants.slice(0, 6)) {
            const tid = String(t.tenant_id || "").trim();
            if (!tid) continue;
            const kn = t.knowledge || {};
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "ff-tenant-chip";
            btn.title = "Click to view " + tid + " knowledge (Shift+Click to insert into hunt)";
            btn.textContent = tid + " (" + (kn.total || 0) + ")";
            btn.addEventListener("click", function (ev) {
              if (ev.shiftKey) {
                const inp = document.getElementById("ffInput");
                if (inp) {
                  inp.value = "Investigate " + (t.tenant_field || "tenant") + "=" + tid + " " + inp.value;
                  inp.focus();
                }
                return;
              }
              if (shell) {
                shell.switchView("knowledge", { tenantId: tid, openEnvMap: true });
              }
            });
            pillsWrap.appendChild(btn);
          }
        }
      }
    } catch (_err) {}
  }

  function resetAndReloadForProfileSwitch(data, opts) {
    const o = opts || {};
    const d = data || {};
    const nextProf = String(d.profile_name || d.active_profile || currentProfileName() || "default").trim() || "default";
    const mockFlag = typeof d.mock_isolation_active === "boolean"
      ? d.mock_isolation_active
      : Boolean(shell && shell.getState && shell.getState().mockIsolationActive);
    const sig = nextProf + "|" + (mockFlag ? "1" : "0");
    const now = Date.now();
    if (!o.force && sig === lastProfileResetSig && (now - lastProfileResetAt) < 500) {
      return;
    }
    lastProfileResetSig = sig;
    lastProfileResetAt = now;

    const badge = document.getElementById("ffMockIsolationBadge");
    if (badge) {
      badge.classList.toggle("sl-hidden", !mockFlag);
    }
    abortAllActiveStreams();
    activeStreamsByThread.clear();
    aiRunsByThread.clear();
    completedUnreadThreads.clear();
    pendingLearnByThread.clear();
    threadUiStateById.clear();
    liveStatesByThread.clear();
    discoveredByProvider.clear();
    activeThreadId = "";
    renderedThreadId = "";
    threads = [];
    restoreThreadUiState(null);
    syncScopeUi();
    loadPolicy();
    loadModels({ probe: false, preserveSelection: false });
    loadFreeformAiRuns();
    threadsLoadPromise = loadThreads();
    loadKnowledgeOverview();
  }

  Views.register("free-chat", {
    title: "AI Threat Hunt",
    init: function (shellApi) {
      if (initialized) return;
      initialized = true;
      shell = shellApi;
      syncVisibilityCheckboxesFromShell();
      bindEvents();
      const openKnowBtn = document.getElementById("ffOpenKnowledgeBtn");
      if (openKnowBtn) {
        openKnowBtn.addEventListener("click", function () {
          if (shell) shell.switchView("knowledge");
        });
      }
      loadPolicy();
      loadModels();
      if (window.SOCLensPersonaPicker) {
        window.SOCLensPersonaPicker.mount({
          key: "freeform",
          selectId: "ffPersonaSelect",
          badgeId: "ffPersonaBadge",
          onChange: function (pid) {
            if (activeThreadId && !String(activeThreadId).startsWith("draft-")) {
              API.apiFetch("/api/ai/threads/" + encodeURIComponent(activeThreadId), {
                method: "PATCH",
                body: { persona_id: pid },
              }).catch(function () {});
            }
          },
        });
      }
      loadKnowledgeOverview();
      loadFreeformAiRuns();
      threadsLoadPromise = loadThreads();
    },
    onShow: async function (payload) {
      syncVisibilityCheckboxesFromShell();
      const pending = shell ? shell.consumePendingPivot("free-chat") : null;
      const pivot = payload || pending;
      if (firstShowPending) {
        firstShowPending = false;
      } else {
        loadPolicy();
        loadModels({ probe: false, preserveSelection: true });
        loadKnowledgeOverview();
        loadFreeformAiRuns();
      }
      if (threadsLoadPromise) {
        try { await threadsLoadPromise; } catch (_err) {}
      }
      if (pivot && pivot.threadId && !pivot.newThread && !pivot.prompt) {
        const target = threads.find(function (x) { return x.id === pivot.threadId; });
        if (target) {
          await selectThread(target.id);
          return;
        }
      }
      if (pivot && (pivot.newThread || pivot.prompt)) {
        if (pivot.newThread !== false) {
          await createThread(pivot.threadTitle || undefined);
        }
        const inp = document.getElementById("ffInput");
        if (inp && pivot.prompt) {
          inp.value = pivot.prompt;
          if (activeThreadId) {
            getThreadUiState(activeThreadId).draft = String(pivot.prompt);
          }
          autoResizeInput();
        }
        if (pivot.autoRun === true && pivot.prompt) {
          sendMessage(pivot.prompt);
        } else {
          focusInput();
          if (inp && typeof inp.setSelectionRange === "function") {
            const len = inp.value.length;
            inp.setSelectionRange(len, len);
          }
        }
      } else {
        renderSidebar();
        renderStream();
        focusInput();
      }
    },
    onTimezoneChange: function () {
      if (initialized) {
        renderSidebar();
        renderStream();
      }
    },
    onChatVisibilityChange: function () {
      if (initialized) {
        syncVisibilityCheckboxesFromShell();
        renderStream();
      }
    },
    onProfileChange: function (profileName, status) {
      if (initialized) {
        resetAndReloadForProfileSwitch({
          profile_name: profileName,
          mock_isolation_active: status && status.mock_isolation_active,
        });
      }
    },
    onIdentityChange: function () {
      if (initialized && activeStreamsByThread.size === 0) {
        activeThreadId = "";
        renderedThreadId = "";
        threads = [];
        aiRunsByThread.clear();
        completedUnreadThreads.clear();
        pendingLearnByThread.clear();
        threadUiStateById.clear();
        liveStatesByThread.clear();
        restoreThreadUiState(null);
        syncScopeUi();
        loadFreeformAiRuns();
        threadsLoadPromise = loadThreads();
      }
    },
    onStatus: function (status) {
      if (status && status.ai_kill_switch_active) {
        abortAllActiveStreams();
      }
      const badge = document.getElementById("ffMockIsolationBadge");
      if (badge && status && typeof status.mock_isolation_active === "boolean") {
        badge.classList.toggle("sl-hidden", !status.mock_isolation_active);
      }
    },
    onStreamEvent: function (eventType, data) {
      const evProf = data && data.profile_name ? String(data.profile_name).trim() : "";
      if (
        eventType === "settings_updated" &&
        data &&
        (data.kind === "profile_switched" || data.kind === "mock_profile_switched")
      ) {
        resetAndReloadForProfileSwitch(data, { force: data.action === "cleared" });
        return;
      }
      if (
        eventType === "broadcast" &&
        data &&
        (data.kind === "profile_switched" || data.kind === "mock_profile_switched")
      ) {
        resetAndReloadForProfileSwitch(data, { force: data.action === "cleared" });
        return;
      }
      if (eventType === "ai_policy_updated") {
        loadPolicy();
      } else if (eventType === "env_discovery_updated") {
        loadKnowledgeOverview();
      } else if (eventType === "broadcast" && data && data.kind === "knowledge_updated") {
        loadKnowledgeOverview();
      } else if (eventType === "chat_live_state") {
        if (evProf && evProf !== currentProfileName()) return;
        if (data && data.scope_type === "freeform" && data.scope_id) {
          const nextStates = Array.isArray(data.states) ? data.states : [];
          liveStatesByThread.set(data.scope_id, nextStates);
          const myCid = getTabClientId();
          const hasLocalStream = activeStreamsByThread.has(data.scope_id);
          const onlyOwnActiveStream = Boolean(
            hasLocalStream &&
            myCid &&
            nextStates.length > 0 &&
            nextStates.every(function (s) {
              return (
                s &&
                s.kind === "stream" &&
                s.client_id === myCid &&
                s.payload &&
                s.payload.status === "running"
              );
            })
          );
          if (onlyOwnActiveStream) {
            if (data.scope_id === activeThreadId) {
              renderLivePresenceBar();
            }
            return;
          }
          renderSidebar();
          renderBackgroundRunsBar();
          if (data.scope_id === activeThreadId) {
            renderLivePresenceBar();
            renderActiveRunBanner();
            syncStreamingControlsForActiveThread();
            const hasRemoteStream = nextStates.some(function (s) {
              return s && s.kind === "stream" && (!activeStreamsByThread.has(activeThreadId) || !myCid || s.client_id !== myCid) && s.payload && s.payload.status === "running";
            });
            if (!activeStreamsByThread.has(activeThreadId) || hasRemoteStream) {
              renderStream();
            }
          }
        }
      } else if (eventType === "ai_run_updated") {
        const r = (data && data.run && typeof data.run === "object") ? data.run : data;
        const rProf = r && r.profile_name ? String(r.profile_name).trim() : evProf;
        if (rProf && rProf !== currentProfileName()) return;
        if (!r || !r.scope_type || r.scope_type === "freeform") {
          const tid = r && r.scope_id ? String(r.scope_id).trim() : "";
          if (!tid) {
            scheduleLoadFreeformAiRuns();
            return;
          }
          if (r.action === "deleted") {
            aiRunsByThread.delete(tid);
            completedUnreadThreads.delete(tid);
            const ffLiveDel = liveStatesByThread.get(tid);
            if (Array.isArray(ffLiveDel) && ffLiveDel.length > 0) {
              liveStatesByThread.set(tid, ffLiveDel.filter(function (s) {
                if (!s || s.kind !== "stream") return true;
                const sRunId = (s.payload && s.payload.run_id) ? String(s.payload.run_id) : "";
                return Boolean(r.run_id && sRunId && sRunId !== String(r.run_id));
              }));
            }
            syncFfRunTimer();
            renderSidebar();
            renderBackgroundRunsBar();
            renderActiveRunBanner();
            syncStreamingControlsForActiveThread();
            return;
          }
          const rActive = typeof r.is_active === "boolean"
            ? r.is_active
            : (r.status === "running" || r.status === "queued" || r.status === "cancelling");
          const prev = aiRunsByThread.get(tid);
          const wasActive = Boolean(prev && (prev.is_active || prev.status === "running" || prev.status === "queued" || prev.status === "cancelling"));
          const merged = Object.assign({}, prev || {}, r, { is_active: rActive });
          aiRunsByThread.set(tid, merged);
          if (rActive) {
            completedUnreadThreads.delete(tid);
            const localEntry = activeStreamsByThread.get(tid);
            if (localEntry && (!r.run_id || localEntry.runId === r.run_id)) {
              if (r.phase) localEntry.phase = r.phase;
              if (r.active_tool !== undefined) localEntry.activeTool = r.active_tool || "";
              if (r.status) localEntry.status = r.status;
            }
            if (!activeStreamsByThread.has(tid) && !liveStatesByThread.has(tid)) {
              refreshLivePresenceForThread(tid);
            }
          } else {
            const ffLive = liveStatesByThread.get(tid);
            if (Array.isArray(ffLive) && ffLive.length > 0) {
              liveStatesByThread.set(tid, ffLive.filter(function (s) {
                if (!s || s.kind !== "stream") return true;
                const sRunId = (s.payload && s.payload.run_id) ? String(s.payload.run_id) : "";
                return Boolean(r.run_id && sRunId && sRunId !== String(r.run_id));
              }));
            }
            if (wasActive && tid !== activeThreadId && r.status === "completed") {
              completedUnreadThreads.add(tid);
            }
            if (tid === activeThreadId && !activeStreamsByThread.has(activeThreadId)) {
              syncActiveThreadLive(activeThreadId);
            }
          }
          syncFfRunTimer();
          renderSidebar();
          renderBackgroundRunsBar();
          renderActiveRunBanner();
          syncStreamingControlsForActiveThread();
        }
      } else if (eventType === "freeform_thread_updated") {
        if (evProf && evProf !== currentProfileName()) return;
        const myCid = getTabClientId();
        const evTid = data && data.thread_id ? String(data.thread_id) : "";
        if (evTid && isThreadStreaming(evTid) && data && data.client_id && myCid && data.client_id === myCid) {
          return;
        }
        syncActiveThreadLive(evTid);
      } else if (
        eventType === "broadcast" &&
        data &&
        (data.kind === "settings_updated" || data.kind === "ai_policy_updated")
      ) {
        discoveredByProvider.clear();
        modelStatusInfo = { state: "idle", text: "Models: ready", detail: "", provider: "" };
        loadPolicy();
        loadModels({ probe: false, preserveSelection: false });
      }
    },
    onCtrlEnter: function (ev) {
      if (ev) ev.preventDefault();
      sendMessage();
    },
    onRefresh: async function (opts) {
      const force = !opts || opts.force !== false;
      discoveredByProvider.clear();
      const tasks = [
        loadPolicy(),
        loadModels({ probe: force, preserveSelection: true }),
        loadFreeformAiRuns(),
      ];
      if (!isThreadStreaming(activeThreadId)) {
        tasks.push((async function () {
          await syncActiveThreadLive(activeThreadId || "");
          if (activeThreadId && !isThreadStreaming(activeThreadId)) {
            const active = getActiveThread();
            if (active) {
              active.messagesLoaded = false;
              await selectThread(activeThreadId);
            }
          }
        })());
      } else if (activeThreadId) {
        tasks.push(refreshLivePresenceForThread(activeThreadId));
      }
      await Promise.allSettled(tasks);
    },
    onEscape: function () {
      if (editingThreadId) {
        editingThreadId = "";
        renderSidebar();
      }
    },
  });
})();
