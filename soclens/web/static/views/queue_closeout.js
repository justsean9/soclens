(function () {
  "use strict";

  const Views = window.SOCLensViews;
  const API = window.SOCLensAPI;
  const Ctx = window.SOCLensCtxMenu;
  if (!Views || !API) return;

  const ES_FALLBACK_STATUSES = [
    { code: "1", label: "New (1)", isCustom: false, contextRule: "Standard Splunk ES initial triage state." },
    { code: "2", label: "In Progress (2)", isCustom: false, contextRule: "Active SOC investigation underway." },
    { code: "3", label: "Pending (3)", isCustom: false, contextRule: "Awaiting external response or change confirmation." },
    { code: "4", label: "Resolved (4)", isCustom: false, contextRule: "Remediated / verified prior to final closure." },
    { code: "5", label: "Closed (5)", isCustom: false, contextRule: "Built-in Splunk ES final Closed state." },
  ];

  const ES_FALLBACK_DISPOSITIONS = [
    { id: "disposition:1", label: "True Positive - Suspicious Activity (disposition:1)" },
    { id: "disposition:2", label: "Benign Positive - Expected Activity (disposition:2)" },
    { id: "disposition:3", label: "False Positive - Incorrect Logic (disposition:3)" },
    { id: "disposition:4", label: "False Positive - Inaccurate Data (disposition:4)" },
    { id: "disposition:6", label: "Undetermined (disposition:6)" },
  ];

  let shell = null;
  let initialized = false;
  let queueItems = [];
  let queueSources = { SPLUNK: true, S1: true, RF: true };
  let selectedTimeframe = "last_24h";
  let customDateFrom = "";
  let customDateTo = "";
  let loadedScopeBySource = { SPLUNK: "", S1: "", RF: "" };
  let queueLoading = false;
  let queueLoadSeq = 0;
  let liveRefreshActive = false;
  let liveRefreshLabel = "";
  let liveRefreshSources = {};
  let pendingSseReloadTimer = null;
  const pendingSseApiSources = new Set();
  let pendingSseFullReload = false;
  let activeSyncLeases = [];
  const pendingQueueLearnByScope = new Map();
  const queueLearnLoadingScopes = new Set();
  const queueChatDraftByScope = new Map();
  const queueChatModeByScope = new Map();
  const queueChatScrollByScope = new Map();
  let currentRenderedQueueChatScope = "";

  function updateRefreshButtonState() {
    const refreshBtn = document.getElementById("qRefreshBtn");
    if (!refreshBtn) return;
    if (queueLoading) {
      refreshBtn.disabled = true;
      refreshBtn.textContent = "Loading…";
      refreshBtn.title = "Loading cached queue…";
      return;
    }
    if (liveRefreshActive) {
      refreshBtn.disabled = false;
      refreshBtn.textContent = "Live Loading…";
      refreshBtn.title = (liveRefreshLabel || "Live loading newest alerts first, then older history") + " (click to restart)";
      return;
    }
    const matching = activeSyncLeases.filter(function (l) {
      if (!l || l.status !== "running") return false;
      const uiSrc = l.source ? (CACHE_KEY_TO_SOURCE[l.source] || "") : "";
      return !uiSrc || Boolean(queueSources[uiSrc]);
    });
    if (matching.length > 0) {
      const holders = Array.from(new Set(
        matching.map(function (l) { return String(l.holder_id || "").trim() || "peer"; })
      ));
      const label = holders.join(", ");
      refreshBtn.disabled = true;
      refreshBtn.textContent = "Refreshing (" + label + ")…";
      refreshBtn.title = "Sync in progress by " + label + " — auto-hydrating from Postgres when ready.";
      return;
    }
    refreshBtn.disabled = false;
    refreshBtn.textContent = "Refresh Queue";
    refreshBtn.title = "";
  }

  const SOURCE_TO_API = {
    SPLUNK: "splunk_es",
    S1: "sentinelone",
    RF: "recorded_future",
  };
  const API_TO_SOURCE = {
    splunk_es: "SPLUNK",
    sentinelone: "S1",
    recorded_future: "RF",
  };
  const SOURCE_SHORT_LABEL = {
    SPLUNK: "ES",
    S1: "S1",
    RF: "RF",
  };
  const CACHE_KEY_TO_SOURCE = {
    es_notables_24h: "SPLUNK",
    s1_threats_24h: "S1",
    rf_alerts_24h: "RF",
    rf_playbook_24h: "RF",
  };
  const TIMEFRAME_LABELS = {
    last_5m: "Last 5m",
    last_15m: "Last 15m",
    last_1h: "Last 1h",
    last_4h: "Last 4h",
    last_24h: "Last 24h",
    last_48h: "Last 48h",
    last_7d: "Last 7d",
    last_14d: "Last 14d",
    last_30d: "Last 30d",
    last_60d: "Last 60d",
    last_90d: "Last 90d",
    older_7d: "Older than 7d",
    older_14d: "Older than 14d",
    older_30d: "Older than 30d",
    older_60d: "Older than 60d",
    older_90d: "Older than 90d",
    any: "All Time",
    custom: "Custom",
  };
  const TIMEFRAME_SECONDS = {
    last_5m: 300,
    last_15m: 900,
    last_1h: 3600,
    last_4h: 14400,
    last_24h: 86400,
    last_48h: 172800,
    last_7d: 604800,
    last_14d: 1209600,
    last_30d: 2592000,
    last_60d: 5184000,
    last_90d: 7776000,
  };
  function timeframeWindowSeconds(tf) {
    return Number(TIMEFRAME_SECONDS[String(tf || "").toLowerCase()] || 0);
  }

  function currentTimeframeScopeKey() {
    if (selectedTimeframe === "custom") {
      return "custom:" + (customDateFrom || "") + ":" + (customDateTo || "");
    }
    return selectedTimeframe || "last_24h";
  }

  function activeUiSourcesList(srcMap) {
    const map = srcMap || queueSources;
    return ["SPLUNK", "S1", "RF"].filter(function (s) { return Boolean(map[s]); });
  }

  function activeApiSourcesList(srcMap) {
    return activeUiSourcesList(srcMap).map(function (s) { return SOURCE_TO_API[s]; });
  }

  function isoDateOffsetDays(offsetDays) {
    const d = new Date(Date.now() + offsetDays * 86400000);
    return d.toISOString().slice(0, 10);
  }

  function syncTimePickerUi() {
    const tfSel = document.getElementById("qTimeframe");
    const customWrap = document.getElementById("qCustomTimeWrap");
    const fromEl = document.getElementById("qDateFrom");
    const toEl = document.getElementById("qDateTo");
    const noteEl = document.getElementById("qFetchScopeNote");

    if (tfSel && tfSel.value !== selectedTimeframe) {
      tfSel.value = selectedTimeframe;
    }
    if (customWrap) {
      customWrap.classList.toggle("sl-hidden", selectedTimeframe !== "custom");
    }
    if (fromEl && document.activeElement !== fromEl && fromEl.value !== customDateFrom) {
      fromEl.value = customDateFrom;
    }
    if (toEl && document.activeElement !== toEl && toEl.value !== customDateTo) {
      toEl.value = customDateTo;
    }
    if (noteEl) {
      const activeUi = activeUiSourcesList();
      if (activeUi.length === 0) {
        noteEl.textContent = "All sources OFF";
        noteEl.classList.add("empty");
      } else {
        const labels = activeUi.map(function (s) { return SOURCE_SHORT_LABEL[s] || s; });
        const tfLbl = selectedTimeframe === "custom"
          ? ((customDateFrom || "…") + "→" + (customDateTo || "now"))
          : (TIMEFRAME_LABELS[selectedTimeframe] || selectedTimeframe);
        let covHint = "";
        const covVals = Object.values(queueCacheCoverage || {}).filter(Boolean);
        if (covVals.length > 0) {
          let maxCov = "";
          let maxSecs = 0;
          for (const c of covVals) {
            const secs = timeframeWindowSeconds(c);
            if (secs >= maxSecs) {
              maxSecs = secs;
              maxCov = c;
            }
          }
          if (maxCov && maxSecs > Math.max(86400, timeframeWindowSeconds(selectedTimeframe))) {
            covHint = " • DB cached: " + (TIMEFRAME_LABELS[maxCov] || maxCov) + " (max " + queueMaxCacheDays + "d)";
          }
        }
        if (liveRefreshActive && liveRefreshLabel) {
          noteEl.textContent = liveRefreshLabel + " (" + labels.join("+") + " • " + tfLbl + ")";
        } else {
          noteEl.textContent = (queueLoading ? "Fetching " : "Pulls ") + labels.join("+") + " (" + tfLbl + ")" + covHint;
        }
        noteEl.classList.remove("empty");
      }
    }
  }
  let focusedItemId = "";
  let jumpedItemId = "";
  const checkedItemIds = new Set();
  const panelsByEventKey = new Map();
  let closingTargetItems = [];
  let closingInFlight = false;
  let activeEsSchema = null;
  let queueSourceErrors = {};
  let queueWarnings = [];
  let queueUnmappedS1Sites = [];
  let queueCacheStatus = {};
  let queueCacheCoverage = {};
  let queueMaxCacheDays = 30;
  let bannerDismissed = false;
  let warmingRetryTimer = null;
  let warmingRetryCount = 0;
  let lastErrorToastSig = "";
  let pendingCacheReload = false;
  let pendingForceRefresh = false;
  const detailsCacheByKey = new Map();
  const detailLoadingKeys = new Set();
  const triagingKeys = new Set();
  const closeModalDetailedByKey = new Map();
  const queueChatsByEventKey = new Map();
  const activeQueueChatByEventKey = new Map();
  const liveStatesByQueueScope = new Map();
  let editingQueueChatScope = "";
  let _lastQueueStatusSig = "";
  let qTypingClearTimer = null;
  let qLastTypingPingAt = 0;
  let qLastTypingScope = "";
  let activeQueueAiProvider = "";
  let qMsAuthSeq = 0;
  const queueAiRunsByScope = new Map();
  const queueAiRunsByEventKey = new Map();
  const completedUnreadQueueScopes = new Set();
  const localRunStartedByScope = new Map();
  let qRunTimerId = null;
  const panelMutationEpochByKey = new Map();
  let lastProfileResetSig = "";
  let lastProfileResetAt = 0;

  function currentProfileName() {
    const raw = shell && typeof shell.getState === "function" ? shell.getState().profileName : "";
    return String(raw || "default").trim() || "default";
  }

  function bumpPanelMutationEpoch(eventKey) {
    const k = String(eventKey || "").trim();
    if (!k) return 0;
    const next = (panelMutationEpochByKey.get(k) || 0) + 1;
    panelMutationEpochByKey.set(k, next);
    return next;
  }

  function formatQueueRunElapsed(startedAtSec) {
    if (shell && typeof shell.formatElapsedClock === "function") {
      return shell.formatElapsedClock(startedAtSec);
    }
    const raw = Number(startedAtSec || 0);
    if (!raw || raw <= 0) return "00:00";
    const ms = raw > 1e12 ? raw : raw * 1000;
    const total = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    const m = Math.floor(total / 60);
    const s = total % 60;
    return (m < 10 ? "0" : "") + m + ":" + (s < 10 ? "0" : "") + s;
  }

  async function syncQueueMsAuthBtn(providerHint) {
    const btn = document.getElementById("qMsAuthBtn");
    if (!btn || !API.microsoftAuth) return;
    const seq = ++qMsAuthSeq;
    let prov = String(providerHint || "").trim().toLowerCase();
    if (!prov) {
      try {
        const mData = await API.apiFetch("/api/ai/models");
        if (seq !== qMsAuthSeq) return;
        prov = String((mData && mData.default_provider) || "").trim().toLowerCase();
      } catch (_err) {
        return;
      }
    }
    if (prov) activeQueueAiProvider = prov;
    if (!API.microsoftAuth.isMicrosoftProvider(activeQueueAiProvider)) {
      btn.classList.add("sl-hidden");
      return;
    }
    btn.classList.remove("sl-hidden");
    try {
      const st = await API.microsoftAuth.fetchStatus(activeQueueAiProvider);
      if (seq !== qMsAuthSeq) return;
      if (st && st.signed_in) {
        btn.className = "btn btn-xs btn-ok";
        btn.textContent = "MS: " + (st.upn ? String(st.upn).split("@")[0] : "Signed In");
        btn.title = "Microsoft Entra ID ready: " + API.microsoftAuth.formatExpiresSummary(st);
      } else {
        btn.className = "btn btn-xs btn-warn";
        btn.textContent = "MS Sign-In";
        btn.title = "Sign in with Microsoft Entra ID for " + API.microsoftAuth.formatProviderLabel(activeQueueAiProvider);
      }
    } catch (_err) {}
  }

  function getTabClientId() {
    return (shell && typeof shell.getTabClientId === "function") ? String(shell.getTabClientId() || "") : "";
  }

  function queueLiveScopeKey(eventKey, chatId) {
    return String(eventKey || "") + "::" + normChatId(chatId);
  }

  function emitQueueTyping(a, chatId, isTyping) {
    const evKey = a && a.event_key ? String(a.event_key) : "";
    const cid = normChatId(chatId || (evKey ? getActiveChatId(evKey) : "default"));
    const scopeKey = evKey ? queueLiveScopeKey(evKey, cid) : "";
    const myCid = getTabClientId();
    if (!isTyping) {
      if (qTypingClearTimer) {
        clearTimeout(qTypingClearTimer);
        qTypingClearTimer = null;
      }
      const target = scopeKey || qLastTypingScope;
      if (!target) return;
      const splitIdx = target.lastIndexOf("::");
      const targetEv = splitIdx >= 0 ? target.slice(0, splitIdx) : target;
      const targetSub = splitIdx >= 0 ? target.slice(splitIdx + 2) : "default";
      qLastTypingScope = "";
      qLastTypingPingAt = 0;
      API.apiFetch("/api/chat/presence", {
        method: "POST",
        body: { scope_type: "queue", scope_id: targetEv, sub_id: targetSub, client_id: myCid, typing: false },
      }).catch(function () {});
      return;
    }
    if (!evKey) return;
    const now = Date.now();
    if (qTypingClearTimer) clearTimeout(qTypingClearTimer);
    qTypingClearTimer = setTimeout(function () {
      emitQueueTyping({ event_key: evKey }, cid, false);
    }, 3500);
    if (qLastTypingScope === scopeKey && (now - qLastTypingPingAt) < 2000) return;
    qLastTypingScope = scopeKey;
    qLastTypingPingAt = now;
    API.apiFetch("/api/chat/presence", {
      method: "POST",
      body: { scope_type: "queue", scope_id: evKey, sub_id: cid, client_id: myCid, typing: true },
    }).catch(function () {});
  }

  function renderQueueLiveBar(a, activeChatId) {
    const bar = document.getElementById("queueChatLiveBar");
    if (!bar) return;
    if (!a) {
      bar.innerHTML = "";
      bar.classList.add("sl-hidden");
      return;
    }
    const states = liveStatesByQueueScope.get(queueLiveScopeKey(a.event_key, activeChatId)) || [];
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
    if (typers.length > 0) parts.push(typers.join(", ") + (typers.length === 1 ? " is typing…" : " are typing…"));
    if (streamers.length > 0) parts.push(streamers.join(", ") + " running triage live…");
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

  function currentAnalystId() {
    const info = (shell && typeof shell.getAnalystIdentity === "function") ? shell.getAnalystIdentity() : null;
    return info && info.analyst_id ? String(info.analyst_id).trim() : "";
  }

  function normChatId(raw) {
    const c = String(raw || "").trim();
    return c || "default";
  }

  function triageLockKey(eventKey, chatId) {
    return String(eventKey || "") + "::" + normChatId(chatId);
  }

  function getActiveChatId(eventKey) {
    return activeQueueChatByEventKey.get(eventKey) || "default";
  }

  function getEffectiveQueueRunInfo(eventKey, chatId) {
    const ek = String(eventKey || "").trim();
    if (!ek) return null;
    const cid = normChatId(chatId || getActiveChatId(ek));
    const sk = triageLockKey(ek, cid);
    const localPending = triagingKeys.has(sk);
    const serverRun = queueAiRunsByScope.get(sk) || null;
    const serverActive = Boolean(
      serverRun && (serverRun.is_active || serverRun.status === "running" || serverRun.status === "queued" || serverRun.status === "cancelling")
    );
    const liveList = liveStatesByQueueScope.get(queueLiveScopeKey(ek, cid)) || [];
    const liveStream = liveList.find(function (s) {
      return s && s.kind === "stream" && s.payload && (s.payload.status === "running" || s.payload.status === "cancelling");
    }) || null;

    if (!localPending && !serverActive && !liveStream) return null;
    const lp = (liveStream && liveStream.payload) ? liveStream.payload : {};
    const panels = panelsByEventKey.get(ek) || [];
    const pendingPanel = panels.find(function (p) {
      return p && p._pending && normChatId(p.chat_id) === cid;
    }) || null;
    const panelSteps = pendingPanel && Array.isArray(pendingPanel.thinking_steps) ? pendingPanel.thinking_steps.length : 0;
    const panelTools = pendingPanel && Array.isArray(pendingPanel.tool_calls) ? pendingPanel.tool_calls.length : 0;
    return {
      eventKey: ek,
      chatId: cid,
      scopeKey: sk,
      active: true,
      hasLocal: localPending,
      runId: (serverActive && serverRun.run_id) || String(lp.run_id || ""),
      status: (serverActive && serverRun.status) || String(lp.status || "running"),
      provider: (serverActive && serverRun.provider) || String(lp.provider || ""),
      model: (serverActive && serverRun.model) || String(lp.model || ""),
      phase: (pendingPanel && pendingPanel._phase) || (serverActive && serverRun.phase) || String(lp.phase || "Running AI triage…"),
      activeTool: (pendingPanel && pendingPanel._activeTool) || (serverActive && serverRun.active_tool) || String(lp.active_tool || ""),
      startedAt: localRunStartedByScope.get(sk) || (serverActive && serverRun.started_at) || Number(lp.started_at || 0),
      stepCount: Math.max(
        panelSteps + panelTools,
        serverActive ? Number(serverRun.step_count || 0) : 0,
        Number(lp.step_count || 0)
      ),
      actorId: (serverActive && serverRun.actor_id) || (liveStream && liveStream.actor_id) || currentAnalystId(),
      clientId: (serverActive && serverRun.client_id) || (liveStream && liveStream.client_id) || "",
      serverRun: serverActive ? serverRun : null,
    };
  }

  function getActiveRunInfoForEvent(eventKey) {
    const ek = String(eventKey || "").trim();
    if (!ek) return null;
    const activeCid = getActiveChatId(ek);
    const preferred = getEffectiveQueueRunInfo(ek, activeCid);
    if (preferred && preferred.active) return preferred;
    const prefix = ek + "::";
    for (const sk of triagingKeys) {
      if (sk.startsWith(prefix)) {
        const info = getEffectiveQueueRunInfo(ek, sk.slice(prefix.length));
        if (info && info.active) return info;
      }
    }
    for (const [sk, r] of queueAiRunsByScope.entries()) {
      if (sk.startsWith(prefix) && r && (r.is_active || r.status === "running" || r.status === "queued" || r.status === "cancelling")) {
        const info = getEffectiveQueueRunInfo(ek, r.sub_id || sk.slice(prefix.length));
        if (info && info.active) return info;
      }
    }
    for (const [sk, states] of liveStatesByQueueScope.entries()) {
      if (sk.startsWith(prefix) && Array.isArray(states) && states.some(function (s) {
        return s && s.kind === "stream" && s.payload && (s.payload.status === "running" || s.payload.status === "cancelling");
      })) {
        return getEffectiveQueueRunInfo(ek, sk.slice(prefix.length));
      }
    }
    return null;
  }

  function anyQueueRunActive() {
    if (triagingKeys.size > 0) return true;
    for (const r of queueAiRunsByScope.values()) {
      if (r && (r.is_active || r.status === "running" || r.status === "queued" || r.status === "cancelling")) {
        return true;
      }
    }
    for (const states of liveStatesByQueueScope.values()) {
      if (Array.isArray(states) && states.some(function (s) {
        return s && s.kind === "stream" && s.payload && (s.payload.status === "running" || s.payload.status === "cancelling");
      })) {
        return true;
      }
    }
    return false;
  }

  function updateLiveQueueElapsedNodes() {
    const nodes = document.querySelectorAll(".ai-run-badge[data-run-started], #qInspRunTimer[data-run-started]");
    for (const el of nodes) {
      const started = Number(el.getAttribute("data-run-started") || 0);
      const clock = formatQueueRunElapsed(started);
      if (el.id === "qInspRunTimer") {
        el.textContent = clock;
      } else {
        const prefix = el.getAttribute("data-run-prefix") || "RUNNING ";
        el.textContent = prefix + clock;
      }
    }
  }

  function syncQueueRunTimer() {
    if (!anyQueueRunActive()) {
      if (qRunTimerId !== null) {
        clearInterval(qRunTimerId);
        qRunTimerId = null;
      }
      return;
    }
    if (qRunTimerId === null) {
      qRunTimerId = setInterval(function () {
        if (!anyQueueRunActive()) {
          syncQueueRunTimer();
          return;
        }
        renderQueueActiveRunBanner();
        updateLiveQueueElapsedNodes();
      }, 1000);
      if (qRunTimerId && typeof qRunTimerId.unref === "function") {
        qRunTimerId.unref();
      }
    }
  }

  function refreshQueueLivePresenceForScope(eventKey, chatId) {
    const ek = String(eventKey || "").trim();
    const cid = normChatId(chatId || "default");
    if (!ek || typeof API.apiFetch !== "function") return;
    API.apiFetch("/api/chat/presence?scope_type=queue&scope_id=" + encodeURIComponent(ek) + "&sub_id=" + encodeURIComponent(cid))
      .then(function (res) {
        if (!res || !Array.isArray(res.states)) return;
        liveStatesByQueueScope.set(queueLiveScopeKey(ek, cid), res.states);
        const curFocused = getExplicitFocusedItem() || getFocusedItem();
        if (curFocused && curFocused.event_key === ek && chatPopoutOpen) {
          renderQueueChat();
        }
      })
      .catch(function () {});
  }

  async function stopQueueChatRun(eventKey, chatId, explicitRunId) {
    const ek = String(eventKey || "").trim();
    const cid = normChatId(chatId || (ek ? getActiveChatId(ek) : "default"));
    if (!ek) return;
    const sk = triageLockKey(ek, cid);
    const info = getEffectiveQueueRunInfo(ek, cid);
    let runId = String(explicitRunId || (info && info.runId) || "").trim();
    const curRun = queueAiRunsByScope.get(sk);
    if (curRun) {
      curRun.status = "cancelling";
      curRun.phase = "Stopping AI run…";
    }
    renderQueueActiveRunBanner();
    renderInspector();
    if (!runId) {
      try {
        const res = await API.apiFetch(
          "/api/ai/runs?scope_type=queue&scope_id=" + encodeURIComponent(ek) + "&sub_id=" + encodeURIComponent(cid) + "&active_only=true"
        );
        if (res && Array.isArray(res.runs) && res.runs.length > 0 && res.runs[0].run_id) {
          runId = String(res.runs[0].run_id);
        }
      } catch (_err) {}
    }
    if (!runId) {
      if (shell) shell.showToast("AI run stop requested — waiting for active run ID…");
      return;
    }
    try {
      await API.apiFetch("/api/ai/runs/" + encodeURIComponent(runId) + "/stop", { method: "POST" });
      if (shell && typeof shell.refreshAiRuns === "function") shell.refreshAiRuns();
      loadQueueAiRuns();
    } catch (err) {
      if (shell) shell.showToast("Stop failed: " + (err ? err.message : "Error"));
    }
  }

  async function loadQueueAiRuns() {
    if (typeof API.apiFetch !== "function") return;
    try {
      const res = await API.apiFetch("/api/ai/runs?scope_type=queue&include_recent_seconds=180");
      if (!res || !res.ok || !Array.isArray(res.runs)) return;
      const prevActiveScopes = new Set();
      for (const [sk, r] of queueAiRunsByScope.entries()) {
        if (r && r.is_active) prevActiveScopes.add(sk);
      }
      const nextByScope = new Map();
      const nextByEk = new Map();
      for (const r of res.runs) {
        if (!r || !r.scope_id) continue;
        const ek = String(r.scope_id);
        const cid = normChatId(r.sub_id || "default");
        const sk = triageLockKey(ek, cid);
        const cur = nextByScope.get(sk);
        if (!cur || (r.is_active && !cur.is_active) || Number(r.started_at || 0) > Number(cur.started_at || 0)) {
          nextByScope.set(sk, r);
        }
        if (r.is_active) {
          if (!nextByEk.has(ek)) nextByEk.set(ek, []);
          nextByEk.get(ek).push(r);
        }
      }
      queueAiRunsByScope.clear();
      queueAiRunsByEventKey.clear();
      for (const [ek, list] of nextByEk.entries()) {
        queueAiRunsByEventKey.set(ek, list);
      }
      const curFocused = getExplicitFocusedItem() || getFocusedItem();
      const focusedSk = curFocused ? triageLockKey(curFocused.event_key, getActiveChatId(curFocused.event_key)) : "";
      let activeSignature = [];
      for (const [sk, r] of nextByScope.entries()) {
        queueAiRunsByScope.set(sk, r);
        if (r.is_active) {
          activeSignature.push(sk + ":" + r.status);
          if (!triagingKeys.has(sk) && !liveStatesByQueueScope.has(sk)) {
            refreshQueueLivePresenceForScope(r.scope_id, r.sub_id || "default");
          }
        } else if (prevActiveScopes.has(sk) && r.status === "completed") {
          if (!(chatPopoutOpen && !chatPopoutMinimized && focusedSk === sk)) {
            completedUnreadQueueScopes.add(sk);
          }
          if (curFocused && curFocused.event_key === String(r.scope_id)) {
            loadFocusedPanels(curFocused.id);
          }
        }
      }
      syncQueueRunTimer();
      renderQueue();
      renderInspector();
      if (chatPopoutOpen) renderQueueChat();
    } catch (_err) {}
  }

  function renderQueueActiveRunBanner(focusedItem, activeChatId) {
    const banner = document.getElementById("queueActiveRunBanner");
    if (!banner) return;
    const a = focusedItem || getFocusedItem();
    const cid = a ? normChatId(activeChatId || getActiveChatId(a.event_key)) : "default";
    const info = a ? getEffectiveQueueRunInfo(a.event_key, cid) : null;
    syncQueueRunTimer();
    if (!a || !info || !info.active) {
      banner.innerHTML = "";
      banner.classList.add("sl-hidden");
      return;
    }
    banner.innerHTML = "";
    banner.classList.remove("sl-hidden");

    const ChatCommon = window.SOCLensChatCommon;
    const left = (ChatCommon && typeof ChatCommon.buildActiveRunStatusLeft === "function")
      ? ChatCommon.buildActiveRunStatusLeft(info, formatQueueRunElapsed(info.startedAt), "")
      : (function () {
          const fb = document.createElement("div");
          fb.className = "ai-active-run-left";
          fb.textContent = info.phase || "AI RUNNING";
          return fb;
        })();

    const right = document.createElement("div");
    right.className = "ai-active-run-right";
    const stopBtn = document.createElement("button");
    stopBtn.type = "button";
    stopBtn.className = "btn btn-xs btn-danger q-banner-stop-btn";
    stopBtn.disabled = info.status === "cancelling";
    stopBtn.textContent = info.status === "cancelling" ? "Stopping…" : "Stop AI";
    stopBtn.addEventListener("click", function () {
      stopQueueChatRun(info.eventKey, info.chatId, info.runId);
    });
    right.appendChild(stopBtn);

    banner.appendChild(left);
    banner.appendChild(right);
  }

  function isChatBusy(eventKey, chatId) {
    if (!eventKey) return false;
    const cid = normChatId(chatId || getActiveChatId(eventKey));
    const lockKey = triageLockKey(eventKey, cid);
    if (triagingKeys.has(lockKey) || queueLearnLoadingScopes.has(lockKey)) return true;
    const info = getEffectiveQueueRunInfo(eventKey, cid);
    return Boolean(info && info.active);
  }

  function syncQueueLearnBarEditsToStore(scopeKey) {
    const bar = document.getElementById("queueLearnConfirmBar");
    if (!bar || !bar._learnInputs) return;
    const inputs = bar._learnInputs;
    const sk = String(scopeKey || inputs.scopeKey || "").trim();
    if (!sk || inputs.scopeKey !== sk) return;
    const entry = pendingQueueLearnByScope.get(sk);
    if (!entry) return;
    if (inputs.catSel) entry.category = inputs.catSel.value;
    if (inputs.titleInp) entry.title = inputs.titleInp.value;
    if (inputs.tagsInp) {
      entry.tags = inputs.tagsInp.value.split(",").map(function (t) { return t.trim(); }).filter(Boolean);
    }
    if (inputs.contentArea) entry.content = inputs.contentArea.value;
    if (inputs.refineInp) entry.refineDraft = inputs.refineInp.value;
  }

  function persistRenderedQueueChatUiState() {
    const sk = String(currentRenderedQueueChatScope || "").trim();
    if (!sk) return;
    const inp = document.getElementById("queueChatInput");
    if (inp) {
      const val = String(inp.value || "");
      if (val) queueChatDraftByScope.set(sk, val);
      else queueChatDraftByScope.delete(sk);
    }
    const modeSel = document.getElementById("queueChatModeSelect");
    if (modeSel && modeSel.value) {
      queueChatModeByScope.set(sk, String(modeSel.value));
    }
    const stream = document.getElementById("queueChatStream");
    if (stream) {
      queueChatScrollByScope.set(sk, Number(stream.scrollTop || 0));
    }
    syncQueueLearnBarEditsToStore(sk);
  }

  function restoreQueueChatUiState(scopeKey) {
    const sk = String(scopeKey || "").trim();
    currentRenderedQueueChatScope = sk;
    const inp = document.getElementById("queueChatInput");
    if (inp) {
      const nextDraft = sk ? (queueChatDraftByScope.get(sk) || "") : "";
      if (inp.value !== nextDraft) {
        inp.value = nextDraft;
      }
      autoResizeQueueChatInput();
    }
    const modeSel = document.getElementById("queueChatModeSelect");
    if (modeSel) {
      const nextMode = sk ? (queueChatModeByScope.get(sk) || "full_investigation") : "full_investigation";
      if (modeSel.value !== nextMode) {
        modeSel.value = nextMode;
      }
    }
  }

  function deleteQueueChatUiState(scopeKey) {
    const sk = String(scopeKey || "").trim();
    if (!sk) return;
    pendingQueueLearnByScope.delete(sk);
    queueLearnLoadingScopes.delete(sk);
    queueChatDraftByScope.delete(sk);
    queueChatModeByScope.delete(sk);
    queueChatScrollByScope.delete(sk);
    liveStatesByQueueScope.delete(sk);
    if (currentRenderedQueueChatScope === sk) {
      currentRenderedQueueChatScope = "";
    }
    if (editingQueueChatScope === sk) {
      editingQueueChatScope = "";
    }
  }

  function isAnyChatBusy(eventKey) {
    if (!eventKey) return false;
    const ek = String(eventKey);
    const prefix = ek + "::";
    for (const k of triagingKeys) {
      if (k.startsWith(prefix)) return true;
    }
    for (const k of queueLearnLoadingScopes) {
      if (k.startsWith(prefix)) return true;
    }
    return Boolean(getActiveRunInfoForEvent(ek));
  }

  function buildFallbackChats(eventKey) {
    const panels = panelsByEventKey.get(eventKey) || [];
    const counts = new Map();
    const titles = new Map();
    const order = [];
    for (const p of panels) {
      if (!p) continue;
      const cid = normChatId(p.chat_id);
      if (!counts.has(cid)) {
        order.push(cid);
        counts.set(cid, 0);
      }
      counts.set(cid, counts.get(cid) + 1);
      if (p.chat_title && !titles.has(cid)) {
        titles.set(cid, String(p.chat_title));
      }
    }
    if (!counts.has("default")) {
      order.unshift("default");
      counts.set("default", 0);
    }
    const sorted = order.slice().sort(function (a, b) {
      if (a === "default") return -1;
      if (b === "default") return 1;
      return 0;
    });
    return sorted.map(function (cid) {
      return {
        chat_id: cid,
        event_key: eventKey,
        title: cid === "default" ? "Main Triage Chat" : (titles.get(cid) || ("Chat " + cid.slice(0, 8))),
        panel_count: counts.get(cid) || 0,
      };
    });
  }

  function getChatsForEvent(eventKey) {
    const stored = queueChatsByEventKey.get(eventKey);
    const fallback = buildFallbackChats(eventKey);
    if (!stored || stored.length === 0) return fallback;
    const panels = panelsByEventKey.get(eventKey) || [];
    const panelCounts = new Map();
    for (const p of panels) {
      if (!p) continue;
      const cid = normChatId(p.chat_id);
      panelCounts.set(cid, (panelCounts.get(cid) || 0) + 1);
    }
    const out = stored.map(function (c) {
      const cid = normChatId(c.chat_id);
      const localCnt = panelCounts.has(cid) ? panelCounts.get(cid) : (c.panel_count || 0);
      return Object.assign({}, c, { chat_id: cid, panel_count: localCnt });
    });
    const seen = new Set(out.map(function (c) { return c.chat_id; }));
    for (const fc of fallback) {
      if (!seen.has(fc.chat_id)) {
        if (fc.chat_id === "default") out.unshift(fc);
        else out.push(fc);
      }
    }
    return out;
  }

  function getChatTitleForEvent(eventKey, chatId) {
    const cid = normChatId(chatId);
    const chats = getChatsForEvent(eventKey);
    const hit = chats.find(function (c) { return normChatId(c.chat_id) === cid; });
    return hit && hit.title ? hit.title : (cid === "default" ? "Main Triage Chat" : ("Chat " + cid.slice(0, 8)));
  }

  function getPanelsForChat(eventKey, chatId) {
    const cid = normChatId(chatId);
    const panels = panelsByEventKey.get(eventKey) || [];
    return panels.filter(function (p) {
      return p && normChatId(p.chat_id) === cid;
    });
  }
  let detailsDrawerOpen = false;
  let detailsRawMode = false;
  let chatPopoutOpen = false;
  let chatPopoutMinimized = false;
  let chatPopoutExpanded = false;
  let detailRequestSeq = 0;
  const assigningItemKeys = new Set();
  const addingNoteKeys = new Set();
  let focusNoteComposerKey = "";
  let backgroundNotesSynced = false;
  let lastNotesSyncScope = "";
  let backgroundNotesSyncing = false;
  let lastBackgroundNotesSyncAt = 0;
  let tableCustomizerOpen = false;
  let qChatVisibilityOpen = false;

  const QUEUE_TABLE_PREFS_KEY = "soclens.queue.tablePrefs.v1";
  const QUEUE_COLUMNS = {
    time: { key: "time", label: "Time", width: "132px", defaultVisible: true, sortable: true },
    id: { key: "id", label: "ID", width: "110px", defaultVisible: false, sortable: true },
    source: { key: "source", label: "Source", width: "68px", defaultVisible: true, sortable: true },
    severity: { key: "severity", label: "Sev", width: "74px", defaultVisible: true, sortable: true },
    tenant: { key: "tenant", label: "Tenant / Site", width: "130px", defaultVisible: true, sortable: true },
    rule: { key: "rule", label: "Finding / Rule & Alert Context", width: "", defaultVisible: true, sortable: true },
    notes: { key: "notes", label: "Notes", width: "190px", defaultVisible: true, sortable: true },
    assignee: { key: "assignee", label: "Owner", width: "115px", defaultVisible: false, sortable: true },
    status: { key: "status", label: "Status", width: "98px", defaultVisible: false, sortable: true },
    host: { key: "host", label: "Host", width: "124px", defaultVisible: false, sortable: true },
    user: { key: "user", label: "User", width: "112px", defaultVisible: false, sortable: true },
    ip: { key: "ip", label: "IP", width: "116px", defaultVisible: false, sortable: true },
    entities: { key: "entities", label: "Entities", width: "", defaultVisible: true, sortable: true },
    verdict: { key: "verdict", label: "AI Verdict", width: "112px", defaultVisible: true, sortable: true },
    actions: { key: "actions", label: "Actions", width: "220px", defaultVisible: true, sortable: false },
  };
  const DEFAULT_QUEUE_COLUMN_ORDER = [
    "time", "id", "source", "severity", "tenant", "rule", "notes", "assignee",
    "status", "host", "user", "ip", "entities", "verdict", "actions",
  ];

  function defaultQueueTablePrefs() {
    const visible = {};
    for (const k of DEFAULT_QUEUE_COLUMN_ORDER) {
      visible[k] = Boolean(QUEUE_COLUMNS[k] && QUEUE_COLUMNS[k].defaultVisible);
    }
    return {
      order: DEFAULT_QUEUE_COLUMN_ORDER.slice(),
      visible: visible,
      sortKey: "time",
      sortDir: "desc",
      density: "comfortable",
      borders: "subtle",
      striped: false,
      wrapText: true,
    };
  }

  function loadQueueTablePrefs() {
    const def = defaultQueueTablePrefs();
    try {
      const raw = window.localStorage ? window.localStorage.getItem(QUEUE_TABLE_PREFS_KEY) : null;
      if (!raw) return def;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object") return def;

      const order = [];
      const seen = new Set();
      if (Array.isArray(parsed.order)) {
        for (const k of parsed.order) {
          if (QUEUE_COLUMNS[k] && !seen.has(k)) {
            order.push(k);
            seen.add(k);
          }
        }
      }
      for (const k of DEFAULT_QUEUE_COLUMN_ORDER) {
        if (!seen.has(k)) order.push(k);
      }

      const visible = Object.assign({}, def.visible);
      if (parsed.visible && typeof parsed.visible === "object") {
        for (const k of DEFAULT_QUEUE_COLUMN_ORDER) {
          if (typeof parsed.visible[k] === "boolean") {
            visible[k] = parsed.visible[k];
          }
        }
      }
      if (!Object.values(visible).some(Boolean)) {
        visible.rule = true;
      }

      const sortKey = (parsed.sortKey && QUEUE_COLUMNS[parsed.sortKey] && QUEUE_COLUMNS[parsed.sortKey].sortable)
        ? parsed.sortKey
        : def.sortKey;
      const sortDir = parsed.sortDir === "asc" ? "asc" : "desc";
      const density = ["compact", "comfortable", "spacious"].includes(parsed.density) ? parsed.density : def.density;
      const borders = ["subtle", "grid", "minimal"].includes(parsed.borders) ? parsed.borders : def.borders;
      return {
        order: order,
        visible: visible,
        sortKey: sortKey,
        sortDir: sortDir,
        density: density,
        borders: borders,
        striped: Boolean(parsed.striped),
        wrapText: parsed.wrapText !== false,
      };
    } catch (_err) {
      return def;
    }
  }

  let queueTablePrefs = loadQueueTablePrefs();

  function saveQueueTablePrefs() {
    try {
      if (window.localStorage) {
        window.localStorage.setItem(QUEUE_TABLE_PREFS_KEY, JSON.stringify(queueTablePrefs));
      }
    } catch (_err) {
      // Ignore storage quota errors
    }
  }

  function getVisibleQueueColumns() {
    const cols = [];
    for (const k of queueTablePrefs.order) {
      if (queueTablePrefs.visible[k] && QUEUE_COLUMNS[k]) {
        cols.push(QUEUE_COLUMNS[k]);
      }
    }
    return cols;
  }

  function parseItemTimestampMs(a) {
    if (!a || !a.time) return 0;
    const ms = Date.parse(a.time);
    return Number.isFinite(ms) ? ms : 0;
  }

  function severitySortRank(sev) {
    const s = String(sev || "").toLowerCase();
    if (s === "critical") return 4;
    if (s === "high") return 3;
    if (s === "medium") return 2;
    if (s === "low") return 1;
    return 0;
  }

  function verdictSortRank(verdict) {
    const v = String(verdict || "").toLowerCase();
    if (v === "malicious") return 4;
    if (v === "suspicious") return 3;
    if (v === "benign") return 2;
    if (v === "untriaged") return 1;
    return 0;
  }

  function sortQueueRows(rows) {
    const key = queueTablePrefs.sortKey || "time";
    const dir = queueTablePrefs.sortDir === "asc" ? 1 : -1;
    return rows.slice().sort(function (a, b) {
      let cmp = 0;
      if (key === "time") {
        const ta = parseItemTimestampMs(a);
        const tb = parseItemTimestampMs(b);
        if (ta === 0 && tb !== 0) return 1;
        if (tb === 0 && ta !== 0) return -1;
        cmp = ta - tb;
      } else if (key === "severity") {
        cmp = severitySortRank(a.severity) - severitySortRank(b.severity);
      } else if (key === "verdict") {
        cmp = verdictSortRank(a.verdict) - verdictSortRank(b.verdict);
      } else if (key === "notes") {
        cmp = Number(a.notesCount || 0) - Number(b.notesCount || 0);
      } else {
        const valA = key === "id" ? a.native_id
          : key === "status" ? a.platformStatus
          : key === "assignee" ? (a.assignee || "")
          : key === "entities" ? (a.entities || []).join(" ")
          : (a[key] || "");
        const valB = key === "id" ? b.native_id
          : key === "status" ? b.platformStatus
          : key === "assignee" ? (b.assignee || "")
          : key === "entities" ? (b.entities || []).join(" ")
          : (b[key] || "");
        cmp = String(valA).localeCompare(String(valB), undefined, { numeric: true, sensitivity: "base" });
      }
      if (cmp !== 0) return cmp * dir;
      // Tie-breaker: newest first
      return parseItemTimestampMs(b) - parseItemTimestampMs(a);
    });
  }

  function applyQueueTableAppearance() {
    const tbl = document.getElementById("queueTable");
    if (!tbl) return;
    tbl.classList.remove("density-compact", "density-comfortable", "density-spacious");
    tbl.classList.add("density-" + (queueTablePrefs.density || "comfortable"));
    tbl.classList.remove("borders-subtle", "borders-grid", "borders-minimal");
    tbl.classList.add("borders-" + (queueTablePrefs.borders || "subtle"));
    tbl.classList.toggle("striped", Boolean(queueTablePrefs.striped));
    tbl.classList.toggle("nowrap", !queueTablePrefs.wrapText);
  }

  function renderQueueTableHeader(visibleCols) {
    const headRow = document.getElementById("queueTableHeadRow");
    if (!headRow) return;
    while (headRow.children.length > 1) {
      headRow.removeChild(headRow.lastChild);
    }
    for (const col of visibleCols) {
      const th = document.createElement("th");
      th.setAttribute("data-col-key", col.key);
      if (col.width) th.style.width = col.width;
      const labelSpan = document.createElement("span");
      labelSpan.textContent = col.label;
      th.appendChild(labelSpan);

      if (col.sortable) {
        th.classList.add("sortable");
        const isSorted = queueTablePrefs.sortKey === col.key;
        if (isSorted) th.classList.add("sorted");
        const ind = document.createElement("span");
        ind.className = "q-sort-ind";
        ind.textContent = isSorted ? (queueTablePrefs.sortDir === "asc" ? "▲" : "▼") : "⇅";
        th.appendChild(ind);
        th.title = "Sort by " + col.label;
        th.addEventListener("click", function () {
          if (queueTablePrefs.sortKey === col.key) {
            queueTablePrefs.sortDir = queueTablePrefs.sortDir === "asc" ? "desc" : "asc";
          } else {
            queueTablePrefs.sortKey = col.key;
            queueTablePrefs.sortDir = (col.key === "time" || col.key === "severity" || col.key === "verdict") ? "desc" : "asc";
          }
          saveQueueTablePrefs();
          renderQueue();
        });
      }
      headRow.appendChild(th);
    }
  }

  function setTableCustomizerOpen(open) {
    tableCustomizerOpen = Boolean(open);
    const pop = document.getElementById("qTableCustomizerPopover");
    const btn = document.getElementById("qCustomizeTableBtn");
    if (pop) pop.classList.toggle("sl-hidden", !tableCustomizerOpen);
    if (btn) btn.setAttribute("aria-expanded", tableCustomizerOpen ? "true" : "false");
    if (tableCustomizerOpen) {
      renderTableCustomizerPopover();
    }
  }

  function renderTableCustomizerPopover() {
    const pop = document.getElementById("qTableCustomizerPopover");
    if (!pop) return;
    pop.innerHTML = "";

    // 1. Appearance section
    const appSec = document.createElement("div");
    const appTitle = document.createElement("div");
    appTitle.className = "q-tc-section-title";
    appTitle.textContent = "Table Appearance";
    appSec.appendChild(appTitle);

    function addSegmentedRow(labelTxt, options, currentVal, onSelect) {
      const row = document.createElement("div");
      row.className = "q-tc-row";
      const lbl = document.createElement("span");
      lbl.textContent = labelTxt;
      const seg = document.createElement("div");
      seg.className = "q-tc-seg";
      for (const opt of options) {
        const b = document.createElement("button");
        b.type = "button";
        b.textContent = opt.label;
        if (currentVal === opt.value) b.classList.add("active");
        b.addEventListener("click", function () {
          onSelect(opt.value);
        });
        seg.appendChild(b);
      }
      row.appendChild(lbl);
      row.appendChild(seg);
      appSec.appendChild(row);
    }

    addSegmentedRow(
      "Density",
      [
        { value: "compact", label: "Compact" },
        { value: "comfortable", label: "Normal" },
        { value: "spacious", label: "Relaxed" },
      ],
      queueTablePrefs.density,
      function (val) {
        queueTablePrefs.density = val;
        saveQueueTablePrefs();
        applyQueueTableAppearance();
        renderTableCustomizerPopover();
      }
    );

    addSegmentedRow(
      "Borders",
      [
        { value: "subtle", label: "Subtle" },
        { value: "grid", label: "Grid" },
        { value: "minimal", label: "Minimal" },
      ],
      queueTablePrefs.borders,
      function (val) {
        queueTablePrefs.borders = val;
        saveQueueTablePrefs();
        applyQueueTableAppearance();
        renderTableCustomizerPopover();
      }
    );

    function addToggleRow(labelTxt, checked, onChange) {
      const row = document.createElement("label");
      row.className = "q-tc-row";
      row.style.cursor = "pointer";
      const lbl = document.createElement("span");
      lbl.textContent = labelTxt;
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = Boolean(checked);
      chk.addEventListener("change", function () {
        onChange(chk.checked);
      });
      row.appendChild(lbl);
      row.appendChild(chk);
      appSec.appendChild(row);
    }

    addToggleRow("Zebra striping", queueTablePrefs.striped, function (v) {
      queueTablePrefs.striped = v;
      saveQueueTablePrefs();
      applyQueueTableAppearance();
    });
    addToggleRow("Wrap long text", queueTablePrefs.wrapText, function (v) {
      queueTablePrefs.wrapText = v;
      saveQueueTablePrefs();
      applyQueueTableAppearance();
    });
    pop.appendChild(appSec);

    // 2. Columns & Order section
    const colSec = document.createElement("div");
    const colTitle = document.createElement("div");
    colTitle.className = "q-tc-section-title";
    colTitle.textContent = "Visible Columns & Order";
    colSec.appendChild(colTitle);

    const list = document.createElement("div");
    list.className = "q-tc-cols-list";
    const order = queueTablePrefs.order;
    order.forEach(function (colKey, idx) {
      const col = QUEUE_COLUMNS[colKey];
      if (!col) return;
      const item = document.createElement("div");
      item.className = "q-tc-col-item";

      const lbl = document.createElement("label");
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = Boolean(queueTablePrefs.visible[colKey]);
      chk.addEventListener("change", function () {
        if (!chk.checked) {
          const visCount = Object.values(queueTablePrefs.visible).filter(Boolean).length;
          if (visCount <= 1) {
            chk.checked = true;
            return;
          }
        }
        queueTablePrefs.visible[colKey] = chk.checked;
        saveQueueTablePrefs();
        renderQueue();
      });
      const txt = document.createElement("span");
      txt.textContent = col.label;
      lbl.appendChild(chk);
      lbl.appendChild(txt);

      const moveWrap = document.createElement("div");
      moveWrap.className = "q-tc-col-move";
      const upBtn = document.createElement("button");
      upBtn.type = "button";
      upBtn.textContent = "↑";
      upBtn.title = "Move column left";
      upBtn.disabled = idx === 0;
      upBtn.addEventListener("click", function () {
        if (idx <= 0) return;
        const tmp = order[idx - 1];
        order[idx - 1] = order[idx];
        order[idx] = tmp;
        saveQueueTablePrefs();
        renderTableCustomizerPopover();
        renderQueue();
      });

      const downBtn = document.createElement("button");
      downBtn.type = "button";
      downBtn.textContent = "↓";
      downBtn.title = "Move column right";
      downBtn.disabled = idx === order.length - 1;
      downBtn.addEventListener("click", function () {
        if (idx >= order.length - 1) return;
        const tmp = order[idx + 1];
        order[idx + 1] = order[idx];
        order[idx] = tmp;
        saveQueueTablePrefs();
        renderTableCustomizerPopover();
        renderQueue();
      });

      moveWrap.appendChild(upBtn);
      moveWrap.appendChild(downBtn);
      item.appendChild(lbl);
      item.appendChild(moveWrap);
      list.appendChild(item);
    });
    colSec.appendChild(list);
    pop.appendChild(colSec);

    // 3. Footer
    const footer = document.createElement("div");
    footer.className = "q-tc-footer";
    const resetBtn = document.createElement("button");
    resetBtn.type = "button";
    resetBtn.className = "btn btn-xs btn-ghost";
    resetBtn.textContent = "Reset Defaults";
    resetBtn.addEventListener("click", function () {
      queueTablePrefs = defaultQueueTablePrefs();
      saveQueueTablePrefs();
      renderTableCustomizerPopover();
      renderQueue();
    });
    const doneBtn = document.createElement("button");
    doneBtn.type = "button";
    doneBtn.className = "btn btn-xs btn-cyan";
    doneBtn.textContent = "Done";
    doneBtn.addEventListener("click", function () {
      setTableCustomizerOpen(false);
    });
    footer.appendChild(resetBtn);
    footer.appendChild(doneBtn);
    pop.appendChild(footer);
  }
  const evidenceZoomState = {
    open: false,
    scale: 0,
    blurred: false,
    url: "",
    title: "",
    meta: "",
  };

  function esc(v) {
    return shell ? shell.escapeHtml(v) : (Ctx ? Ctx.escapeHtml(v) : String(v == null ? "" : v));
  }

  function domSafeId(raw) {
    return String(raw || "row").replace(/[^A-Za-z0-9_-]/g, "_");
  }

  function normalizeSeverity(raw) {
    const s = String(raw || "").trim().toLowerCase();
    if (s === "critical" || s === "urgent" || s === "5") return "Critical";
    if (s === "high" || s === "4") return "High";
    if (s === "medium" || s === "moderate" || s === "3") return "Medium";
    return "Low";
  }

  function normalizeVerdict(raw) {
    const s = String(raw || "").trim().toLowerCase();
    if (s.includes("malicious") || s === "true_positive") return "Malicious";
    if (s.includes("suspicious")) return "Suspicious";
    if (s.includes("benign") || s === "false_positive") return "Benign";
    return "Untriaged";
  }

  function deriveSourceFromKind(kindOrSrc, nativeId) {
    const s = String(kindOrSrc || "").toLowerCase();
    if (s.includes("splunk") || s === "es") return "SPLUNK";
    if (s.includes("s1") || s.includes("sentinel")) return "S1";
    if (s.includes("rf") || s.includes("recorded") || String(nativeId || "").startsWith("task:")) return "RF";
    return "SPLUNK";
  }

  function hasRealAiOutput(item) {
    if (!item) return false;
    const panels = panelsByEventKey.get(item.event_key) || [];
    if (panels.length > 0) return true;
    if (Number(item.panelCount || 0) > 0) return true;
    if (item.verdict && item.verdict !== "Untriaged") return true;
    return Boolean(String(item.shortNote || "").trim());
  }

  function extractEntities(raw, meta) {
    const list = [];
    const seen = new Set();
    function addEnt(val) {
      const s = String(val || "").trim();
      if (!s || s === "—" || s === "-" || s === "null" || s === "undefined" || seen.has(s)) return;
      seen.add(s);
      list.push(s);
    }
    const candidates = [
      raw.host, raw.computerName, raw.endpoint_name, raw.dest, raw.src,
      meta.host, meta.computerName, meta.risk_object, meta.dest, meta.src,
      raw.user, meta.user, raw.ip, raw.src_ip, raw.dest_ip, meta.ip,
      meta.primary_entity,
    ];
    for (const c of candidates) addEnt(c);
    if (Array.isArray(raw.entities)) {
      for (const e of raw.entities) {
        if (typeof e === "string") addEnt(e);
        else if (e && typeof e === "object") addEnt(e.name || e.value || e.id);
      }
    }
    if (Array.isArray(meta.targets)) {
      for (const t of meta.targets) addEnt(t);
    }
    return list.slice(0, 6);
  }

  function extractRawInstanceMetadata(raw, meta) {
    const r = (raw && typeof raw === "object") ? raw : {};
    const m = (meta && typeof meta === "object")
      ? meta
      : ((r.metadata && typeof r.metadata === "object") ? r.metadata : {});
    const nestedRaw = (r.raw && typeof r.raw === "object") ? r.raw : {};
    const nestedMeta = (nestedRaw.metadata && typeof nestedRaw.metadata === "object") ? nestedRaw.metadata : {};
    const instanceId = String(
      r.instance_id
      || r._instance_id
      || nestedRaw.instance_id
      || nestedRaw._instance_id
      || m.instance_id
      || m._instance_id
      || nestedMeta._instance_id
      || ""
    ).trim();
    const instanceLabel = String(
      r.instance_label
      || r._instance_label
      || nestedRaw.instance_label
      || nestedRaw._instance_label
      || m.instance_label
      || m._instance_label
      || nestedMeta._instance_label
      || ""
    ).trim();
    return { instanceId: instanceId, instanceLabel: instanceLabel };
  }

  function getItemInstanceId(item) {
    if (!item || typeof item !== "object") return "";
    if (item.instance_id && String(item.instance_id).trim()) return String(item.instance_id).trim();
    return extractRawInstanceMetadata(item.raw, null).instanceId;
  }

  function getItemInstanceLabel(item) {
    if (!item || typeof item !== "object") return "";
    if (item.instance_label && String(item.instance_label).trim()) return String(item.instance_label).trim();
    return extractRawInstanceMetadata(item.raw, null).instanceLabel;
  }

  function groupItemsByInstance(items) {
    const groups = [];
    const byKey = new Map();
    for (const it of (Array.isArray(items) ? items : [])) {
      if (!it) continue;
      const instId = getItemInstanceId(it);
      let grp = byKey.get(instId);
      if (!grp) {
        grp = { instanceId: instId, items: [] };
        byKey.set(instId, grp);
        groups.push(grp);
      }
      grp.items.push(it);
    }
    return groups;
  }

  function normalizeQueueItem(raw, fallbackKind) {
    const meta = (raw && typeof raw.metadata === "object" && raw.metadata) ? raw.metadata : {};
    const instMeta = extractRawInstanceMetadata(raw, meta);
    const sourceKind = String(raw.source_kind || meta.source_kind || fallbackKind || "splunk_es");
    const nativeId = String(
      raw.native_id || raw.event_id || raw.finding_id || raw.id || raw.playbook_alert_id || raw.case_id || API.generateId("item")
    );
    const source = deriveSourceFromKind(raw.source || sourceKind, nativeId);
    const tenant = String(
      raw.tenant || raw.scope || meta.tenant || meta.tenant_id || meta.siteName || raw.siteName || "default"
    );
    const siteId = String(raw.site_id || raw.siteId || meta.site_id || "").trim();
    const rawSiteName = String(raw.site_name || raw.siteName || meta.site_name || "").trim();
    const siteName = (rawSiteName && (!siteId || rawSiteName.toLowerCase() !== siteId.toLowerCase()))
      ? rawSiteName
      : "";
    const siteMapping = (raw.site_mapping && typeof raw.site_mapping === "object")
      ? raw.site_mapping
      : ((meta.site_mapping && typeof meta.site_mapping === "object") ? meta.site_mapping : null);
    const siteCode = String(
      raw.site_code || raw.siteCode || meta.site_code || meta.siteCode || siteName || siteId || tenant
    );
    const eventKey = String(raw.event_key || (sourceKind + "::" + tenant + "::" + nativeId));
    const platformStatus = String(
      raw.platformStatus || raw.status_label || raw.status || raw.incidentStatus || raw.state || "Open"
    );
    const lifecycle = raw.lifecycle
      ? String(raw.lifecycle).toUpperCase()
      : (/\b(closed|resolved|dismissed)\b/i.test(platformStatus) ? "CLOSED" : "OPEN");

    const host = String(
      raw.host || meta.host || raw.computerName || meta.computerName || raw.dest || meta.risk_object || "—"
    );
    const user = String(raw.user || meta.user || raw.owner || "—");
    const ip = String(raw.ip || raw.src_ip || raw.dest_ip || meta.ip || meta.src || "—");
    const rule = String(
      raw.rule || raw.title || raw.search_name || raw.threatName || raw.alert_title || nativeId
    );
    const summary = String(
      raw.summary || raw.description || meta.summary || rule
    );
    const verdict = normalizeVerdict(raw.ai_verdict || raw.verdict || meta.ai_verdict || "");
    const confidence = String(raw.confidence || meta.confidence || "");
    const imageKeysRaw = raw.image_keys || raw.imageKeys || meta.image_keys || [];
    const imageKeys = Array.isArray(imageKeysRaw) ? imageKeysRaw.map(String).filter(Boolean) : [];
    const category = String(raw.category || meta.category || "");
    const time = String(raw.timestamp || raw.created_at || raw.time || "").trim();

    const rawAssignee = String(
      raw.assignee_display || raw.assignee || raw.owner || raw.assignedTo || (raw.summary_fields && (raw.summary_fields.owner || raw.summary_fields.assignee || raw.summary_fields.assigned_to)) || ""
    ).trim();
    const cleanAssignee = /^(unassigned|-|—|none)$/i.test(rawAssignee) ? "" : rawAssignee;
    const rawNotes = Array.isArray(raw.notes) ? raw.notes : [];
    const notesCount = Number(raw.notes_count != null ? raw.notes_count : rawNotes.length) || rawNotes.length;
    const latestNote = String(
      raw.latest_note
      || (rawNotes.length > 0 ? ((rawNotes[0].author ? (rawNotes[0].author + ": ") : "") + String(rawNotes[0].text || "")) : "")
      || (raw.summary_fields && raw.summary_fields.latest_note)
      || ""
    ).trim();

    const item = {
      id: eventKey,
      event_key: eventKey,
      native_id: nativeId,
      source: source,
      source_kind: sourceKind,
      instance_id: instMeta.instanceId,
      instance_label: instMeta.instanceLabel,
      category: category,
      severity: normalizeSeverity(raw.severity || raw.urgency || meta.severity),
      lifecycle: lifecycle,
      platformStatus: platformStatus,
      tenant: tenant,
      siteId: siteId,
      siteName: siteName,
      siteCode: siteCode,
      siteMapping: siteMapping,
      rule: rule,
      host: host,
      user: user,
      ip: ip,
      assignee: cleanAssignee,
      notes: rawNotes,
      notesCount: notesCount,
      latestNote: latestNote,
      entities: extractEntities(raw, meta),
      verdict: verdict,
      confidence: confidence,
      shortNote: String(raw.short_note || raw.shortNote || ""),
      panelCount: Number(raw.panel_count || raw.panelCount || 0) || 0,
      summary: summary,
      summaryFields: (raw.summary_fields && typeof raw.summary_fields === "object") ? raw.summary_fields : {},
      detailLoaded: Boolean(raw.detail_loaded),
      imageKeys: imageKeys,
      time: time,
      raw: raw,
    };
    return item;
  }

  function enrichWithPanels(items, panelsPayload) {
    if (!panelsPayload) return;
    const events = Array.isArray(panelsPayload.events) ? panelsPayload.events : [];
    for (const ev of events) {
      if (!ev || !ev.event_key) continue;
      const pList = Array.isArray(ev.panels) ? ev.panels : [];
      const merged = mergePanelsPreservingPending(ev.event_key, pList, { preserveUnseenLocal: true });
      panelsByEventKey.set(ev.event_key, merged);
      bumpPanelMutationEpoch(ev.event_key);
      if (pList.length > 0) {
        const latest = pList[pList.length - 1];
        const match = items.find(function (it) { return it.event_key === ev.event_key; });
        if (match) {
          match.panelCount = pList.length;
          if (latest && latest.answer_markdown) {
            const noteTxt = extractConciseLines(latest.answer_markdown);
            if (noteTxt) match.shortNote = noteTxt;
          }
        }
      }
    }
  }

  function inferSettingsCatFromErrors(errMap) {
    const keys = Object.keys(errMap || {}).map(function (k) { return k.toLowerCase(); });
    if (keys.some(function (k) { return k.includes("rf") || k.includes("recorded_future"); })) return "recorded_future";
    if (keys.some(function (k) { return k.includes("splunk"); })) return "splunk";
    if (keys.some(function (k) { return k.includes("s1") || k.includes("sentinel"); })) return "sentinelone";
    return "recorded_future";
  }

  async function triggerS1AutoMapFromQueue() {
    if (shell) shell.showToast("Auto-mapping SentinelOne sites across SOC sources...");
    try {
      const res = await API.apiFetch("/api/sentinelone/site-mappings/auto-map", {
        method: "POST",
        body: { allow_live_api: true, include_es_assets: true, force_live_refresh: false },
      });
      const added = Number(res.newly_mapped_count || 0);
      const upd = Number(res.updated_mapping_count || 0);
      const rem = Number(res.unmapped_count || 0);
      if (shell) {
        shell.showToast(
          "S1 Auto-Map complete: +" + added + " new, " + upd + " updated, " + rem + " unmapped."
        );
      }
      await loadQueue({ refresh: false });
    } catch (err) {
      if (shell) shell.showToast("S1 Auto-Map failed: " + (err.message || err));
    }
  }

  function renderQueueStatusBanner() {
    const banner = document.getElementById("queueStatusBanner");
    if (!banner) return;
    const errEntries = Object.entries(queueSourceErrors || {});
    const warmingKeys = Object.entries(queueCacheStatus || {})
      .filter(function (pair) { return pair[1] === "warming" || pair[1] === "running" || pair[1] === "loading"; })
      .map(function (pair) { return pair[0]; });
    const warnItems = Array.isArray(queueWarnings) ? queueWarnings : [];
    const unmappedS1 = Array.isArray(queueUnmappedS1Sites) ? queueUnmappedS1Sites : [];

    if (bannerDismissed || (errEntries.length === 0 && warnItems.length === 0 && warmingKeys.length === 0 && unmappedS1.length === 0 && !liveRefreshActive)) {
      banner.classList.add("sl-hidden");
      banner.innerHTML = "";
      return;
    }

    banner.className = "queue-status-banner " + (errEntries.length > 0 ? "danger" : ((warnItems.length > 0 || unmappedS1.length > 0) ? "warn" : "info"));
    banner.innerHTML = "";

    const listEl = document.createElement("div");
    listEl.className = "queue-status-list";

    if (liveRefreshActive) {
      const liveRow = document.createElement("div");
      const stageDesc = liveRefreshLabel || "Live loading newest alerts first, then older ranges…";
      const srcMap = liveRefreshSources && typeof liveRefreshSources === "object" ? Object.values(liveRefreshSources) : [];
      const activeTags = srcMap
        .filter(function (s) { return s && s.status !== "done"; })
        .map(function (s) {
          const shortLbl = SOURCE_SHORT_LABEL[CACHE_KEY_TO_SOURCE[s.source] || ""] || s.source;
          return shortLbl + (s.stage ? (" (" + s.stage + ")") : "");
        });
      liveRow.textContent = stageDesc + (activeTags.length ? (" [" + activeTags.join(", ") + "]") : "");
      listEl.appendChild(liveRow);
    }

    for (const pair of errEntries) {
      const src = pair[0];
      const info = pair[1] && typeof pair[1] === "object" ? pair[1] : { message: String(pair[1] || "Fetch failed") };
      const row = document.createElement("div");
      const scTxt = info.status_code ? ("HTTP " + info.status_code + ": ") : "";
      row.textContent = "[" + src.toUpperCase() + "] " + scTxt + String(info.message || "Source load failed");
      listEl.appendChild(row);
    }

    for (const w of warnItems) {
      const wStr = String(w || "").trim();
      if (!wStr) continue;
      const dupErr = errEntries.some(function (pair) { return wStr.startsWith(pair[0] + ":"); });
      if (dupErr) continue;
      const row = document.createElement("div");
      row.textContent = wStr;
      listEl.appendChild(row);
    }

    if (unmappedS1.length > 0) {
      const s1Row = document.createElement("div");
      const previewIds = unmappedS1.slice(0, 4).map(function (u) {
        return String(u.site_id || "") + (u.alert_count ? (" (" + u.alert_count + ")") : "");
      }).filter(Boolean).join(", ");
      s1Row.textContent =
        "SentinelOne siteName missing for " + unmappedS1.length + " site(s): " + previewIds +
        (unmappedS1.length > 4 ? ", ..." : "");
      listEl.appendChild(s1Row);
    }

    if (warmingKeys.length > 0) {
      const wRow = document.createElement("div");
      wRow.textContent = "Preloading alerts in background: " + warmingKeys.join(", ") + "...";
      listEl.appendChild(wRow);
    }

    const actionsEl = document.createElement("div");
    actionsEl.className = "queue-status-actions";

    if (unmappedS1.length > 0) {
      const autoMapBtn = document.createElement("button");
      autoMapBtn.type = "button";
      autoMapBtn.className = "btn btn-xs btn-warn";
      autoMapBtn.textContent = "Auto-Map S1 Sites";
      autoMapBtn.addEventListener("click", triggerS1AutoMapFromQueue);
      actionsEl.appendChild(autoMapBtn);
    }

    const retryBtn = document.createElement("button");
    retryBtn.type = "button";
    retryBtn.className = "btn btn-xs btn-cyan";
    retryBtn.textContent = "Retry Refresh";
    retryBtn.addEventListener("click", function () { loadQueue({ refresh: true }); });

    const logsBtn = document.createElement("button");
    logsBtn.type = "button";
    logsBtn.className = "btn btn-xs btn-purple";
    logsBtn.textContent = "Forensic Logs (Alt+5)";
    logsBtn.addEventListener("click", function () {
      if (shell) shell.switchView("logs", { stream: "API_ERROR" });
    });

    const settingsBtn = document.createElement("button");
    settingsBtn.type = "button";
    settingsBtn.className = "btn btn-xs btn-ghost";
    settingsBtn.textContent = "Settings (Alt+3)";
    settingsBtn.addEventListener("click", function () {
      if (shell) shell.switchView("settings", { category: inferSettingsCatFromErrors(queueSourceErrors) });
    });

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.className = "btn btn-xs btn-ghost";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.addEventListener("click", function () {
      bannerDismissed = true;
      renderQueueStatusBanner();
    });

    actionsEl.appendChild(retryBtn);
    actionsEl.appendChild(logsBtn);
    actionsEl.appendChild(settingsBtn);
    actionsEl.appendChild(dismissBtn);

    banner.appendChild(listEl);
    banner.appendChild(actionsEl);
  }

  function invalidateDetailsCacheForSource(updSrcUi) {
    if (!updSrcUi) {
      detailsCacheByKey.clear();
      return;
    }
    const matchingKeys = new Set(
      queueItems
        .filter(function (it) { return it && it.source === updSrcUi; })
        .map(function (it) { return it.event_key; })
    );
    for (const k of Array.from(detailsCacheByKey.keys())) {
      if (matchingKeys.has(k)) {
        detailsCacheByKey.delete(k);
      }
    }
  }

  function scheduleSseCacheReload(updSrcUi) {
    if (updSrcUi && SOURCE_TO_API[updSrcUi]) {
      pendingSseApiSources.add(SOURCE_TO_API[updSrcUi]);
    } else {
      pendingSseFullReload = true;
    }
    if (pendingSseReloadTimer) return;
    pendingSseReloadTimer = setTimeout(function () {
      pendingSseReloadTimer = null;
      if (queueLoading) {
        scheduleSseCacheReload("");
        return;
      }
      if (!shell || shell.getState().activeView !== "queue-chat") {
        pendingCacheReload = true;
        pendingSseApiSources.clear();
        pendingSseFullReload = false;
        return;
      }
      const useFull = pendingSseFullReload || pendingSseApiSources.size === 0;
      const srcs = Array.from(pendingSseApiSources);
      pendingSseApiSources.clear();
      pendingSseFullReload = false;
      loadQueue({
        refresh: false,
        cachedOnly: true,
        sourcesList: useFull ? undefined : srcs,
        mergePartial: !useFull,
        skipLiveTrigger: true,
      });
    }, 140);
  }

  function applyLiveRefreshProgress(progress) {
    if (!progress || typeof progress !== "object") return;
    const wasActive = liveRefreshActive;
    liveRefreshActive = Boolean(progress.active);
    liveRefreshLabel = String(progress.stage_label || (liveRefreshActive ? "Live loading newest alerts first…" : ""));
    liveRefreshSources = (progress.sources && typeof progress.sources === "object") ? progress.sources : {};
    updateRefreshButtonState();
    syncTimePickerUi();
    renderQueueStatusBanner();
    if (wasActive && !liveRefreshActive) {
      backgroundNotesSynced = true;
      lastBackgroundNotesSyncAt = Date.now();
      invalidateDetailsCacheForSource("");
      if (shell && shell.getState().activeView === "queue-chat") {
        scheduleSseCacheReload("");
      } else {
        pendingCacheReload = true;
      }
    }
  }

  async function triggerProgressiveLiveRefresh(requestedApiSources, forceRefresh) {
    try {
      liveRefreshActive = true;
      liveRefreshLabel = forceRefresh
        ? "Loading newest alerts first…"
        : "Expanding window: newest first, then older…";
      updateRefreshButtonState();
      syncTimePickerUi();
      renderQueueStatusBanner();
      const res = await API.apiFetch("/api/queue/live-refresh", {
        method: "POST",
        body: {
          sources: requestedApiSources,
          timeframe: selectedTimeframe || "last_24h",
          date_from: selectedTimeframe === "custom" ? customDateFrom : "",
          date_to: selectedTimeframe === "custom" ? customDateTo : "",
          force_refresh: Boolean(forceRefresh),
          limit: 200,
        },
      });
      if (res) {
        applyLiveRefreshProgress(res);
      }
    } catch (err) {
      liveRefreshActive = false;
      liveRefreshLabel = "";
      updateRefreshButtonState();
      syncTimePickerUi();
      renderQueueStatusBanner();
    }
  }

  function coverageSatisfiesSelection(coverageMap, apiSources) {
    if (!selectedTimeframe || selectedTimeframe === "custom" || selectedTimeframe === "any") {
      return false;
    }
    const needSecs = timeframeWindowSeconds(selectedTimeframe);
    if (!needSecs) return false;
    const cov = coverageMap || {};
    const wantedCacheKeys = [];
    for (const src of apiSources || []) {
      if (src === "splunk_es") wantedCacheKeys.push("es_notables_24h");
      else if (src === "sentinelone") wantedCacheKeys.push("s1_threats_24h");
      else if (src === "recorded_future") wantedCacheKeys.push("rf_alerts_24h", "rf_playbook_24h");
    }
    for (const ck of wantedCacheKeys) {
      const status = queueCacheStatus && queueCacheStatus[ck];
      if (status && status !== "cached" && status !== "warming") return false;
      const covSecs = timeframeWindowSeconds(cov[ck]);
      if (!covSecs || covSecs < needSecs) return false;
    }
    return wantedCacheKeys.length > 0;
  }

  async function loadQueue(opts) {
    const o = opts || {};
    if (warmingRetryTimer) {
      clearTimeout(warmingRetryTimer);
      warmingRetryTimer = null;
    }

    const reqSeq = ++queueLoadSeq;
    const requestedApiSources = Array.isArray(o.sourcesList)
      ? o.sourcesList.slice()
      : activeApiSourcesList();
    const mergePartial = Boolean(o.mergePartial);
    const scopeKey = currentTimeframeScopeKey();

    if (requestedApiSources.length === 0) {
      if (!mergePartial) {
        queueItems = [];
        loadedScopeBySource = { SPLUNK: "", S1: "", RF: "" };
        queueSourceErrors = {};
        queueWarnings = [];
        queueUnmappedS1Sites = [];
        queueCacheStatus = {};
        checkedItemIds.clear();
        if (shell) {
          shell.setQueueItems(queueItems);
        }
        populateTenantFilter();
        renderQueueStatusBanner();
        renderQueue();
      }
      if (o.refresh && shell) {
        shell.showToast("All queue sources are OFF — toggle ON a source before refreshing.");
      }
      return;
    }

    const wantLiveRefresh = Boolean(o.refresh || o.live);
    const useCachedOnly = Boolean(o.cachedOnly || wantLiveRefresh || !o.syncBlock);
    const notesSyncScopeKey = (selectedTimeframe || "last_24h") + "|" + requestedApiSources.slice().sort().join(",");
    if (o.refresh) {
      backgroundNotesSynced = false;
      invalidateDetailsCacheForSource("");
    } else if (notesSyncScopeKey !== lastNotesSyncScope) {
      backgroundNotesSynced = false;
    }
    lastNotesSyncScope = notesSyncScopeKey;

    const params = new URLSearchParams();
    params.set("sources", requestedApiSources.join(","));
    params.set("timeframe", selectedTimeframe || "last_24h");
    if (selectedTimeframe === "custom") {
      if (customDateFrom) params.set("date_from", customDateFrom);
      if (customDateTo) params.set("date_to", customDateTo);
    }
    if (useCachedOnly) {
      params.set("cached_only", "1");
    } else if (o.refresh) {
      params.set("refresh", "1");
    }
    if (o.hydrateNotes && !useCachedOnly) params.set("hydrate_notes", "1");
    params.set("limit", "200");

    const refreshBtn = document.getElementById("qRefreshBtn");
    const applyBtn = document.getElementById("qApplyTimeBtn");
    queueLoading = true;
    updateRefreshButtonState();
    if (applyBtn) applyBtn.disabled = true;
    syncTimePickerUi();

    try {
      const data = await API.apiFetch("/api/queue?" + params.toString());
      if (reqSeq !== queueLoadSeq) return;
      const rawItems = Array.isArray(data.items) ? data.items : [];
      const fetchedItems = rawItems.map(function (it) { return normalizeQueueItem(it, it.source_kind); });
      const reqUiSet = new Set(
        requestedApiSources.map(function (apiSrc) { return API_TO_SOURCE[apiSrc] || ""; }).filter(Boolean)
      );
      const nextErrs = (data.source_errors && typeof data.source_errors === "object" && !Array.isArray(data.source_errors))
        ? data.source_errors
        : {};
      const nextCacheStatus = (data.cache_status && typeof data.cache_status === "object")
        ? data.cache_status
        : {};

      if (mergePartial) {
        const kept = queueItems.filter(function (it) { return !reqUiSet.has(it.source); });
        queueItems = kept.concat(fetchedItems).sort(function (a, b) {
          return String(b.timestamp || "").localeCompare(String(a.timestamp || ""));
        });
        for (const k of Object.keys(queueSourceErrors)) {
          if (reqUiSet.has(CACHE_KEY_TO_SOURCE[k])) delete queueSourceErrors[k];
        }
        Object.assign(queueSourceErrors, nextErrs);
        for (const k of Object.keys(queueCacheStatus)) {
          if (reqUiSet.has(CACHE_KEY_TO_SOURCE[k])) delete queueCacheStatus[k];
        }
        Object.assign(queueCacheStatus, nextCacheStatus);
      } else {
        queueItems = fetchedItems;
        queueSourceErrors = nextErrs;
        queueCacheStatus = nextCacheStatus;
        for (const uiSrc of ["SPLUNK", "S1", "RF"]) {
          if (!reqUiSet.has(uiSrc)) loadedScopeBySource[uiSrc] = "";
        }
      }
      for (const it of queueItems) {
        if (it && it.event_key && panelsByEventKey.has(it.event_key)) {
          const cachedPanels = panelsByEventKey.get(it.event_key) || [];
          if (cachedPanels.length > Number(it.panelCount || 0)) {
            it.panelCount = cachedPanels.length;
          }
        }
      }

      const returnedScope = (typeof data.cache_timeframe === "string" && data.cache_timeframe)
        ? data.cache_timeframe
        : scopeKey;
      for (const uiSrc of reqUiSet) {
        loadedScopeBySource[uiSrc] = returnedScope;
      }
      if (data.cache_coverage && typeof data.cache_coverage === "object") {
        if (mergePartial) {
          Object.assign(queueCacheCoverage, data.cache_coverage);
        } else {
          queueCacheCoverage = Object.assign({}, data.cache_coverage);
        }
      }
      if (Number(data.max_cache_days) > 0) {
        queueMaxCacheDays = Number(data.max_cache_days);
      }

      queueWarnings = Array.isArray(data.warnings) ? data.warnings : [];
      if (!mergePartial || reqUiSet.has("S1")) {
        queueUnmappedS1Sites = Array.isArray(data.unmapped_s1_sites) ? data.unmapped_s1_sites : [];
      }
      activeSyncLeases = Array.isArray(data.sync_leases) ? data.sync_leases : [];

      const errKeys = Object.keys(queueSourceErrors).sort();
      const errSig = errKeys.map(function (k) {
        const info = queueSourceErrors[k] || {};
        return k + ":" + (info.status_code || "") + ":" + (info.message || "");
      }).join("|");
      if (o.refresh || errSig !== lastErrorToastSig) {
        bannerDismissed = false;
      }
      if (errKeys.length > 0 && errSig !== lastErrorToastSig) {
        lastErrorToastSig = errSig;
        if (shell) shell.showToast("Queue source error(s) detected — check status banner or Alt+5 Forensic Logs.");
      } else if (errKeys.length === 0) {
        lastErrorToastSig = "";
      }

      const hasWarming = Object.values(queueCacheStatus).some(function (st) {
        return st === "warming" || st === "running" || st === "loading";
      });
      if (data.live_refresh && typeof data.live_refresh === "object") {
        liveRefreshActive = Boolean(data.live_refresh.active);
        liveRefreshLabel = String(data.live_refresh.stage_label || "");
        liveRefreshSources = (data.live_refresh.sources && typeof data.live_refresh.sources === "object")
          ? data.live_refresh.sources
          : {};
      }
      const needCoverageBackfill = !o.cachedOnly && !coverageSatisfiesSelection(queueCacheCoverage, requestedApiSources);
      if ((wantLiveRefresh || needCoverageBackfill) && !o.skipLiveTrigger) {
        triggerProgressiveLiveRefresh(requestedApiSources, Boolean(o.refresh));
      } else if (hasWarming && !liveRefreshActive && warmingRetryCount < 6) {
        warmingRetryCount += 1;
        warmingRetryTimer = setTimeout(function () {
          loadQueue({ refresh: false, cachedOnly: true, skipLiveTrigger: true });
        }, 1500);
      } else if (!hasWarming && !liveRefreshActive) {
        warmingRetryCount = 0;
        const notesCooldownElapsed = (Date.now() - lastBackgroundNotesSyncAt) >= 30000;
        if (!o.hydrateNotes && !backgroundNotesSynced && !backgroundNotesSyncing && notesCooldownElapsed && queueItems.length > 0) {
          backgroundNotesSyncing = true;
          backgroundNotesSynced = true;
          lastBackgroundNotesSyncAt = Date.now();
          API.apiFetch("/api/queue/notes/sync", {
            method: "POST",
            body: { sources: requestedApiSources, sync_state: true, background: true },
          }).then(function (syncRes) {
            backgroundNotesSyncing = false;
            if (syncRes && Number(syncRes.updated || 0) > 0) {
              invalidateDetailsCacheForSource("");
              if (!queueLoading) {
                loadQueue({ refresh: false, cachedOnly: true, skipLiveTrigger: true });
              }
            }
          }).catch(function () {
            backgroundNotesSyncing = false;
          });
        }
      }
      if (detailsDrawerOpen && focusedItemId) {
        const focusedAfter = getExplicitFocusedItem() || getFocusedItem();
        if (focusedAfter && !detailsCacheByKey.has(focusedAfter.event_key) && !detailLoadingKeys.has(focusedAfter.event_key)) {
          loadQueueDetail(focusedAfter, { refresh: false });
        }
      }
    } catch (err) {
      if (reqSeq !== queueLoadSeq) return;
      if (!err || (err.status !== 404 && err.status !== 405)) {
        if (shell) shell.showToast("Queue load failed: " + err.message);
        return;
      }
      // Graceful fallback to existing v1/legacy endpoints until M2 lands /api/queue
      const liveQ = o.refresh ? "&live=1" : "";
      const wantSet = new Set(requestedApiSources);
      const [esRes, s1Res, rfV3Res, rfPbRes, panelsRes] = await Promise.allSettled([
        wantSet.has("splunk_es") ? API.apiFetch("/api/splunk-es/notables" + (o.refresh ? "?live=1" : "")) : Promise.resolve(null),
        wantSet.has("sentinelone") ? API.apiFetch("/api/sentinelone/threats?source=unified" + liveQ) : Promise.resolve(null),
        wantSet.has("recorded_future") ? API.apiFetch("/api/rf/alerts?mode=alerts_v3" + liveQ) : Promise.resolve(null),
        wantSet.has("recorded_future") ? API.apiFetch("/api/rf/alerts?mode=playbook" + liveQ) : Promise.resolve(null),
        API.apiFetch("/api/ai/panels"),
      ]);

      const merged = [];
      if (esRes.status === "fulfilled" && esRes.value && Array.isArray(esRes.value.items)) {
        for (const it of esRes.value.items) merged.push(normalizeQueueItem(it, "splunk_es"));
      }
      if (s1Res.status === "fulfilled" && s1Res.value && Array.isArray(s1Res.value.items)) {
        for (const it of s1Res.value.items) {
          const kind = it.recordType === "cloud_alert" ? "s1_cloud_alert" : "s1_threat";
          merged.push(normalizeQueueItem(it, kind));
        }
      }
      if (rfV3Res.status === "fulfilled" && rfV3Res.value && Array.isArray(rfV3Res.value.items)) {
        for (const it of rfV3Res.value.items) merged.push(normalizeQueueItem(it, "rf_alert"));
      }
      if (rfPbRes.status === "fulfilled" && rfPbRes.value && Array.isArray(rfPbRes.value.items)) {
        for (const it of rfPbRes.value.items) merged.push(normalizeQueueItem(it, "rf_playbook"));
      }
      if (panelsRes.status === "fulfilled" && panelsRes.value) {
        enrichWithPanels(merged, panelsRes.value);
      }
      queueItems = merged;
    } finally {
      if (reqSeq === queueLoadSeq) {
        queueLoading = false;
        updateRefreshButtonState();
        if (applyBtn) applyBtn.disabled = false;
        syncTimePickerUi();
      }
    }

    const loadedIds = new Set(queueItems.map(function (it) { return it.id; }));
    for (const cid of Array.from(checkedItemIds)) {
      if (!loadedIds.has(cid)) checkedItemIds.delete(cid);
    }

    if (shell) {
      shell.setQueueItems(queueItems);
    }
    populateTenantFilter();
    renderQueueStatusBanner();
    renderQueue();
    if (focusedItemId) {
      loadFocusedPanels(focusedItemId);
    }
  }

  function syncMissingEnabledSources() {
    const scopeKey = currentTimeframeScopeKey();
    const missingApiSources = [];
    for (const src of ["SPLUNK", "S1", "RF"]) {
      if (queueSources[src] && loadedScopeBySource[src] !== scopeKey) {
        missingApiSources.push(SOURCE_TO_API[src]);
      }
    }
    if (missingApiSources.length > 0) {
      loadQueue({ refresh: false, sourcesList: missingApiSources, mergePartial: true });
    }
  }

  function populateTenantFilter() {
    const sel = document.getElementById("qTenant");
    if (!sel) return;
    const prev = sel.value || "ALL";
    const tenants = Array.from(new Set(queueItems.map(function (it) { return it.tenant; }).filter(Boolean))).sort();
    sel.innerHTML = "";
    const allOpt = document.createElement("option");
    allOpt.value = "ALL";
    allOpt.textContent = "Tenant / FI: All (" + tenants.length + ")";
    sel.appendChild(allOpt);
    for (const t of tenants) {
      const opt = document.createElement("option");
      opt.value = t;
      opt.textContent = t;
      if (t === prev) opt.selected = true;
      sel.appendChild(opt);
    }
  }

  function getFilteredItems() {
    const qEl = document.getElementById("qSearch");
    const tEl = document.getElementById("qTenant");
    const sEl = document.getElementById("qSeverity");
    const lEl = document.getElementById("qStateFilter");
    const vEl = document.getElementById("qVerdict");

    const q = qEl ? qEl.value.trim().toLowerCase() : "";
    const t = tEl ? tEl.value : "ALL";
    const sev = sEl ? sEl.value : "ALL";
    const lf = lEl ? lEl.value : "ALL";
    const v = vEl ? vEl.value : "ALL";

    return queueItems.filter(function (a) {
      if (!queueSources[a.source]) return false;
      if (t !== "ALL" && a.tenant !== t) return false;
      if (sev !== "ALL" && a.severity !== sev) return false;
      if (lf !== "ALL" && a.lifecycle !== lf) return false;
      if (v !== "ALL" && a.verdict !== v) return false;
      if (q) {
        const notesTxt = (a.notes || []).map(function (n) {
          return String((n && n.author) || "") + " " + String((n && n.text) || "");
        }).join(" ");
        const hay = [
          a.id, a.native_id, a.source, a.tenant, a.siteCode, a.rule,
          a.host, a.user, a.ip, a.assignee, a.platformStatus,
          a.latestNote, notesTxt, a.entities.join(" "),
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function buildQueueRowMenu(a) {
    const plat = a.source === "S1"
      ? "S1 Case-Only (0 Agent Ctrl)"
      : (a.source === "RF" ? "Recorded Future" : "Splunk ES (Custom Status)");
    const primaryIoc = (a.ip && a.ip !== "—")
      ? a.ip
      : (a.host && a.host !== "—" ? a.host : (a.entities[0] || ""));
    const isChecked = checkedItemIds.has(a.id);

    return {
      title: a.native_id + " [" + a.source + "] • " + a.host,
      items: [
        {
          label: "Inspect Alert Details & Pivots",
          shortcut: "Click",
          leftParity: true,
          onClick: function () { focusQueueRow(a.id); },
        },
        {
          label: "🤖 Run AI Triage (Tools On) & Open Chat",
          shortcut: "Triage",
          leftParity: true,
          onClick: function () { triageQueueItem(a); },
        },
        {
          label: "💬 Pop Out AI Triage Chat…",
          shortcut: "Chat",
          onClick: function () {
            focusQueueRow(a.id, { openDetails: detailsDrawerOpen });
            openChatPopout(a);
          },
        },
        {
          label: "👤 Assign to Self & Set In Progress",
          shortcut: "Claim",
          leftParity: true,
          onClick: function () { assignQueueItemToSelf(a); },
        },
        {
          label: "📝 Add Note Directly…",
          shortcut: "Note",
          leftParity: true,
          disabled: a.source_kind === "s1_cloud_alert",
          onClick: function () { openDirectNoteInput(a); },
        },
        {
          label: "✓ Close in " + plat + "…",
          shortcut: "Close",
          leftParity: true,
          onClick: function () { openCloseModal(a); },
        },
        {
          label: "🔎 Sweep Primary Entity (-7d) in AI Threat Hunt →",
          shortcut: "Alt+1",
          disabled: !primaryIoc,
          onClick: function () { pivotEntityToFreeChat(primaryIoc, a); },
        },
        {
          label: "📌 Place " + (primaryIoc || "Entity") + " on RF Watchlist…",
          shortcut: "Alt+4",
          disabled: !primaryIoc,
          onClick: function () { stageOnRfWatchlist(primaryIoc, a); },
        },
        {
          label: "🧠 Teach SOC Knowledge from " + a.native_id + " →",
          shortcut: "Alt+6",
          onClick: function () { stageKnowledgeFromItem(a); },
        },
        { separator: true },
        {
          label: "📋 Copy 3–4 Line Ticket Note",
          shortcut: a.shortNote ? ((shell ? shell.countLines(a.shortNote) : 3) + "L") : "None",
          disabled: !a.shortNote,
          onClick: function () { if (shell && a.shortNote) shell.copyText(a.shortNote); },
        },
        {
          label: "Filter Queue by Tenant (" + a.tenant + ")",
          shortcut: "FI",
          onClick: function () {
            const tEl = document.getElementById("qTenant");
            if (tEl) { tEl.value = a.tenant; renderQueue(); }
          },
        },
        {
          label: isChecked ? "Uncheck Row" : "Check Row for Bulk Close",
          shortcut: "Select",
          onClick: function () {
            if (isChecked) checkedItemIds.delete(a.id);
            else checkedItemIds.add(a.id);
            renderQueue();
          },
        },
        ...(a.source === "S1" ? [{
          label: "\uD83D\uDDFA\uFE0F Auto-Map Missing S1 Sites",
          shortcut: "",
          onClick: function () { triggerS1AutoMapFromQueue(); },
        }, {
          label: "\uD83D\uDCCC View/Edit S1 Site Mappings (Settings)",
          shortcut: "",
          onClick: function () {
            if (shell) shell.switchView("settings", { category: "sentinelone" });
          },
        }] : []),
      ],
    };
  }

  function buildEntityChipMenu(val, a) {
    const looksIoc = val.includes(".") || /^[0-9a-f]{32,64}$/i.test(val);
    return {
      title: "Entity Pivot • " + val,
      items: [
        {
          label: "🔎 Sweep '" + val + "' (-7d) in AI Threat Hunt →",
          shortcut: "Alt+1",
          leftParity: true,
          onClick: function () { pivotEntityToFreeChat(val, a); },
        },
        {
          label: "Filter Unified Queue for '" + val + "'",
          shortcut: "Filter",
          leftParity: true,
          onClick: function () {
            const sEl = document.getElementById("qSearch");
            if (sEl) { sEl.value = val; renderQueue(); }
          },
        },
        {
          label: "📌 Place '" + val + "' on RF Watchlist…",
          shortcut: "Alt+4",
          disabled: !looksIoc,
          onClick: function () { stageOnRfWatchlist(val, a); },
        },
        { separator: true },
        {
          label: "📋 Copy Entity Value",
          shortcut: "Copy",
          onClick: function () { if (shell) shell.copyText(val); },
        },
        {
          label: "Close Parent Finding (" + a.native_id + ")…",
          shortcut: "Close",
          onClick: function () { openCloseModal(a); },
        },
      ],
    };
  }

  function pivotEntityToFreeChat(entityVal, item) {
    if (!shell) return;
    const prompt = "We observed '" + entityVal + "' in " + (item ? item.native_id : "queue") + " — please review all telemetry and OSINT sightings in the last 7 days.";
    const title = (item && item.native_id)
      ? ("Pivot: " + item.native_id + " (" + entityVal + ")")
      : ("Pivot: " + entityVal);
    shell.switchView("free-chat", {
      prompt: prompt,
      autoRun: false,
      newThread: true,
      threadTitle: title.slice(0, 80),
    });
  }

  function stageOnRfWatchlist(iocVal, item) {
    if (!shell) return;
    shell.switchView("admin", {
      subtab: "watchlists",
      action: "stage_ioc",
      ioc: iocVal,
      annotation: "Pivoted from SOCLens Queue (" + (item ? item.native_id : "queue") + ")",
    });
  }

  function stageKnowledgeFromItem(item) {
    if (!shell) return;
    shell.switchView("knowledge", {
      action: "stage_lesson",
      disposition: item.verdict === "Benign" ? "good" : (item.verdict === "Malicious" ? "bad" : "fact"),
      note: item.shortNote || item.summary || item.rule,
      context: [
        item.source ? ("Source: " + item.source) : "",
        item.tenant ? ("Tenant: " + item.tenant) : "",
        item.host ? ("Host: " + item.host) : "",
        item.rule ? ("Rule: " + item.rule) : "",
        item.verdict ? ("Verdict: " + item.verdict) : "",
      ].filter(Boolean).join(" | "),
      category: item.verdict === "Benign" ? "benign_tool" : "takeaway",
      autoDraft: true,
    });
  }

  function syncMasterCheckbox(rows) {
    const masterChk = document.getElementById("qMasterCheck");
    if (!masterChk) return;
    const visible = Array.isArray(rows) ? rows : getFilteredItems();
    if (visible.length === 0) {
      masterChk.checked = false;
      masterChk.indeterminate = false;
      return;
    }
    let checkedCount = 0;
    for (const r of visible) {
      if (checkedItemIds.has(r.id)) checkedCount += 1;
    }
    masterChk.checked = checkedCount === visible.length;
    masterChk.indeterminate = checkedCount > 0 && checkedCount < visible.length;
  }

  function renderQueueCell(a, colKey, rows) {
    if (colKey === "time") {
      const td = document.createElement("td");
      td.style.fontFamily = "var(--font-mono)";
      td.style.fontSize = "10.8px";
      td.style.color = "var(--text-muted)";
      td.style.whiteSpace = "nowrap";
      if (a.time) {
        td.textContent = (shell && typeof shell.formatTimestamp === "function")
          ? shell.formatTimestamp(a.time)
          : a.time.replace("T", " ").slice(0, 19);
        td.title = (shell && typeof shell.formatTimestamp === "function")
          ? shell.formatTimestamp(a.time, { includeSeconds: true })
          : a.time;
      } else {
        td.textContent = "—";
      }
      return td;
    }

    if (colKey === "id") {
      const tdId = document.createElement("td");
      tdId.style.fontFamily = "var(--font-mono)";
      tdId.style.fontWeight = "700";
      tdId.style.color = "var(--accent-soft)";
      tdId.textContent = a.native_id;
      return tdId;
    }

    if (colKey === "source") {
      const tdSrc = document.createElement("td");
      const srcBadge = document.createElement("span");
      srcBadge.className = "src-badge src-" + a.source;
      srcBadge.textContent = a.source;
      tdSrc.appendChild(srcBadge);
      return tdSrc;
    }

    if (colKey === "severity") {
      const tdSev = document.createElement("td");
      const sevPill = document.createElement("span");
      sevPill.className = "sev-pill sev-" + a.severity;
      sevPill.textContent = a.severity;
      tdSev.appendChild(sevPill);
      return tdSev;
    }

    if (colKey === "tenant") {
      const tdTen = document.createElement("td");
      const tenTop = document.createElement("div");
      tenTop.style.display = "flex";
      tenTop.style.alignItems = "center";
      tenTop.style.gap = "5px";
      tenTop.style.fontWeight = "600";
      const tenLabel = document.createElement("span");
      tenLabel.textContent = a.tenant;
      tenTop.appendChild(tenLabel);
      if (a.siteMapping && a.siteMapping.source) {
        const isPin = Boolean(a.siteMapping.locked || a.siteMapping.source === "manual_override");
        const mapPill = document.createElement("span");
        mapPill.className = "status-pill";
        mapPill.style.fontSize = "9px";
        mapPill.style.padding = "0 4px";
        mapPill.style.lineHeight = "1.4";
        mapPill.textContent = isPin ? "PIN" : "AUTO";
        const confPct = Math.round(Number(a.siteMapping.confidence || 0) * 100);
        const evSum = (a.siteMapping.evidence && a.siteMapping.evidence.summary)
          ? (" — " + String(a.siteMapping.evidence.summary))
          : "";
        mapPill.title = "S1 site mapping: " + String(a.siteMapping.source) +
          (confPct ? (" (" + confPct + "%)") : "") + evSum;
        tenTop.appendChild(mapPill);
      } else if (a.source === "S1" && a.siteId && !a.siteName) {
        const unmPill = document.createElement("span");
        unmPill.className = "status-pill";
        unmPill.style.fontSize = "9px";
        unmPill.style.padding = "0 4px";
        unmPill.style.lineHeight = "1.4";
        unmPill.style.borderColor = "var(--warn)";
        unmPill.style.color = "var(--warn-bright)";
        unmPill.textContent = "SITE ID";
        unmPill.title = "SentinelOne omitted siteName; showing siteId " + a.siteId +
          ". Right-click or use Auto-Map S1 Sites.";
        tenTop.appendChild(unmPill);
      }
      const tenSub = document.createElement("div");
      tenSub.style.fontFamily = "var(--font-mono)";
      tenSub.style.fontSize = "10px";
      tenSub.style.color = "var(--text-dim)";
      if (a.siteName && a.siteId && a.siteName !== a.siteId) {
        tenSub.textContent = a.siteName + " (" + a.siteId + ")";
      } else {
        tenSub.textContent = a.siteCode;
      }
      tdTen.appendChild(tenTop);
      tdTen.appendChild(tenSub);
      return tdTen;
    }

    if (colKey === "status") {
      const tdSt = document.createElement("td");
      const stPill = document.createElement("span");
      stPill.className = "status-pill" + (a.lifecycle === "CLOSED" ? " closed" : "");
      stPill.textContent = a.platformStatus;
      tdSt.appendChild(stPill);
      return tdSt;
    }

    if (colKey === "assignee") {
      const tdAsg = document.createElement("td");
      tdAsg.style.fontFamily = "var(--font-mono)";
      tdAsg.style.fontSize = "11px";
      tdAsg.style.color = a.assignee ? "var(--text-bright)" : "var(--text-dim)";
      tdAsg.textContent = a.assignee || "Unassigned";
      return tdAsg;
    }

    if (colKey === "notes") {
      const tdNotes = document.createElement("td");
      tdNotes.style.maxWidth = "260px";
      tdNotes.style.cursor = "pointer";
      const wrapN = document.createElement("div");
      wrapN.style.display = "flex";
      wrapN.style.flexDirection = "column";
      wrapN.style.gap = "2px";
      if (a.notesCount > 0 && a.latestNote) {
        const topN = document.createElement("div");
        topN.style.display = "flex";
        topN.style.alignItems = "center";
        topN.style.gap = "5px";
        const cntBadge = document.createElement("span");
        cntBadge.className = "count-badge";
        cntBadge.style.fontSize = "10px";
        cntBadge.style.padding = "0 5px";
        cntBadge.textContent = a.notesCount + (a.notesCount === 1 ? " note" : " notes");
        topN.appendChild(cntBadge);
        const prevTxt = document.createElement("span");
        prevTxt.style.fontSize = "11px";
        prevTxt.style.color = "var(--text-bright)";
        prevTxt.style.overflow = "hidden";
        prevTxt.style.textOverflow = "ellipsis";
        prevTxt.style.whiteSpace = "nowrap";
        prevTxt.textContent = a.latestNote.slice(0, 90);
        prevTxt.title = a.latestNote;
        topN.appendChild(prevTxt);
        wrapN.appendChild(topN);
      } else {
        const emptyN = document.createElement("span");
        emptyN.style.fontSize = "10.5px";
        emptyN.style.color = "var(--text-dim)";
        emptyN.textContent = "—";
        wrapN.appendChild(emptyN);
      }
      tdNotes.title = a.latestNote ? (a.latestNote + " (Click to view/add note)") : "Click to add a direct note";
      tdNotes.addEventListener("click", function (ev) {
        ev.stopPropagation();
        openDirectNoteInput(a);
      });
      tdNotes.appendChild(wrapN);
      return tdNotes;
    }

    if (colKey === "host" || colKey === "user" || colKey === "ip") {
      const tdField = document.createElement("td");
      tdField.style.fontFamily = "var(--font-mono)";
      tdField.style.fontSize = "11px";
      tdField.textContent = a[colKey] || "—";
      return tdField;
    }

    if (colKey === "rule") {
      const tdRule = document.createElement("td");
      const ruleTop = document.createElement("div");
      ruleTop.style.fontWeight = "600";
      ruleTop.style.color = "var(--text-bright)";
      ruleTop.textContent = a.rule;
      const ruleSub = document.createElement("div");
      ruleSub.className = "q-row-submeta";
      const stPill = document.createElement("span");
      stPill.className = "status-pill" + (a.lifecycle === "CLOSED" ? " closed" : "");
      stPill.textContent = a.platformStatus;
      ruleSub.appendChild(stPill);

      const activeRowRun = getActiveRunInfoForEvent(a.event_key);
      if (activeRowRun && activeRowRun.active) {
        const runBadge = document.createElement("span");
        runBadge.className = "ai-run-badge";
        runBadge.setAttribute("data-run-started", String(activeRowRun.startedAt || 0));
        runBadge.setAttribute("data-run-prefix", activeRowRun.status === "cancelling" ? "STOPPING " : "RUNNING ");
        runBadge.title = activeRowRun.phase || "AI triage running";
        runBadge.textContent = (activeRowRun.status === "cancelling" ? "STOPPING " : "RUNNING ") + formatQueueRunElapsed(activeRowRun.startedAt);
        ruleSub.appendChild(runBadge);
      } else {
        const ekPrefix = String(a.event_key || "") + "::";
        let hasUnreadDone = false;
        for (const sk of completedUnreadQueueScopes) {
          if (sk.startsWith(ekPrefix)) {
            hasUnreadDone = true;
            break;
          }
        }
        if (hasUnreadDone) {
          const doneBadge = document.createElement("span");
          doneBadge.className = "ai-done-badge";
          doneBadge.textContent = "DONE";
          ruleSub.appendChild(doneBadge);
        }
      }

      const sf = a.summaryFields || {};
      function addMetaChip(labelTxt, valTxt) {
        const v = String(valTxt == null ? "" : valTxt).trim();
        if (!v || v === "-" || v === "—") return;
        const chip = document.createElement("span");
        chip.className = "q-meta-chip";
        chip.textContent = labelTxt ? (labelTxt + ": " + v) : v;
        ruleSub.appendChild(chip);
      }
      if (a.time && !queueTablePrefs.visible.time) {
        addMetaChip("", (shell && typeof shell.formatTimestamp === "function") ? shell.formatTimestamp(a.time) : a.time.replace("T", " "));
      }
      if (a.source === "RF") {
        if (sf.category || a.category) addMetaChip("", sf.category || a.category);
        if (sf.risk_score !== undefined && sf.risk_score !== null && sf.risk_score !== "") addMetaChip("Risk", sf.risk_score + "/99");
        if (sf.hits_count > 0) addMetaChip("Hits", sf.hits_count);
        if (sf.assignee && sf.assignee !== "Unassigned") addMetaChip("Owner", sf.assignee);
        if (sf.matched_url) addMetaChip("URL", String(sf.matched_url).slice(0, 46));
        if (a.imageKeys && a.imageKeys.length > 0) addMetaChip("Img", a.imageKeys.length);
      } else if (a.source === "S1") {
        if (sf.classification) addMetaChip("", sf.classification);
        if (a.assignee || sf.assigned_to) addMetaChip("Owner", a.assignee || sf.assigned_to);
        if (sf.mitigation_status) addMetaChip("Mit", sf.mitigation_status);
        if (sf.analyst_verdict) addMetaChip("S1", sf.analyst_verdict);
        if (sf.os_name) addMetaChip("OS", sf.os_name);
        if (sf.file_path) addMetaChip("Path", String(sf.file_path).slice(-42));
      } else {
        if (sf.urgency) addMetaChip("Urg", sf.urgency);
        if (sf.disposition) addMetaChip("Disp", sf.disposition);
        if (a.assignee || sf.owner) addMetaChip("Owner", a.assignee || sf.owner);
        if (sf.risk_score !== undefined && sf.risk_score !== null && sf.risk_score !== "") addMetaChip("Risk", sf.risk_score);
        if (sf.security_domain) addMetaChip("Dom", sf.security_domain);
      }
      if (!queueTablePrefs.visible.notes && a.notesCount > 0) {
        addMetaChip("Notes", a.notesCount + (a.latestNote ? (" — " + String(a.latestNote).slice(0, 40)) : ""));
      }

      tdRule.appendChild(ruleTop);
      tdRule.appendChild(ruleSub);
      return tdRule;
    }

    if (colKey === "entities") {
      const tdEnt = document.createElement("td");
      for (const entVal of a.entities) {
        const chip = document.createElement("span");
        chip.className = "pivot-entity";
        chip.textContent = entVal;
        chip.title = "Click to filter • Right-click for pivot actions";
        chip.addEventListener("click", function (ev) {
          ev.stopPropagation();
          const sEl = document.getElementById("qSearch");
          if (sEl) {
            sEl.value = entVal;
            renderQueue();
          }
        });
        if (Ctx) {
          Ctx.attachContextTrigger(chip, function () { return buildEntityChipMenu(entVal, a); });
        }
        tdEnt.appendChild(chip);
      }
      return tdEnt;
    }

    if (colKey === "verdict") {
      const tdVer = document.createElement("td");
      const verPill = document.createElement("span");
      verPill.className = "verdict-pill verdict-" + a.verdict;
      verPill.textContent = a.confidence ? (a.verdict + " " + a.confidence) : a.verdict;
      tdVer.appendChild(verPill);
      return tdVer;
    }

    const tdAct = document.createElement("td");
    tdAct.addEventListener("click", function (ev) { ev.stopPropagation(); });
    const actWrap = document.createElement("div");
    actWrap.className = "sl-row-actions";

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-xs btn-ok";
    closeBtn.textContent = a.lifecycle === "CLOSED" ? "Re-Close" : "Close";
    closeBtn.addEventListener("click", function () { openCloseModal(a); });

    const assignBtn = document.createElement("button");
    assignBtn.type = "button";
    assignBtn.className = "btn btn-xs btn-cyan";
    const isAssigning = assigningItemKeys.has(a.event_key);
    assignBtn.disabled = isAssigning;
    assignBtn.textContent = isAssigning ? "Assigning…" : "Assign Me";
    assignBtn.title = "Assign to self & set In Progress";
    assignBtn.addEventListener("click", function () { assignQueueItemToSelf(a); });

    const triageBtn = document.createElement("button");
    triageBtn.type = "button";
    triageBtn.className = "btn btn-xs btn-accent-outline";
    const isTriaging = isAnyChatBusy(a.event_key);
    triageBtn.disabled = isTriaging;
    triageBtn.textContent = isTriaging ? "Triaging…" : (hasRealAiOutput(a) ? "Re-Triage" : "Triage");
    triageBtn.addEventListener("click", function () { triageQueueItem(a); });

    actWrap.appendChild(assignBtn);
    actWrap.appendChild(closeBtn);
    actWrap.appendChild(triageBtn);
    if (Ctx) {
      actWrap.appendChild(Ctx.createParityButton(function () { return buildQueueRowMenu(a); }, "⋯", "Finding actions"));
    }
    tdAct.appendChild(actWrap);
    return tdAct;
  }

  function renderQueue() {
    for (const src of ["SPLUNK", "S1", "RF"]) {
      const total = queueItems.filter(function (a) { return a.source === src; }).length;
      const on = Boolean(queueSources[src]);
      const btn = document.getElementById("qToggle-" + src);
      const stEl = document.getElementById("qState-" + src);
      if (btn) {
        btn.classList.toggle("on", on);
        btn.classList.toggle("off", !on);
      }
      if (stEl) {
        stEl.textContent = (on ? "ON" : "OFF") + " (" + total + ")";
      }
    }
    syncTimePickerUi();

    const visibleCols = getVisibleQueueColumns();
    applyQueueTableAppearance();
    renderQueueTableHeader(visibleCols);

    const rows = sortQueueRows(getFilteredItems());
    const countBadge = document.getElementById("queueCountBadge");
    if (countBadge) countBadge.textContent = rows.length + " Visible";

    if (focusedItemId && !rows.some(function (r) { return r.id === focusedItemId; })) {
      focusedItemId = "";
      detailsDrawerOpen = false;
    }

    const tbody = document.getElementById("queueTableBody");
    if (!tbody) return;
    const tableWrap = tbody.closest(".queue-table-wrap");
    const savedScrollTop = tableWrap ? tableWrap.scrollTop : 0;
    tbody.innerHTML = "";

    if (rows.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 1 + visibleCols.length;
      td.style.padding = "24px";
      td.style.textAlign = "center";
      td.style.color = "var(--text-muted)";
      td.textContent = Object.keys(queueSourceErrors || {}).length > 0
        ? "Source error(s) prevented loading alerts — see banner above or open Forensic Logs (Alt+5)."
        : (queueItems.length === 0
            ? "No alerts loaded yet. Click 'Refresh Queue' or configure Splunk ES / SentinelOne / Recorded Future in Settings (Alt+3)."
            : "No findings match current source or attribute filters.");
      tr.appendChild(td);
      tbody.appendChild(tr);
      syncMasterCheckbox(rows);
      renderInspector();
      renderQueueChat();
      return;
    }

    for (const a of rows) {
      const tr = document.createElement("tr");
      tr.id = "qrow-" + domSafeId(a.id);
      if (a.id === focusedItemId) tr.classList.add("focused");
      if (a.id === jumpedItemId) tr.classList.add("jumped");
      tr.title = "Left-click to focus • Right-click or click ⋯ for pivot/close actions";

      tr.addEventListener("click", function () {
        focusQueueRow(a.id);
      });
      if (Ctx) {
        Ctx.attachContextTrigger(tr, function () { return buildQueueRowMenu(a); });
      }

      // 1. Pinned Checkbox
      const tdChk = document.createElement("td");
      tdChk.addEventListener("click", function (ev) { ev.stopPropagation(); });
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = checkedItemIds.has(a.id);
      chk.addEventListener("change", function () {
        if (chk.checked) checkedItemIds.add(a.id);
        else checkedItemIds.delete(a.id);
        syncMasterCheckbox(rows);
      });
      tdChk.appendChild(chk);
      tr.appendChild(tdChk);

      for (const col of visibleCols) {
        tr.appendChild(renderQueueCell(a, col.key, rows));
      }
      tbody.appendChild(tr);
    }

    syncMasterCheckbox(rows);
    renderInspector();
    renderQueueChat();
    if (tableWrap) tableWrap.scrollTop = savedScrollTop;
  }

  function getExplicitFocusedItem() {
    if (!focusedItemId) return null;
    return queueItems.find(function (x) { return x.id === focusedItemId; }) || null;
  }

  function getFocusedItem() {
    return getExplicitFocusedItem() || getFilteredItems()[0] || null;
  }

  function syncDetailsDrawerVisibility() {
    const split = document.getElementById("workspaceSplit");
    const gutter = document.getElementById("splitGutter");
    const drawer = document.getElementById("queueDetailsDrawer");
    const leftPane = document.getElementById("leftQueuePane");
    const explicitItem = getExplicitFocusedItem();
    const show = Boolean(detailsDrawerOpen && explicitItem);
    if (split) split.classList.toggle("details-open", show);
    if (gutter) gutter.classList.toggle("sl-hidden", !show);
    if (drawer) drawer.classList.toggle("sl-hidden", !show);
    if (!show && leftPane) {
      leftPane.style.flex = "";
    }
  }

  function closeDetailsDrawer() {
    detailsDrawerOpen = false;
    syncDetailsDrawerVisibility();
  }

  const CHAT_POPOUT_MARGIN = 8;
  const QUEUE_CHAT_INPUT_MIN_HEIGHT = 36;
  const QUEUE_CHAT_INPUT_MAX_AUTO_HEIGHT = 180;

  function autoResizeQueueChatInput() {
    const inp = document.getElementById("queueChatInput");
    if (!inp) return;
    const maxAuto = Math.max(
      QUEUE_CHAT_INPUT_MIN_HEIGHT,
      Math.min(QUEUE_CHAT_INPUT_MAX_AUTO_HEIGHT, Math.floor((window.innerHeight || 800) * 0.28))
    );
    inp.style.height = QUEUE_CHAT_INPUT_MIN_HEIGHT + "px";
    const needed = Math.max(QUEUE_CHAT_INPUT_MIN_HEIGHT, inp.scrollHeight);
    const target = Math.min(needed, maxAuto);
    inp.style.height = target + "px";
    inp.style.overflowY = inp.scrollHeight > target ? "auto" : "hidden";
  }

  function clampChatPopoutToViewport() {
    if (!chatPopoutOpen) return;
    const dock = document.getElementById("queueChatPopoutBackdrop");
    const win = document.getElementById("queueChatWindow");
    if (!dock || !win) return;

    const vw = window.innerWidth || document.documentElement.clientWidth || 1280;
    const vh = window.innerHeight || document.documentElement.clientHeight || 800;
    const maxW = Math.max(280, vw - CHAT_POPOUT_MARGIN * 2);
    const maxH = Math.max(180, vh - CHAT_POPOUT_MARGIN * 2);

    if (win.style.width) {
      const parsedW = parseFloat(win.style.width);
      if (Number.isFinite(parsedW) && parsedW > maxW) {
        win.style.width = maxW + "px";
      }
    }
    if (!chatPopoutMinimized && win.style.height) {
      const parsedH = parseFloat(win.style.height);
      if (Number.isFinite(parsedH) && parsedH > maxH) {
        win.style.height = maxH + "px";
      }
    }

    const hasCustomPos = Boolean(dock.style.left && dock.style.left !== "auto");
    if (chatPopoutMinimized) {
      win.style.maxWidth = maxW + "px";
      win.style.maxHeight = maxH + "px";
      return;
    }
    if (hasCustomPos) {
      win.style.maxWidth = maxW + "px";
      win.style.maxHeight = maxH + "px";
      const rect = win.getBoundingClientRect();
      const maxLeft = Math.max(CHAT_POPOUT_MARGIN, vw - rect.width - CHAT_POPOUT_MARGIN);
      const maxTop = Math.max(CHAT_POPOUT_MARGIN, vh - rect.height - CHAT_POPOUT_MARGIN);
      const curLeft = parseFloat(dock.style.left);
      const curTop = parseFloat(dock.style.top);
      const nextLeft = Math.max(CHAT_POPOUT_MARGIN, Math.min(maxLeft, Number.isFinite(curLeft) ? curLeft : rect.left));
      const nextTop = Math.max(CHAT_POPOUT_MARGIN, Math.min(maxTop, Number.isFinite(curTop) ? curTop : rect.top));
      dock.style.left = Math.round(nextLeft) + "px";
      dock.style.top = Math.round(nextTop) + "px";
      win.style.maxWidth = Math.max(280, vw - Math.round(nextLeft) - CHAT_POPOUT_MARGIN) + "px";
      win.style.maxHeight = Math.max(180, vh - Math.round(nextTop) - CHAT_POPOUT_MARGIN) + "px";
    } else {
      const rect = win.getBoundingClientRect();
      const availW = Math.max(280, Math.min(maxW, (rect.right > 0 ? rect.right : vw - 18) - CHAT_POPOUT_MARGIN));
      const availH = Math.max(180, Math.min(maxH, (rect.bottom > 0 ? rect.bottom : vh - 16) - CHAT_POPOUT_MARGIN));
      win.style.maxWidth = Math.round(availW) + "px";
      win.style.maxHeight = Math.round(availH) + "px";
    }
  }

  function syncChatPopoutUi() {
    const bd = document.getElementById("queueChatPopoutBackdrop");
    const minBtn = document.getElementById("qMinimizeChatBtn");
    const expBtn = document.getElementById("qExpandChatBtn");
    const topBtn = document.getElementById("qOpenChatPopoutBtn");
    if (bd) {
      bd.classList.toggle("open", chatPopoutOpen);
      bd.classList.toggle("minimized", chatPopoutOpen && chatPopoutMinimized);
      bd.classList.toggle("expanded", chatPopoutOpen && !chatPopoutMinimized && chatPopoutExpanded);
    }
    if (minBtn) {
      minBtn.textContent = chatPopoutMinimized ? "▢" : "_";
      minBtn.title = chatPopoutMinimized ? "Restore floating chat" : "Minimize floating chat";
    }
    if (expBtn) {
      expBtn.textContent = chatPopoutExpanded ? "⤡" : "⤢";
      expBtn.title = chatPopoutExpanded ? "Compact size" : "Expand size";
    }
    if (topBtn) {
      if (!chatPopoutOpen) topBtn.textContent = "Pop Out AI Chat";
      else if (chatPopoutMinimized) topBtn.textContent = "Restore AI Chat";
      else topBtn.textContent = "Minimize AI Chat";
    }
    if (!chatPopoutOpen || chatPopoutMinimized) {
      qChatVisibilityOpen = false;
    }
    syncQueueChatVisibilityUi();
    if (chatPopoutOpen) {
      clampChatPopoutToViewport();
      if (!chatPopoutMinimized) {
        autoResizeQueueChatInput();
      }
    }
  }

  function openChatPopout(item, opts) {
    const o = opts || {};
    if (item && item.id) {
      if (item.id !== focusedItemId) {
        const prevItem = getExplicitFocusedItem() || getFocusedItem();
        if (prevItem) emitQueueTyping(prevItem, getActiveChatId(prevItem.event_key), false);
        persistRenderedQueueChatUiState();
        editingQueueChatScope = "";
      }
      focusedItemId = item.id;
      syncQueueFocusedRowDom(item.id);
      if (o.chatId) {
        activeQueueChatByEventKey.set(item.event_key, normChatId(o.chatId));
      }
      completedUnreadQueueScopes.delete(triageLockKey(item.event_key, getActiveChatId(item.event_key)));
    } else if (!focusedItemId) {
      const first = getFilteredItems()[0];
      if (first) {
        focusedItemId = first.id;
        syncQueueFocusedRowDom(first.id);
      }
    }
    chatPopoutOpen = true;
    chatPopoutMinimized = false;
    syncChatPopoutUi();
    renderQueueChat();
    if (focusedItemId && !o.skipPanelReload) {
      loadFocusedPanels(focusedItemId);
    }
    const inp = document.getElementById("queueChatInput");
    if (inp && !inp.disabled) {
      setTimeout(function () { inp.focus(); }, 20);
    }
  }

  function toggleChatPopout(item) {
    if (!chatPopoutOpen || chatPopoutMinimized) {
      openChatPopout(item || getExplicitFocusedItem() || getFocusedItem());
      return;
    }
    chatPopoutMinimized = true;
    syncChatPopoutUi();
  }

  function closeChatPopout() {
    chatPopoutOpen = false;
    chatPopoutMinimized = false;
    syncChatPopoutUi();
  }

  function applyEvidenceZoomUi() {
    const bd = document.getElementById("evidenceZoomBackdrop");
    const img = document.getElementById("ezImage");
    const stage = document.getElementById("ezStage");
    const pct = document.getElementById("ezZoomPct");
    const blurBtn = document.getElementById("ezBlurToggleBtn");
    const titleEl = document.getElementById("ezTitle");
    const metaEl = document.getElementById("ezMeta");
    if (bd) bd.classList.toggle("open", evidenceZoomState.open);
    if (!evidenceZoomState.open || !img) return;
    if (titleEl) titleEl.textContent = evidenceZoomState.title || "Evidence Screenshot";
    if (metaEl) metaEl.textContent = evidenceZoomState.meta || "";
    if (img.dataset.currentUrl !== evidenceZoomState.url) {
      img.dataset.currentUrl = evidenceZoomState.url;
      img.src = evidenceZoomState.url;
    }
    img.classList.toggle("blurred", evidenceZoomState.blurred);
    if (blurBtn) blurBtn.textContent = evidenceZoomState.blurred ? "Reveal Image" : "Blur Image";
    const s = evidenceZoomState.scale;
    if (stage) stage.classList.toggle("zoomed", s > 0);
    if (s <= 0) {
      img.style.width = "";
      img.style.height = "";
      if (pct) pct.textContent = "Fit";
    } else {
      const natW = img.naturalWidth || 960;
      img.style.width = Math.round(natW * s) + "px";
      img.style.height = "auto";
      if (pct) pct.textContent = Math.round(s * 100) + "%";
    }
  }

  function openEvidenceZoom(sc) {
    if (!sc || !sc.url) return;
    evidenceZoomState.open = true;
    evidenceZoomState.scale = 0;
    evidenceZoomState.blurred = false;
    evidenceZoomState.url = sc.url;
    evidenceZoomState.title = sc.description || ("Screenshot " + (sc.image_id || ""));
    evidenceZoomState.meta = [sc.tag, sc.created].filter(Boolean).join(" • ");
    applyEvidenceZoomUi();
  }

  function closeEvidenceZoom() {
    evidenceZoomState.open = false;
    applyEvidenceZoomUi();
  }

  function stepEvidenceZoom(delta) {
    const steps = [0, 0.75, 1, 1.25, 1.5, 2, 2.5, 3, 4];
    let cur = evidenceZoomState.scale;
    if (cur <= 0) cur = delta > 0 ? 1 : 0;
    else cur = Math.max(0.5, Math.min(4, cur + delta));
    let closest = steps[0];
    let bestDiff = 999;
    for (const st of steps) {
      if (delta < 0 && st === 0 && cur < 0.75) {
        closest = 0;
        break;
      }
      if (st > 0 && Math.abs(st - cur) < bestDiff) {
        bestDiff = Math.abs(st - cur);
        closest = st;
      }
    }
    evidenceZoomState.scale = (delta < 0 && evidenceZoomState.scale > 0 && evidenceZoomState.scale <= 0.75) ? 0 : closest;
    applyEvidenceZoomUi();
  }

  function initFloatingChatDrag() {
    const dock = document.getElementById("queueChatPopoutBackdrop");
    const win = document.getElementById("queueChatWindow");
    const handle = document.getElementById("queueChatDragHandle");
    if (!dock || !handle) return;
    let dragging = false;
    let startX = 0;
    let startY = 0;
    let origLeft = 0;
    let origTop = 0;

    handle.addEventListener("mousedown", function (ev) {
      if (chatPopoutMinimized) return;
      if (ev.target && ev.target.closest("button, select, input, textarea, a")) return;
      dragging = true;
      const rect = dock.getBoundingClientRect();
      startX = ev.clientX;
      startY = ev.clientY;
      origLeft = rect.left;
      origTop = rect.top;
      dock.style.right = "auto";
      dock.style.bottom = "auto";
      dock.style.left = origLeft + "px";
      dock.style.top = origTop + "px";
      clampChatPopoutToViewport();
      ev.preventDefault();
    });
    window.addEventListener("mousemove", function (ev) {
      if (!dragging) return;
      const rect = (win || dock).getBoundingClientRect();
      const maxX = Math.max(CHAT_POPOUT_MARGIN, window.innerWidth - rect.width - CHAT_POPOUT_MARGIN);
      const maxY = Math.max(CHAT_POPOUT_MARGIN, window.innerHeight - rect.height - CHAT_POPOUT_MARGIN);
      const nextLeft = Math.max(CHAT_POPOUT_MARGIN, Math.min(maxX, origLeft + (ev.clientX - startX)));
      const nextTop = Math.max(CHAT_POPOUT_MARGIN, Math.min(maxY, origTop + (ev.clientY - startY)));
      dock.style.left = Math.round(nextLeft) + "px";
      dock.style.top = Math.round(nextTop) + "px";
    });
    window.addEventListener("mouseup", function () {
      if (!dragging) return;
      dragging = false;
      clampChatPopoutToViewport();
    });
    window.addEventListener("resize", function () {
      clampChatPopoutToViewport();
      autoResizeQueueChatInput();
    });
    if (win && typeof ResizeObserver === "function") {
      const ro = new ResizeObserver(function () {
        if (chatPopoutOpen && !chatPopoutMinimized) {
          clampChatPopoutToViewport();
          autoResizeQueueChatInput();
        }
      });
      ro.observe(win);
    }
  }

  function buildFallbackDetailSections(a) {
    const raw = (a && a.raw && typeof a.raw === "object") ? a.raw : {};
    const sf = (a && a.summaryFields && typeof a.summaryFields === "object") ? a.summaryFields : {};
    const rows = [
      { label: "Finding ID", value: a.native_id },
      { label: "Source", value: a.source + " (" + a.source_kind + ")" },
      { label: "Tenant / Site", value: a.tenant + (a.siteCode && a.siteCode !== a.tenant ? (" • " + a.siteCode) : "") },
      { label: "Rule / Title", value: a.rule },
      { label: "Severity", value: a.severity },
      { label: "Platform Status", value: a.platformStatus },
    ];
    if (a.time) rows.push({ label: "Timestamp", value: (shell && typeof shell.formatTimestamp === "function") ? shell.formatTimestamp(a.time, { includeSeconds: true }) : a.time });
    for (const pair of [
      ["Category", sf.category || a.category],
      ["Assignee / Owner", sf.assignee || sf.owner || raw.owner || raw.assignee],
      ["Risk Score", sf.risk_score !== undefined ? sf.risk_score : raw.risk_score],
      ["Disposition", sf.disposition || raw.disposition],
      ["Urgency", sf.urgency || raw.urgency],
      ["Classification", sf.classification],
      ["Mitigation Status", sf.mitigation_status],
      ["Analyst Verdict", sf.analyst_verdict],
      ["Matched URL", sf.matched_url],
      ["File Path", sf.file_path],
      ["SHA-256", sf.sha256],
      ["SHA-1", sf.sha1],
      ["Command Line", sf.command_line],
      ["Rule Description", sf.rule_description || a.summary],
    ]) {
      const val = String(pair[1] == null ? "" : pair[1]).trim();
      if (val && val !== "-" && val !== "—") {
        rows.push({ label: pair[0], value: val });
      }
    }
    return [{ id: "summary", title: "Alert Summary (" + a.source + ")", kind: "kv", rows: rows }];
  }

  function renderSectionCard(sec, item) {
    const card = document.createElement("div");
    card.className = "qd-card";
    const head = document.createElement("div");
    head.className = "qd-card-head";
    head.textContent = sec.title || "Details";
    card.appendChild(head);

    if (sec.kind === "text") {
      const body = document.createElement("div");
      body.style.padding = "9px 10px";
      body.style.fontSize = "11.5px";
      body.style.lineHeight = "1.48";
      body.style.whiteSpace = "pre-wrap";
      body.style.color = "var(--text-bright)";
      body.textContent = String(sec.text || "");
      card.appendChild(body);
      return card;
    }

    if (sec.kind === "kv") {
      const grid = document.createElement("div");
      grid.className = "qd-kv-grid";
      for (const r of (sec.rows || [])) {
        const kEl = document.createElement("div");
        kEl.className = "qd-kv-k";
        kEl.textContent = r.label || "";
        const vEl = document.createElement("div");
        vEl.className = "qd-kv-v";
        const valStr = String(r.value || "");
        if (/^https?:/i.test(valStr) && /url|portal/i.test(String(r.label || ""))) {
          const link = document.createElement("a");
          link.href = valStr;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.style.color = "var(--cyan)";
          link.textContent = valStr + " ↗";
          vEl.appendChild(link);
        } else {
          vEl.textContent = valStr;
        }
        grid.appendChild(kEl);
        grid.appendChild(vEl);
      }
      card.appendChild(grid);
      return card;
    }

    if (sec.kind === "table") {
      const wrap = document.createElement("div");
      wrap.className = "qd-table-scroll";
      const tbl = document.createElement("table");
      tbl.className = "qd-mini-table";
      const thead = document.createElement("thead");
      const htr = document.createElement("tr");
      for (const col of (sec.columns || [])) {
        const th = document.createElement("th");
        th.textContent = String(col || "");
        htr.appendChild(th);
      }
      thead.appendChild(htr);
      tbl.appendChild(thead);
      const tbody = document.createElement("tbody");
      for (const rowVals of (sec.rows || [])) {
        const rtr = document.createElement("tr");
        for (const cell of (rowVals || [])) {
          const td = document.createElement("td");
          td.textContent = String(cell == null ? "-" : cell);
          rtr.appendChild(td);
        }
        tbody.appendChild(rtr);
      }
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      card.appendChild(wrap);
      return card;
    }

    if (sec.kind === "screenshots") {
      const wrap = document.createElement("div");
      wrap.style.padding = "9px 10px";
      const shotGrid = document.createElement("div");
      shotGrid.className = "inspector-shot-grid";
      for (const sc of (sec.items || [])) {
        const scBox = document.createElement("div");
        scBox.className = "qd-shot-card";
        if (sc.url && sc.available_in_cache) {
          const img = document.createElement("img");
          img.className = "sl-rf-screenshot";
          img.src = sc.url;
          img.alt = sc.description || "Evidence screenshot (click to reveal or zoom)";
          img.title = "Click blurred image to reveal • Click revealed image to zoom";
          img.addEventListener("click", function () {
            if (!img.classList.contains("unblurred")) {
              img.classList.add("unblurred");
              revBtn.textContent = "Blur";
            } else {
              openEvidenceZoom(sc);
            }
          });
          scBox.appendChild(img);

          const shotAct = document.createElement("div");
          shotAct.className = "qd-shot-actions";
          const revBtn = document.createElement("button");
          revBtn.type = "button";
          revBtn.className = "btn btn-xs btn-ghost";
          revBtn.textContent = "Reveal";
          revBtn.addEventListener("click", function () {
            const unb = img.classList.toggle("unblurred");
            revBtn.textContent = unb ? "Blur" : "Reveal";
          });
          const zoomBtn = document.createElement("button");
          zoomBtn.type = "button";
          zoomBtn.className = "btn btn-xs btn-cyan";
          zoomBtn.textContent = "Zoom 🔍";
          zoomBtn.addEventListener("click", function () {
            img.classList.add("unblurred");
            revBtn.textContent = "Blur";
            openEvidenceZoom(sc);
          });
          shotAct.appendChild(revBtn);
          shotAct.appendChild(zoomBtn);
          scBox.appendChild(shotAct);
        } else {
          const miss = document.createElement("div");
          miss.style.fontSize = "11px";
          miss.style.color = "var(--text-muted)";
          miss.textContent = sc.availability === "unavailable"
            ? ("Screenshot " + sc.image_id + " (Marked unavailable by RF)")
            : ("Screenshot " + sc.image_id + " (Click 'Refresh Detail' to fetch)");
          scBox.appendChild(miss);
        }
        if (sc.description || sc.created) {
          const cap = document.createElement("div");
          cap.style.fontSize = "10.5px";
          cap.style.color = "var(--text-dim)";
          cap.textContent = [sc.description, sc.created].filter(Boolean).join(" • ");
          scBox.appendChild(cap);
        }
        shotGrid.appendChild(scBox);
      }
      wrap.appendChild(shotGrid);
      card.appendChild(wrap);
      return card;
    }

    return card;
  }

  async function loadQueueDetail(item, opts) {
    if (!item || !item.event_key) return null;
    const o = opts || {};
    if (!o.refresh && detailsCacheByKey.has(item.event_key)) {
      return detailsCacheByKey.get(item.event_key);
    }
    const seq = ++detailRequestSeq;
    const reqProfile = currentProfileName();
    const startEpoch = panelMutationEpochByKey.get(item.event_key) || 0;
    detailLoadingKeys.add(item.event_key);
    if (detailsDrawerOpen && focusedItemId === item.id) {
      renderInspector();
    }
    try {
      const qs = new URLSearchParams();
      qs.set("event_key", item.event_key);
      if (o.refresh) qs.set("refresh", "1");
      const res = await API.apiFetch("/api/queue/detail?" + qs.toString());
      if (reqProfile !== currentProfileName()) {
        return null;
      }
      if (res && res.ok) {
        detailsCacheByKey.set(item.event_key, res);
        if (Array.isArray(res.image_keys) && res.image_keys.length > 0) {
          item.imageKeys = res.image_keys.slice();
        }
        if (res.detail_loaded) item.detailLoaded = true;
        applyServerEventPanels(
          item,
          Array.isArray(res.panels) ? res.panels : null,
          Array.isArray(res.chats) ? res.chats : null,
          {
            startEpoch: startEpoch,
            expectedProfile: reqProfile,
            fallbackShortNote: res.short_note,
            fallbackVerdict: res.ai_verdict,
          }
        );
        if (Array.isArray(res.notes)) {
          item.notes = res.notes.slice();
          item.notesCount = Number(res.notes_count != null ? res.notes_count : res.notes.length) || res.notes.length;
          item.latestNote = String(res.latest_note || "");
        }
        if (res.assignee_display != null && String(res.assignee_display).trim()) {
          item.assignee = String(res.assignee_display).trim();
        } else if (res.assignee != null) {
          item.assignee = String(res.assignee).trim();
        }
        if (res.status_label) {
          item.platformStatus = String(res.status_label);
          item.status = res.is_closed ? "CLOSED" : "OPEN";
        }
        if (res.priority && item.summaryFields) {
          item.summaryFields.urgency = item.summaryFields.urgency || String(res.priority);
        }
        if (res.platform_verdict != null && item.summaryFields) {
          if (item.source === "SentinelOne") item.summaryFields.analyst_verdict = String(res.platform_verdict);
          else if (item.source === "Splunk ES") item.summaryFields.disposition = String(res.platform_verdict);
        }
        renderQueue();
        if (focusedItemId === item.id && chatPopoutOpen) {
          renderQueueChat();
        }
      }
      return res;
    } catch (_err) {
      return null;
    } finally {
      detailLoadingKeys.delete(item.event_key);
      if (seq === detailRequestSeq && detailsDrawerOpen && focusedItemId === item.id) {
        const tbody = document.getElementById("queueTableBody");
        const tableWrap = tbody ? tbody.closest(".queue-table-wrap") : null;
        const savedScrollTop = tableWrap ? tableWrap.scrollTop : 0;
        renderInspector();
        if (tableWrap) tableWrap.scrollTop = savedScrollTop;
      }
    }
  }

  function openDirectNoteInput(item) {
    if (!item) return;
    focusNoteComposerKey = item.event_key;
    focusQueueRow(item.id, { openDetails: true });
    renderInspector();
    window.setTimeout(function () {
      const ta = document.getElementById("qdDirectNoteInput");
      if (ta) {
        ta.focus();
        ta.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    }, 60);
  }

  function _handlePersonalCredError(err, opts) {
    const payload = (err && err.payload && typeof err.payload === "object") ? err.payload : null;
    if (!payload) return false;
    const o = opts || {};
    if (payload.requires_user_unlock && shell && typeof shell.promptUserUnlock === "function") {
      shell.promptUserUnlock({
        message: (o.actionLabel ? (o.actionLabel + ": ") : "") + String(payload.error || err.message || "Unlock your User Profile to activate personal API keys."),
        onSuccess: typeof o.onRetry === "function" ? o.onRetry : null,
      });
      return true;
    }
    if ((payload.requires_rf_user_mapping || payload.requires_personal_credential) && shell) {
      shell.switchView("settings", { category: "user_credentials" });
      return true;
    }
    return false;
  }

  async function assignQueueItemToSelf(item) {
    if (!item || assigningItemKeys.has(item.event_key)) return;
    assigningItemKeys.add(item.event_key);
    renderQueue();
    if (detailsDrawerOpen && focusedItemId === item.id) renderInspector();
    try {
      const payload = {
        event_key: item.event_key,
        source_kind: item.source_kind,
        native_id: item.native_id,
      };
      if (item.category) payload.category = item.category;
      const instId = getItemInstanceId(item);
      if (instId) payload.instance_id = instId;
      const res = await API.apiFetch("/api/queue/assign-self", {
        method: "POST",
        body: payload,
      });
      if (!res || !res.ok) {
        throw new Error((res && res.error) || "Assign to self failed");
      }
      if (!res.dry_run) {
        if (res.status_label) item.platformStatus = String(res.status_label);
        item.lifecycle = "OPEN";
        if (res.assigned_to_display || res.assigned_to) {
          item.assignee = String(res.assigned_to_display || res.assigned_to);
        }
        if (Array.isArray(res.notes)) {
          item.notes = res.notes.slice();
          item.notesCount = Number(res.notes_count != null ? res.notes_count : res.notes.length) || res.notes.length;
          item.latestNote = String(res.latest_note || "");
        }
        detailsCacheByKey.delete(item.event_key);
        if (detailsDrawerOpen && focusedItemId === item.id) {
          loadQueueDetail(item, { refresh: true });
        }
      }
      if (shell) {
        const dryTag = res.dry_run ? " [DRY-RUN]" : "";
        let scopeTag = res.auth_scope ? (" via " + res.auth_scope + " token") : "";
        if (res.auth_scope === "global" && res.credential_fallback_reason === "user_locked") {
          scopeTag = " via Global RF key (User Profile locked — unlock in topbar for personal RF key)";
        }
        shell.showToast(
          "Assigned " + item.native_id + " to " + (res.assigned_to_display || res.assigned_to || "you") + " (" + (res.status_label || "In Progress") + ")" + scopeTag + dryTag
        );
      }
      renderQueue();
      if (detailsDrawerOpen && focusedItemId === item.id) renderInspector();
    } catch (err) {
      const msg = (err && err.message) ? err.message : String(err);
      if (shell) shell.showToast("Assign to Self failed: " + msg);
      _handlePersonalCredError(err, {
        actionLabel: "Assign to Self (" + item.source + ")",
        onRetry: function () { return assignQueueItemToSelf(item); },
      });
    } finally {
      assigningItemKeys.delete(item.event_key);
      renderQueue();
      if (detailsDrawerOpen && focusedItemId === item.id) renderInspector();
    }
  }

  async function addDirectQueueNote(item, noteText, titleText) {
    const clean = String(noteText || "").trim();
    if (!item || !clean) {
      if (shell) shell.showToast("Enter note text before posting.");
      return false;
    }
    if (addingNoteKeys.has(item.event_key)) return false;
    addingNoteKeys.add(item.event_key);
    if (detailsDrawerOpen && focusedItemId === item.id) renderInspector();
    try {
      const payload = {
        event_key: item.event_key,
        source_kind: item.source_kind,
        native_id: item.native_id,
        note: clean,
      };
      if (titleText && String(titleText).trim()) payload.title = String(titleText).trim();
      if (item.category) payload.category = item.category;
      const instId = getItemInstanceId(item);
      if (instId) payload.instance_id = instId;
      const res = await API.apiFetch("/api/queue/note", {
        method: "POST",
        body: payload,
      });
      if (!res || !res.ok) {
        throw new Error((res && res.error) || "Failed to add note");
      }
      if (!res.dry_run && Array.isArray(res.notes)) {
        item.notes = res.notes.slice();
        item.notesCount = Number(res.notes_count != null ? res.notes_count : res.notes.length) || res.notes.length;
        item.latestNote = String(res.latest_note || "");
        detailsCacheByKey.delete(item.event_key);
        if (detailsDrawerOpen && focusedItemId === item.id) {
          loadQueueDetail(item, { refresh: true });
        }
      }
      if (shell) {
        const dryTag = res.dry_run ? " [DRY-RUN]" : "";
        const fbNote = (res.auth_scope === "global" && res.credential_fallback_reason === "user_locked")
          ? " via Global RF key (User Profile locked — unlock in topbar for personal RF key)"
          : "";
        shell.showToast("Note posted to " + item.source + " (" + item.native_id + ")" + fbNote + dryTag + ".");
      }
      renderQueue();
      if (detailsDrawerOpen && focusedItemId === item.id) renderInspector();
      return true;
    } catch (err) {
      if (shell) shell.showToast("Add Note failed: " + ((err && err.message) ? err.message : String(err)));
      _handlePersonalCredError(err, {
        actionLabel: "Add Note (" + item.source + ")",
        onRetry: async function () {
          const retryOk = await addDirectQueueNote(item, clean, titleText);
          if (retryOk) {
            const ta = document.getElementById("qdNoteTextArea");
            if (ta) ta.value = "";
            const tInp = document.getElementById("qdNoteTitleInput");
            if (tInp) tInp.value = "";
          }
        },
      });
      return false;
    } finally {
      addingNoteKeys.delete(item.event_key);
      if (detailsDrawerOpen && focusedItemId === item.id) renderInspector();
    }
  }

  function renderInspector() {
    syncDetailsDrawerVisibility();
    const insp = document.getElementById("queueInspector");
    const srcBadgeTop = document.getElementById("qdSourceBadge");
    const titleTop = document.getElementById("qdHeaderTitle");
    const triageHeaderBtn = document.getElementById("qdTriageBtn");
    const assignHeaderBtn = document.getElementById("qdAssignSelfBtn");
    const rawToggleBtn = document.getElementById("qdRawToggleBtn");
    if (!insp) return;

    const a = getExplicitFocusedItem();
    insp.innerHTML = "";
    if (!detailsDrawerOpen || !a) {
      if (srcBadgeTop) srcBadgeTop.textContent = "Select Event";
      if (titleTop) titleTop.textContent = "";
      if (assignHeaderBtn) assignHeaderBtn.disabled = true;
      return;
    }

    if (srcBadgeTop) {
      srcBadgeTop.textContent = a.source;
    }
    if (titleTop) {
      titleTop.textContent = formatHumanFindingLabel(a) + (a.native_id ? (" (" + a.native_id + ")") : "");
    }
    if (assignHeaderBtn) {
      const isAssignBusy = assigningItemKeys.has(a.event_key);
      assignHeaderBtn.disabled = isAssignBusy;
      assignHeaderBtn.textContent = isAssignBusy ? "Assigning…" : "Assign to Self";
    }
    if (triageHeaderBtn) {
      const busy = isAnyChatBusy(a.event_key);
      triageHeaderBtn.disabled = busy;
      triageHeaderBtn.textContent = busy ? "Triaging…" : (hasRealAiOutput(a) ? "Re-Triage with AI" : "Triage with AI");
    }
    if (rawToggleBtn) {
      rawToggleBtn.classList.toggle("active", detailsRawMode);
      rawToggleBtn.textContent = detailsRawMode ? "Structured View" : "Raw JSON";
    }

    const cachedDet = detailsCacheByKey.get(a.event_key);

    // Top action & entity pivot bar
    const actionBar = document.createElement("div");
    actionBar.style.display = "flex";
    actionBar.style.alignItems = "center";
    actionBar.style.justifyContent = "space-between";
    actionBar.style.gap = "6px";
    actionBar.style.flexWrap = "wrap";

    const statusLine = document.createElement("div");
    statusLine.style.display = "flex";
    statusLine.style.alignItems = "center";
    statusLine.style.gap = "6px";
    statusLine.style.flexWrap = "wrap";
    const sPill = document.createElement("span");
    sPill.className = "src-badge src-" + a.source;
    sPill.textContent = a.source;
    const sevP = document.createElement("span");
    sevP.className = "sev-pill sev-" + a.severity;
    sevP.textContent = a.severity;
    const stP = document.createElement("span");
    stP.className = "status-pill" + (a.lifecycle === "CLOSED" ? " closed" : "");
    stP.textContent = a.platformStatus;
    statusLine.appendChild(sPill);
    statusLine.appendChild(sevP);
    statusLine.appendChild(stP);
    const ownerP = document.createElement("span");
    ownerP.className = "status-pill";
    ownerP.textContent = "Owner: " + (a.assignee || "Unassigned");
    statusLine.appendChild(ownerP);
    if (detailLoadingKeys.has(a.event_key)) {
      const ld = document.createElement("span");
      ld.className = "count-badge";
      ld.textContent = "Loading deep detail…";
      statusLine.appendChild(ld);
    } else if (cachedDet && cachedDet.fetch_error) {
      const ferr = document.createElement("span");
      ferr.style.fontSize = "10.5px";
      ferr.style.color = "var(--warn-bright)";
      ferr.textContent = "Detail fetch warning: " + cachedDet.fetch_error;
      statusLine.appendChild(ferr);
    }

    const btnWrap = document.createElement("div");
    btnWrap.style.display = "flex";
    btnWrap.style.gap = "5px";
    btnWrap.style.flexWrap = "wrap";

    const huntBtn = document.createElement("button");
    huntBtn.type = "button";
    huntBtn.className = "btn btn-xs btn-ghost";
    huntBtn.textContent = "Search IOC in 7d AI Threat Hunt";
    huntBtn.addEventListener("click", function () {
      const target = (a.ip && a.ip !== "—") ? a.ip : (a.host && a.host !== "—" ? a.host : a.native_id);
      pivotEntityToFreeChat(target, a);
    });

    const teachBtn = document.createElement("button");
    teachBtn.type = "button";
    teachBtn.className = "btn btn-xs btn-purple";
    teachBtn.textContent = "Teach SOC Knowledge";
    teachBtn.addEventListener("click", function () { stageKnowledgeFromItem(a); });

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-xs btn-ok";
    closeBtn.textContent = a.source === "SPLUNK"
      ? "Close in Splunk ES"
      : (a.source === "S1" ? "Close S1 Case (Case-Only)" : "Close Recorded Future");
    closeBtn.addEventListener("click", function () { openCloseModal(a); });

    const assignSelfBtn = document.createElement("button");
    assignSelfBtn.type = "button";
    assignSelfBtn.className = "btn btn-xs btn-cyan";
    const isAssigningNow = assigningItemKeys.has(a.event_key);
    assignSelfBtn.disabled = isAssigningNow;
    assignSelfBtn.textContent = isAssigningNow ? "Assigning…" : "Assign to Self";
    assignSelfBtn.title = "Assign to yourself & set In Progress";
    assignSelfBtn.addEventListener("click", function () { assignQueueItemToSelf(a); });

    btnWrap.appendChild(huntBtn);
    btnWrap.appendChild(teachBtn);
    btnWrap.appendChild(assignSelfBtn);
    btnWrap.appendChild(closeBtn);
    actionBar.appendChild(statusLine);
    actionBar.appendChild(btnWrap);
    insp.appendChild(actionBar);

    if (detailsRawMode) {
      const rawCard = document.createElement("div");
      rawCard.className = "qd-card";
      const rh = document.createElement("div");
      rh.className = "qd-card-head";
      rh.textContent = "Redacted Alert Payload (JSON)";
      const pre = document.createElement("pre");
      pre.className = "code-block-forensic";
      pre.textContent = JSON.stringify(cachedDet && cachedDet.raw ? cachedDet.raw : a.raw, null, 2);
      rawCard.appendChild(rh);
      rawCard.appendChild(pre);
      insp.appendChild(rawCard);
      return;
    }

    // Entity pivot chips
    if (a.entities.length > 0) {
      const entRow = document.createElement("div");
      entRow.style.display = "flex";
      entRow.style.alignItems = "center";
      entRow.style.gap = "4px";
      entRow.style.flexWrap = "wrap";
      const lbl = document.createElement("span");
      lbl.style.fontSize = "10.5px";
      lbl.style.color = "var(--text-dim)";
      lbl.textContent = "Pivots:";
      entRow.appendChild(lbl);
      for (const ent of a.entities) {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "pivot-entity";
        chip.textContent = ent;
        chip.title = "Click to sweep in 7d AI Threat Hunt • Right-click for all pivot actions";
        chip.addEventListener("click", function () { pivotEntityToFreeChat(ent, a); });
        if (Ctx) {
          Ctx.attachContextTrigger(chip, function () { return buildEntityChipMenu(ent, a); });
        }
        entRow.appendChild(chip);
      }
      insp.appendChild(entRow);
    }

    // Genuine AI status block (NO fake note advice when AI has not touched it)
    const aiCard = document.createElement("div");
    aiCard.className = "qd-card";
    const aiHead = document.createElement("div");
    aiHead.className = "qd-card-head";
    const aiHeadTitle = document.createElement("span");
    aiHeadTitle.textContent = hasRealAiOutput(a) ? "AI Triage Summary" : "AI Investigation Status";
    const aiVer = document.createElement("span");
    aiVer.className = "verdict-pill verdict-" + a.verdict;
    aiVer.textContent = a.verdict;
    aiHead.appendChild(aiHeadTitle);
    aiHead.appendChild(aiVer);
    aiCard.appendChild(aiHead);

    const aiBody = document.createElement("div");
    aiBody.style.padding = "9px 10px";
    aiBody.style.display = "flex";
    aiBody.style.flexDirection = "column";
    aiBody.style.gap = "8px";
    const activeInspRun = getActiveRunInfoForEvent(a.event_key);
    if (activeInspRun && activeInspRun.active) {
      const runBox = document.createElement("div");
      runBox.className = "ai-active-run-banner";
      runBox.style.borderRadius = "7px";
      runBox.style.border = "1px solid var(--border-accent)";
      const rLeft = document.createElement("div");
      rLeft.className = "ai-active-run-left";
      const rDot = document.createElement("span");
      rDot.className = "ai-run-pulse-dot";
      const rLbl = document.createElement("strong");
      rLbl.textContent = activeInspRun.status === "cancelling" ? "STOPPING AI" : "AI RUNNING";
      const rTimer = document.createElement("span");
      rTimer.id = "qInspRunTimer";
      rTimer.className = "ai-active-run-timer";
      rTimer.setAttribute("data-run-started", String(activeInspRun.startedAt || 0));
      rTimer.textContent = formatQueueRunElapsed(activeInspRun.startedAt);
      const rPhase = document.createElement("span");
      rPhase.className = "ai-active-run-phase";
      rPhase.textContent = activeInspRun.phase || "Running AI triage…";
      rLeft.appendChild(rDot);
      rLeft.appendChild(rLbl);
      rLeft.appendChild(rTimer);
      rLeft.appendChild(rPhase);

      const rRight = document.createElement("div");
      rRight.className = "ai-active-run-right";
      const openRunBtn = document.createElement("button");
      openRunBtn.type = "button";
      openRunBtn.className = "btn btn-xs btn-cyan";
      openRunBtn.textContent = "Open AI Chat";
      openRunBtn.addEventListener("click", function () {
        openChatPopout(a, { chatId: activeInspRun.chatId });
      });
      const stopInspBtn = document.createElement("button");
      stopInspBtn.type = "button";
      stopInspBtn.className = "btn btn-xs btn-danger";
      stopInspBtn.disabled = activeInspRun.status === "cancelling";
      stopInspBtn.textContent = activeInspRun.status === "cancelling" ? "Stopping…" : "Stop AI";
      stopInspBtn.addEventListener("click", function () {
        stopQueueChatRun(activeInspRun.eventKey, activeInspRun.chatId, activeInspRun.runId);
      });
      rRight.appendChild(openRunBtn);
      rRight.appendChild(stopInspBtn);
      runBox.appendChild(rLeft);
      runBox.appendChild(rRight);
      aiBody.appendChild(runBox);
    }
    const panelsForInsp = panelsByEventKey.get(a.event_key) || [];
    const latestInspPanel = panelsForInsp.length > 0 ? panelsForInsp[panelsForInsp.length - 1] : null;
    if (hasRealAiOutput(a)) {
      const mdSrc = (latestInspPanel && latestInspPanel.answer_markdown) ? latestInspPanel.answer_markdown : "";
      if (mdSrc) {
        const mdDiv = document.createElement("div");
        mdDiv.className = "qd-ai-markdown";
        if (shell && typeof shell.renderSafeMarkdown === "function") {
          mdDiv.innerHTML = shell.renderSafeMarkdown(mdSrc);
        } else {
          mdDiv.textContent = mdSrc;
        }
        aiBody.appendChild(mdDiv);
      }
      if (a.shortNote) {
        aiBody.appendChild(createQuickNoteBox(a, a.shortNote));
      } else if (!mdSrc) {
        const info = document.createElement("div");
        info.style.fontSize = "11.5px";
        info.style.color = "var(--text-muted)";
        info.textContent = "AI panels attached — open Floating AI Chat to view full findings or generate a 3–4 line closing note.";
        aiBody.appendChild(info);
      }
    } else {
      const readyTxt = document.createElement("div");
      readyTxt.style.fontSize = "11.5px";
      readyTxt.style.color = "var(--text-muted)";
      readyTxt.textContent = "Prepared for AI triage or contextual chat — no AI assessment or closeout note has been generated for this event yet.";
      const quickBar = document.createElement("div");
      quickBar.style.display = "flex";
      quickBar.style.gap = "6px";
      const runTriBtn = document.createElement("button");
      runTriBtn.type = "button";
      runTriBtn.className = "btn btn-xs btn-accent-outline";
      runTriBtn.textContent = "Run AI Triage (Tools On)";
      runTriBtn.disabled = isAnyChatBusy(a.event_key);
      runTriBtn.addEventListener("click", function () { triageQueueItem(a); });
      const popChatBtn = document.createElement("button");
      popChatBtn.type = "button";
      popChatBtn.className = "btn btn-xs btn-cyan";
      popChatBtn.textContent = "Pop Out AI Chat";
      popChatBtn.addEventListener("click", function () { openChatPopout(a); });
      quickBar.appendChild(runTriBtn);
      quickBar.appendChild(popChatBtn);
      aiBody.appendChild(readyTxt);
      aiBody.appendChild(quickBar);
    }
    aiCard.appendChild(aiBody);
    insp.appendChild(aiCard);

    // Interactive Platform Notes & Direct Note Composer
    const effectiveNotes = (cachedDet && Array.isArray(cachedDet.notes))
      ? cachedDet.notes
      : (Array.isArray(a.notes) ? a.notes : []);
    const notesCard = document.createElement("div");
    notesCard.className = "qd-card";
    const notesHead = document.createElement("div");
    notesHead.className = "qd-card-head";
    const notesHeadTitle = document.createElement("span");
    notesHeadTitle.textContent = "Platform Notes & Comments (" + effectiveNotes.length + ")";
    const notesSrcPill = document.createElement("span");
    notesSrcPill.className = "src-badge src-" + a.source;
    notesSrcPill.textContent = a.source;
    notesHead.appendChild(notesHeadTitle);
    notesHead.appendChild(notesSrcPill);
    notesCard.appendChild(notesHead);

    const notesBody = document.createElement("div");
    notesBody.className = "qd-card-body";
    notesBody.style.display = "flex";
    notesBody.style.flexDirection = "column";
    notesBody.style.gap = "8px";

    if (effectiveNotes.length > 0) {
      const notesList = document.createElement("div");
      notesList.style.display = "flex";
      notesList.style.flexDirection = "column";
      notesList.style.gap = "6px";
      for (const n of effectiveNotes.slice(0, 30)) {
        if (!n || !n.text) continue;
        const nRow = document.createElement("div");
        nRow.style.padding = "7px 9px";
        nRow.style.borderRadius = "6px";
        nRow.style.background = "var(--bg-surface)";
        nRow.style.border = "1px solid var(--border-subtle)";
        const nMeta = document.createElement("div");
        nMeta.style.display = "flex";
        nMeta.style.justifyContent = "space-between";
        nMeta.style.gap = "6px";
        nMeta.style.fontSize = "10.5px";
        nMeta.style.color = "var(--text-muted)";
        nMeta.style.marginBottom = "3px";
        const nAuthor = document.createElement("strong");
        nAuthor.style.color = "var(--text-bright)";
        nAuthor.textContent = (n.author || "Analyst") + (n.title ? (" • " + n.title) : "");
        const nTime = document.createElement("span");
        nTime.style.fontFamily = "var(--font-mono)";
        nTime.textContent = n.created_at
          ? ((shell && typeof shell.formatTimestamp === "function") ? shell.formatTimestamp(n.created_at) : String(n.created_at))
          : "";
        nMeta.appendChild(nAuthor);
        nMeta.appendChild(nTime);
        const nTxt = document.createElement("div");
        nTxt.style.fontSize = "12px";
        nTxt.style.whiteSpace = "pre-wrap";
        nTxt.style.wordBreak = "break-word";
        nTxt.textContent = String(n.text || "");
        nRow.appendChild(nMeta);
        nRow.appendChild(nTxt);
        notesList.appendChild(nRow);
      }
      notesBody.appendChild(notesList);
    } else {
      const emptyN = document.createElement("div");
      emptyN.style.fontSize = "11.5px";
      emptyN.style.color = "var(--text-muted)";
      emptyN.textContent = "No notes recorded on " + a.source + " yet.";
      notesBody.appendChild(emptyN);
    }

    if (a.source_kind === "s1_cloud_alert") {
      const noNote = document.createElement("div");
      noNote.style.fontSize = "11px";
      noNote.style.color = "var(--text-muted)";
      noNote.textContent = "SentinelOne Cloud/STAR alerts do not support standalone notes via API (Threats support direct notes).";
      notesBody.appendChild(noNote);
    } else {
      const composer = document.createElement("div");
      composer.style.display = "flex";
      composer.style.flexDirection = "column";
      composer.style.gap = "6px";
      composer.style.borderTop = "1px solid var(--border-subtle)";
      composer.style.paddingTop = "8px";
      let titleInp = null;
      if (a.source === "SPLUNK") {
        titleInp = document.createElement("input");
        titleInp.id = "qdDirectNoteTitle";
        titleInp.type = "text";
        titleInp.className = "input";
        titleInp.placeholder = "Optional note title (Mission Control v2)";
        composer.appendChild(titleInp);
      }
      const noteTa = document.createElement("textarea");
      noteTa.id = "qdDirectNoteInput";
      noteTa.className = "textarea";
      noteTa.rows = 2;
      noteTa.placeholder = "Add note directly to " + a.source + " (posts immediately without closing)…";
      composer.appendChild(noteTa);

      const postRow = document.createElement("div");
      postRow.style.display = "flex";
      postRow.style.justifyContent = "space-between";
      postRow.style.alignItems = "center";
      postRow.style.gap = "8px";
      const tokenHint = document.createElement("span");
      tokenHint.style.fontSize = "10.5px";
      const curSt = (shell && typeof shell.getState === "function") ? (shell.getState().status || {}) : {};
      const stActiveMap = curSt.personal_credentials_active || {};
      const stKey = a.source === "RF" ? "recorded_future" : (a.source === "S1" ? "sentinelone" : "splunk_es");
      const hasPersonalNow = Boolean(stActiveMap[stKey]);
      const isAnyUnlocked = Boolean(curSt.user_unlocked || curSt.runtime_user_unlocked);
      if (hasPersonalNow) {
        tokenHint.style.color = "var(--ok-bright)";
        tokenHint.textContent = "Uses unlocked personal " + a.source + " token";
      } else if (!isAnyUnlocked && curSt.any_user_password_configured) {
        tokenHint.style.color = "var(--warn-bright)";
        tokenHint.textContent = a.source === "RF"
          ? "Profile locked — Global RF fallback (Unlock for personal key)"
          : ("User Profile locked — unlock to use personal " + a.source + " token");
        tokenHint.style.cursor = "pointer";
        tokenHint.title = "Click to unlock User Profile & personal API keys";
        tokenHint.addEventListener("click", function () {
          if (shell && typeof shell.promptUserUnlock === "function") shell.promptUserUnlock();
        });
      } else {
        tokenHint.style.color = "var(--text-dim)";
        tokenHint.textContent = a.source === "RF"
          ? "Uses personal RF token (or global token fallback)"
          : ("Requires personal " + a.source + " token");
      }
      if (!noteTa.id) noteTa.id = "qdNoteTextArea";
      if (titleInp && !titleInp.id) titleInp.id = "qdNoteTitleInput";
      const postBtn = document.createElement("button");
      postBtn.id = "qdAddNoteBtn";
      postBtn.type = "button";
      postBtn.className = "btn btn-xs btn-ok";
      const isPosting = addingNoteKeys.has(a.event_key);
      postBtn.disabled = isPosting;
      postBtn.textContent = isPosting ? "Posting Note…" : "Add Note Directly";
      postBtn.addEventListener("click", async function () {
        const ok = await addDirectQueueNote(a, noteTa.value, titleInp ? titleInp.value : "");
        if (ok) {
          noteTa.value = "";
          if (titleInp) titleInp.value = "";
        }
      });
      postRow.appendChild(tokenHint);
      postRow.appendChild(postBtn);
      composer.appendChild(postRow);
      notesBody.appendChild(composer);
    }

    notesCard.appendChild(notesBody);
    insp.appendChild(notesCard);
    if (focusNoteComposerKey === a.event_key) {
      focusNoteComposerKey = "";
    }

    // Structured detail sections (skip static notes tables superseded by interactive card above)
    const sections = (cachedDet && Array.isArray(cachedDet.sections) && cachedDet.sections.length > 0)
      ? cachedDet.sections
      : buildFallbackDetailSections(a);
    let renderedShots = false;
    for (const sec of sections) {
      if (sec && (sec.id === "rf_v3_notes" || sec.id === "rf_pb_notes" || sec.id === "s1_notes" || sec.id === "es_notes")) {
        continue;
      }
      if (sec.kind === "screenshots") renderedShots = true;
      insp.appendChild(renderSectionCard(sec, a));
    }

    // Fallback cached playbook screenshots if not emitted via section yet
    if (!renderedShots && a.imageKeys && a.imageKeys.length > 0) {
      const shotSec = {
        id: "rf_pb_screenshots",
        title: "Evidence Screenshots (" + a.imageKeys.length + ")",
        kind: "screenshots",
        items: a.imageKeys.map(function (imgKey) {
          return {
            image_id: imgKey,
            image_key: imgKey,
            description: "Playbook evidence screenshot",
            created: "",
            availability: "",
            available_in_cache: true,
            url: "/api/alerts/image/" + encodeURIComponent(imgKey),
          };
        }),
      };
      insp.appendChild(renderSectionCard(shotSec, a));
    }
  }

  async function loadFocusedPanels(itemId) {
    const item = queueItems.find(function (x) { return x.id === itemId; });
    if (!item) return;
    const reqProfile = currentProfileName();
    const startEpoch = panelMutationEpochByKey.get(item.event_key) || 0;
    try {
      const res = await API.apiFetch("/api/ai/panels?event_key=" + encodeURIComponent(item.event_key));
      if (reqProfile !== currentProfileName()) {
        return;
      }
      API.apiFetch("/api/chat/presence?scope_type=queue&scope_id=" + encodeURIComponent(item.event_key))
        .then(function (pRes) {
          if (reqProfile !== currentProfileName()) return;
          if (pRes && Array.isArray(pRes.states)) {
            const bySub = new Map();
            for (const st of pRes.states) {
              const sk = queueLiveScopeKey(item.event_key, st.sub_id || "default");
              if (!bySub.has(sk)) bySub.set(sk, []);
              bySub.get(sk).push(st);
            }
            const prefix = String(item.event_key) + "::";
            for (const k of Array.from(liveStatesByQueueScope.keys())) {
              if (k.startsWith(prefix)) liveStatesByQueueScope.delete(k);
            }
            for (const [k, v] of bySub.entries()) {
              liveStatesByQueueScope.set(k, v);
            }
            if (focusedItemId === item.id && chatPopoutOpen) renderQueueChat();
          }
        })
        .catch(function () {});
      if (res && (Array.isArray(res.panels) || Array.isArray(res.chats))) {
        const applied = applyServerEventPanels(
          item,
          Array.isArray(res.panels) ? res.panels : null,
          Array.isArray(res.chats) ? res.chats : null,
          { startEpoch: startEpoch, expectedProfile: reqProfile }
        );
        if (applied && focusedItemId === item.id) {
          const tbody = document.getElementById("queueTableBody");
          const tableWrap = tbody ? tbody.closest(".queue-table-wrap") : null;
          const savedScrollTop = tableWrap ? tableWrap.scrollTop : 0;
          renderInspector();
          if (chatPopoutOpen) renderQueueChat();
          if (tableWrap) tableWrap.scrollTop = savedScrollTop;
        }
      }
    } catch (_err) {}
  }

  async function refreshBackgroundQueueItemPanels(eventKey) {
    if (!eventKey) return;
    const item = queueItems.find(function (x) { return x.event_key === eventKey; });
    if (!item) return;
    const reqProfile = currentProfileName();
    const startEpoch = panelMutationEpochByKey.get(eventKey) || 0;
    try {
      const res = await API.apiFetch("/api/ai/panels?event_key=" + encodeURIComponent(eventKey));
      if (reqProfile !== currentProfileName()) return;
      if (res && (Array.isArray(res.panels) || Array.isArray(res.chats))) {
        if (
          applyServerEventPanels(
            item,
            Array.isArray(res.panels) ? res.panels : null,
            Array.isArray(res.chats) ? res.chats : null,
            { startEpoch: startEpoch, expectedProfile: reqProfile }
          )
        ) {
          renderQueue();
        }
      }
    } catch (_err) {}
  }

  function applyServerEventPanels(item, serverPanels, serverChats, opts) {
    if (!item || !item.event_key) return false;
    const o = opts || {};
    if (o.expectedProfile && o.expectedProfile !== currentProfileName()) {
      return false;
    }
    if (Array.isArray(serverChats)) {
      const chats = serverChats.map(function (c) {
        return Object.assign({}, c, { chat_id: normChatId(c.chat_id) });
      });
      if (!chats.some(function (c) { return c.chat_id === "default"; })) {
        chats.unshift({
          chat_id: "default",
          event_key: item.event_key,
          title: "Main Triage Chat",
          panel_count: 0,
        });
      }
      queueChatsByEventKey.set(item.event_key, chats);
      const curCid = getActiveChatId(item.event_key);
      const curPanelsCheck = panelsByEventKey.get(item.event_key) || [];
      const curHasLocalOrBusy = curPanelsCheck.some(function (p) {
        return p && normChatId(p.chat_id) === curCid;
      }) || triagingKeys.has(triageLockKey(item.event_key, curCid));
      if (!curHasLocalOrBusy && !chats.some(function (c) { return c.chat_id === curCid; })) {
        activeQueueChatByEventKey.set(item.event_key, chats[0].chat_id);
      }
    }
    const curEpoch = panelMutationEpochByKey.get(item.event_key) || 0;
    const mutatedDuringFetch = typeof o.startEpoch === "number" && curEpoch !== o.startEpoch;
    if (Array.isArray(serverPanels)) {
      const merged = mergePanelsPreservingPending(item.event_key, serverPanels, {
        preserveUnseenLocal: mutatedDuringFetch,
      });
      panelsByEventKey.set(item.event_key, merged);
      item.panelCount = merged.length;
      let latestCompleted = null;
      for (let i = merged.length - 1; i >= 0; i--) {
        if (merged[i] && !merged[i]._pending && merged[i].answer_markdown) {
          latestCompleted = merged[i];
          break;
        }
      }
      if (latestCompleted) {
        const noteSrc = latestCompleted.short_note || latestCompleted.answer_markdown || "";
        if (noteSrc) {
          item.shortNote = latestCompleted.short_note
            ? String(latestCompleted.short_note)
            : extractConciseLines(noteSrc);
        }
        const v = normalizeVerdict(
          latestCompleted.ai_verdict || latestCompleted.answer_markdown || ""
        );
        if (v !== "Untriaged") item.verdict = v;
      } else if (!mutatedDuringFetch) {
        if (o.fallbackShortNote) item.shortNote = String(o.fallbackShortNote);
        if (o.fallbackVerdict && o.fallbackVerdict !== "untriaged") {
          item.verdict = normalizeVerdict(o.fallbackVerdict);
        }
      }
    } else if (!mutatedDuringFetch) {
      if (o.fallbackShortNote) item.shortNote = String(o.fallbackShortNote);
      if (o.fallbackVerdict && o.fallbackVerdict !== "untriaged") {
        item.verdict = normalizeVerdict(o.fallbackVerdict);
      }
    }
    return true;
  }

  function mergePanelsPreservingPending(eventKey, serverPanels, opts) {
    const srvList = Array.isArray(serverPanels) ? serverPanels : [];
    const curList = panelsByEventKey.get(eventKey) || [];
    if (curList.length === 0) return srvList;
    const o = opts || {};
    let extraCompleted = [];
    if (o.preserveUnseenLocal) {
      const srvEntryIds = new Set();
      const srvRunIds = new Set();
      for (const sp of srvList) {
        if (!sp || typeof sp !== "object") continue;
        if (sp.entry_id) srvEntryIds.add(String(sp.entry_id));
        if (sp.run_id) srvRunIds.add(String(sp.run_id));
      }
      extraCompleted = curList.filter(function (lp) {
        if (!lp || lp._pending) return false;
        const eid = lp.entry_id ? String(lp.entry_id) : "";
        const rid = lp.run_id ? String(lp.run_id) : "";
        if (eid && srvEntryIds.has(eid)) return false;
        if (rid && srvRunIds.has(rid)) return false;
        return Boolean(eid || rid || lp.answer_markdown || lp.timestamp);
      });
    }
    const pendingList = curList.filter(function (p) { return Boolean(p && p._pending); });
    if (extraCompleted.length === 0 && pendingList.length === 0) return srvList;
    return srvList.concat(extraCompleted, pendingList);
  }

  function syncQueueFocusedRowDom(targetId) {
    const tbody = document.getElementById("queueTableBody");
    if (!tbody) return false;
    const expectedDomId = "qrow-" + domSafeId(targetId);
    let matched = false;
    for (const tr of tbody.children) {
      if (!tr || !tr.classList) continue;
      const isTarget = tr.id === expectedDomId;
      tr.classList.toggle("focused", isTarget);
      tr.classList.remove("jumped");
      if (isTarget) matched = true;
    }
    return matched;
  }

  function focusQueueRow(id, opts) {
    const o = opts || {};
    if (id !== focusedItemId) {
      const prevItem = getExplicitFocusedItem() || getFocusedItem();
      if (prevItem) emitQueueTyping(prevItem, getActiveChatId(prevItem.event_key), false);
      persistRenderedQueueChatUiState();
      editingQueueChatScope = "";
    }
    focusedItemId = id;
    jumpedItemId = "";
    detailsDrawerOpen = o.openDetails !== undefined ? Boolean(o.openDetails) : true;
    const tbody = document.getElementById("queueTableBody");
    const tableWrap = tbody ? tbody.closest(".queue-table-wrap") : null;
    const savedScrollTop = tableWrap ? tableWrap.scrollTop : 0;

    if (!syncQueueFocusedRowDom(id)) {
      renderQueue();
    } else {
      renderInspector();
      if (chatPopoutOpen) renderQueueChat();
    }
    if (tableWrap) {
      tableWrap.scrollTop = savedScrollTop;
      if (typeof window.requestAnimationFrame === "function") {
        window.requestAnimationFrame(function () {
          if (tableWrap) tableWrap.scrollTop = savedScrollTop;
        });
      }
    }
    const targetItem = getExplicitFocusedItem();
    loadFocusedPanels(id);
    if (targetItem) {
      loadQueueDetail(targetItem, { refresh: Boolean(o.refreshDetail) });
    }
  }

  function selectQueueChat(eventKey, chatId) {
    const nextCid = normChatId(chatId);
    const prevCid = getActiveChatId(eventKey);
    if (prevCid !== nextCid) {
      emitQueueTyping({ event_key: eventKey }, prevCid, false);
      persistRenderedQueueChatUiState();
    }
    activeQueueChatByEventKey.set(eventKey, nextCid);
    completedUnreadQueueScopes.delete(triageLockKey(eventKey, nextCid));
    editingQueueChatScope = "";
    renderQueueChat();
    const cur = getExplicitFocusedItem() || getFocusedItem();
    if (cur && cur.event_key === eventKey) {
      loadFocusedPanels(cur.id);
    }
  }

  async function createQueueChat(a) {
    if (!a) return;
    emitQueueTyping(a, getActiveChatId(a.event_key), false);
    persistRenderedQueueChatUiState();
    const chats = getChatsForEvent(a.event_key);
    const title = "Investigation #" + (chats.length + 1);
    try {
      const res = await API.apiFetch("/api/queue/chats", {
        method: "POST",
        body: { event_key: a.event_key, title: title },
      });
      if (res && Array.isArray(res.chats)) {
        queueChatsByEventKey.set(a.event_key, res.chats.map(function (c) {
          return Object.assign({}, c, { chat_id: normChatId(c.chat_id) });
        }));
      }
      if (res && res.chat && res.chat.chat_id) {
        activeQueueChatByEventKey.set(a.event_key, normChatId(res.chat.chat_id));
      }
      editingQueueChatScope = "";
      renderQueueChat();
      const inp = document.getElementById("queueChatInput");
      if (inp && !inp.disabled) inp.focus();
    } catch (err) {
      if (shell) shell.showToast("Could not create queue chat tab: " + (err ? err.message : "error"));
    }
  }

  async function renameQueueChat(a, chatId, newTitle) {
    const clean = String(newTitle || "").trim();
    editingQueueChatScope = "";
    if (!a || !clean) {
      renderQueueChat();
      return;
    }
    const cid = normChatId(chatId);
    const chats = getChatsForEvent(a.event_key);
    const match = chats.find(function (c) { return normChatId(c.chat_id) === cid; });
    if (match) match.title = clean;
    queueChatsByEventKey.set(a.event_key, chats);
    try {
      const res = await API.apiFetch("/api/queue/chats/" + encodeURIComponent(cid), {
        method: "PATCH",
        body: { event_key: a.event_key, title: clean },
      });
      if (res && res.chat && match) {
        match.title = String(res.chat.title || clean);
      }
    } catch (err) {
      if (shell) shell.showToast("Rename chat failed: " + (err ? err.message : "error"));
    }
    renderQueueChat();
  }

  async function deleteQueueChat(a, chatId) {
    if (!a) return;
    const cid = normChatId(chatId);
    if (cid === "default") return;
    const delScope = triageLockKey(a.event_key, cid);
    try {
      await API.apiFetch("/api/queue/chats/" + encodeURIComponent(cid) + "?event_key=" + encodeURIComponent(a.event_key), {
        method: "DELETE",
      });
      deleteQueueChatUiState(delScope);
      if (getActiveChatId(a.event_key) === cid) {
        activeQueueChatByEventKey.set(a.event_key, "default");
      }
      await loadFocusedPanels(a.id);
    } catch (err) {
      if (shell) shell.showToast("Delete chat failed: " + (err ? err.message : "error"));
    }
  }

  function renderQueueChatTabsBar(a, activeChatId) {
    const bar = document.getElementById("queueChatTabsBar");
    if (!bar) return;
    bar.innerHTML = "";
    if (!a) return;

    const chats = getChatsForEvent(a.event_key);
    for (const c of chats) {
      const cid = normChatId(c.chat_id);
      const tabScopeKey = triageLockKey(a.event_key, cid);
      const tabRunInfo = getEffectiveQueueRunInfo(a.event_key, cid);
      const isAct = cid === activeChatId;
      const busy = isChatBusy(a.event_key, cid);
      const tab = document.createElement("div");
      tab.className = "q-chat-tab" + (isAct ? " active" : "");
      tab.title = (c.title || cid) + " (Unified Team Chat • Double-click to rename)";

      if (editingQueueChatScope === tabScopeKey) {
        const inp = document.createElement("input");
        inp.type = "text";
        inp.className = "input q-chat-tab-rename-inp";
        inp.value = c.title || "";
        inp.addEventListener("click", function (ev) { ev.stopPropagation(); });
        inp.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter") {
            ev.preventDefault();
            renameQueueChat(a, cid, inp.value);
          } else if (ev.key === "Escape") {
            editingQueueChatScope = "";
            renderQueueChat();
          }
        });
        inp.addEventListener("blur", function () {
          renameQueueChat(a, cid, inp.value);
        });
        tab.appendChild(inp);
        setTimeout(function () { inp.focus(); inp.select(); }, 0);
      } else {
        const titleSpan = document.createElement("span");
        titleSpan.className = "q-chat-tab-title";
        titleSpan.textContent = (c.title || "Main Triage Chat");
        tab.appendChild(titleSpan);

        if (busy) {
          const runPill = document.createElement("span");
          runPill.className = "ai-run-badge";
          const stAt = tabRunInfo ? Number(tabRunInfo.startedAt || 0) : 0;
          const prefix = (tabRunInfo && tabRunInfo.status === "cancelling") ? "STOPPING " : "RUNNING ";
          runPill.setAttribute("data-run-started", String(stAt));
          runPill.setAttribute("data-run-prefix", prefix);
          runPill.textContent = prefix + formatQueueRunElapsed(stAt);
          tab.appendChild(runPill);
        } else if (completedUnreadQueueScopes.has(tabScopeKey)) {
          const donePill = document.createElement("span");
          donePill.className = "ai-done-badge";
          donePill.textContent = "DONE";
          tab.appendChild(donePill);
        }

        const cntSpan = document.createElement("span");
        cntSpan.className = "q-chat-tab-count";
        cntSpan.textContent = String(c.panel_count || 0);
        tab.appendChild(cntSpan);

        const renBtn = document.createElement("button");
        renBtn.type = "button";
        renBtn.className = "q-chat-tab-icon-btn";
        renBtn.title = "Rename chat tab";
        renBtn.textContent = "✎";
        renBtn.addEventListener("click", function (ev) {
          ev.stopPropagation();
          editingQueueChatScope = tabScopeKey;
          renderQueueChat();
        });
        tab.appendChild(renBtn);

        if (cid !== "default" && !busy) {
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "q-chat-tab-icon-btn";
          delBtn.title = "Delete chat tab";
          delBtn.textContent = "×";
          delBtn.addEventListener("click", function (ev) {
            ev.stopPropagation();
            deleteQueueChat(a, cid);
          });
          tab.appendChild(delBtn);
        }

        tab.addEventListener("click", function () {
          selectQueueChat(a.event_key, cid);
        });
        tab.addEventListener("dblclick", function (ev) {
          ev.stopPropagation();
          editingQueueChatScope = tabScopeKey;
          renderQueueChat();
        });
      }
      bar.appendChild(tab);
    }

    const newBtn = document.createElement("button");
    newBtn.type = "button";
    newBtn.id = "qNewQueueChatBtn";
    newBtn.className = "btn btn-xs btn-cyan q-chat-new-btn";
    newBtn.textContent = "+ New Chat";
    newBtn.title = "Start an additional unified AI chat tab on this queue item";
    newBtn.addEventListener("click", function () {
      createQueueChat(a);
    });
    bar.appendChild(newBtn);
  }

  function formatHumanFindingLabel(a) {
    if (!a) return "No Finding Focused";
    const parts = [];
    const rule = String(a.rule || "").trim();
    const tenant = String(a.tenant || "").trim();
    const host = String(a.host || "").trim();
    if (rule && rule !== "—") parts.push(rule);
    if (tenant && tenant !== "—" && tenant.toLowerCase() !== "default") parts.push(tenant);
    if (host && host !== "—" && host !== tenant) parts.push(host);
    if (parts.length > 0) return parts.join(" • ");
    return String(a.native_id || "Finding");
  }

  function renderQueueLearnConfirmBar(focusedItem, activeChatId) {
    const bar = document.getElementById("queueLearnConfirmBar");
    if (!bar) return;
    if (!focusedItem || !focusedItem.event_key) {
      bar._learnInputs = null;
      bar.classList.add("sl-hidden");
      bar.innerHTML = "";
      return;
    }
    const targetEventKey = String(focusedItem.event_key);
    const targetChatId = normChatId(activeChatId || getActiveChatId(targetEventKey));
    const scopeKey = triageLockKey(targetEventKey, targetChatId);
    const pendingQueueLearn = pendingQueueLearnByScope.get(scopeKey) || null;
    if (!pendingQueueLearn) {
      bar._learnInputs = null;
      bar.classList.add("sl-hidden");
      bar.innerHTML = "";
      return;
    }
    const isLearnBusy = queueLearnLoadingScopes.has(scopeKey);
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
    strong.textContent = (pendingQueueLearn.ai_generated ? "AI-Generated Lesson Draft" : "Synthesized Lesson Draft") + " — Confirm or Adjust";
    headerRow.appendChild(strong);

    const catSel = document.createElement("select");
    catSel.className = "select";
    catSel.style.width = "168px";
    catSel.style.padding = "3px 6px";
    for (const c of ["environment_fact", "playbook", "escalation_rule", "benign_tool", "watchlist", "takeaway"]) {
      const opt = document.createElement("option");
      opt.value = c;
      opt.textContent = c;
      if (c === (pendingQueueLearn.category || "environment_fact")) opt.selected = true;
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
    titleInp.value = String(pendingQueueLearn.title || "");

    const tagsInp = document.createElement("input");
    tagsInp.type = "text";
    tagsInp.className = "input";
    tagsInp.placeholder = "AI-generated tags (comma-separated)...";
    tagsInp.value = Array.isArray(pendingQueueLearn.tags) ? pendingQueueLearn.tags.join(", ") : "";

    fieldsGrid.appendChild(titleInp);
    fieldsGrid.appendChild(tagsInp);
    bar.appendChild(fieldsGrid);

    const contentArea = document.createElement("textarea");
    contentArea.className = "textarea";
    contentArea.rows = 2;
    contentArea.style.minHeight = "48px";
    contentArea.value = String(pendingQueueLearn.content || "");
    bar.appendChild(contentArea);

    const actions = document.createElement("div");
    actions.style.display = "flex";
    actions.style.alignItems = "center";
    actions.style.gap = "6px";
    actions.style.flexWrap = "wrap";

    const refineInp = document.createElement("input");
    refineInp.type = "text";
    refineInp.className = "input";
    refineInp.style.flex = "1 1 160px";
    refineInp.placeholder = "Ask AI to adjust draft...";
    refineInp.value = String(pendingQueueLearn.refineDraft || "");

    bar._learnInputs = {
      scopeKey: scopeKey,
      catSel: catSel,
      titleInp: titleInp,
      tagsInp: tagsInp,
      contentArea: contentArea,
      refineInp: refineInp,
    };
    const syncDraftNow = function () {
      syncQueueLearnBarEditsToStore(scopeKey);
    };
    catSel.addEventListener("change", syncDraftNow);
    titleInp.addEventListener("input", syncDraftNow);
    tagsInp.addEventListener("input", syncDraftNow);
    contentArea.addEventListener("input", syncDraftNow);
    refineInp.addEventListener("input", syncDraftNow);

    const targetItem = focusedItem;

    const refineBtn = document.createElement("button");
    refineBtn.type = "button";
    refineBtn.className = "btn btn-xs btn-cyan";
    refineBtn.disabled = isLearnBusy;
    refineBtn.textContent = isLearnBusy ? "Refining..." : "Refine with AI";
    refineBtn.addEventListener("click", async function () {
      if (queueLearnLoadingScopes.has(scopeKey)) return;
      syncQueueLearnBarEditsToStore(scopeKey);
      const curEntry = pendingQueueLearnByScope.get(scopeKey) || pendingQueueLearn;
      const detObj = detailsCacheByKey.get(targetEventKey) || null;
      const chosenRefine = refineInp.value.trim() || "Make clearer and more actionable for SOC triage";
      const prevDraft = {
        title: titleInp.value.trim(),
        category: catSel.value,
        tags: tagsInp.value.split(",").map(function (t) { return t.trim(); }).filter(Boolean),
        content: contentArea.value.trim(),
      };
      queueLearnLoadingScopes.add(scopeKey);
      renderQueueChat();
      try {
        const res = await API.apiFetch("/api/ai/investigate", {
          method: "POST",
          body: {
            event_key: targetEventKey,
            chat_id: targetChatId,
            event_context: buildRichEventContext(targetItem, detObj),
            question: curEntry.originalQuestion || ("/learn " + (curEntry.note || prevDraft.content)),
            category: prevDraft.category,
            disposition: curEntry.disposition || "",
            refinement: chosenRefine,
            previous_draft: prevDraft,
          },
        });
        if (res && res.learn_preview) {
          pendingQueueLearnByScope.set(scopeKey, Object.assign({}, res.learn_preview, {
            event_key: targetEventKey,
            chat_id: targetChatId,
            originalQuestion: curEntry.originalQuestion,
            refineDraft: "",
          }));
        }
      } catch (err) {
        if (shell) shell.showToast("AI refine failed: " + err.message);
      } finally {
        queueLearnLoadingScopes.delete(scopeKey);
        renderQueueChat();
      }
    });

    const confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.className = "btn btn-xs btn-ok";
    confirmBtn.disabled = isLearnBusy;
    confirmBtn.textContent = "Confirm Save to SOC Knowledge";
    confirmBtn.addEventListener("click", async function () {
      if (queueLearnLoadingScopes.has(scopeKey)) return;
      syncQueueLearnBarEditsToStore(scopeKey);
      const snap = Object.assign({}, pendingQueueLearnByScope.get(scopeKey) || pendingQueueLearn);
      const chosenCat = catSel.value;
      const chosenTitle = titleInp.value.trim();
      const chosenContent = contentArea.value.trim();
      const chosenTags = tagsInp.value.split(",").map(function (t) { return t.trim(); }).filter(Boolean);
      pendingQueueLearnByScope.delete(scopeKey);
      bar._learnInputs = null;
      queueLearnLoadingScopes.add(scopeKey);
      renderQueueChat();
      try {
        const detObj = detailsCacheByKey.get(targetEventKey) || null;
        await API.apiFetch("/api/ai/investigate", {
          method: "POST",
          body: {
            event_key: targetEventKey,
            chat_id: targetChatId,
            event_context: buildRichEventContext(targetItem, detObj),
            question: snap.originalQuestion || ("/learn " + chosenContent),
            confirm_learn: true,
            category: chosenCat,
            title: chosenTitle,
            content: chosenContent,
            tags: chosenTags,
          },
        });
        API.broadcastSync("view_sync", { kind: "knowledge_updated" });
        if (shell) shell.showToast("Saved lesson to SOC Knowledge: " + (chosenTitle || "New Lesson"));
      } catch (err) {
        pendingQueueLearnByScope.set(scopeKey, snap);
        if (shell) shell.showToast("Save failed: " + err.message);
      } finally {
        queueLearnLoadingScopes.delete(scopeKey);
        renderQueueChat();
      }
    });

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-xs btn-ghost";
    cancelBtn.textContent = "Dismiss";
    cancelBtn.addEventListener("click", function () {
      pendingQueueLearnByScope.delete(scopeKey);
      bar._learnInputs = null;
      renderQueueChat();
    });

    actions.appendChild(refineInp);
    actions.appendChild(refineBtn);
    actions.appendChild(confirmBtn);
    actions.appendChild(cancelBtn);
    bar.appendChild(actions);
  }

  function getQueueChatVisibilityPrefs() {
    if (shell && typeof shell.getChatVisibilityPrefs === "function") {
      return shell.getChatVisibilityPrefs();
    }
    return { showThinking: true, showTools: true, showMatchedFindings: true };
  }

  function syncQueueChatVisibilityUi() {
    const prefs = getQueueChatVisibilityPrefs();
    const qThink = document.getElementById("qChkShowThinking");
    const qTools = document.getElementById("qChkShowTools");
    const qMatched = document.getElementById("qChkShowMatchedFindings");
    if (qThink) qThink.checked = Boolean(prefs.showThinking);
    if (qTools) qTools.checked = Boolean(prefs.showTools);
    if (qMatched) qMatched.checked = Boolean(prefs.showMatchedFindings);

    const btn = document.getElementById("qChatVisibilityBtn");
    const pop = document.getElementById("qChatVisibilityPopover");
    const enabledCnt = [prefs.showThinking, prefs.showTools, prefs.showMatchedFindings].filter(Boolean).length;
    if (btn) {
      btn.setAttribute("aria-expanded", qChatVisibilityOpen ? "true" : "false");
      btn.classList.toggle("active", qChatVisibilityOpen || enabledCnt < 3);
      btn.textContent = enabledCnt < 3 ? ("Display (" + enabledCnt + "/3) ▾") : "Display ▾";
    }
    if (pop) {
      pop.classList.toggle("sl-hidden", !qChatVisibilityOpen);
    }
  }

  function handleQueueVisibilityCheckboxChange() {
    const qThink = document.getElementById("qChkShowThinking");
    const qTools = document.getElementById("qChkShowTools");
    const qMatched = document.getElementById("qChkShowMatchedFindings");
    if (shell && typeof shell.setChatVisibilityPrefs === "function") {
      shell.setChatVisibilityPrefs({
        showThinking: qThink ? Boolean(qThink.checked) : true,
        showTools: qTools ? Boolean(qTools.checked) : true,
        showMatchedFindings: qMatched ? Boolean(qMatched.checked) : true,
      });
    }
    syncQueueChatVisibilityUi();
    renderQueueChat();
  }

  function renderQueueChat() {
    const badge = document.getElementById("boundTicketBadge");
    const stream = document.getElementById("queueChatStream");
    const runTriageBtn = document.getElementById("qRunTriageBtn");
    const chatInp = document.getElementById("queueChatInput");
    const chatSendBtn = document.getElementById("queueChatSendBtn");
    const chatStopBtn = document.getElementById("queueChatStopBtn");
    const chatModeSel = document.getElementById("queueChatModeSelect");
    if (!stream) return;

    const a = getFocusedItem();
    const activeChatId = a ? getActiveChatId(a.event_key) : "default";
    const nextScopeKey = a ? triageLockKey(a.event_key, activeChatId) : "";
    const switchedScope = currentRenderedQueueChatScope !== nextScopeKey;
    if (switchedScope) {
      persistRenderedQueueChatUiState();
      restoreQueueChatUiState(nextScopeKey);
    }
    const activeChatTitle = a ? getChatTitleForEvent(a.event_key, activeChatId) : "";
    const activeRunInfo = a ? getEffectiveQueueRunInfo(a.event_key, activeChatId) : null;
    const isBusy = Boolean(a && (isChatBusy(a.event_key, activeChatId) || (activeRunInfo && activeRunInfo.active)));
    if (a) {
      completedUnreadQueueScopes.delete(nextScopeKey);
    }
    renderQueueChatTabsBar(a, activeChatId);
    renderQueueLearnConfirmBar(a, activeChatId);
    renderQueueActiveRunBanner(a, activeChatId);
    if (chatStopBtn) {
      chatStopBtn.classList.toggle("sl-hidden", !a || !isBusy);
      chatStopBtn.disabled = Boolean(activeRunInfo && activeRunInfo.status === "cancelling");
      chatStopBtn.textContent = (activeRunInfo && activeRunInfo.status === "cancelling") ? "Stopping…" : "Stop";
    }
    if (runTriageBtn) {
      runTriageBtn.disabled = !a || isBusy;
      runTriageBtn.textContent = isBusy ? "Triaging…" : (a && hasRealAiOutput(a) ? "Re-Run AI Triage" : "Run AI Triage");
    }
    const humanLabel = a ? formatHumanFindingLabel(a) : "";
    if (chatInp) {
      chatInp.disabled = !a || isBusy;
      chatInp.placeholder = isBusy
        ? ("AI investigation in progress for " + humanLabel + " (" + activeChatTitle + ") — wait for completion before sending...")
        : ("Ask about " + (humanLabel || activeChatTitle) + ", request 3-4 line close note, or ask for detailed report...");
    }
    if (chatSendBtn) {
      chatSendBtn.disabled = !a || isBusy;
      chatSendBtn.textContent = isBusy ? "Running…" : "Send";
    }
    if (chatModeSel) {
      chatModeSel.disabled = isBusy;
    }
    if (!a) {
      renderQueueLiveBar(null, "default");
      if (badge) {
        badge.textContent = "No Finding Focused";
        badge.title = "No Finding Focused";
      }
      stream.innerHTML = "";
      const empty = document.createElement("div");
      empty.style.color = "var(--text-muted)";
      empty.style.padding = "12px";
      empty.textContent = "Click a finding in the Unified Queue to inspect details and bind Contextual Queue Triage Chat.";
      stream.appendChild(empty);
      return;
    }

    if (badge) {
      const sourceLabel = a.source ? (" (" + a.source + ")") : "";
      badge.textContent = humanLabel + sourceLabel + " • " + activeChatTitle;
      badge.title = humanLabel + sourceLabel + " • " + activeChatTitle + (a.native_id ? ("\nID: " + a.native_id) : "");
    }
    const wasNearBottom = (stream.scrollHeight - stream.scrollTop - stream.clientHeight) < 85;
    const visPrefs = getQueueChatVisibilityPrefs();
    const qThinkEl = document.getElementById("qChkShowThinking");
    const qToolsEl = document.getElementById("qChkShowTools");
    const showThinking = qThinkEl ? Boolean(qThinkEl.checked) : Boolean(visPrefs.showThinking);
    const showTools = qToolsEl ? Boolean(qToolsEl.checked) : Boolean(visPrefs.showTools);
    renderQueueLiveBar(a, activeChatId);
    stream.innerHTML = "";

    const panels = getPanelsForChat(a.event_key, activeChatId);
    const hasLocalPending = panels.some(function (p) { return Boolean(p && p._pending); });
    const liveStates = liveStatesByQueueScope.get(queueLiveScopeKey(a.event_key, activeChatId)) || [];
    const myCid = getTabClientId();
    const remoteStreams = !hasLocalPending
      ? liveStates.filter(function (s) {
          return s && s.kind === "stream" && s.payload && (s.payload.status === "running" || s.payload.status === "cancelling");
        })
      : [];
    const fallbackRun = (!hasLocalPending && remoteStreams.length === 0) ? queueAiRunsByScope.get(nextScopeKey) : null;
    const hasFallbackActiveRun = Boolean(
      fallbackRun && (fallbackRun.is_active || fallbackRun.status === "running" || fallbackRun.status === "queued" || fallbackRun.status === "cancelling")
    );
    if (panels.length === 0 && remoteStreams.length === 0 && !hasFallbackActiveRun) {
      const initCard = document.createElement("div");
      initCard.className = "ff-msg assistant";
      initCard.style.padding = "10px 12px";
      const h = document.createElement("div");
      h.style.fontSize = "10.5px";
      h.style.color = "var(--text-muted)";
      h.textContent = activeChatTitle + " • " + humanLabel + (a.source ? (" (" + a.source + ")") : "") + " • Shared across team";
      const body = document.createElement("div");
      body.style.marginTop = "4px";
      body.textContent = "Ready to investigate " + humanLabel + " with read-only SOC tools enabled. Ask a triage question below or click 'Run AI Triage'.";
      initCard.appendChild(h);
      initCard.appendChild(body);
      if (a.shortNote) {
        initCard.appendChild(createQuickNoteBox(a, a.shortNote));
      }
      stream.appendChild(initCard);
      return;
    }

    for (const p of panels) {
      if (p.question) {
        const uCard = document.createElement("div");
        uCard.className = "ff-msg user";
        uCard.style.padding = "9px 11px";
        const uh = document.createElement("div");
        uh.style.fontSize = "10.5px";
        uh.style.color = "var(--accent-soft)";
        const who = p.analyst_id ? (p.analyst_id + " • ") : "";
        uh.textContent = "Analyst " + who + "(" + (p.mode || "full_investigation") + ") • " + ((shell && typeof shell.formatTimeOnly === "function") ? shell.formatTimeOnly(p.timestamp) : String(p.timestamp || "").slice(11, 16));
        const ub = document.createElement("div");
        ub.textContent = p.question;
        uCard.appendChild(uh);
        uCard.appendChild(ub);
        stream.appendChild(uCard);
      }

      const aCard = document.createElement("div");
      aCard.className = "ff-msg assistant";
      aCard.style.padding = "9px 11px";
      const ah = document.createElement("div");
      ah.style.fontSize = "10.5px";
      ah.style.color = "var(--text-muted)";
      ah.style.display = "flex";
      ah.style.justifyContent = "space-between";
      const ahLeft = document.createElement("strong");
      ahLeft.textContent = p._pending
        ? "⏳ Ticket Triage Assistant (Running Live...)"
        : ("Ticket Triage Assistant (" + (p.model || p.provider || "ai") + ")");
      const ahRight = document.createElement("span");
      const byNote = p.analyst_id ? ("by " + p.analyst_id + " ") : "";
      ahRight.textContent = p._pending ? (byNote + "in_progress") : (byNote + (p.run_id ? ("run=" + p.run_id) : ""));
      ah.appendChild(ahLeft);
      ah.appendChild(ahRight);
      aCard.appendChild(ah);

      if (showThinking && Array.isArray(p.thinking_steps) && p.thinking_steps.length > 0) {
        const thBox = document.createElement("details");
        thBox.className = "thinking-box";
        thBox.open = Boolean(p._pending);
        const sum = document.createElement("summary");
        sum.textContent = "Reasoning (" + p.thinking_steps.length + " steps)";
        thBox.appendChild(sum);
        const ol = document.createElement("ol");
        ol.className = "thinking-steps-list";
        for (const stp of p.thinking_steps) {
          const li = document.createElement("li");
          li.textContent = String(stp || "");
          ol.appendChild(li);
        }
        thBox.appendChild(ol);
        aCard.appendChild(thBox);
      }

      const ab = document.createElement("div");
      ab.className = "ff-md-body";
      if (shell && typeof shell.renderSafeMarkdown === "function") {
        ab.innerHTML = shell.renderSafeMarkdown(p.answer_markdown || p.error || "");
      } else {
        ab.style.whiteSpace = "pre-wrap";
        ab.textContent = p.answer_markdown || p.error || "";
      }

      aCard.appendChild(ab);

      const errBannerSrc = p.error || (p.status === "error" ? p.answer_markdown : "");
      if (errBannerSrc && API.microsoftAuth && API.microsoftAuth.isAuthRequiredMessage(errBannerSrc)) {
        aCard.appendChild(API.microsoftAuth.buildAuthActionBanner(errBannerSrc, {
          provider: p.provider || activeQueueAiProvider || "copilot_studio",
          shell: shell,
          onAuthenticated: function () {
            syncQueueMsAuthBtn();
            renderQueueChat();
            renderInspector();
          },
        }));
      }

      if (showTools && p.tool_calls && Array.isArray(p.tool_calls) && p.tool_calls.length > 0) {
        const tcNote = document.createElement("div");
        tcNote.style.fontSize = "10.5px";
        tcNote.style.color = "var(--accent-soft)";
        tcNote.style.marginTop = "4px";
        tcNote.textContent = "Tools queried (" + p.tool_calls.length + "): " + p.tool_calls.map(function (t) {
          return (t && (t.tool || t.name)) ? (t.tool || t.name) : "tool";
        }).join(", ");
        aCard.appendChild(tcNote);
      }

      const snippet = extractConciseLines(p.answer_markdown || a.shortNote);
      if (snippet && !p._pending) {
        aCard.appendChild(createQuickNoteBox(a, snippet));
      }
      stream.appendChild(aCard);
    }

    for (const rs of remoteStreams) {
      const rp = rs.payload || {};
      if (rp.question) {
        const uCard = document.createElement("div");
        uCard.className = "ff-msg user";
        uCard.style.padding = "9px 11px";
        const uh = document.createElement("div");
        uh.style.fontSize = "10.5px";
        uh.style.color = "var(--accent-soft)";
        uh.textContent = "Analyst " + (rs.actor_id || "Teammate") + " • (" + (rp.mode || "full_investigation") + ") • LIVE";
        const ub = document.createElement("div");
        ub.textContent = rp.question;
        uCard.appendChild(uh);
        uCard.appendChild(ub);
        stream.appendChild(uCard);
      }
      const lCard = document.createElement("div");
      lCard.className = "ff-msg assistant live-preview";
      lCard.style.padding = "9px 11px";
      const lh = document.createElement("div");
      lh.style.fontSize = "10.5px";
      lh.style.display = "flex";
      lh.style.justifyContent = "space-between";
      lh.innerHTML = "";
      const isOwnReconnect = Boolean(myCid && rs.client_id && rs.client_id === myCid);
      const lLeft = document.createElement("strong");
      lLeft.style.color = "var(--cyan-bright)";
      lLeft.textContent = isOwnReconnect
        ? ("⏳ " + (rs.actor_id || "You") + " — Reconnected Live AI Triage")
        : ("⏳ " + (rs.actor_id || "Teammate") + " — Live Shared Triage");
      const lRight = document.createElement("span");
      lRight.style.color = "var(--text-muted)";
      lRight.textContent = rp.phase || (rp.status === "cancelling" ? "stopping…" : "in_progress");
      lh.appendChild(lLeft);
      lh.appendChild(lRight);
      lCard.appendChild(lh);

      if (showThinking && Array.isArray(rp.thinking) && rp.thinking.length > 0) {
        const thBox = document.createElement("details");
        thBox.className = "thinking-box";
        thBox.open = true;
        const sum = document.createElement("summary");
        sum.textContent = "Live Reasoning (" + rp.thinking.length + ")";
        thBox.appendChild(sum);
        const ol = document.createElement("ol");
        ol.className = "thinking-steps-list";
        for (const stp of rp.thinking) {
          const li = document.createElement("li");
          li.textContent = String(stp || "");
          ol.appendChild(li);
        }
        thBox.appendChild(ol);
        lCard.appendChild(thBox);
      }

      const lb = document.createElement("div");
      lb.className = "ff-md-body";
      if (shell && typeof shell.renderSafeMarkdown === "function") {
        lb.innerHTML = shell.renderSafeMarkdown(rp.content || ("*" + (rp.phase || "Running live investigation across team workspace…") + "*"));
      } else {
        lb.textContent = rp.content || rp.phase || "Running live investigation...";
      }
      lCard.appendChild(lb);

      if (showTools && Array.isArray(rp.tool_calls) && rp.tool_calls.length > 0) {
        const tc = document.createElement("div");
        tc.style.fontSize = "10.5px";
        tc.style.color = "var(--accent-soft)";
        tc.textContent = "Live tools (" + rp.tool_calls.length + "): " + rp.tool_calls.map(function (t) {
          return (t && (t.tool || t.name)) ? (t.tool || t.name) : "tool";
        }).join(", ");
        lCard.appendChild(tc);
      }
      stream.appendChild(lCard);
    }

    if (hasFallbackActiveRun) {
      const fbCard = document.createElement("div");
      fbCard.className = "ff-msg assistant live-preview";
      fbCard.style.padding = "9px 11px";
      const fbHead = document.createElement("div");
      fbHead.style.fontSize = "10.5px";
      fbHead.style.display = "flex";
      fbHead.style.justifyContent = "space-between";
      const fbLeft = document.createElement("strong");
      fbLeft.style.color = "var(--cyan-bright)";
      fbLeft.textContent = "⏳ Reconnected Active AI Run — " + (fallbackRun.phase || "Running…");
      const fbRight = document.createElement("span");
      fbRight.style.color = "var(--text-muted)";
      fbRight.textContent = [fallbackRun.provider, fallbackRun.model].filter(Boolean).join(" • ");
      fbHead.appendChild(fbLeft);
      fbHead.appendChild(fbRight);
      fbCard.appendChild(fbHead);
      const fbBody = document.createElement("div");
      fbBody.className = "ff-md-body";
      const fbTxt = fallbackRun.partial_content || ("*" + (fallbackRun.phase || "Running AI investigation in background…") + "*");
      if (shell && typeof shell.renderSafeMarkdown === "function") {
        fbBody.innerHTML = shell.renderSafeMarkdown(fbTxt);
      } else {
        fbBody.textContent = fbTxt;
      }
      fbCard.appendChild(fbBody);
      stream.appendChild(fbCard);
    }

    const savedScroll = nextScopeKey ? queueChatScrollByScope.get(nextScopeKey) : null;
    if (switchedScope && typeof savedScroll === "number" && savedScroll > 0 && !isBusy) {
      stream.scrollTop = savedScroll;
    } else if (wasNearBottom || isBusy) {
      stream.scrollTop = stream.scrollHeight;
    }
  }

  function extractConciseLines(text) {
    const rawLines = String(text || "").trim().split(/\r?\n/);
    const clean = [];
    for (const ln of rawLines) {
      let s = ln.trim();
      if (!s || s.startsWith("```") || /^([-*_])\1{2,}$/.test(s)) continue;
      s = s.replace(/^#{1,6}\s+/, "");
      s = s.replace(/^[-*]\s+/, "");
      s = s.replace(/^\d+[.)]\s+/, "");
      s = s.replace(/\*\*([^*]+)\*\*/g, "$1").replace(/`([^`]+)`/g, "$1").trim();
      if (!s || /^(executive summary|verdict)$/i.test(s)) continue;
      clean.push(s);
      if (clean.length >= 4) break;
    }
    return clean.join("\n");
  }

  function createQuickNoteBox(item, noteText) {
    const box = document.createElement("div");
    box.className = "note-snippet-box";
    box.style.marginTop = "4px";
    const head = document.createElement("div");
    head.style.display = "flex";
    head.style.justifyContent = "space-between";
    head.style.alignItems = "center";
    head.style.gap = "6px";

    const lbl = document.createElement("strong");
    lbl.style.fontSize = "11px";
    lbl.style.color = "var(--cyan)";
    const cnt = shell ? shell.countLines(noteText) : 3;
    lbl.textContent = "Ticket Close Note (" + cnt + " Lines)";

    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = "btn btn-xs btn-ok";
    openBtn.textContent = "Open Close Modal";
    openBtn.addEventListener("click", function () {
      item.shortNote = noteText || item.shortNote;
      openCloseModal(item);
    });

    head.appendChild(lbl);
    head.appendChild(openBtn);

    const pre = document.createElement("pre");
    pre.className = "note-lines-pre";
    pre.style.fontSize = "11px";
    pre.textContent = noteText || item.shortNote;

    box.appendChild(head);
    box.appendChild(pre);
    return box;
  }

  function buildRichEventContext(a, detailObj) {
    const parts = [
      "event_key: " + a.event_key,
      "source_kind: " + a.source_kind,
      "native_id: " + a.native_id,
      "tenant: " + a.tenant,
      "site_code: " + a.siteCode,
      "rule: " + a.rule,
      "severity: " + a.severity,
      "status: " + a.platformStatus,
      "host: " + a.host,
      "user: " + a.user,
      "ip: " + a.ip,
      "entities: " + a.entities.join(", "),
      "summary: " + a.summary,
    ];
    if (detailObj && Array.isArray(detailObj.sections)) {
      for (const sec of detailObj.sections) {
        parts.push("--- " + (sec.title || sec.id) + " ---");
        if (sec.kind === "kv" && Array.isArray(sec.rows)) {
          for (const r of sec.rows.slice(0, 18)) {
            parts.push("  " + r.label + ": " + r.value);
          }
        } else if (sec.kind === "table" && Array.isArray(sec.rows)) {
          for (const row of sec.rows.slice(0, 10)) {
            parts.push("  " + row.join(" | "));
          }
        } else if (sec.kind === "text" && sec.text) {
          parts.push("  " + String(sec.text).slice(0, 600));
        }
      }
    }
    return parts.join("\n");
  }

  async function runEventInvestigation(a, mode, questionText, targetChatId, opts) {
    if (!a) return null;
    if (shell && shell.isKillSwitchActive()) {
      shell.showToast("Blocked: AI Kill Switch is engaged.");
      return null;
    }
    const o = opts || {};
    const chatId = normChatId(targetChatId || getActiveChatId(a.event_key));
    const chatTitle = getChatTitleForEvent(a.event_key, chatId);
    const lockKey = triageLockKey(a.event_key, chatId);
    if (triagingKeys.has(lockKey)) {
      if (shell) shell.showToast("AI investigation already running in '" + chatTitle + "' for " + a.native_id + " — please wait.");
      return null;
    }

    triagingKeys.add(lockKey);
    localRunStartedByScope.set(lockKey, Date.now() / 1000);
    completedUnreadQueueScopes.delete(lockKey);
    emitQueueTyping(a, chatId, false);
    syncQueueRunTimer();
    if (o.focusDetails !== false) {
      focusedItemId = a.id;
      detailsDrawerOpen = true;
    }

    const existing = panelsByEventKey.get(a.event_key) || [];
    const reqProfile = currentProfileName();
    const analystId = currentAnalystId();
    const pendingAnswerText = "Investigating **" + a.native_id + "** (`" + mode + "` in **" + chatTitle + "**) with read-only SOC tools… Please wait until this run completes.";
    const pendingEntry = {
      _pending: true,
      chat_id: chatId,
      chat_title: chatTitle,
      analyst_id: analystId,
      question: questionText,
      mode: mode,
      template: o.template || undefined,
      _phase: "Preparing alert context…",
      _defaultPendingText: pendingAnswerText,
      tool_calls: [],
      timestamp: new Date().toISOString(),
      answer_markdown: pendingAnswerText,
    };
    existing.push(pendingEntry);
    panelsByEventKey.set(a.event_key, existing);
    bumpPanelMutationEpoch(a.event_key);

    if (o.openPopout !== false) {
      openChatPopout(a, { skipPanelReload: true });
    }
    renderQueue();
    renderInspector();
    renderQueueChat();

    const myCid = getTabClientId();
    try {
      API.apiFetch("/api/chat/presence", {
        method: "POST",
        body: {
          scope_type: "queue",
          scope_id: a.event_key,
          sub_id: chatId,
          client_id: getTabClientId() || undefined,
          kind: "stream",
          typing: true,
          question: questionText,
          mode: mode,
          content: "Preparing context & starting read-only investigation for **" + a.native_id + "**…",
        },
      }).catch(function () {});
      const detObj = detailsCacheByKey.get(a.event_key) || await loadQueueDetail(a, { refresh: false });
      const eventContext = buildRichEventContext(a, detObj);
      const invBody = {
        event_key: a.event_key,
        chat_id: chatId,
        chat_title: chatTitle,
        client_id: getTabClientId() || undefined,
        live_stream: true,
        event_context: eventContext,
        mode: mode,
        question: questionText,
        source_kind: a.source_kind,
        native_id: a.native_id,
        scope: a.tenant || "default",
        title: a.rule,
        severity: a.severity,
        status: a.platformStatus,
        metadata: (detObj && detObj.raw) ? detObj.raw : (a.raw || {}),
      };
      if (o.template) invBody.template = o.template;
      if (o.analystActions) invBody.analyst_actions = o.analystActions;
      const res = await API.apiFetch("/api/ai/investigate", {
        method: "POST",
        body: invBody,
      });
      if (reqProfile !== currentProfileName()) {
        return res;
      }
      if (res && res.result) {
        const curArr = (panelsByEventKey.get(a.event_key) || existing).slice();
        const resEntryId = res.result.entry_id ? String(res.result.entry_id) : "";
        const resRunId = res.result.run_id ? String(res.result.run_id) : "";
        const dupIdx = curArr.findIndex(function (p) {
          if (!p || p._pending) return false;
          if (resEntryId && p.entry_id && String(p.entry_id) === resEntryId) return true;
          return Boolean(resRunId && p.run_id && String(p.run_id) === resRunId);
        });
        const idx = curArr.indexOf(pendingEntry);
        if (dupIdx >= 0) {
          if (idx >= 0) curArr.splice(idx, 1);
          curArr[dupIdx >= 0 && idx >= 0 && idx < dupIdx ? dupIdx - 1 : dupIdx] = res.result;
        } else if (idx >= 0) {
          curArr[idx] = res.result;
        } else {
          curArr.push(res.result);
        }
        panelsByEventKey.set(a.event_key, curArr);
        bumpPanelMutationEpoch(a.event_key);
        a.panelCount = curArr.length;
        const noteSrc = res.result.short_note || res.result.answer_markdown || "";
        if (noteSrc) {
          a.shortNote = res.result.short_note
            ? String(res.result.short_note)
            : extractConciseLines(noteSrc);
        }
        const vNorm = normalizeVerdict(res.result.ai_verdict || res.result.answer_markdown || "");
        if (vNorm !== "Untriaged") {
          a.verdict = vNorm;
        }
        if (res.result.status === "error" && shell) {
          shell.showToast("AI triage warning: " + (res.result.error || "Unknown error"));
        }
      }
      return res;
    } catch (err) {
      if (reqProfile !== currentProfileName()) {
        return null;
      }
      const curArr = (panelsByEventKey.get(a.event_key) || existing).slice();
      const errEntry = {
        _pending: false,
        chat_id: chatId,
        chat_title: chatTitle,
        analyst_id: analystId,
        question: questionText,
        mode: mode,
        timestamp: new Date().toISOString(),
        answer_markdown: "Error: " + (err ? err.message : "Investigation failed"),
      };
      const idx = curArr.indexOf(pendingEntry);
      if (idx >= 0) curArr[idx] = errEntry;
      else curArr.push(errEntry);
      panelsByEventKey.set(a.event_key, curArr);
      bumpPanelMutationEpoch(a.event_key);
      return null;
    } finally {
      triagingKeys.delete(lockKey);
      localRunStartedByScope.delete(lockKey);
      const curSrvRun = queueAiRunsByScope.get(lockKey);
      if (curSrvRun && curSrvRun.is_active) {
        curSrvRun.is_active = false;
        curSrvRun.status = "completed";
      }
      const curLive = liveStatesByQueueScope.get(queueLiveScopeKey(a.event_key, chatId));
      if (Array.isArray(curLive)) {
        liveStatesByQueueScope.set(queueLiveScopeKey(a.event_key, chatId), curLive.filter(function (s) {
          return !(s && s.kind === "stream" && (!myCid || s.client_id === myCid));
        }));
      }
      const curFocus = getExplicitFocusedItem() || getFocusedItem();
      const viewingThisChat = Boolean(
        shell && shell.getState().activeView === "queue-chat"
        && chatPopoutOpen && !chatPopoutMinimized
        && curFocus && curFocus.event_key === a.event_key
        && getActiveChatId(a.event_key) === chatId
      );
      if (!viewingThisChat && res && res.result) {
        completedUnreadQueueScopes.add(lockKey);
      }
      syncQueueRunTimer();
      renderQueue();
      renderInspector();
      renderQueueChat();
    }
  }

  async function triageQueueItem(item) {
    if (!item) return;
    const chatId = getActiveChatId(item.event_key);
    if (isChatBusy(item.event_key, chatId)) return;
    const triagePrompt = [
      "Perform a thorough READ-ONLY SOC Tier-2/3 triage of " + item.native_id + " (" + item.source + ").",
      "Use available read-only tools (local DB history/IOCs, Splunk SPL, SentinelOne, Recorded Future) to verify related activity.",
      "State a clear verdict (True Positive / Benign Positive / False Positive / Suspicious) with verified evidence, and list recommended analyst next steps WITHOUT claiming any blocking or containment action was taken.",
    ].join(" ");
    await runEventInvestigation(item, "full_investigation", triagePrompt, chatId);
  }

  async function sendQueueChat() {
    if (shell && shell.isKillSwitchActive()) {
      shell.showToast("Blocked: AI Kill Switch is engaged.");
      return;
    }
    const a = getFocusedItem();
    if (!a) {
      if (shell) shell.showToast("Select a finding first.");
      return;
    }
    const chatId = getActiveChatId(a.event_key);
    const scopeKey = triageLockKey(a.event_key, chatId);
    if (isChatBusy(a.event_key, chatId)) {
      if (shell) shell.showToast("AI investigation already running in active chat for " + a.native_id + " — wait or open a + New Chat tab.");
      return;
    }
    const inp = document.getElementById("queueChatInput");
    const modeSel = document.getElementById("queueChatModeSelect");
    const txt = inp ? inp.value.trim() : "";
    if (!txt) return;
    queueChatDraftByScope.delete(scopeKey);
    if (inp) {
      inp.value = "";
      autoResizeQueueChatInput();
    }

    if (/^\/learn(\s|$)/i.test(txt)) {
      const note = txt.slice(6).trim();
      if (!note) {
        if (shell) shell.showToast("Usage: /learn <what is good/bad or institutional takeaway>");
        return;
      }
      const targetEventKey = a.event_key;
      const targetChatId = chatId;
      queueLearnLoadingScopes.add(scopeKey);
      emitQueueTyping(a, targetChatId, false);
      renderQueueChat();
      try {
        const detObj = detailsCacheByKey.get(targetEventKey) || await loadQueueDetail(a, { refresh: false });
        const res = await API.apiFetch("/api/ai/investigate", {
          method: "POST",
          body: {
            event_key: targetEventKey,
            chat_id: targetChatId,
            event_context: buildRichEventContext(a, detObj),
            question: txt,
          },
        });
        if (res && res.learn_preview) {
          pendingQueueLearnByScope.set(scopeKey, Object.assign({}, res.learn_preview, {
            event_key: targetEventKey,
            chat_id: targetChatId,
            originalQuestion: txt,
            refineDraft: "",
          }));
        }
      } catch (err) {
        if (shell) shell.showToast("Learn preview failed: " + err.message);
      } finally {
        queueLearnLoadingScopes.delete(scopeKey);
        renderQueueChat();
      }
      return;
    }

    const mode = (modeSel && modeSel.value) ? modeSel.value : (queueChatModeByScope.get(scopeKey) || "full_investigation");
    await runEventInvestigation(a, mode, txt, chatId);
  }

  /* =========================================================================
     UNIFIED CLOSE MODAL (#closeModalBackdrop)
     ========================================================================= */
  function syncGenerateNoteButtonLabel() {
    const ta = document.getElementById("cmTicketNote");
    const btn = document.getElementById("cmRegenNoteBtn");
    if (!btn) return;
    if (btn.dataset && btn.dataset.generating === "1") {
      btn.textContent = "Generating Note…";
      return;
    }
    btn.textContent = (ta && ta.value.trim())
      ? "Regenerate 3–4 Line Note"
      : "Generate 3–4 Line Note";
  }

  function isCloseModalOpenFor(eventKey) {
    const bd = document.getElementById("closeModalBackdrop");
    if (!bd || !bd.classList.contains("open")) return false;
    const primary = closingTargetItems[0];
    return Boolean(primary && primary.event_key === eventKey);
  }

  function syncDetailedReportButtonLabel() {
    const btn = document.getElementById("cmDetailedBtn");
    const wrap = document.getElementById("cmDetailedReportWrap");
    if (!btn) return;
    const primary = closingTargetItems[0];
    const st = primary ? closeModalDetailedByKey.get(primary.event_key) : null;
    if (st && st.running) {
      btn.disabled = true;
      btn.textContent = "Investigating (Tools On)…";
      return;
    }
    btn.disabled = false;
    if (st && st.loaded) {
      btn.textContent = (wrap && wrap.classList.contains("open"))
        ? "Hide Detailed Report"
        : "Show Detailed Report";
      return;
    }
    btn.textContent = "Ask AI for Detailed Report";
  }

  function renderCloseModalDetailedReport() {
    const wrap = document.getElementById("cmDetailedReportWrap");
    const primary = closingTargetItems[0];
    syncDetailedReportButtonLabel();
    if (!wrap || !primary) return;
    const st = closeModalDetailedByKey.get(primary.event_key);
    if (!st) {
      wrap.innerHTML = "";
      return;
    }

    const visPrefs = getQueueChatVisibilityPrefs();
    const qThinkEl = document.getElementById("qChkShowThinking");
    const qToolsEl = document.getElementById("qChkShowTools");
    const showThinking = qThinkEl ? Boolean(qThinkEl.checked) : Boolean(visPrefs.showThinking);
    const showTools = qToolsEl ? Boolean(qToolsEl.checked) : Boolean(visPrefs.showTools);

    wrap.innerHTML = "";

    const head = document.createElement("div");
    head.className = "cm-detailed-head";
    const headLeft = document.createElement("div");
    headLeft.style.display = "flex";
    headLeft.style.alignItems = "center";
    headLeft.style.gap = "6px";
    headLeft.style.flexWrap = "wrap";

    const titleSpan = document.createElement("strong");
    titleSpan.style.fontSize = "11.5px";
    titleSpan.style.color = st.error ? "var(--danger-bright)" : "var(--cyan-bright)";
    titleSpan.textContent = st.running
      ? ("⏳ " + (st.phase || "Full Investigation Running (Read-Only Tools On)"))
      : (st.error ? "Detailed Investigation Failed" : "Detailed Incident Report • Full Investigation");
    headLeft.appendChild(titleSpan);

    if (st.model) {
      const modBadge = document.createElement("span");
      modBadge.className = "status-pill";
      modBadge.textContent = st.model;
      headLeft.appendChild(modBadge);
    }
    head.appendChild(headLeft);

    if (!st.running) {
      const actions = document.createElement("div");
      actions.className = "cm-detailed-actions";

      if (st.markdown) {
        const draftBtn = document.createElement("button");
        draftBtn.type = "button";
        draftBtn.className = "btn btn-xs btn-accent-outline";
        const ta = document.getElementById("cmTicketNote");
        draftBtn.textContent = (ta && ta.value.trim()) ? "Update 3–4 Line Note" : "Draft 3–4 Line Note";
        draftBtn.addEventListener("click", function () {
          hideRegenPromptBox();
          triggerCloseNoteGeneration("");
        });
        actions.appendChild(draftBtn);

        const copyRepBtn = document.createElement("button");
        copyRepBtn.type = "button";
        copyRepBtn.className = "btn btn-xs btn-ghost";
        copyRepBtn.textContent = "Copy Report";
        copyRepBtn.addEventListener("click", function () {
          if (shell) shell.copyText(st.markdown);
        });
        actions.appendChild(copyRepBtn);
      }

      const rerunBtn = document.createElement("button");
      rerunBtn.type = "button";
      rerunBtn.className = "btn btn-xs btn-cyan";
      rerunBtn.textContent = "Re-Run Investigation";
      rerunBtn.addEventListener("click", function () {
        runCloseModalDetailedInvestigation(primary, { force: true });
      });
      actions.appendChild(rerunBtn);
      head.appendChild(actions);
    }
    wrap.appendChild(head);

    if (showThinking && Array.isArray(st.thinking) && st.thinking.length > 0) {
      const thBox = document.createElement("details");
      thBox.className = "thinking-box";
      thBox.open = Boolean(st.running);
      const sum = document.createElement("summary");
      sum.textContent = st.running
        ? ("Live Reasoning (" + st.thinking.length + ")")
        : ("Reasoning (" + st.thinking.length + " steps)");
      thBox.appendChild(sum);
      const ol = document.createElement("ol");
      ol.className = "thinking-steps-list";
      for (const stp of st.thinking) {
        const li = document.createElement("li");
        li.textContent = String(stp || "");
        ol.appendChild(li);
      }
      thBox.appendChild(ol);
      wrap.appendChild(thBox);
    }

    if (showTools && Array.isArray(st.tools) && st.tools.length > 0) {
      const tcDiv = document.createElement("div");
      tcDiv.className = "cm-detailed-tools";
      tcDiv.textContent = (st.running ? "Live tools (" : "Tools queried (") + st.tools.length + "): " + st.tools.map(function (t) {
        return (t && (t.tool || t.tool_name || t.name)) ? (t.tool || t.tool_name || t.name) : "tool";
      }).join(", ");
      wrap.appendChild(tcDiv);
    }

    if (st.error) {
      const errDiv = document.createElement("div");
      errDiv.style.fontSize = "11.5px";
      errDiv.style.color = "var(--danger-bright)";
      errDiv.textContent = st.error;
      wrap.appendChild(errDiv);
      if (API.microsoftAuth && API.microsoftAuth.isAuthRequiredMessage(st.error)) {
        wrap.appendChild(API.microsoftAuth.buildAuthActionBanner(st.error, {
          provider: activeQueueAiProvider || "copilot_studio",
          shell: shell,
          onAuthenticated: function () {
            syncQueueMsAuthBtn();
            renderInspector();
            renderQueueChat();
          },
        }));
      }
      return;
    }

    const mdBody = document.createElement("div");
    mdBody.className = "qd-ai-markdown";
    const bodyText = st.markdown || (st.running
      ? "*Querying local DB, Splunk, SentinelOne, Recorded Future, and OSINT (read-only)…*"
      : "");
    if (shell && typeof shell.renderSafeMarkdown === "function") {
      mdBody.innerHTML = shell.renderSafeMarkdown(bodyText);
    } else {
      mdBody.style.whiteSpace = "pre-wrap";
      mdBody.textContent = bodyText;
    }
    wrap.appendChild(mdBody);
  }

  function hideRegenPromptBox() {
    const box = document.getElementById("cmRegenPromptBox");
    const reasonInp = document.getElementById("cmRegenReasonInput");
    const hint = document.getElementById("cmRegenHint");
    if (box) box.classList.add("sl-hidden");
    if (reasonInp) reasonInp.value = "";
    if (hint) hint.classList.add("sl-hidden");
  }

  function updateNoteLineBadge() {
    const ta = document.getElementById("cmTicketNote");
    const badge = document.getElementById("cmLineCountBadge");
    if (!ta || !badge) return;
    const raw = ta.value || "";
    const n = raw.trim() ? (shell ? shell.countLines(raw) : raw.trim().split(/\r?\n/).length) : 0;
    let verdict = "Empty — Write or Generate";
    if (n > 0) {
      verdict = n >= 3 && n <= 4
        ? "Concise 3–4 Line Spec ✓"
        : (n < 3 ? "Too Short (<3 Lines)" : "Custom Expanded (>4 Lines)");
    }
    badge.textContent = n + " Lines • " + verdict;
    syncGenerateNoteButtonLabel();
  }

  function closeModal() {
    hideRegenPromptBox();
    const bd = document.getElementById("closeModalBackdrop");
    if (bd) bd.classList.remove("open");
  }

  function renderDryRunState(previewObj) {
    const banner = document.getElementById("cmDryRunBanner");
    const pre = document.getElementById("cmDryRunPreviewPre");
    const isDry = shell ? shell.isDryRun() : false;
    if (banner) banner.classList.toggle("sl-hidden", !isDry && !previewObj);
    if (pre) {
      if (previewObj) {
        pre.textContent = JSON.stringify(previewObj, null, 2);
        pre.classList.remove("sl-hidden");
      } else {
        pre.textContent = "";
        pre.classList.add("sl-hidden");
      }
    }
  }

  function getS1TargetType(item) {
    if (!item) return "threat";
    const raw = (item.raw && typeof item.raw === "object") ? item.raw : {};
    const nestedRaw = (raw.raw && typeof raw.raw === "object") ? raw.raw : {};
    if (
      item.source_kind === "s1_cloud_alert"
      || raw.recordType === "cloud_alert"
      || nestedRaw.recordType === "cloud_alert"
      || (raw.alertInfo && !raw.threatInfo)
      || (nestedRaw.alertInfo && !nestedRaw.threatInfo)
    ) {
      return "cloud_alert";
    }
    return "threat";
  }

  function validateBulkTargetItems(targetItems) {
    if (!Array.isArray(targetItems) || targetItems.length <= 1) return "";
    const sources = new Set(targetItems.map(function (it) { return it.source; }));
    if (sources.size > 1) {
      return "Bulk close requires findings from a single source (" + Array.from(sources).join(" + ") + " selected). Filter by source or adjust selection.";
    }
    if (targetItems[0].source === "S1") {
      const s1Types = new Set(targetItems.map(getS1TargetType));
      if (s1Types.size > 1) {
        return "SentinelOne bulk close cannot mix Threats and Cloud Alerts. Select only Threats or only Cloud Alerts.";
      }
    }
    return "";
  }

  async function openCloseModal(itemOrKey, bulkIds) {
    let targetItems = [];
    if (Array.isArray(bulkIds) && bulkIds.length > 0) {
      targetItems = bulkIds.map(function (id) {
        return typeof id === "object" ? id : (shell ? shell.findQueueItem(id) : null);
      }).filter(Boolean);
    } else if (itemOrKey && typeof itemOrKey === "object") {
      targetItems = [itemOrKey];
    } else if (typeof itemOrKey === "string") {
      const found = shell ? shell.findQueueItem(itemOrKey) : null;
      if (found) targetItems = [found];
    }

    if (targetItems.length === 0) {
      const f = getFocusedItem();
      if (f) targetItems = [f];
    }
    if (targetItems.length === 0) {
      if (shell) shell.showToast("Select a finding to close.");
      return;
    }

    const bulkErr = validateBulkTargetItems(targetItems);
    if (bulkErr) {
      if (shell) shell.showToast(bulkErr);
      return;
    }

    closingTargetItems = targetItems;
    const primary = targetItems[0];

    const badge = document.getElementById("cmSourceBadge");
    if (badge) {
      badge.className = "src-badge src-" + primary.source;
      badge.textContent = primary.source === "SPLUNK"
        ? "SPLUNK ES"
        : (primary.source === "S1" ? "SENTINELONE (CASE-ONLY)" : "RECORDED FUTURE");
    }

    const titleEl = document.getElementById("closeModalTitle");
    if (titleEl) {
      titleEl.textContent = targetItems.length > 1
        ? ("Bulk Close " + targetItems.length + " Findings (" + primary.source + ")")
        : (primary.native_id + ": " + primary.rule + " (" + primary.host + ")");
    }

    const epHint = document.getElementById("cmEndpointHint");
    if (epHint) {
      const instGroups = groupItemsByInstance(targetItems);
      const instHintTxt = instGroups.length > 1
        ? "multiple instances"
        : (getItemInstanceLabel(primary) || getItemInstanceId(primary));
      const instSuffix = instHintTxt ? (" [" + instHintTxt + "]") : "";
      const epMap = {
        SPLUNK: "POST /api/splunk-es/action (triage_findings_hybrid + create_note)" + instSuffix,
        S1: "POST /api/sentinelone/action (Case-Only: close_case • " + getS1TargetType(primary) + ")" + instSuffix,
        RF: "POST /api/rf/alerts/close (" + detectRfKind(primary) + ")" + instSuffix,
      };
      epHint.textContent = epMap[primary.source] || "";
    }

    renderDryRunState(null);
    hideRegenPromptBox();

    const analystInp = document.getElementById("cmAnalystActionsInput");
    if (analystInp) analystInp.value = "";

    const ta = document.getElementById("cmTicketNote");
    if (ta) {
      ta.value = (hasRealAiOutput(primary) && primary.shortNote) ? primary.shortNote : "";
    }
    updateNoteLineBadge();

    const learnChk = document.getElementById("cmProposeLearning");
    if (learnChk) learnChk.checked = primary.verdict === "Benign";

    const detWrap = document.getElementById("cmDetailedReportWrap");
    if (detWrap) {
      const existingDet = closeModalDetailedByKey.get(primary.event_key);
      if (existingDet && existingDet.running) {
        detWrap.classList.add("open");
      } else {
        detWrap.classList.remove("open");
      }
      renderCloseModalDetailedReport();
    }

    const bd = document.getElementById("closeModalBackdrop");
    if (bd) bd.classList.add("open");

    await renderPlatformControls(primary);
  }

  function detectRfKind(item) {
    if (item.source_kind === "rf_playbook" || String(item.native_id).startsWith("task:")) return "playbook";
    if (item.source_kind === "rf_case") return "case";
    return "classic";
  }

  async function renderPlatformControls(primary) {
    const wrap = document.getElementById("cmPlatformControls");
    if (!wrap) return;
    wrap.innerHTML = "";

    if (primary.source === "SPLUNK") {
      activeEsSchema = { source: "fallback", statuses: ES_FALLBACK_STATUSES, dispositions: ES_FALLBACK_DISPOSITIONS, default_owner: "soc_analyst" };
      try {
        const instId = getItemInstanceId(primary);
        const baseSchemaPath = "/api/splunk-es/closing-schema" + (instId ? ("?instance_id=" + encodeURIComponent(instId)) : "");
        let schema = await API.apiFetch(baseSchemaPath);
        if (schema && schema.source === "fallback") {
          const refreshPath = "/api/splunk-es/closing-schema?refresh=1" + (instId ? ("&instance_id=" + encodeURIComponent(instId)) : "");
          try {
            const refreshedSchema = await API.apiFetch(refreshPath);
            if (refreshedSchema && Array.isArray(refreshedSchema.statuses) && refreshedSchema.statuses.length) {
              schema = refreshedSchema;
            }
          } catch (_ignoredRefresh) {}
        }
        if (schema && Array.isArray(schema.statuses) && schema.statuses.length) {
          activeEsSchema = schema;
        }
      } catch (_err) {}

      const card = document.createElement("div");
      card.className = "es-context-card";
      const cHead = document.createElement("div");
      cHead.style.display = "flex";
      cHead.style.justifyContent = "space-between";
      cHead.style.alignItems = "center";
      cHead.style.gap = "8px";
      cHead.style.flexWrap = "wrap";
      const cStrong = document.createElement("strong");
      cStrong.style.color = "var(--warn-bright)";
      cStrong.textContent = "Splunk ES Mission Control — Closing Status & Disposition";
      const cBadge = document.createElement("span");
      const isLiveSchema = String(activeEsSchema.source || "") === "live";
      cBadge.className = isLiveSchema ? "readonly-badge" : "sev-pill sev-Medium";
      const epShort = String(activeEsSchema.endpoint || "").split("?")[0].split("/").pop() || "schema";
      cBadge.textContent = isLiveSchema ? ("Live (" + epShort + " + MC v2)") : "Fallback Defaults";
      if (activeEsSchema.error) cBadge.title = String(activeEsSchema.error);
      cHead.appendChild(cStrong);
      cHead.appendChild(cBadge);

      const ctxInfo = document.createElement("div");
      ctxInfo.id = "esDynamicStatusContext";
      card.appendChild(cHead);
      card.appendChild(ctxInfo);
      wrap.appendChild(card);

      const row1 = document.createElement("div");
      row1.className = "form-2col";
      row1.style.marginTop = "8px";

      const gStatus = document.createElement("div");
      gStatus.className = "field-group";
      const lStatus = document.createElement("label");
      lStatus.className = "field-label";
      lStatus.textContent = "Closing Status (Auto: Open -> In Progress -> Target)";
      const selStatus = document.createElement("select");
      selStatus.id = "esCloseStatus";
      selStatus.className = "select";
      for (const st of activeEsSchema.statuses) {
        const opt = document.createElement("option");
        const val = String(st.code != null ? st.code : (st.value != null ? st.value : (st.id != null ? st.id : "5")));
        opt.value = val;
        opt.textContent = String(st.label || val);
        if (val === "5") opt.selected = true;
        selStatus.appendChild(opt);
      }
      gStatus.appendChild(lStatus);
      gStatus.appendChild(selStatus);

      const gDisp = document.createElement("div");
      gDisp.className = "field-group";
      const lDisp = document.createElement("label");
      lDisp.className = "field-label";
      lDisp.textContent = "Mission Control Disposition";
      const selDisp = document.createElement("select");
      selDisp.id = "esCloseDisposition";
      selDisp.className = "select";
      const disps = Array.isArray(activeEsSchema.dispositions) && activeEsSchema.dispositions.length
        ? activeEsSchema.dispositions
        : ES_FALLBACK_DISPOSITIONS;
      for (const d of disps) {
        const opt = document.createElement("option");
        opt.value = String(d.id || d.code || "");
        opt.textContent = String(d.label || d.id || "");
        if (d.default) opt.selected = true;
        selDisp.appendChild(opt);
      }
      gDisp.appendChild(lDisp);
      gDisp.appendChild(selDisp);

      row1.appendChild(gStatus);
      row1.appendChild(gDisp);
      wrap.appendChild(row1);

      const row2 = document.createElement("div");
      row2.className = "form-2col";
      row2.style.marginTop = "8px";

      const gCond = document.createElement("div");
      gCond.className = "field-group";
      const lCond = document.createElement("label");
      lCond.className = "field-label";
      lCond.id = "esCondLabel";
      lCond.textContent = "Tenant / Custom Field Context";
      const inpCond = document.createElement("input");
      inpCond.id = "esCondInput";
      inpCond.className = "input";
      inpCond.value = primary.siteCode || primary.tenant || "";
      gCond.appendChild(lCond);
      gCond.appendChild(inpCond);

      const gOwner = document.createElement("div");
      gOwner.className = "field-group";
      const lOwner = document.createElement("label");
      lOwner.className = "field-label";
      lOwner.textContent = "Owner";
      const defaultOwnerVal = String(activeEsSchema.default_owner || "soc_analyst");
      const hydratedUsers = Array.isArray(activeEsSchema.users) ? activeEsSchema.users : [];
      const selOwner = document.createElement("select");
      selOwner.id = "esOwnerSelect";
      selOwner.className = "select";
      const inpOwnerCustom = document.createElement("input");
      inpOwnerCustom.id = "esOwner";
      inpOwnerCustom.className = "input";
      inpOwnerCustom.style.marginTop = "4px";
      const seenOwners = new Set();
      function addOwnerOpt(val, lbl) {
        const cleanV = String(val || "").trim();
        if (!cleanV || seenOwners.has(cleanV)) return;
        seenOwners.add(cleanV);
        const o = document.createElement("option");
        o.value = cleanV;
        o.textContent = lbl || cleanV;
        selOwner.appendChild(o);
      }
      if (defaultOwnerVal) addOwnerOpt(defaultOwnerVal, defaultOwnerVal + " (profile default)");
      for (const u of hydratedUsers) {
        if (!u || !u.username) continue;
        const uname = String(u.username).trim();
        const rname = String(u.realname || "").trim();
        addOwnerOpt(uname, rname ? (rname + " (" + uname + ")") : uname);
      }
      if (primary.raw && primary.raw.owner) addOwnerOpt(String(primary.raw.owner), String(primary.raw.owner) + " (current)");
      addOwnerOpt("unassigned", "unassigned");
      const customOpt = document.createElement("option");
      customOpt.value = "__custom__";
      customOpt.textContent = "Custom owner...";
      selOwner.appendChild(customOpt);
      selOwner.value = seenOwners.has(defaultOwnerVal) ? defaultOwnerVal : (hydratedUsers.length ? String(hydratedUsers[0].username) : "__custom__");
      inpOwnerCustom.value = selOwner.value === "__custom__" ? defaultOwnerVal : selOwner.value;
      inpOwnerCustom.style.display = selOwner.value === "__custom__" ? "" : "none";
      selOwner.addEventListener("change", function () {
        if (selOwner.value === "__custom__") {
          inpOwnerCustom.style.display = "";
          inpOwnerCustom.focus();
        } else {
          inpOwnerCustom.style.display = "none";
          inpOwnerCustom.value = selOwner.value;
        }
      });
      gOwner.appendChild(lOwner);
      gOwner.appendChild(selOwner);
      gOwner.appendChild(inpOwnerCustom);

      row2.appendChild(gCond);
      row2.appendChild(gOwner);
      wrap.appendChild(row2);

      function syncEsStatusCtx() {
        const selected = activeEsSchema.statuses.find(function (x) {
          return String(x.code != null ? x.code : (x.value != null ? x.value : x.id)) === selStatus.value;
        }) || activeEsSchema.statuses[0];
        const reqBits = [];
        const minLen = Number(activeEsSchema.comment_minimum_length || 0);
        if (selected && (selected.require_comment || activeEsSchema.require_comment)) {
          reqBits.push(minLen > 0 ? ("Comment required (min " + minLen + " chars)") : "Comment required");
        } else if (minLen > 0) {
          reqBits.push("Comment min " + minLen + " chars");
        }
        if (selected && selected.require_owner) reqBits.push("Owner required");
        if (activeEsSchema.require_disposition) reqBits.push("Disposition required");
        if (activeEsSchema.error && String(activeEsSchema.source || "") !== "live") {
          reqBits.push("Sync warning: " + String(activeEsSchema.error));
        }
        const suffix = reqBits.length ? (" [" + reqBits.join(" • ") + "]") : "";
        ctxInfo.textContent = "Context Rule: " + String((selected && (selected.description || selected.contextRule)) || "Splunk ES notable status update.") + suffix;
      }
      selStatus.addEventListener("change", syncEsStatusCtx);
      syncEsStatusCtx();
      return;
    }

    if (primary.source === "S1") {
      const banner = document.createElement("div");
      banner.className = "guardrail-s1-banner";
      const bHead = document.createElement("div");
      bHead.style.display = "flex";
      bHead.style.justifyContent = "space-between";
      bHead.style.alignItems = "center";
      const bStrong = document.createElement("strong");
      bStrong.style.color = "var(--danger-bright)";
      bStrong.textContent = "SENTINELONE CASE CLOSEOUT ONLY — ENDPOINT AGENT CONTROL STRICTLY DISABLED";
      const bPill = document.createElement("span");
      bPill.className = "sev-pill sev-Critical";
      bPill.textContent = "NO AGENT CONTROL";
      bHead.appendChild(bStrong);
      bHead.appendChild(bPill);

      const lockedRow = document.createElement("div");
      lockedRow.className = "locked-agent-actions";
      for (const lbl of ["Network Isolate", "Process Mitigation", "Rollback Endpoint", "Host Reboot / Shell", "Decommission Agent"]) {
        const pill = document.createElement("span");
        pill.className = "locked-pill";
        pill.textContent = "LOCKED: " + lbl;
        lockedRow.appendChild(pill);
      }
      banner.appendChild(bHead);
      banner.appendChild(lockedRow);
      wrap.appendChild(banner);

      const row = document.createElement("div");
      row.className = "form-2col";
      row.style.marginTop = "8px";

      const gSt = document.createElement("div");
      gSt.className = "field-group";
      const lSt = document.createElement("label");
      lSt.className = "field-label";
      lSt.textContent = "Incident Status (incidentStatus)";
      const selSt = document.createElement("select");
      selSt.id = "s1CloseStatus";
      selSt.className = "select";
      for (const [val, txt] of [["resolved", "resolved (Close S1 Case)"], ["in_progress", "in_progress"], ["unresolved", "unresolved"]]) {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = txt;
        if (val === "resolved") opt.selected = true;
        selSt.appendChild(opt);
      }
      gSt.appendChild(lSt);
      gSt.appendChild(selSt);

      const gVer = document.createElement("div");
      gVer.className = "field-group";
      const lVer = document.createElement("label");
      lVer.className = "field-label";
      lVer.textContent = "Analyst Verdict (analystVerdict)";
      const selVer = document.createElement("select");
      selVer.id = "s1CloseVerdict";
      selVer.className = "select";
      for (const v of ["true_positive", "false_positive", "suspicious", "undefined"]) {
        const opt = document.createElement("option");
        opt.value = v;
        opt.textContent = v;
        if (primary.verdict === "Benign" && v === "false_positive") opt.selected = true;
        else if (primary.verdict === "Suspicious" && v === "suspicious") opt.selected = true;
        else if (primary.verdict === "Malicious" && v === "true_positive") opt.selected = true;
        selVer.appendChild(opt);
      }
      gVer.appendChild(lVer);
      gVer.appendChild(selVer);

      row.appendChild(gSt);
      row.appendChild(gVer);
      wrap.appendChild(row);
      return;
    }

    // Recorded Future (playbook | classic | case)
    const rfKind = detectRfKind(primary);
    const rfCard = document.createElement("div");
    rfCard.className = "rf-context-card";
    const rfTitle = document.createElement("strong");
    rfTitle.style.color = "var(--cyan)";
    rfTitle.textContent = "Recorded Future Closeout (" + rfKind.toUpperCase() + ")";
    rfCard.appendChild(rfTitle);
    wrap.appendChild(rfCard);

    const row = document.createElement("div");
    row.className = "form-2col";
    row.style.marginTop = "8px";

    const gStatus = document.createElement("div");
    gStatus.className = "field-group";
    const lStatus = document.createElement("label");
    lStatus.className = "field-label";
    lStatus.textContent = rfKind === "case" ? "Case Status" : "Alert / Playbook Status";
    const selStatus = document.createElement("select");
    selStatus.id = "rfCloseStatus";
    selStatus.className = "select";
    const statusOpts = rfKind === "playbook"
      ? ["Resolved", "Dismissed", "InProgress", "New"]
      : (rfKind === "case" ? ["Resolved", "Dismissed", "InProgress", "New"] : ["Resolved", "Dismissed", "Pending", "New"]);
    for (const st of statusOpts) {
      const opt = document.createElement("option");
      opt.value = st;
      opt.textContent = st;
      selStatus.appendChild(opt);
    }
    gStatus.appendChild(lStatus);
    gStatus.appendChild(selStatus);
    row.appendChild(gStatus);

    if (rfKind === "playbook") {
      const gPrio = document.createElement("div");
      gPrio.className = "field-group";
      const lPrio = document.createElement("label");
      lPrio.className = "field-label";
      lPrio.textContent = "Playbook Priority";
      const selPrio = document.createElement("select");
      selPrio.id = "rfPlaybookPriority";
      selPrio.className = "select";
      for (const p of ["Moderate", "High", "Informational"]) {
        const opt = document.createElement("option");
        opt.value = p;
        opt.textContent = p;
        selPrio.appendChild(opt);
      }
      gPrio.appendChild(lPrio);
      gPrio.appendChild(selPrio);
      row.appendChild(gPrio);

      const row2 = document.createElement("div");
      row2.className = "form-2col";
      row2.style.marginTop = "8px";
      const gReopen = document.createElement("div");
      gReopen.className = "field-group";
      const lReopen = document.createElement("label");
      lReopen.className = "field-label";
      lReopen.textContent = "Reopen Strategy";
      const selReopen = document.createElement("select");
      selReopen.id = "rfReopenStrategy";
      selReopen.className = "select";
      for (const r of ["SignificantUpdates", "Never", "AllUpdates"]) {
        const opt = document.createElement("option");
        opt.value = r;
        opt.textContent = r;
        selReopen.appendChild(opt);
      }
      gReopen.appendChild(lReopen);
      gReopen.appendChild(selReopen);
      row2.appendChild(gReopen);
      wrap.appendChild(row);
      wrap.appendChild(row2);
    } else {
      wrap.appendChild(row);
    }
  }

  function selectedOptionText(sel) {
    if (!sel || sel.selectedIndex < 0 || !sel.options || !sel.options[sel.selectedIndex]) return "";
    return String(sel.options[sel.selectedIndex].text || sel.value || "").trim();
  }

  function collectSelectedClosingContext() {
    const bits = [];
    const dispSel = document.getElementById("esCloseDisposition");
    const stSel = document.getElementById("esCloseStatus");
    const s1Ver = document.getElementById("s1CloseVerdict");
    const s1Inc = document.getElementById("s1CloseStatus");
    const rfSt = document.getElementById("rfCloseStatus");
    if (stSel && stSel.value) bits.push("Target ES Status: " + selectedOptionText(stSel));
    if (dispSel && dispSel.value) bits.push("Selected ES Disposition: " + selectedOptionText(dispSel));
    if (s1Ver && s1Ver.value) bits.push("Selected S1 Verdict: " + selectedOptionText(s1Ver));
    if (s1Inc && s1Inc.value) bits.push("Selected S1 Status: " + selectedOptionText(s1Inc));
    if (rfSt && rfSt.value) bits.push("Selected RF Status: " + selectedOptionText(rfSt));
    return bits.join(" | ");
  }

  async function streamTemplateNote(templatePrimary, templateFallback, targetCallback, opts) {
    if (shell && shell.isKillSwitchActive()) {
      shell.showToast("Blocked: AI Kill Switch is engaged.");
      return;
    }
    const primary = closingTargetItems[0];
    if (!primary) return;
    const o = opts || {};
    const analystInp = document.getElementById("cmAnalystActionsInput");
    const analystActions = String(o.analystActions != null ? o.analystActions : (analystInp ? analystInp.value : "")).trim();
    const regenerateReason = String(o.regenerateReason || "").trim();

    let templatesAvail = [];
    try {
      const mData = await API.apiFetch("/api/ai/models");
      templatesAvail = Array.isArray(mData.templates) ? mData.templates.map(function (t) { return t.id; }) : [];
    } catch (_err) {}

    const chosenTemplate = templatesAvail.includes(templatePrimary) ? templatePrimary : templateFallback;
    let detObj = detailsCacheByKey.get(primary.event_key);
    if (!detObj) {
      try {
        detObj = await loadQueueDetail(primary, { refresh: false });
      } catch (_detErr) {}
    }
    let context = buildRichEventContext(primary, detObj);
    const validPanels = (panelsByEventKey.get(primary.event_key) || []).filter(function (p) {
      return p && !p._pending && p.status !== "error" && String(p.answer_markdown || "").trim();
    });
    const hasVerifiedAiTriage = validPanels.length > 0;
    if (hasVerifiedAiTriage) {
      const latestPanel = validPanels[validPanels.length - 1];
      const toolNames = Array.isArray(latestPanel.tool_calls)
        ? latestPanel.tool_calls.map(function (t) {
            return (t && (t.tool || t.tool_name || t.name)) ? (t.tool || t.tool_name || t.name) : "";
          }).filter(Boolean)
        : [];
      const triageParts = [
        "--- Verified Prior AI Triage Output (" + (latestPanel.mode || "triage") + ") ---",
        toolNames.length ? ("Tools queried: " + toolNames.join(", ")) : "Tools queried: none",
        String(latestPanel.answer_markdown || "").trim().slice(0, 2200),
      ];
      context = context + "\n\n" + triageParts.join("\n");
    }

    const closingSelTxt = collectSelectedClosingContext();
    const promptParts = [
      "Draft closing output for " + primary.native_id + " (" + primary.rule + ").",
      "Only state containment or remediation actions if explicitly listed under analyst actions below.",
      hasVerifiedAiTriage
        ? "AI Triage Status: Verified prior AI triage findings are included in the attached context. Cite ONLY facts present in the event context, verified prior triage findings, or analyst actions below."
        : "AI Triage Status: No prior AI investigation or cross-tool log query has been run on this finding yet. Base the note ONLY on the attached alert metadata, cached platform notes, and analyst actions below; NEVER invent or claim unverified Splunk, EDR, or Recorded Future log searches or counts.",
    ];
    if (closingSelTxt) promptParts.push("Analyst closing selections: " + closingSelTxt + ".");
    if (analystActions) promptParts.push("What the analyst actually did / verified: " + analystActions);
    if (regenerateReason) promptParts.push("Reason for regenerating note: " + regenerateReason);

    const enableTools = o.enableTools === true;
    const mode = enableTools ? "full_investigation" : "ask_only";

    let collected = "";
    try {
      await API.streamSSEPost("/api/ai/chat/stream", {
        prompt: promptParts.join("\n"),
        attached_context: context,
        attached_title: primary.rule,
        analyst_actions: analystActions,
        regenerate_reason: regenerateReason,
        session_id: "closemodal::" + primary.event_key,
        template: chosenTemplate,
        enable_tools: enableTools,
        mode: mode,
      }, {
        on_phase: function (ev) {
          if (ev && ev.reset_stream) {
            collected = "";
            targetCallback("", false);
          }
        },
        on_token: function (ev) {
          const tok = ev && ev.token ? String(ev.token) : "";
          if (tok) {
            collected += tok;
            targetCallback(collected, false);
          }
        },
        on_done: function (ev) {
          const finalTxt = (ev && ev.short_note && (chosenTemplate === "concise_ticket_note" || chosenTemplate === "draft_closing_note"))
            ? String(ev.short_note)
            : (ev && ev.content ? String(ev.content) : collected);
          if (finalTxt) {
            primary.shortNote = finalTxt;
            targetCallback(finalTxt, true);
          } else if (shell) {
            shell.showToast("AI returned an empty note — enter or refine analyst details manually.");
          }
        },
        on_error: function (ev) {
          const msg = (ev && ev.error) ? String(ev.error) : "AI request failed";
          if (shell) shell.showToast("AI note generation failed: " + msg);
        },
      });
    } catch (err) {
      if (shell) shell.showToast("AI note generation failed: " + (err ? err.message : "Error"));
    }
  }

  function triggerCloseNoteGeneration(regenReason) {
    const primary = closingTargetItems[0];
    const targetEventKey = primary ? primary.event_key : "";
    const ta = document.getElementById("cmTicketNote");
    const regenBtn = document.getElementById("cmRegenNoteBtn");
    if (regenBtn) {
      regenBtn.dataset.generating = "1";
      regenBtn.disabled = true;
      syncGenerateNoteButtonLabel();
    }
    streamTemplateNote("concise_ticket_note", "draft_closing_note", function (txt, isDone) {
      if (targetEventKey && !isCloseModalOpenFor(targetEventKey)) return;
      if (ta && txt) ta.value = txt;
      updateNoteLineBadge();
      if (isDone && regenBtn) {
        delete regenBtn.dataset.generating;
        regenBtn.disabled = false;
        syncGenerateNoteButtonLabel();
      }
    }, { regenerateReason: regenReason || "", enableTools: false }).finally(function () {
      if (regenBtn) {
        delete regenBtn.dataset.generating;
        regenBtn.disabled = false;
        syncGenerateNoteButtonLabel();
      }
    });
  }

  async function runCloseModalDetailedInvestigation(item, opts) {
    const primary = item || closingTargetItems[0];
    if (!primary) return null;
    if (shell && shell.isKillSwitchActive()) {
      shell.showToast("Blocked: AI Kill Switch is engaged.");
      return null;
    }
    const chatId = getActiveChatId(primary.event_key);
    const chatTitle = getChatTitleForEvent(primary.event_key, chatId);
    if (isChatBusy(primary.event_key, chatId)) {
      if (shell) shell.showToast("AI investigation already running in '" + chatTitle + "' for " + primary.native_id + " — please wait.");
      return null;
    }

    const analystInp = document.getElementById("cmAnalystActionsInput");
    const analystActions = analystInp ? analystInp.value.trim() : "";
    const closingSelTxt = collectSelectedClosingContext();
    const qParts = [
      "Perform a thorough READ-ONLY full investigation and generate a Detailed Incident Report for " + primary.native_id + " (" + primary.rule + ").",
      "Use available read-only tools (local DB history/IOCs, Splunk SPL, SentinelOne, Recorded Future, OSINT) to verify telemetry and corroborate indicators. Cite only observed evidence and do not claim unexecuted containment.",
    ];
    if (closingSelTxt) qParts.push("Analyst closing selections: " + closingSelTxt + ".");

    const st = {
      eventKey: primary.event_key,
      chatId: chatId,
      running: true,
      loaded: false,
      markdown: "",
      thinking: [],
      tools: [],
      error: "",
      model: "",
      provider: "",
    };
    closeModalDetailedByKey.set(primary.event_key, st);
    const wrap = document.getElementById("cmDetailedReportWrap");
    if (wrap) wrap.classList.add("open");
    renderCloseModalDetailedReport();

    const res = await runEventInvestigation(
      primary,
      "full_investigation",
      qParts.join("\n"),
      chatId,
      {
        openPopout: false,
        focusDetails: false,
        template: "detailed_incident_report",
        analystActions: analystActions,
      }
    );

    st.running = false;
    if (res && res.result && res.result.status !== "error" && res.result.status !== "cancelled") {
      st.loaded = true;
      st.markdown = String(res.result.answer_markdown || "");
      if (Array.isArray(res.result.tool_calls)) st.tools = res.result.tool_calls;
      if (Array.isArray(res.result.thinking_steps) && res.result.thinking_steps.length > 0) {
        st.thinking = res.result.thinking_steps;
      }
      st.model = String(res.result.model || res.result.provider || "");
      st.provider = String(res.result.provider || "");
      st.error = "";
    } else {
      st.loaded = false;
      st.error = String(
        (res && res.result && (res.result.error || res.result.answer_markdown))
        || "Detailed investigation failed or was cancelled."
      );
    }

    if (isCloseModalOpenFor(primary.event_key)) {
      renderCloseModalDetailedReport();
    } else {
      syncDetailedReportButtonLabel();
    }
    return res;
  }

  async function submitCloseModal() {
    if (closingInFlight || closingTargetItems.length === 0) return;
    const bulkErr = validateBulkTargetItems(closingTargetItems);
    if (bulkErr) {
      if (shell) shell.showToast(bulkErr);
      return;
    }
    closingInFlight = true;
    const primary = closingTargetItems[0];
    const ta = document.getElementById("cmTicketNote");
    const note = ta ? ta.value.trim() : "";
    const submitBtn = document.getElementById("cmSubmitBtn");
    if (submitBtn) submitBtn.disabled = true;

    const isDry = shell ? shell.isDryRun() : false;
    const targetIds = closingTargetItems.map(function (it) { return it.native_id; });

    try {
      let res = null;
      const primaryInstId = getItemInstanceId(primary) || undefined;
      if (primary.source === "SPLUNK") {
        const statusVal = (document.getElementById("esCloseStatus") || {}).value || "5";
        const dispVal = (document.getElementById("esCloseDisposition") || {}).value || "disposition:6";
        const ownerVal = (document.getElementById("esOwner") || {}).value || "soc_analyst";
        const condVal = (document.getElementById("esCondInput") || {}).value || "";
        const esGroups = groupItemsByInstance(closingTargetItems);
        const esResults = [];
        const esDryBatches = [];

        for (const esGrp of esGroups) {
          const grpInstId = esGrp.instanceId || primaryInstId;
          const grpIds = esGrp.items.map(function (it) { return it.native_id; });
          let grpRes = null;
          try {
            grpRes = await API.apiFetch("/api/splunk-es/action", {
              method: "POST",
              body: {
                record_ids: grpIds,
                event_key: esGrp.items.length === 1 ? esGrp.items[0].event_key : undefined,
                status: statusVal,
                disposition: dispVal,
                owner: ownerVal,
                comment: note,
                custom_field_value: condVal,
                create_investigation_note: true,
                instance_id: grpInstId,
                double_confirmed: true,
                dry_run: isDry,
              },
            });
          } catch (err) {
            if (err && (err.status === 404 || err.status === 405)) {
              for (const esItem of esGrp.items) {
                grpRes = await API.apiFetch("/api/splunk-es/triage", {
                  method: "POST",
                  body: {
                    event_id: esItem.native_id,
                    event_key: esItem.event_key,
                    status: statusVal,
                    owner: ownerVal,
                    comment: note,
                    instance_id: getItemInstanceId(esItem) || grpInstId,
                    double_confirmed: true,
                  },
                });
              }
            } else {
              throw err;
            }
          }
          if (isDry && grpRes && grpRes.dry_run) {
            esDryBatches.push(grpRes);
          } else {
            for (const esItem of esGrp.items) {
              esResults.push({ id: esItem.native_id, instance_id: grpInstId, response: grpRes });
            }
            res = grpRes;
          }
        }
        if (isDry && esDryBatches.length > 0) {
          res = esDryBatches.length === 1
            ? esDryBatches[0]
            : { ok: true, dry_run: true, batches: esDryBatches };
        } else if (esGroups.length > 1) {
          res = { ok: true, dry_run: false, count: esResults.length, results: esResults };
        }
      } else if (primary.source === "S1") {
        const s1Status = (document.getElementById("s1CloseStatus") || {}).value || "resolved";
        const s1Verdict = (document.getElementById("s1CloseVerdict") || {}).value || "true_positive";
        const targetType = getS1TargetType(primary);
        const s1Groups = groupItemsByInstance(closingTargetItems);
        const s1Results = [];
        const s1DryBatches = [];

        for (const s1Grp of s1Groups) {
          const grpInstId = s1Grp.instanceId || primaryInstId;
          const grpIds = s1Grp.items.map(function (it) { return it.native_id; });
          const singleEventKey = s1Grp.items.length === 1 ? s1Grp.items[0].event_key : undefined;
          let grpRes = null;
          try {
            grpRes = await API.apiFetch("/api/sentinelone/action", {
              method: "POST",
              body: {
                action: "close_case",
                target_type: targetType,
                ids: grpIds,
                event_key: singleEventKey,
                verdict: s1Verdict,
                status: s1Status,
                note: note,
                instance_id: grpInstId,
                double_confirmed: true,
                dry_run: isDry,
              },
            });
          } catch (err) {
            const isUnsupportedCloseCase = Boolean(
              err && (
                err.status === 404 ||
                (err.status === 400 && /unsupported/i.test(String(err.message || "")))
              )
            );
            if (isUnsupportedCloseCase) {
              const verdictAction = targetType === "cloud_alert" ? "update_cloud_alert_verdict" : "update_threat_verdict";
              const statusAction = targetType === "cloud_alert" ? "update_cloud_alert_status" : "update_threat_status";
              await API.apiFetch("/api/sentinelone/action", {
                method: "POST",
                body: {
                  action: verdictAction,
                  ids: grpIds,
                  event_key: singleEventKey,
                  verdict: s1Verdict,
                  instance_id: grpInstId,
                  double_confirmed: true,
                  dry_run: isDry,
                },
              });
              grpRes = await API.apiFetch("/api/sentinelone/action", {
                method: "POST",
                body: {
                  action: statusAction,
                  ids: grpIds,
                  event_key: singleEventKey,
                  status: s1Status,
                  instance_id: grpInstId,
                  double_confirmed: true,
                  dry_run: isDry,
                },
              });
            } else {
              throw err;
            }
          }
          if (isDry && grpRes && grpRes.dry_run) {
            s1DryBatches.push(grpRes);
          } else {
            for (const s1Item of s1Grp.items) {
              s1Results.push({ id: s1Item.native_id, instance_id: grpInstId, response: grpRes });
            }
            res = grpRes;
          }
        }
        if (isDry && s1DryBatches.length > 0) {
          res = s1DryBatches.length === 1
            ? s1DryBatches[0]
            : {
                ok: true,
                dry_run: true,
                target_type: targetType,
                planned_calls: s1DryBatches.reduce(function (acc, b) {
                  return acc.concat(Array.isArray(b.planned_calls) ? b.planned_calls : []);
                }, []),
              };
        } else if (s1Groups.length > 1) {
          res = { ok: true, dry_run: false, count: s1Results.length, results: s1Results };
        }
      } else {
        const rfStatus = (document.getElementById("rfCloseStatus") || {}).value || "Resolved";
        const rfPrio = (document.getElementById("rfPlaybookPriority") || {}).value || "Moderate";
        const rfReopen = (document.getElementById("rfReopenStrategy") || {}).value || "SignificantUpdates";
        const rfResults = [];

        try {
          for (const item of closingTargetItems) {
            const itemKind = detectRfKind(item);
            const itemInstId = getItemInstanceId(item) || primaryInstId;
            const itemRes = await API.apiFetch("/api/rf/alerts/close", {
              method: "POST",
              body: {
                alert_kind: itemKind,
                id: item.native_id,
                event_key: item.event_key,
                category: item.category || undefined,
                status: rfStatus,
                priority: itemKind === "playbook" ? rfPrio : undefined,
                reopen: itemKind === "playbook" ? rfReopen : undefined,
                note: note,
                instance_id: itemInstId,
                double_confirmed: true,
                dry_run: isDry,
              },
            });
            rfResults.push({
              id: item.native_id,
              alert_kind: itemKind,
              response: itemRes,
            });
          }
        } catch (err) {
          if (err && (err.status === 404 || err.status === 405)) {
            throw new Error("RF closeout endpoint (/api/rf/alerts/close) is unavailable (HTTP " + err.status + ").");
          }
          throw err;
        }

        if (rfResults.length === 1) {
          res = rfResults[0].response;
        } else {
          const anyDry = isDry || rfResults.some(function (entry) {
            return Boolean(entry.response && entry.response.dry_run);
          });
          if (anyDry) {
            res = {
              ok: true,
              dry_run: true,
              count: rfResults.length,
              planned_endpoint: "/api/rf/alerts/close",
              planned_calls: rfResults,
            };
          } else {
            res = {
              ok: true,
              dry_run: false,
              count: rfResults.length,
              results: rfResults,
            };
          }
        }
      }

      const learnChk = document.getElementById("cmProposeLearning");
      if (learnChk && learnChk.checked) {
        try {
          const disp = primary.verdict === "Benign"
            ? "good"
            : (primary.verdict === "Malicious" ? "bad" : "fact");
          await API.apiFetch("/api/knowledge/learn", {
            method: "POST",
            body: {
              note: (note.split(/\r?\n/)[0] || primary.rule) + " (" + primary.source + " " + primary.tenant + " host " + primary.host + ")",
              content: (note || primary.rule) + " Verified during closure of " + primary.source + " finding " + primary.native_id + " (" + primary.tenant + ").",
              context: "Source: " + primary.source + " | Tenant: " + primary.tenant + " | Host: " + primary.host + " | Verdict: " + primary.verdict,
              disposition: disp,
              category: primary.verdict === "Benign" ? "benign_tool" : "takeaway",
              ai_enrich: true,
            },
          });
        } catch (_ignored) {}
      }

      if (res && res.dry_run) {
        renderDryRunState(res);
        if (shell) shell.showToast("[DRY-RUN] Preview generated — no external console mutated");
        return;
      }

      for (const item of closingTargetItems) {
        item.shortNote = note;
        detailsCacheByKey.delete(item.event_key);
        let itemResp = res;
        if (res && Array.isArray(res.results)) {
          const foundRes = res.results.find(function (r) {
            return r && String(r.id || "") === String(item.native_id || "");
          });
          if (foundRes && foundRes.response) itemResp = foundRes.response;
        }
        if (itemResp && Array.isArray(itemResp.cached_notes) && itemResp.cached_notes.length > 0) {
          item.notes = itemResp.cached_notes.slice();
          item.notesCount = Number(
            itemResp.cached_notes_count != null ? itemResp.cached_notes_count : item.notes.length
          ) || item.notes.length;
          item.latestNote = String(itemResp.cached_latest_note || "");
        }
        let isClosedAction = true;
        let displayStatus = "Closed (" + item.source + ")";
        if (primary.source === "SPLUNK") {
          const stSel = document.getElementById("esCloseStatus");
          const chosenVal = stSel ? String(stSel.value || "5") : "5";
          const stMeta = (activeEsSchema && Array.isArray(activeEsSchema.statuses))
            ? activeEsSchema.statuses.find(function (x) {
                return String(x.code != null ? x.code : (x.value != null ? x.value : x.id)) === chosenVal;
              })
            : null;
          isClosedAction = stMeta
            ? Boolean(stMeta.is_closed != null ? stMeta.is_closed : /^(4|5|resolved|closed|dismissed)$/i.test(String(stMeta.label || chosenVal)))
            : /^(4|5|resolved|closed|dismissed)$/i.test(chosenVal);
          displayStatus = (stMeta && stMeta.label) ? String(stMeta.label) : selectedOptionText(stSel) || displayStatus;
        } else if (primary.source === "S1") {
          const s1Sel = document.getElementById("s1CloseStatus");
          const s1VerdSel = document.getElementById("s1CloseVerdict");
          const chosenS1 = s1Sel ? String(s1Sel.value || "resolved").toLowerCase() : "resolved";
          const chosenS1Verdict = s1VerdSel ? String(s1VerdSel.value || "true_positive").toLowerCase() : "true_positive";
          isClosedAction = chosenS1 === "resolved";
          displayStatus = chosenS1 === "in_progress" ? "In Progress" : (chosenS1 === "unresolved" ? "Unresolved" : "Resolved");
          if (item.raw && typeof item.raw === "object") {
            const isCloudItem = getS1TargetType(item) === "cloud_alert";
            const storedStatus = isCloudItem ? chosenS1.toUpperCase() : chosenS1;
            const storedVerdict = isCloudItem ? chosenS1Verdict.toUpperCase() : chosenS1Verdict;
            item.raw.status = chosenS1;
            item.raw.status_label = chosenS1;
            item.raw.incidentStatus = storedStatus;
            item.raw.analystVerdict = storedVerdict;
            const subKey = isCloudItem ? "alertInfo" : "threatInfo";
            if (item.raw[subKey] && typeof item.raw[subKey] === "object") {
              item.raw[subKey].incidentStatus = storedStatus;
              item.raw[subKey].analystVerdict = storedVerdict;
            }
            if (item.raw.raw && typeof item.raw.raw === "object") {
              item.raw.raw.incidentStatus = storedStatus;
              item.raw.raw.analystVerdict = storedVerdict;
              item.raw.raw.status = chosenS1;
              if (item.raw.raw[subKey] && typeof item.raw.raw[subKey] === "object") {
                item.raw.raw[subKey].incidentStatus = storedStatus;
                item.raw.raw[subKey].analystVerdict = storedVerdict;
              }
            }
          }
        } else {
          const rfSel = document.getElementById("rfCloseStatus");
          const chosenRf = rfSel ? String(rfSel.value || "Resolved") : "Resolved";
          isClosedAction = /^(resolved|dismissed|closed|flag for tuning)$/i.test(chosenRf);
          displayStatus = chosenRf;
        }
        item.lifecycle = isClosedAction ? "CLOSED" : "OPEN";
        item.platformStatus = displayStatus;
      }
      const anyStillOpen = closingTargetItems.some(function (it) { return it.lifecycle !== "CLOSED"; });
      for (const item of closingTargetItems) {
        checkedItemIds.delete(item.id);
      }
      if (shell) {
        shell.setQueueItems(queueItems);
        shell.showToast((anyStillOpen ? "Updated " : "Closed ") + targetIds.length + " finding(s) in " + primary.source);
      }
      closeModal();
      renderQueue();
      if (detailsDrawerOpen && focusedItemId) {
        const focusedClosed = queueItems.find(function (it) { return it.id === focusedItemId; });
        if (focusedClosed) loadQueueDetail(focusedClosed, { refresh: true });
      }
    } catch (err) {
      if (shell) shell.showToast("Closeout failed: " + err.message);
      _handlePersonalCredError(err, {
        actionLabel: "Closing " + primary.source,
        onRetry: submitCloseModal,
      });
    } finally {
      closingInFlight = false;
      if (submitBtn) submitBtn.disabled = false;
    }
  }

  function initSplitDrag() {
    const gutter = document.getElementById("splitGutter");
    const left = document.getElementById("leftQueuePane");
    const container = document.getElementById("workspaceSplit");
    if (!gutter || !left || !container) return;

    let dragging = false;
    gutter.addEventListener("mousedown", function (ev) {
      dragging = true;
      ev.preventDefault();
    });
    window.addEventListener("mousemove", function (ev) {
      if (!dragging) return;
      const rect = container.getBoundingClientRect();
      if (!rect.width) return;
      const pct = Math.max(38, Math.min(72, ((ev.clientX - rect.left) / rect.width) * 100));
      left.style.flex = "0 0 " + pct.toFixed(1) + "%";
    });
    window.addEventListener("mouseup", function () {
      dragging = false;
    });
  }

  function bindEvents() {
    const toggleMap = {
      "qToggle-SPLUNK": "SPLUNK",
      "qToggle-S1": "S1",
      "qToggle-RF": "RF",
    };
    for (const [btnId, src] of Object.entries(toggleMap)) {
      const btn = document.getElementById(btnId);
      if (btn) {
        btn.addEventListener("click", function () {
          queueSources[src] = !queueSources[src];
          renderQueue();
          if (queueSources[src]) {
            syncMissingEnabledSources();
          }
        });
      }
    }

    const esS1Btn = document.getElementById("qPresetEsS1Btn");
    if (esS1Btn) {
      esS1Btn.addEventListener("click", function () {
        queueSources = { SPLUNK: true, S1: true, RF: false };
        renderQueue();
        syncMissingEnabledSources();
      });
    }
    const all3Btn = document.getElementById("qPresetAll3Btn");
    if (all3Btn) {
      all3Btn.addEventListener("click", function () {
        queueSources = { SPLUNK: true, S1: true, RF: true };
        renderQueue();
        syncMissingEnabledSources();
      });
    }

    const tfSel = document.getElementById("qTimeframe");
    const fromEl = document.getElementById("qDateFrom");
    const toEl = document.getElementById("qDateTo");
    const applyTimeBtn = document.getElementById("qApplyTimeBtn");

    function readCustomDatesFromInputs() {
      if (fromEl) customDateFrom = String(fromEl.value || "").trim();
      if (toEl) customDateTo = String(toEl.value || "").trim();
    }

    function applyCustomRangeRefresh(forceRefresh) {
      readCustomDatesFromInputs();
      if (!customDateFrom && !customDateTo) {
        if (shell) shell.showToast("Select a From or To date for Custom Range.");
        return;
      }
      if (customDateFrom && customDateTo && customDateFrom > customDateTo) {
        const swap = customDateFrom;
        customDateFrom = customDateTo;
        customDateTo = swap;
      }
      syncTimePickerUi();
      loadQueue({ refresh: Boolean(forceRefresh), live: true });
    }

    if (tfSel) {
      tfSel.addEventListener("change", function () {
        selectedTimeframe = String(tfSel.value || "last_24h") || "last_24h";
        if (selectedTimeframe === "custom") {
          readCustomDatesFromInputs();
          if (!customDateFrom && !customDateTo) {
            customDateFrom = isoDateOffsetDays(-7);
            customDateTo = isoDateOffsetDays(0);
          }
          syncTimePickerUi();
          if (shell) shell.showToast("Adjust dates and click Apply (pulls currently enabled sources only).");
          return;
        }
        syncTimePickerUi();
        loadQueue({ refresh: false });
      });
    }
    if (fromEl) {
      fromEl.addEventListener("change", function () { readCustomDatesFromInputs(); syncTimePickerUi(); });
      fromEl.addEventListener("keydown", function (ev) { if (ev.key === "Enter") applyCustomRangeRefresh(false); });
    }
    if (toEl) {
      toEl.addEventListener("change", function () { readCustomDatesFromInputs(); syncTimePickerUi(); });
      toEl.addEventListener("keydown", function (ev) { if (ev.key === "Enter") applyCustomRangeRefresh(false); });
    }
    if (applyTimeBtn) {
      applyTimeBtn.addEventListener("click", function () { applyCustomRangeRefresh(false); });
    }

    const custBtn = document.getElementById("qCustomizeTableBtn");
    if (custBtn) {
      custBtn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        setTableCustomizerOpen(!tableCustomizerOpen);
      });
    }
    document.addEventListener("click", function (ev) {
      if (!tableCustomizerOpen) return;
      const pop = document.getElementById("qTableCustomizerPopover");
      const btn = document.getElementById("qCustomizeTableBtn");
      if (pop && !pop.contains(ev.target) && (!btn || !btn.contains(ev.target))) {
        setTableCustomizerOpen(false);
      }
    });

    const refreshBtn = document.getElementById("qRefreshBtn");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", function () {
        if (selectedTimeframe === "custom") {
          applyCustomRangeRefresh(true);
          return;
        }
        loadQueue({ refresh: true, live: true });
      });
    }

    const resetBtn = document.getElementById("qResetFiltersBtn");
    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        const prevScope = currentTimeframeScopeKey();
        queueSources = { SPLUNK: true, S1: true, RF: true };
        selectedTimeframe = "last_24h";
        customDateFrom = "";
        customDateTo = "";
        ["qSearch", "qTenant", "qSeverity", "qStateFilter", "qVerdict"].forEach(function (id, i) {
          const el = document.getElementById(id);
          if (el) el.value = i === 0 ? "" : "ALL";
        });
        syncTimePickerUi();
        renderQueue();
        if (prevScope !== currentTimeframeScopeKey()) {
          loadQueue({ refresh: false });
        } else {
          syncMissingEnabledSources();
        }
      });
    }

    for (const [id, evName] of [["qSearch", "input"], ["qTenant", "change"], ["qSeverity", "change"], ["qStateFilter", "change"], ["qVerdict", "change"]]) {
      const el = document.getElementById(id);
      if (el) el.addEventListener(evName, renderQueue);
    }
    const qSearchInp = document.getElementById("qSearch");
    if (qSearchInp && window.SOCLensChatCommon && typeof window.SOCLensChatCommon.attachAutoRefangPaste === "function") {
      window.SOCLensChatCommon.attachAutoRefangPaste(qSearchInp);
    }
    setupQueueSavedPresetsBar();

    const masterChk = document.getElementById("qMasterCheck");
    if (masterChk) {
      masterChk.addEventListener("change", function () {
        const rows = getFilteredItems();
        for (const a of rows) {
          if (masterChk.checked) checkedItemIds.add(a.id);
          else checkedItemIds.delete(a.id);
        }
        renderQueue();
      });
    }

    const bulkBtn = document.getElementById("bulkCloseBtn");
    if (bulkBtn) {
      bulkBtn.addEventListener("click", function () {
        if (checkedItemIds.size > 0) {
          const selected = Array.from(checkedItemIds).map(function (id) {
            return queueItems.find(function (it) { return it.id === id; })
              || (shell ? shell.findQueueItem(id) : null);
          }).filter(Boolean);
          const bulkErr = validateBulkTargetItems(selected);
          if (bulkErr) {
            if (shell) shell.showToast(bulkErr);
            return;
          }
          openCloseModal(null, selected);
        } else {
          openCloseModal(getFocusedItem());
        }
      });
    }

    const openFreeBtn = document.getElementById("qOpenFreeChatBtn");
    if (openFreeBtn) {
      openFreeBtn.addEventListener("click", function () {
        const cur = getExplicitFocusedItem() || getFocusedItem();
        closeChatPopout();
        if (!shell) return;
        if (cur) {
          const ents = (cur.entities && cur.entities.length > 0)
            ? (" | Entities: " + cur.entities.slice(0, 5).join(", "))
            : "";
          const prompt = "Investigate " + cur.native_id + " (" + cur.source + " • " + cur.rule + " on " + cur.host + ents + ") across connected 7-day telemetry.";
          shell.switchView("free-chat", {
            prompt: prompt,
            autoRun: false,
            newThread: true,
            threadTitle: (cur.native_id + " • " + cur.source).slice(0, 80),
          });
        } else {
          shell.switchView("free-chat", { newThread: true });
        }
      });
    }

    const openPopBtn = document.getElementById("qOpenChatPopoutBtn");
    if (openPopBtn) {
      openPopBtn.addEventListener("click", function () {
        toggleChatPopout(getExplicitFocusedItem());
      });
    }

    const qdPopBtn = document.getElementById("qdPopoutChatBtn");
    if (qdPopBtn) {
      qdPopBtn.addEventListener("click", function () {
        openChatPopout(getExplicitFocusedItem() || getFocusedItem());
      });
    }

    const qdTriageBtn = document.getElementById("qdTriageBtn");
    if (qdTriageBtn) {
      qdTriageBtn.addEventListener("click", function () {
        const cur = getExplicitFocusedItem() || getFocusedItem();
        if (cur) triageQueueItem(cur);
      });
    }

    const qRunTriageBtn = document.getElementById("qRunTriageBtn");
    if (qRunTriageBtn) {
      qRunTriageBtn.addEventListener("click", function () {
        const cur = getFocusedItem();
        if (cur) triageQueueItem(cur);
      });
    }

    const qMsAuthBtn = document.getElementById("qMsAuthBtn");
    if (qMsAuthBtn && API.microsoftAuth) {
      qMsAuthBtn.addEventListener("click", function () {
        API.microsoftAuth.openSignInModal({
          provider: activeQueueAiProvider || "copilot_studio",
          shell: shell,
          onAuthenticated: function () {
            syncQueueMsAuthBtn();
            renderQueueChat();
            renderInspector();
          },
        });
      });
    }

    if (typeof API.onStreamEvent === "function") {
      API.onStreamEvent("microsoft_auth_updated", function () {
        syncQueueMsAuthBtn();
      });
    }
    window.addEventListener("soclens:settings_updated", function () {
      syncQueueMsAuthBtn();
    });
    syncQueueMsAuthBtn();

    const qdRefreshBtn = document.getElementById("qdRefreshDetailBtn");
    if (qdRefreshBtn) {
      qdRefreshBtn.addEventListener("click", function () {
        const cur = getExplicitFocusedItem();
        if (cur) loadQueueDetail(cur, { refresh: true });
      });
    }

    const qdAssignSelfBtn = document.getElementById("qdAssignSelfBtn");
    if (qdAssignSelfBtn) {
      qdAssignSelfBtn.addEventListener("click", function () {
        const cur = getExplicitFocusedItem();
        if (cur) assignQueueItemToSelf(cur);
      });
    }

    const qdRawBtn = document.getElementById("qdRawToggleBtn");
    if (qdRawBtn) {
      qdRawBtn.addEventListener("click", function () {
        detailsRawMode = !detailsRawMode;
        renderInspector();
      });
    }

    const qdCloseBtn = document.getElementById("qdCloseBtn");
    if (qdCloseBtn) qdCloseBtn.addEventListener("click", closeDetailsDrawer);

    const qMinBtn = document.getElementById("qMinimizeChatBtn");
    if (qMinBtn) {
      qMinBtn.addEventListener("click", function () {
        chatPopoutMinimized = !chatPopoutMinimized;
        syncChatPopoutUi();
      });
    }
    const qExpBtn = document.getElementById("qExpandChatBtn");
    if (qExpBtn) {
      qExpBtn.addEventListener("click", function () {
        chatPopoutExpanded = !chatPopoutExpanded;
        chatPopoutMinimized = false;
        const win = document.getElementById("queueChatWindow");
        if (win) {
          win.style.width = "";
          win.style.height = "";
          win.style.maxWidth = "";
          win.style.maxHeight = "";
        }
        syncChatPopoutUi();
      });
    }
    const qCloseChatBtn = document.getElementById("qCloseChatPopoutBtn");
    if (qCloseChatBtn) qCloseChatBtn.addEventListener("click", closeChatPopout);
    initFloatingChatDrag();

    // Evidence screenshot zoom modal controls
    const ezBd = document.getElementById("evidenceZoomBackdrop");
    if (ezBd) {
      ezBd.addEventListener("click", function (ev) {
        if (ev.target === ezBd) closeEvidenceZoom();
      });
    }
    const ezCloseBtn = document.getElementById("ezCloseBtn");
    if (ezCloseBtn) ezCloseBtn.addEventListener("click", closeEvidenceZoom);
    const ezInBtn = document.getElementById("ezZoomInBtn");
    if (ezInBtn) ezInBtn.addEventListener("click", function () { stepEvidenceZoom(0.25); });
    const ezOutBtn = document.getElementById("ezZoomOutBtn");
    if (ezOutBtn) ezOutBtn.addEventListener("click", function () { stepEvidenceZoom(-0.25); });
    const ezFitBtn = document.getElementById("ezZoomFitBtn");
    if (ezFitBtn) ezFitBtn.addEventListener("click", function () { evidenceZoomState.scale = 0; applyEvidenceZoomUi(); });
    const ez100Btn = document.getElementById("ezZoom100Btn");
    if (ez100Btn) ez100Btn.addEventListener("click", function () { evidenceZoomState.scale = 1; applyEvidenceZoomUi(); });
    const ez200Btn = document.getElementById("ezZoom200Btn");
    if (ez200Btn) ez200Btn.addEventListener("click", function () { evidenceZoomState.scale = 2; applyEvidenceZoomUi(); });
    const ezBlurBtn = document.getElementById("ezBlurToggleBtn");
    if (ezBlurBtn) {
      ezBlurBtn.addEventListener("click", function () {
        evidenceZoomState.blurred = !evidenceZoomState.blurred;
        applyEvidenceZoomUi();
      });
    }
    const ezImg = document.getElementById("ezImage");
    if (ezImg) {
      ezImg.addEventListener("load", applyEvidenceZoomUi);
      ezImg.addEventListener("click", function () {
        evidenceZoomState.scale = evidenceZoomState.scale > 0 ? 0 : 1.5;
        applyEvidenceZoomUi();
      });
    }
    const ezStage = document.getElementById("ezStage");
    if (ezStage) {
      ezStage.addEventListener("wheel", function (ev) {
        if (!evidenceZoomState.open) return;
        ev.preventDefault();
        stepEvidenceZoom(ev.deltaY < 0 ? 0.25 : -0.25);
      }, { passive: false });
    }

    const qModeSel = document.getElementById("queueChatModeSelect");
    if (qModeSel) {
      qModeSel.value = "full_investigation";
      qModeSel.addEventListener("change", function () {
        qModeSel.dataset.userChanged = "1";
        const cur = getFocusedItem();
        if (cur && cur.event_key) {
          queueChatModeByScope.set(triageLockKey(cur.event_key, getActiveChatId(cur.event_key)), String(qModeSel.value || "full_investigation"));
        }
      });
    }

    const qChatVisBtn = document.getElementById("qChatVisibilityBtn");
    if (qChatVisBtn) {
      qChatVisBtn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        qChatVisibilityOpen = !qChatVisibilityOpen;
        syncQueueChatVisibilityUi();
      });
    }
    for (const qVisChkId of ["qChkShowThinking", "qChkShowTools", "qChkShowMatchedFindings"]) {
      const qVisChk = document.getElementById(qVisChkId);
      if (qVisChk) qVisChk.addEventListener("change", handleQueueVisibilityCheckboxChange);
    }

    const qChatSend = document.getElementById("queueChatSendBtn");
    if (qChatSend) qChatSend.addEventListener("click", sendQueueChat);

    const qChatStop = document.getElementById("queueChatStopBtn");
    if (qChatStop) {
      qChatStop.addEventListener("click", function () {
        const cur = getFocusedItem();
        if (!cur) return;
        stopQueueChatRun(cur.event_key, getActiveChatId(cur.event_key));
      });
    }

    const qChatInp = document.getElementById("queueChatInput");
    if (qChatInp) {
      if (window.SOCLensChatCommon && typeof window.SOCLensChatCommon.attachAutoRefangPaste === "function") {
        window.SOCLensChatCommon.attachAutoRefangPaste(qChatInp);
      }
      autoResizeQueueChatInput();
      qChatInp.addEventListener("input", function () {
        autoResizeQueueChatInput();
        const cur = getFocusedItem();
        if (cur && cur.event_key) {
          const sk = triageLockKey(cur.event_key, getActiveChatId(cur.event_key));
          const val = String(qChatInp.value || "");
          if (val) queueChatDraftByScope.set(sk, val);
          else queueChatDraftByScope.delete(sk);
        }
        if (cur && qChatInp.value.trim()) {
          emitQueueTyping(cur, getActiveChatId(cur.event_key), true);
        } else if (cur) {
          emitQueueTyping(cur, getActiveChatId(cur.event_key), false);
        }
      });
      qChatInp.addEventListener("blur", function () {
        const cur = getFocusedItem();
        if (cur) emitQueueTyping(cur, getActiveChatId(cur.event_key), false);
      });
      qChatInp.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" && !ev.shiftKey && !ev.ctrlKey && !ev.metaKey) {
          ev.preventDefault();
          sendQueueChat();
        }
      });
    }

    setupCloseModalQuickActionChips();

    // Close modal events
    const backdrop = document.getElementById("closeModalBackdrop");
    if (backdrop) {
      backdrop.addEventListener("click", function (ev) {
        if (ev.target === backdrop) closeModal();
      });
    }
    const cmCloseEsc = document.getElementById("cmCloseEscBtn");
    if (cmCloseEsc) cmCloseEsc.addEventListener("click", closeModal);
    const cmCancel = document.getElementById("cmCancelBtn");
    if (cmCancel) cmCancel.addEventListener("click", closeModal);
    const cmNote = document.getElementById("cmTicketNote");
    if (cmNote) cmNote.addEventListener("input", updateNoteLineBadge);

    const cmRegen = document.getElementById("cmRegenNoteBtn");
    if (cmRegen) {
      cmRegen.addEventListener("click", function () {
        const ta = document.getElementById("cmTicketNote");
        const hasExisting = Boolean(ta && ta.value.trim());
        if (!hasExisting) {
          hideRegenPromptBox();
          triggerCloseNoteGeneration("");
          return;
        }
        const promptBox = document.getElementById("cmRegenPromptBox");
        const reasonInp = document.getElementById("cmRegenReasonInput");
        const hint = document.getElementById("cmRegenHint");
        if (promptBox) {
          const opening = promptBox.classList.contains("sl-hidden");
          promptBox.classList.toggle("sl-hidden", !opening);
          if (hint) hint.classList.add("sl-hidden");
          if (opening && reasonInp) {
            setTimeout(function () { reasonInp.focus(); }, 10);
          }
        }
      });
    }

    function submitRegenWithReason() {
      const reasonInp = document.getElementById("cmRegenReasonInput");
      const hint = document.getElementById("cmRegenHint");
      const reason = reasonInp ? reasonInp.value.trim() : "";
      if (!reason) {
        if (hint) hint.classList.remove("sl-hidden");
        if (reasonInp) reasonInp.focus();
        return;
      }
      hideRegenPromptBox();
      triggerCloseNoteGeneration(reason);
    }

    const cmConfirmRegen = document.getElementById("cmConfirmRegenBtn");
    if (cmConfirmRegen) cmConfirmRegen.addEventListener("click", submitRegenWithReason);
    const cmCancelRegen = document.getElementById("cmCancelRegenBtn");
    if (cmCancelRegen) cmCancelRegen.addEventListener("click", hideRegenPromptBox);
    const cmRegenInp = document.getElementById("cmRegenReasonInput");
    if (cmRegenInp) {
      cmRegenInp.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") {
          ev.preventDefault();
          submitRegenWithReason();
        }
      });
    }

    const cmDet = document.getElementById("cmDetailedBtn");
    if (cmDet) {
      cmDet.addEventListener("click", function () {
        const primary = closingTargetItems[0];
        const wrap = document.getElementById("cmDetailedReportWrap");
        if (!primary || !wrap) return;
        const st = closeModalDetailedByKey.get(primary.event_key);
        if (st && st.running) return;
        if (st && st.loaded) {
          const opening = !wrap.classList.contains("open");
          wrap.classList.toggle("open", opening);
          if (opening) renderCloseModalDetailedReport();
          else syncDetailedReportButtonLabel();
          return;
        }
        runCloseModalDetailedInvestigation(primary);
      });
    }

    const cmCopy = document.getElementById("cmCopyNoteBtn");
    if (cmCopy) {
      cmCopy.addEventListener("click", function () {
        const ta = document.getElementById("cmTicketNote");
        if (shell && ta) shell.copyText(ta.value);
      });
    }

    const cmSubmit = document.getElementById("cmSubmitBtn");
    if (cmSubmit) cmSubmit.addEventListener("click", submitCloseModal);

    window.addEventListener("soclens:user_unlocked", function () {
      renderQueue();
      if (detailsDrawerOpen && focusedItemId) renderInspector();
    });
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

    const mockBadge = document.getElementById("qMockIsolationBadge");
    if (mockBadge) {
      mockBadge.classList.toggle("sl-hidden", !mockFlag);
    }
    detailsCacheByKey.clear();
    panelsByEventKey.clear();
    panelMutationEpochByKey.clear();
    queueAiRunsByScope.clear();
    queueAiRunsByEventKey.clear();
    completedUnreadQueueScopes.clear();
    localRunStartedByScope.clear();
    triagingKeys.clear();
    checkedItemIds.clear();
    pendingQueueLearnByScope.clear();
    queueLearnLoadingScopes.clear();
    queueChatDraftByScope.clear();
    queueChatModeByScope.clear();
    queueChatScrollByScope.clear();
    queueChatsByEventKey.clear();
    activeQueueChatByEventKey.clear();
    liveStatesByQueueScope.clear();
    queueItems = [];
    for (const srcKey of Object.keys(loadedScopeBySource)) {
      loadedScopeBySource[srcKey] = "";
    }
    editingQueueChatScope = "";
    currentRenderedQueueChatScope = "";
    focusedItemId = "";
    restoreQueueChatUiState("");
    syncQueueRunTimer();
    bannerDismissed = false;
    pendingCacheReload = true;
    pendingForceRefresh = true;
    loadQueueAiRuns();
    if (shell && shell.getState().activeView === "queue-chat") {
      pendingCacheReload = false;
      pendingForceRefresh = false;
      loadQueue({ refresh: true });
    } else {
      renderQueue();
      if (detailsDrawerOpen) renderInspector();
      if (chatPopoutOpen) renderQueueChat();
    }
  }

  Views.register("queue-chat", {
    title: "Queue & Closeout",
    init: function (shellApi) {
      if (initialized) return;
      initialized = true;
      shell = shellApi;
      shell.registerCloseModalHandler(openCloseModal);
      initSplitDrag();
      bindEvents();
      syncQueueChatVisibilityUi();
      syncTimePickerUi();
      loadQueue({ refresh: false });
      loadQueueAiRuns();
    },
    onShow: function (payload) {
      syncQueueChatVisibilityUi();
      loadQueueAiRuns();
      const pending = shell ? shell.consumePendingPivot("queue-chat") : null;
      const pivot = payload || pending;
      if (pivot && pivot.focusKey) {
        const item = shell ? shell.findQueueItem(pivot.focusKey) : null;
        if (item) {
          if (item.id !== focusedItemId) {
            const prevItem = getExplicitFocusedItem() || getFocusedItem();
            if (prevItem) emitQueueTyping(prevItem, getActiveChatId(prevItem.event_key), false);
            persistRenderedQueueChatUiState();
            editingQueueChatScope = "";
          }
          queueSources[item.source] = true;
          focusedItemId = item.id;
          jumpedItemId = item.id;
          detailsDrawerOpen = true;
          if (pivot.chatId) {
            activeQueueChatByEventKey.set(item.event_key, normChatId(pivot.chatId));
          }
          completedUnreadQueueScopes.delete(triageLockKey(item.event_key, getActiveChatId(item.event_key)));
          renderQueueStatusBanner();
          renderQueue();
          if (pivot.openPopout || pivot.chatId) {
            openChatPopout(item, { chatId: pivot.chatId, skipPanelReload: true });
          }
          loadFocusedPanels(item.id);
          loadQueueDetail(item);
          setTimeout(function () {
            const rowEl = document.getElementById("qrow-" + domSafeId(item.id));
            if (rowEl && typeof rowEl.scrollIntoView === "function") {
              rowEl.scrollIntoView({ behavior: "smooth", block: "center" });
            }
          }, 50);
          if (shell) shell.showToast("Focused " + item.native_id + " (" + item.source + ") in Unified Queue");
          return;
        }
      }
      const isWarming = Object.values(queueCacheStatus || {}).some(function (st) {
        return st === "warming" || st === "running" || st === "loading";
      });
      if (pendingCacheReload || queueItems.length === 0 || isWarming) {
        const force = pendingForceRefresh;
        pendingCacheReload = false;
        pendingForceRefresh = false;
        loadQueue({ refresh: force });
      } else {
        renderQueueStatusBanner();
        renderQueue();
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
    onTimezoneChange: function () {
      detailsCacheByKey.clear();
      if (initialized) {
        renderQueue();
        if (focusedItemId) {
          loadFocusedPanels(focusedItemId);
          if (detailsDrawerOpen) {
            const focused = getFocusedItem();
            if (focused) loadQueueDetail(focused);
          }
        }
      }
    },
    onChatVisibilityChange: function () {
      if (initialized) {
        syncQueueChatVisibilityUi();
        if (chatPopoutOpen) renderQueueChat();
        const primary = closingTargetItems[0];
        if (primary && isCloseModalOpenFor(primary.event_key)) {
          renderCloseModalDetailedReport();
        }
      }
    },
    onStatus: function (status) {
      if (status && typeof status.dry_run === "boolean") {
        const bd = document.getElementById("closeModalBackdrop");
        if (bd && bd.classList.contains("open")) {
          renderDryRunState(null);
        }
      }
      const mockBadge = document.getElementById("qMockIsolationBadge");
      if (mockBadge && status && typeof status.mock_isolation_active === "boolean") {
        mockBadge.classList.toggle("sl-hidden", !status.mock_isolation_active);
      }
      if (initialized && detailsDrawerOpen && focusedItemId && status) {
        const activeCreds = status.personal_credentials_active || {};
        const sig = [
          Boolean(status.user_unlocked),
          Boolean(status.runtime_user_unlocked),
          Boolean(activeCreds.splunk_es),
          Boolean(activeCreds.sentinelone),
          Boolean(activeCreds.recorded_future),
        ].join("|");
        if (sig !== _lastQueueStatusSig) {
          _lastQueueStatusSig = sig;
          renderInspector();
        }
      }
    },
    onStreamEvent: function (eventType, data) {
      if (eventType === "tool_event" && data && data.event_key && isAnyChatBusy(data.event_key)) {
        const list = panelsByEventKey.get(data.event_key) || [];
        const targetCid = data.chat_id ? normChatId(data.chat_id) : "";
        let pend = null;
        for (let i = list.length - 1; i >= 0; i--) {
          const itemP = list[i];
          if (itemP && itemP._pending && (!targetCid || normChatId(itemP.chat_id) === targetCid)) {
            pend = itemP;
            break;
          }
        }
        if (pend) {
          pend.tool_calls = pend.tool_calls || [];
          pend.tool_calls.push({ tool: data.tool || data.name || "tool", status: data.status || "called" });
          const curFocused = getFocusedItem();
          if (curFocused && curFocused.event_key === data.event_key && chatPopoutOpen) {
            renderQueueChat();
          }
          const cmDet = closeModalDetailedByKey.get(data.event_key);
          if (cmDet && cmDet.running && (!targetCid || cmDet.chatId === targetCid)) {
            cmDet.tools = pend.tool_calls.slice();
            if (isCloseModalOpenFor(data.event_key)) renderCloseModalDetailedReport();
          }
        }
      } else if (eventType === "ai_run_updated" && data) {
        const rawRun = (data.run && typeof data.run === "object") ? data.run : data;
        const rProf = rawRun && rawRun.profile_name
          ? String(rawRun.profile_name).trim()
          : (data && data.profile_name ? String(data.profile_name).trim() : "");
        if (rProf && rProf !== currentProfileName()) return;
        if (!rawRun || rawRun.scope_type !== "queue") return;
        const ek = String(rawRun.scope_id || "").trim();
        const cid = normChatId(rawRun.sub_id || "default");
        const sk = triageLockKey(ek, cid);
        if (rawRun.action === "deleted") {
          queueAiRunsByScope.delete(sk);
          completedUnreadQueueScopes.delete(sk);
          if (ek) {
            const remList = (queueAiRunsByEventKey.get(ek) || []).filter(function (x) {
              return x && normChatId(x.sub_id) !== cid;
            });
            if (remList.length > 0) queueAiRunsByEventKey.set(ek, remList);
            else queueAiRunsByEventKey.delete(ek);
          }
          syncQueueRunTimer();
          renderQueue();
          const curDel = getExplicitFocusedItem() || getFocusedItem();
          if (curDel && curDel.event_key === ek) {
            renderInspector();
            if (chatPopoutOpen) renderQueueChat();
          }
          return;
        }
        const isActiveRun = typeof rawRun.is_active === "boolean"
          ? rawRun.is_active
          : (rawRun.status === "running" || rawRun.status === "queued" || rawRun.status === "cancelling");
        const r = Object.assign({}, rawRun, { is_active: isActiveRun });
        const prev = queueAiRunsByScope.get(sk);
        const wasActive = Boolean(prev && prev.is_active);
        queueAiRunsByScope.set(sk, r);
        const curList = (queueAiRunsByEventKey.get(ek) || []).filter(function (x) {
          return x && normChatId(x.sub_id) !== cid;
        });
        if (r.is_active) curList.push(r);
        if (curList.length > 0) queueAiRunsByEventKey.set(ek, curList);
        else queueAiRunsByEventKey.delete(ek);

        const curFocused = getExplicitFocusedItem() || getFocusedItem();
        const viewingThisChat = Boolean(
          shell && shell.getState().activeView === "queue-chat"
          && chatPopoutOpen && !chatPopoutMinimized
          && curFocused && curFocused.event_key === ek
          && getActiveChatId(ek) === cid
        );
        if (r.is_active) {
          completedUnreadQueueScopes.delete(sk);
          const pList = panelsByEventKey.get(ek) || [];
          for (let i = pList.length - 1; i >= 0; i--) {
            const itemP = pList[i];
            if (itemP && itemP._pending && normChatId(itemP.chat_id) === cid) {
              if (r.phase) itemP._phase = r.phase;
              if (r.active_tool !== undefined) itemP._activeTool = r.active_tool || "";
              break;
            }
          }
          if (!triagingKeys.has(sk) && !liveStatesByQueueScope.has(sk)) {
            refreshQueueLivePresenceForScope(ek, cid);
          }
        } else {
          const liveK = queueLiveScopeKey(ek, cid);
          const curLiveList = liveStatesByQueueScope.get(liveK);
          if (Array.isArray(curLiveList) && curLiveList.length > 0) {
            liveStatesByQueueScope.set(liveK, curLiveList.filter(function (s) {
              if (!s || s.kind !== "stream") return true;
              const sRunId = (s.payload && s.payload.run_id) ? String(s.payload.run_id) : "";
              return Boolean(r.run_id && sRunId && sRunId !== String(r.run_id));
            }));
          }
          if (wasActive && r.status === "completed") {
            if (!viewingThisChat) {
              completedUnreadQueueScopes.add(sk);
            }
            if (curFocused && curFocused.event_key === ek && !triagingKeys.has(sk)) {
              loadFocusedPanels(curFocused.id);
            } else if (!triagingKeys.has(sk)) {
              refreshBackgroundQueueItemPanels(ek);
            }
          } else if (curFocused && curFocused.event_key === ek && !triagingKeys.has(sk)) {
            loadFocusedPanels(curFocused.id);
          }
        }
        syncQueueRunTimer();
        renderQueue();
        if (curFocused && curFocused.event_key === ek) {
          renderInspector();
          if (chatPopoutOpen) renderQueueChat();
        }
      } else if (eventType === "chat_live_state" && data && data.scope_type === "queue" && data.scope_id) {
        const evProf = data.profile_name ? String(data.profile_name).trim() : "";
        if (evProf && evProf !== currentProfileName()) return;
        const subId = normChatId(data.sub_id || "default");
        const sk = queueLiveScopeKey(data.scope_id, subId);
        const states = Array.isArray(data.states) ? data.states : [];
        liveStatesByQueueScope.set(sk, states);
        const myCid = getTabClientId();
        if (myCid && isChatBusy(data.scope_id, subId)) {
          const ownLive = states.find(function (s) {
            return s && s.kind === "stream" && s.client_id === myCid && s.payload && s.payload.status === "running";
          });
          if (ownLive) {
            const list = panelsByEventKey.get(data.scope_id) || [];
            for (let i = list.length - 1; i >= 0; i--) {
              const itemP = list[i];
              if (itemP && itemP._pending && normChatId(itemP.chat_id) === subId) {
                if (ownLive.payload.phase) itemP._phase = ownLive.payload.phase;
                if (ownLive.payload.active_tool !== undefined) {
                  itemP._activeTool = ownLive.payload.active_tool || "";
                }
                if (ownLive.payload.content) {
                  itemP.answer_markdown = ownLive.payload.content;
                  itemP._sawLiveContent = true;
                } else if (
                  itemP._defaultPendingText
                  && (
                    itemP._sawLiveContent
                    || (
                      ownLive.payload.phase
                      && String(ownLive.payload.phase).toLowerCase().indexOf("continuing investigation") >= 0
                    )
                  )
                ) {
                  itemP.answer_markdown = itemP._defaultPendingText;
                  itemP._sawLiveContent = false;
                }
                if (Array.isArray(ownLive.payload.thinking) && ownLive.payload.thinking.length > 0) {
                  itemP.thinking_steps = ownLive.payload.thinking;
                }
                if (Array.isArray(ownLive.payload.tool_calls) && ownLive.payload.tool_calls.length > 0) {
                  itemP.tool_calls = ownLive.payload.tool_calls;
                }
                break;
              }
            }
            const cmDet = closeModalDetailedByKey.get(data.scope_id);
            if (cmDet && cmDet.running && cmDet.chatId === subId) {
              if (ownLive.payload.phase) cmDet.phase = ownLive.payload.phase;
              if (ownLive.payload.content) {
                cmDet.markdown = ownLive.payload.content;
                cmDet._sawLiveContent = true;
              } else if (
                cmDet._sawLiveContent
                || (
                  ownLive.payload.phase
                  && String(ownLive.payload.phase).toLowerCase().indexOf("continuing investigation") >= 0
                )
              ) {
                cmDet.markdown = "";
                cmDet._sawLiveContent = false;
              }
              if (Array.isArray(ownLive.payload.thinking) && ownLive.payload.thinking.length > 0) {
                cmDet.thinking = ownLive.payload.thinking;
              }
              if (Array.isArray(ownLive.payload.tool_calls) && ownLive.payload.tool_calls.length > 0) {
                cmDet.tools = ownLive.payload.tool_calls;
              }
              if (isCloseModalOpenFor(data.scope_id)) renderCloseModalDetailedReport();
            }
          }
        }
        const curFocused = getExplicitFocusedItem() || getFocusedItem();
        if (curFocused && curFocused.event_key === data.scope_id) {
          const activeCid = getActiveChatId(curFocused.event_key);
          if (subId === activeCid) {
            renderQueueLiveBar(curFocused, activeCid);
            if (chatPopoutOpen) {
              renderQueueChat();
            }
          }
        }
      } else if ((eventType === "triage_update" || eventType === "queue_chat_updated") && data && data.event_key) {
        const evProf = data.profile_name ? String(data.profile_name).trim() : "";
        if (evProf && evProf !== currentProfileName()) return;
        if (eventType === "queue_chat_updated" && data.action === "deleted" && data.chat_id) {
          deleteQueueChatUiState(triageLockKey(data.event_key, data.chat_id));
        }
        const curFocused = getExplicitFocusedItem() || getFocusedItem();
        if (curFocused && curFocused.event_key === data.event_key) {
          loadFocusedPanels(curFocused.id);
        } else if (eventType === "triage_update" && data.status !== "running") {
          refreshBackgroundQueueItemPanels(data.event_key);
        }
      } else if (eventType === "sync_status" && data) {
        activeSyncLeases = Array.isArray(data.leases) ? data.leases : [];
        updateRefreshButtonState();
      } else if (eventType === "live_refresh_progress" && data) {
        applyLiveRefreshProgress(data);
      } else if (eventType === "cache_updated") {
        const updSrcUi = data && data.source ? (CACHE_KEY_TO_SOURCE[data.source] || "") : "";
        const isSrcEnabled = !updSrcUi || Boolean(queueSources[updSrcUi]);
        const scopeKey = currentTimeframeScopeKey();
        const pollKind = data && data.poll ? String(data.poll) : "";
        const coveredTf = data && data.covered_timeframe ? String(data.covered_timeframe) : "";
        const coveredSecs = Number((data && data.covered_seconds) || 0);
        const selSecs = timeframeWindowSeconds(selectedTimeframe);
        const isPollMatch = (pollKind === "15m" || pollKind === "24h" || pollKind === "sync" || liveRefreshActive)
          && selectedTimeframe !== "custom"
          && !String(selectedTimeframe || "").startsWith("older_");
        const sameTf = !data || !data.timeframe || data.timeframe === scopeKey
          || (coveredTf && coveredTf === scopeKey)
          || (selSecs > 0 && coveredSecs >= selSecs && selectedTimeframe !== "custom")
          || isPollMatch
          || (selectedTimeframe === "custom" && liveRefreshActive);
        if (!isSrcEnabled || !sameTf) {
          return;
        }
        invalidateDetailsCacheForSource(updSrcUi);
        if (shell && shell.getState().activeView === "queue-chat") {
          scheduleSseCacheReload(updSrcUi);
        } else {
          pendingCacheReload = true;
        }
      } else if (
        eventType === "settings_updated" &&
        data &&
        (data.kind === "profile_switched" || data.kind === "mock_profile_switched")
      ) {
        resetAndReloadForProfileSwitch(data, { force: data.action === "cleared" });
      } else if (
        eventType === "broadcast" &&
        data &&
        (data.kind === "profile_switched" || data.kind === "mock_profile_switched")
      ) {
        resetAndReloadForProfileSwitch(data, { force: data.action === "cleared" });
      } else if (eventType === "broadcast" && data && data.kind === "settings_updated") {
        const keys = Array.isArray(data.keys) ? data.keys : [];
        const affectsAlerts = keys.length === 0 || keys.some(function (k) {
          const s = String(k || "");
          return s.startsWith("rf_api") || s.startsWith("rf_sandbox") || s.startsWith("rf_verify")
            || s.startsWith("rf_base") || s.startsWith("rf_ca") || s.startsWith("splunk")
            || s.startsWith("s1_") || s.startsWith("vault") || s.startsWith("tss_")
            || s.startsWith("akeyless") || s.startsWith("onepassword") || s.startsWith("bitwarden");
        });
        bannerDismissed = false;
        pendingCacheReload = true;
        if (affectsAlerts) pendingForceRefresh = true;
        if (shell && shell.getState().activeView === "queue-chat") {
          const force = pendingForceRefresh;
          pendingCacheReload = false;
          pendingForceRefresh = false;
          loadQueue({ refresh: force });
        }
      }
    },
    onCtrlEnter: function (ev) {
      const inp = document.getElementById("queueChatInput");
      if (inp && document.activeElement === inp) {
        if (ev) ev.preventDefault();
        sendQueueChat();
      }
    },
    onRefresh: async function (opts) {
      const force = !opts || opts.force !== false;
      await loadQueue({ refresh: force, live: force });
      const focused = getExplicitFocusedItem() || getFocusedItem();
      if (focused) {
        await Promise.allSettled([
          Promise.resolve(loadFocusedPanels(focused.id)),
          loadQueueDetail(focused, { refresh: force }),
        ]);
      }
    },
    onKeyDown: function (ev) {
      handleQueueHotkeys(ev);
    },
    onEscape: function () {
      if (tableCustomizerOpen) {
        setTableCustomizerOpen(false);
        return;
      }
      if (evidenceZoomState.open) {
        closeEvidenceZoom();
        return;
      }
      const closeBd = document.getElementById("closeModalBackdrop");
      if (closeBd && closeBd.classList.contains("open")) {
        closeModal();
        return;
      }
      if (chatPopoutOpen && !chatPopoutMinimized) {
        if (qChatVisibilityOpen) {
          qChatVisibilityOpen = false;
          syncQueueChatVisibilityUi();
          return;
        }
        chatPopoutMinimized = true;
        syncChatPopoutUi();
        return;
      }
      if (detailsDrawerOpen) {
        closeDetailsDrawer();
      }
    },
  });

  const QUEUE_PRESETS_STORAGE_KEY = "soclens.queueFilterPresets";
  const CLOSE_MODAL_ACTION_SNIPPETS = [
    { label: "Expected IT / Admin", text: "Confirmed expected IT/administrative activity with asset owner." },
    { label: "Authorized Scanner", text: "Verified authorized vulnerability scanner / scheduled maintenance window." },
    { label: "No Endpoint Hits", text: "Checked 7-day SIEM & EDR telemetry; no internal host execution or callbacks observed." },
    { label: "User Verified Benign", text: "Contacted user directly and verified legitimate business action." },
    { label: "Escalated IR", text: "Confirmed suspicious activity and escalated to Incident Response for containment." },
  ];

  function readSavedQueuePresets() {
    try {
      const raw = window.localStorage ? window.localStorage.getItem(QUEUE_PRESETS_STORAGE_KEY) : "";
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed.slice(0, 12) : [];
    } catch (_err) {
      return [];
    }
  }

  function writeSavedQueuePresets(list) {
    try {
      if (window.localStorage) {
        window.localStorage.setItem(QUEUE_PRESETS_STORAGE_KEY, JSON.stringify((list || []).slice(0, 12)));
      }
    } catch (_err) {}
  }

  function applyQueueFilterPreset(preset) {
    if (!preset || typeof preset !== "object") return;
    const map = [
      ["qSearch", preset.q || ""],
      ["qTenant", preset.tenant || "ALL"],
      ["qSeverity", preset.severity || "ALL"],
      ["qStateFilter", preset.lifecycle || "ALL"],
      ["qVerdict", preset.verdict || "ALL"],
    ];
    for (const [id, val] of map) {
      const el = document.getElementById(id);
      if (el) el.value = val;
    }
    renderQueue();
  }

  function setupQueueSavedPresetsBar() {
    const bar = document.getElementById("qSavedPresetsBar");
    if (!bar) return;

    function renderBar() {
      bar.innerHTML = "";
      const lbl = document.createElement("span");
      lbl.style.cssText = "font-size:10.5px;font-weight:700;color:var(--text-dim);";
      lbl.textContent = "PRESETS:";
      bar.appendChild(lbl);

      const builtIns = [
        { name: "Critical/High Open", q: "", tenant: "ALL", severity: "Critical", lifecycle: "OPEN", verdict: "ALL" },
        { name: "Untriaged Open", q: "", tenant: "ALL", severity: "ALL", lifecycle: "OPEN", verdict: "Untriaged" },
        { name: "Malicious / Suspicious", q: "", tenant: "ALL", severity: "ALL", lifecycle: "OPEN", verdict: "Malicious" },
      ];
      for (const bp of builtIns) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "preset-chip";
        b.textContent = bp.name;
        b.addEventListener("click", function () {
          applyQueueFilterPreset(bp);
        });
        bar.appendChild(b);
      }

      const saved = readSavedQueuePresets();
      saved.forEach(function (sp, idx) {
        const wrap = document.createElement("span");
        wrap.style.cssText = "display:inline-flex;align-items:center;gap:2px;";
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "preset-chip";
        btn.textContent = String(sp.name || ("Preset " + (idx + 1)));
        btn.addEventListener("click", function () {
          applyQueueFilterPreset(sp);
        });
        const del = document.createElement("button");
        del.type = "button";
        del.className = "btn btn-xs btn-ghost";
        del.style.padding = "0 4px";
        del.title = "Delete preset";
        del.textContent = "×";
        del.addEventListener("click", function () {
          const next = readSavedQueuePresets().filter(function (_x, i) { return i !== idx; });
          writeSavedQueuePresets(next);
          renderBar();
        });
        wrap.appendChild(btn);
        wrap.appendChild(del);
        bar.appendChild(wrap);
      });

      const saveBtn = document.createElement("button");
      saveBtn.type = "button";
      saveBtn.className = "btn btn-xs btn-ghost";
      saveBtn.textContent = "+ Save Current Filter";
      saveBtn.addEventListener("click", function () {
        const qVal = String((document.getElementById("qSearch") || {}).value || "").trim();
        const tVal = String((document.getElementById("qTenant") || {}).value || "ALL");
        const sVal = String((document.getElementById("qSeverity") || {}).value || "ALL");
        const lVal = String((document.getElementById("qStateFilter") || {}).value || "ALL");
        const vVal = String((document.getElementById("qVerdict") || {}).value || "ALL");
        const autoLabel = [sVal !== "ALL" ? sVal : "", lVal !== "ALL" ? lVal : "", vVal !== "ALL" ? vVal : "", qVal].filter(Boolean).join(" · ") || "Custom Filter";
        const list = readSavedQueuePresets();
        list.push({ name: autoLabel.slice(0, 36), q: qVal, tenant: tVal, severity: sVal, lifecycle: lVal, verdict: vVal });
        writeSavedQueuePresets(list);
        renderBar();
        if (shell) shell.showToast("Saved queue filter preset: " + autoLabel.slice(0, 36));
      });
      bar.appendChild(saveBtn);

      const hint = document.createElement("span");
      hint.style.cssText = "margin-left:auto;font-size:10.5px;color:var(--text-dim);";
      hint.textContent = "Keys: j/k move • x select • a claim • t triage • c close • / search";
      bar.appendChild(hint);
    }

    renderBar();
  }

  function setupCloseModalQuickActionChips() {
    const wrap = document.getElementById("cmQuickActionChips");
    const inp = document.getElementById("cmAnalystActionsInput");
    if (!wrap || !inp) return;
    wrap.innerHTML = "";
    for (const snip of CLOSE_MODAL_ACTION_SNIPPETS) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "cm-action-chip";
      chip.textContent = "+ " + snip.label;
      chip.title = snip.text;
      chip.addEventListener("click", function () {
        const cur = String(inp.value || "").trim();
        inp.value = cur ? (cur + " " + snip.text) : snip.text;
        inp.dispatchEvent(new Event("input", { bubbles: true }));
        inp.focus();
      });
      wrap.appendChild(chip);
    }
  }

  function handleQueueHotkeys(ev) {
    if (!ev || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const key = String(ev.key || "");
    const low = key.toLowerCase();
    if (key === "/") {
      const qInp = document.getElementById("qSearch");
      if (qInp) {
        ev.preventDefault();
        qInp.focus();
        qInp.select();
      }
      return;
    }
    const visible = getFilteredItems();
    if (!visible.length) return;
    const explicit = getExplicitFocusedItem();
    const curIdx = explicit ? visible.findIndex(function (x) { return x.id === explicit.id; }) : -1;
    if (low === "j" || key === "ArrowDown") {
      ev.preventDefault();
      const nextIdx = curIdx < 0 ? 0 : Math.min(visible.length - 1, curIdx + 1);
      focusQueueRow(visible[nextIdx].id, { openDetails: detailsDrawerOpen });
      return;
    }
    if (low === "k" || key === "ArrowUp") {
      ev.preventDefault();
      const prevIdx = curIdx <= 0 ? 0 : (curIdx - 1);
      focusQueueRow(visible[prevIdx].id, { openDetails: detailsDrawerOpen });
      return;
    }
    const target = explicit || visible[0];
    if (!target) return;
    if (low === "x") {
      ev.preventDefault();
      if (checkedItemIds.has(target.id)) checkedItemIds.delete(target.id);
      else checkedItemIds.add(target.id);
      renderQueue();
      return;
    }
    if (low === "a") {
      ev.preventDefault();
      assignQueueItemToSelf(target);
      return;
    }
    if (low === "t") {
      ev.preventDefault();
      triageQueueItem(target);
      return;
    }
    if (low === "c") {
      ev.preventDefault();
      if (checkedItemIds.size > 0) {
        const selected = Array.from(checkedItemIds).map(function (id) {
          return queueItems.find(function (it) { return it.id === id; });
        }).filter(Boolean);
        const bulkErr = validateBulkTargetItems(selected);
        if (bulkErr) {
          if (shell) shell.showToast(bulkErr);
          return;
        }
        openCloseModal(null, selected);
      } else {
        openCloseModal(target);
      }
    }
  }
})();
