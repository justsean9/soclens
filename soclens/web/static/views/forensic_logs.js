(function () {
  "use strict";

  const Views = window.SOCLensViews;
  const API = window.SOCLensAPI;
  const Ctx = window.SOCLensCtxMenu;
  if (!Views || !API) return;

  const STREAMS = [
    { id: "ALL", label: "ALL Streams" },
    { id: "AI_AUDIT", label: "AI_AUDIT" },
    { id: "UI_AUDIT", label: "UI_AUDIT" },
    { id: "APP_RUNTIME", label: "APP_RUNTIME" },
    { id: "API_ERROR", label: "API_ERROR" },
    { id: "HTTP_WIRE", label: "HTTP_WIRE" },
  ];

  const KNOWN_EVENT_TYPES = [
    "prompt",
    "llm_response",
    "tool_call",
    "permission_check",
    "tool_result",
    "decision",
    "blocked_action",
    "policy_change",
    "error",
    "ui_click",
    "ui_navigation",
    "ui_filter",
    "ui_action",
    "ui_error",
    "auth_event",
    "runtime_log",
    "api_access_denied",
    "api_access_info",
    "rf_api_error",
    "http_wire",
    "cache_updated",
  ];

  const CANONICAL_SERVICES = [
    "web",
    "web_ui",
    "web_api",
    "llm",
    "ai_orchestrator",
    "recorded_future",
    "splunk",
    "splunk_es",
    "sentinelone",
    "cache",
    "api_access",
    "api",
  ];

  let shell = null;
  let initialized = false;
  let loading = false;
  let reloadQueued = false;
  let refreshTimer = null;

  let activeStream = "ALL";
  let levelFilter = "ALL";
  let eventFilter = "ALL";
  let moduleFilter = "ALL";
  let searchQuery = "";
  let blockedOnly = false;
  let liveStreamEnabled = true;

  let entries = [];
  let streamCounts = { AI_AUDIT: 0, UI_AUDIT: 0, APP_RUNTIME: 0, API_ERROR: 0, HTTP_WIRE: 0 };
  let selectedLogId = "";
  let activeInspTab = "overview";
  const expandedIds = new Set();

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "className") node.className = v;
        else if (k === "style" && typeof v === "object") Object.assign(node.style, v);
        else if (k === "disabled" || k === "checked" || k === "selected") node[k] = Boolean(v);
        else if (v !== undefined && v !== null) node.setAttribute(k, String(v));
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function isAdminEnabled() {
    return Boolean(shell && shell.getState().adminEnabled);
  }

  function renderLockedGate() {
    const root = document.getElementById("view-logs");
    if (!root) return;
    root.innerHTML = "";
    const gate = el("div", { className: "admin-locked-gate" });
    gate.appendChild(el("span", { className: "sev-pill sev-Critical" }, "ADMIN MODE REQUIRED"));
    gate.appendChild(el("strong", { style: { fontSize: "15px", color: "var(--text-bright)" } },
      "Expanded Logs is restricted to Administrators"));
    gate.appendChild(el("div", { style: { color: "var(--text-muted)", maxWidth: "520px" } },
      "Unlock Admin Mode in Admin Workbench (Alt+4) to inspect forensic audit streams."));
    root.appendChild(gate);
  }

  function normalizeLevelClass(lvl, blocked) {
    if (blocked) return "lvl-BLOCKED";
    const u = String(lvl || "INFO").trim().toUpperCase();
    if (u === "WARNING" || u === "WARN") return "lvl-WARN";
    if (u === "ERROR") return "lvl-ERROR";
    if (u === "CRITICAL") return "sev-Critical";
    if (u === "DEBUG") return "lvl-DEBUG";
    if (u === "AUDIT") return "lvl-AUDIT";
    return "lvl-INFO";
  }

  function normalizeStreamName(raw) {
    const u = String(raw || "").trim().toUpperCase();
    if (!u || u === "ALL") return "ALL";
    if (u === "RUNTIME_APP") return "APP_RUNTIME";
    if (u === "CLOSEOUT_POLICY") return "AI_AUDIT";
    if (["AI_AUDIT", "UI_AUDIT", "APP_RUNTIME", "API_ERROR", "HTTP_WIRE"].includes(u)) return u;
    return "ALL";
  }

  function formatUtcShort(ts) {
    if (shell && typeof shell.formatTimeOnly === "function") {
      return shell.formatTimeOnly(ts, true);
    }
    const s = String(ts || "").trim();
    if (!s) return "--:--:--";
    if (s.includes("T")) {
      return s.split("T")[1].replace(/Z$/, "").slice(0, 12);
    }
    return s.slice(0, 19);
  }

  function prettyJson(val) {
    if (val === undefined || val === null) return "";
    if (typeof val === "string") {
      const trimmed = val.trim();
      if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
        try {
          return JSON.stringify(JSON.parse(trimmed), null, 2);
        } catch (_err) {
          return val;
        }
      }
      return val;
    }
    try {
      return JSON.stringify(val, null, 2);
    } catch (_err) {
      return String(val);
    }
  }

  function buildForensicQueryString(overrides) {
    const cfg = overrides || {};
    const params = new URLSearchParams();
    const st = cfg.stream !== undefined ? cfg.stream : activeStream;
    if (st && st !== "ALL") {
      params.set("streams", st);
    } else {
      params.set("streams", "AI_AUDIT,UI_AUDIT,APP_RUNTIME,API_ERROR,HTTP_WIRE");
    }
    if (levelFilter && levelFilter !== "ALL") params.set("level", levelFilter);
    if (moduleFilter && moduleFilter !== "ALL") params.set("service", moduleFilter);
    if (searchQuery.trim()) params.set("q", searchQuery.trim());
    if (blockedOnly) params.set("blocked_only", "1");
    params.set("limit", String(cfg.limit || 500));
    if (cfg.format) params.set("format", cfg.format);
    return params.toString();
  }

  async function loadForensicLogs() {
    if (loading) {
      reloadQueued = true;
      return;
    }
    loading = true;
    reloadQueued = false;
    try {
      const qs = buildForensicQueryString();
      const res = await API.apiFetch("/api/logs/forensic?" + qs);
      entries = Array.isArray(res.entries) ? res.entries : [];
      if (res.stream_counts && typeof res.stream_counts === "object") {
        if (activeStream === "ALL") {
          streamCounts = Object.assign({ AI_AUDIT: 0, UI_AUDIT: 0, APP_RUNTIME: 0, API_ERROR: 0, HTTP_WIRE: 0 }, res.stream_counts);
        } else {
          streamCounts[activeStream] = Number(res.stream_counts[activeStream] || entries.length);
        }
      }
      if (!selectedLogId && entries.length) {
        selectedLogId = String(entries[0].id || "");
      } else if (selectedLogId && !entries.some(function (e) { return String(e.id || "") === selectedLogId; })) {
        selectedLogId = entries.length ? String(entries[0].id || "") : "";
      }
    } catch (err) {
      if (shell) shell.showToast("Failed to load forensic logs: " + err.message);
    } finally {
      loading = false;
      renderDynamicControls();
      renderTable();
      renderInspector();
      if (reloadQueued) {
        reloadQueued = false;
        await loadForensicLogs();
      }
    }
  }

  async function exportLogsJsonl(ocsfMode) {
    try {
      const fmt = ocsfMode ? "ocsf" : "jsonl";
      const qs = buildForensicQueryString({ format: fmt, limit: 2000 });
      const text = await API.apiFetch("/api/logs/forensic?" + qs);
      const blob = new Blob([typeof text === "string" ? text : JSON.stringify(text, null, 2)], {
        type: "application/x-ndjson",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = ocsfMode ? "soclens-forensic-logs-ocsf.jsonl" : "soclens-forensic-logs.jsonl";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      if (shell) shell.showToast(ocsfMode ? "Exported OCSF v1.3.0 logs (.jsonl)." : "Exported forensic logs (.jsonl).");
    } catch (err) {
      if (shell) shell.showToast("JSONL export failed: " + err.message);
    }
  }

  async function clearRuntimeLogs() {
    if (shell) {
      const ok = await shell.confirmDouble(
        "Clear Runtime & HTTP Wire Buffers",
        "This clears the in-memory APP_RUNTIME log store and HTTP_WIRE ring buffer (AI_AUDIT and API_ERROR records are preserved). Continue?",
        "Clear Buffers"
      );
      if (!ok) return;
    }
    try {
      await API.apiFetch("/api/logs/clear", { method: "POST", body: {} });
      expandedIds.clear();
      await loadForensicLogs();
      try {
        const st = await API.apiFetch("/api/status");
        if (shell) shell.applyStatusPayload(st);
      } catch (_ignored) {}
      if (shell) shell.showToast("Cleared runtime & HTTP wire log buffers.");
    } catch (err) {
      if (shell) shell.showToast("Failed to clear logs: " + err.message);
    }
  }

  function getVisibleEntries() {
    return entries.filter(function (rec) {
      if (activeStream !== "ALL" && rec.stream !== activeStream) return false;
      if (eventFilter !== "ALL" && String(rec.event_type || "") !== eventFilter) return false;
      if (levelFilter !== "ALL" && String(rec.level || "").toUpperCase() !== levelFilter) return false;
      if (blockedOnly && !rec.blocked && !["ERROR", "CRITICAL"].includes(String(rec.level || "").toUpperCase())) {
        return false;
      }
      if (moduleFilter !== "ALL") {
        const svc = String(rec.service || "").toLowerCase();
        const mod = String(rec.module || "").toLowerCase();
        const needle = moduleFilter.toLowerCase();
        if (!svc.includes(needle) && !mod.includes(needle)) return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.trim().toLowerCase();
        const hay = JSON.stringify(rec).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function getSelectedRecord() {
    return entries.find(function (e) { return String(e.id || "") === selectedLogId; }) || null;
  }

  function toggleInlineExpand(id) {
    const key = String(id || "");
    if (!key) return;
    if (expandedIds.has(key)) expandedIds.delete(key);
    else expandedIds.add(key);
    renderTable();
  }

  function buildRowMenu(rec) {
    const recId = String(rec.id || "");
    const runId = String(rec.run_id || "").trim();
    const svcMod = String(rec.service || rec.module || "").trim();
    const isExp = expandedIds.has(recId);
    return {
      title: "Log Entry: " + (rec.event_type || rec.stream || recId),
      items: [
        {
          label: isExp ? "Collapse Inline Row" : "Expand Row Inline",
          leftParity: true,
          onClick: function () { toggleInlineExpand(recId); },
        },
        {
          label: "Inspect in Tab 2 (Prompt / Thinking / Output)",
          onClick: function () {
            selectedLogId = recId;
            activeInspTab = "ai";
            renderTable();
            renderInspector();
          },
        },
        {
          label: "Inspect in Tab 4 (HTTP Wire & Redaction)",
          onClick: function () {
            selectedLogId = recId;
            activeInspTab = "wire";
            renderTable();
            renderInspector();
          },
        },
        { separator: true },
        {
          label: runId ? ("Filter Stream by Run ID (" + runId.slice(0, 14) + ")") : "Filter by Run ID (none)",
          disabled: !runId,
          onClick: function () {
            if (!runId) return;
            searchQuery = runId;
            const inp = document.getElementById("logSearchInput");
            if (inp) inp.value = runId;
            loadForensicLogs();
          },
        },
        {
          label: svcMod ? ("Filter by Service/Module (" + svcMod + ")") : "Filter by Service",
          disabled: !svcMod,
          onClick: function () {
            if (!svcMod) return;
            moduleFilter = svcMod;
            loadForensicLogs();
          },
        },
        { separator: true },
        {
          label: "Copy Summary",
          onClick: function () { if (shell) shell.copyText(rec.summary || ""); },
        },
        {
          label: "Copy Raw JSON",
          onClick: function () { if (shell) shell.copyText(JSON.stringify(rec, null, 2)); },
        },
      ],
    };
  }

  function renderDynamicControls() {
    const tabsEl = document.getElementById("logStreamTabs");
    if (tabsEl) {
      tabsEl.innerHTML = "";
      const totalAll = Object.values(streamCounts).reduce(function (acc, n) { return acc + (Number(n) || 0); }, 0);
      for (const st of STREAMS) {
        const cnt = st.id === "ALL" ? totalAll : (streamCounts[st.id] || 0);
        const btn = el("button", {
          type: "button",
          className: "preset-chip" + (activeStream === st.id ? " active" : ""),
        }, st.label + " (" + cnt + ")");
        btn.addEventListener("click", function () {
          activeStream = st.id;
          loadForensicLogs();
        });
        tabsEl.appendChild(btn);
      }
    }

    const evSel = document.getElementById("logEventFilter");
    if (evSel) {
      const seen = new Set(KNOWN_EVENT_TYPES);
      for (const e of entries) {
        if (e.event_type) seen.add(String(e.event_type));
      }
      const cur = eventFilter;
      evSel.innerHTML = "";
      evSel.appendChild(el("option", { value: "ALL", selected: cur === "ALL" }, "Event Type: All"));
      for (const t of Array.from(seen).sort()) {
        evSel.appendChild(el("option", { value: t, selected: cur === t }, t));
      }
    }

    const modSel = document.getElementById("logModuleFilter");
    if (modSel) {
      const seenMod = new Set(CANONICAL_SERVICES);
      for (const e of entries) {
        if (e.service) seenMod.add(String(e.service));
        if (e.module) seenMod.add(String(e.module));
      }
      if (moduleFilter !== "ALL") seenMod.add(moduleFilter);
      const curMod = moduleFilter;
      modSel.innerHTML = "";
      modSel.appendChild(el("option", { value: "ALL", selected: curMod === "ALL" }, "Service / Module: All"));
      for (const m of Array.from(seenMod).sort()) {
        modSel.appendChild(el("option", { value: m, selected: curMod === m }, m));
      }
    }

    const expBtn = document.getElementById("btnExpandAllLogs");
    if (expBtn) {
      const vis = getVisibleEntries();
      const allExpanded = vis.length > 0 && vis.every(function (r) { return expandedIds.has(String(r.id || "")); });
      expBtn.textContent = allExpanded ? "Collapse Inline Rows" : "Expand All Rows Inline";
    }

    const liveBtn = document.getElementById("btnLiveLogToggle");
    if (liveBtn) {
      liveBtn.textContent = "Live SSE: " + (liveStreamEnabled ? "ON" : "PAUSED");
      liveBtn.className = "btn btn-xs " + (liveStreamEnabled ? "btn-ok" : "btn-ghost");
    }
  }

  function renderTable() {
    const tbody = document.getElementById("logsTableBody");
    const visBadge = document.getElementById("logsVisibleBadge");
    if (!tbody) return;

    const tableWrap = tbody.closest("div");
    const savedScrollTop = tableWrap ? tableWrap.scrollTop : 0;
    const visible = getVisibleEntries();
    if (visBadge) visBadge.textContent = visible.length + " Event" + (visible.length === 1 ? "" : "s");
    if (window.SOCLensDataGrid && typeof window.SOCLensDataGrid.loadColumnLayouts === "function") {
      window.SOCLensDataGrid.loadColumnLayouts();
    }

    tbody.innerHTML = "";
    if (!visible.length) {
      const tr = el("tr");
      const td = el("td", { colSpan: "7", style: { textAlign: "center", padding: "22px", color: "var(--text-muted)" } },
        "No forensic log entries match the active stream and filter criteria.");
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const rec of visible) {
      const recId = String(rec.id || "");
      const isSelected = recId === selectedLogId;
      const isExpanded = expandedIds.has(recId);

      const tr = el("tr", { className: isSelected ? "focused" : "", "data-log-id": recId });
      tr.addEventListener("click", function () {
        selectedLogId = recId;
        const rows = tbody.querySelectorAll("tr[data-log-id]");
        for (const r of rows) {
          r.classList.toggle("focused", r.getAttribute("data-log-id") === recId);
        }
        renderInspector();
      });
      if (Ctx) {
        Ctx.attachContextTrigger(tr, function () { return buildRowMenu(rec); });
      }

      // Col 1: Expand toggle
      const tdExp = el("td");
      const expBtn = el("button", {
        type: "button",
        className: "btn btn-xs btn-ghost",
        style: { padding: "1px 5px" },
        title: "Toggle inline forensic drawer",
      }, isExpanded ? "\u25BE" : "\u25B8");
      expBtn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        toggleInlineExpand(recId);
      });
      tdExp.appendChild(expBtn);
      tr.appendChild(tdExp);

      // Col 2: UTC Time
      tr.appendChild(el("td", {
        style: { fontFamily: "var(--font-mono)", fontSize: "10.2px", color: "var(--text-muted)", whiteSpace: "nowrap" },
        title: rec.timestamp || "",
      }, formatUtcShort(rec.timestamp)));

      // Col 3: Level
      const tdLvl = el("td");
      const lvlText = rec.blocked ? "BLOCKED" : String(rec.level || "INFO").toUpperCase();
      tdLvl.appendChild(el("span", {
        className: "sev-pill " + normalizeLevelClass(rec.level, rec.blocked),
      }, lvlText));
      tr.appendChild(tdLvl);

      // Col 4: Event / Module
      const tdEvt = el("td");
      tdEvt.appendChild(el("div", {
        style: { fontFamily: "var(--font-mono)", fontSize: "10.4px", fontWeight: "700", color: "var(--accent-soft)" },
      }, rec.event_type || rec.stream || "log"));
      tdEvt.appendChild(el("div", {
        style: { fontSize: "9.8px", color: "var(--text-muted)" },
      }, (rec.stream || "") + (rec.module ? (" \u2022 " + rec.module) : "")));
      tr.appendChild(tdEvt);

      // Col 5: Run / Trace
      const tdRun = el("td", { style: { fontFamily: "var(--font-mono)", fontSize: "10px", color: "var(--text-muted)" } });
      tdRun.textContent = rec.run_id ? rec.run_id.slice(0, 12) : (rec.trace_id ? rec.trace_id.slice(0, 12) : "\u2014");
      tr.appendChild(tdRun);

      // Col 6: Summary + parity button
      const tdSum = el("td");
      const sumWrap = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "6px" } });
      const sumLeft = el("div", { style: { minWidth: "0", flex: "1 1 auto" } });
      sumLeft.appendChild(el("div", { style: { color: "var(--text-bright)", wordBreak: "break-word" } }, rec.summary || "\u2014"));
      if (rec.service) {
        sumLeft.appendChild(el("span", { className: "ksrc-pill", style: { marginTop: "2px" } }, rec.service));
      }
      sumWrap.appendChild(sumLeft);
      if (Ctx) {
        sumWrap.appendChild(Ctx.createParityButton(function () { return buildRowMenu(rec); }));
      }
      tdSum.appendChild(sumWrap);
      tr.appendChild(tdSum);

      // Col 7: Dur
      const dur = rec.http_wire && rec.http_wire.duration_ms != null
        ? (rec.http_wire.duration_ms + "ms")
        : "\u2014";
      tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)", fontSize: "10px", color: "var(--text-muted)" } }, dur));

      tbody.appendChild(tr);

      // Inline drawer row
      if (isExpanded) {
        const dTr = el("tr", { className: "log-inline-drawer" });
        const dTd = el("td", { colSpan: "7" });
        const kvGrid = el("div", { className: "log-inline-grid" });

        function addKv(k, v) {
          const box = el("div", { className: "log-kv" });
          box.appendChild(el("div", { className: "log-kv-k" }, k));
          box.appendChild(el("div", { className: "log-kv-v" }, v || "\u2014"));
          kvGrid.appendChild(box);
        }
        addKv("Stream / Level", (rec.stream || "") + " / " + (rec.level || ""));
        addKv("Service / Module", (rec.service || "") + " / " + (rec.module || ""));
        addKv("Run / Trace", (rec.run_id || "\u2014") + " / " + (rec.trace_id || "\u2014"));
        addKv("Blocked", rec.blocked ? "true (Policy/Auth)" : "false");
        dTd.appendChild(kvGrid);

        const pre = el("pre", { className: "code-block-forensic", style: { maxHeight: "180px" } },
          prettyJson(rec.http_wire || rec.detail || rec));
        dTd.appendChild(pre);
        dTr.appendChild(dTd);
        tbody.appendChild(dTr);
      }
    }
    if (tableWrap) tableWrap.scrollTop = savedScrollTop;
  }

  function addKvCard(parent, k, v) {
    const card = el("div", { className: "log-kv" });
    card.appendChild(el("div", { className: "log-kv-k" }, k));
    card.appendChild(el("div", { className: "log-kv-v" }, v || "\u2014"));
    parent.appendChild(card);
  }

  function renderInspector() {
    const titleEl = document.getElementById("inspHeaderTitle");
    const body = document.getElementById("logInspectorBody");
    if (!body) return;

    const tabs = document.querySelectorAll("#view-logs .insp-tab");
    for (const tb of tabs) {
      tb.classList.toggle("active", tb.getAttribute("data-insptab") === activeInspTab);
    }

    const rec = getSelectedRecord();
    if (titleEl) {
      titleEl.textContent = rec
        ? ("Forensic Inspector — " + (rec.event_type || rec.stream) + " (" + (rec.id || "") + ")")
        : "Forensic Log Inspector";
    }

    body.innerHTML = "";
    if (!rec) {
      body.appendChild(el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } },
        "Select any log row on the left to inspect provenance, AI thinking, tool calls, HTTP wire payload, or raw JSONL."));
      return;
    }

    const detail = (rec.detail && typeof rec.detail === "object") ? rec.detail : {};
    const payload = (detail.payload && typeof detail.payload === "object") ? detail.payload : {};

    if (activeInspTab === "overview") {
      const grid = el("div", { className: "log-inline-grid" });
      const tzLbl = (shell && typeof shell.getTimezoneLabel === "function") ? shell.getTimezoneLabel() : "EST";
      const fmtInspTs = (shell && typeof shell.formatTimestamp === "function")
        ? shell.formatTimestamp(rec.timestamp, { includeSeconds: true })
        : rec.timestamp;
      addKvCard(grid, "Timestamp (" + tzLbl + ")", fmtInspTs);
      addKvCard(grid, "Stream", rec.stream);
      addKvCard(grid, "Level", rec.level);
      addKvCard(grid, "Event Type", rec.event_type);
      addKvCard(grid, "Service", rec.service);
      addKvCard(grid, "Module", rec.module);
      addKvCard(grid, "Run ID", rec.run_id);
      addKvCard(grid, "Trace / Event Key", rec.trace_id);
      addKvCard(grid, "Blocked", rec.blocked ? "TRUE" : "false");
      addKvCard(grid, "Analyst ID", detail.analyst_id);
      addKvCard(grid, "Workstation", detail.workstation_id);
      addKvCard(grid, "Audit Entry ID", detail.entry_id || rec.id);
      addKvCard(grid, "OCSF Class", rec.class_name ? (rec.class_name + " (" + rec.class_uid + ")") : "");
      addKvCard(grid, "OCSF Type", rec.type_name ? (rec.type_name + " (" + rec.type_uid + ")") : "");
      body.appendChild(grid);

      const sumCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
      sumCard.appendChild(el("strong", { style: { color: "var(--accent-soft)" } }, "Summary & Reason"));
      sumCard.appendChild(el("pre", { className: "code-block-forensic" },
        [rec.summary || "", detail.reason ? ("Reason: " + detail.reason) : ""].filter(Boolean).join("\n") || "\u2014"));
      body.appendChild(sumCard);
      return;
    }

    if (activeInspTab === "ai") {
      const grid = el("div", { className: "log-inline-grid" });
      addKvCard(grid, "Provider", detail.provider || rec.service);
      addKvCard(grid, "Mode", detail.mode);
      addKvCard(grid, "Turn", payload.turn != null ? String(payload.turn) : "");
      addKvCard(grid, "Native Tool Calls", payload.native_tool_calls_count != null ? String(payload.native_tool_calls_count) : "");
      body.appendChild(grid);

      const box = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
      box.appendChild(el("strong", { style: { color: "var(--accent-soft)" } }, "Prompt / Thinking / Output Preview"));
      const aiObj = {
        event_type: rec.event_type,
        summary: rec.summary,
        reason: detail.reason,
        content_preview: payload.content_preview,
        prompt: payload.prompt || payload.messages || undefined,
        thinking: payload.thinking || undefined,
        output: payload.output || undefined,
      };
      box.appendChild(el("pre", { className: "code-block-forensic" }, prettyJson(aiObj)));
      body.appendChild(box);
      return;
    }

    if (activeInspTab === "tool") {
      const grid = el("div", { className: "log-inline-grid" });
      addKvCard(grid, "Tool Name", detail.tool_name || rec.module);
      addKvCard(grid, "Allowed", detail.allowed !== undefined ? String(detail.allowed) : "n/a");
      addKvCard(grid, "Rule", payload.rule);
      addKvCard(grid, "Run ID", rec.run_id);
      body.appendChild(grid);

      const argsCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
      argsCard.appendChild(el("strong", { style: { color: "var(--accent-soft)" } }, "Tool Arguments & Policy Check"));
      argsCard.appendChild(el("pre", { className: "code-block-forensic" },
        prettyJson(payload.arguments || payload.rule || detail.reason || "No tool arguments on this record.")));
      body.appendChild(argsCard);

      if (payload.result !== undefined) {
        const resCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        resCard.appendChild(el("strong", { style: { color: "var(--cyan)" } }, "Tool Result Payload"));
        resCard.appendChild(el("pre", { className: "code-block-forensic" }, prettyJson(payload.result)));
        body.appendChild(resCard);
      }
      return;
    }

    if (activeInspTab === "wire") {
      const wire = rec.http_wire;
      const note = el("div", { className: "es-context-card" });
      note.appendChild(el("strong", { style: { color: "var(--warn-bright)" } }, "Server-Side HTTP Wire Redaction"));
      note.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        "Authorization headers & cookies are intentionally omitted on the backend, and request/response previews are scrubbed via redact_web_payload() (2,000-char cap)."));
      body.appendChild(note);

      if (wire && typeof wire === "object") {
        const grid = el("div", { className: "log-inline-grid" });
        addKvCard(grid, "Method", wire.method);
        addKvCard(grid, "Path", wire.path);
        addKvCard(grid, "Status Code", wire.status_code != null ? String(wire.status_code) : "ERR");
        addKvCard(grid, "Duration (ms)", wire.duration_ms != null ? String(wire.duration_ms) : "\u2014");
        body.appendChild(grid);

        if (wire.error) {
          const errCard = el("div", { className: "guardrail-s1-banner" });
          errCard.appendChild(el("strong", { style: { color: "var(--danger-bright)" } }, "Wire Error"));
          errCard.appendChild(el("pre", { className: "code-block-forensic" }, prettyJson(wire.error)));
          body.appendChild(errCard);
        }

        const reqCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        reqCard.appendChild(el("strong", { style: { color: "var(--accent-soft)" } }, "Request Preview"));
        reqCard.appendChild(el("pre", { className: "code-block-forensic" }, prettyJson(wire.request_preview) || "(empty)"));
        body.appendChild(reqCard);

        const respCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        respCard.appendChild(el("strong", { style: { color: "var(--cyan)" } }, "Response Preview"));
        respCard.appendChild(el("pre", { className: "code-block-forensic" }, prettyJson(wire.response_preview) || "(empty)"));
        body.appendChild(respCard);
      } else {
        const fallback = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        fallback.appendChild(el("strong", { style: { color: "var(--text-bright)" } },
          rec.stream === "API_ERROR" ? "API Error / Access Denial Detail" : "Non-HTTP Record Detail"));
        fallback.appendChild(el("pre", { className: "code-block-forensic" }, prettyJson(detail)));
        body.appendChild(fallback);
      }
      return;
    }

    // Tab 5: OCSF v1.3.0
    if (activeInspTab === "ocsf") {
      const ocsfObj = (rec.ocsf && typeof rec.ocsf === "object") ? rec.ocsf : {};
      const grid = el("div", { className: "log-inline-grid" });
      addKvCard(grid, "OCSF Version", ocsfObj.metadata && ocsfObj.metadata.version);
      addKvCard(grid, "Category", (ocsfObj.category_name || "") + " (" + (ocsfObj.category_uid || "") + ")");
      addKvCard(grid, "Class", (ocsfObj.class_name || "") + " (" + (ocsfObj.class_uid || "") + ")");
      addKvCard(grid, "Activity", (ocsfObj.activity_name || "") + " (" + (ocsfObj.activity_id || "") + ")");
      addKvCard(grid, "Type UID", ocsfObj.type_uid != null ? String(ocsfObj.type_uid) : "");
      addKvCard(grid, "Severity", (ocsfObj.severity || "") + " (" + (ocsfObj.severity_id != null ? ocsfObj.severity_id : "") + ")");
      addKvCard(grid, "Status", (ocsfObj.status || "") + " (" + (ocsfObj.status_id != null ? ocsfObj.status_id : "") + ")");
      addKvCard(grid, "Actor", ocsfObj.actor && ocsfObj.actor.user ? ocsfObj.actor.user.uid : "");
      body.appendChild(grid);

      const ocsfCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
      ocsfCard.appendChild(el("strong", { style: { color: "var(--cyan)" } }, "OCSF v1.3.0 Canonical Event"));
      ocsfCard.appendChild(el("pre", { className: "code-block-forensic" }, JSON.stringify(ocsfObj, null, 2)));
      body.appendChild(ocsfCard);
      return;
    }

    // Tab 6: raw JSONL
    const rawCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
    rawCard.appendChild(el("strong", { style: { color: "var(--accent-soft)" } }, "Raw Forensic Record (JSON)"));
    rawCard.appendChild(el("pre", { className: "code-block-forensic" }, JSON.stringify(rec, null, 2)));
    body.appendChild(rawCard);
  }

  function buildShellDom() {
    const root = document.getElementById("view-logs");
    if (!root) return;
    root.innerHTML = "";

    const wrap = el("div", { className: "logs-shell" });

    // Stream bar
    const streamBar = el("div", { className: "logs-stream-bar" });
    streamBar.appendChild(el("div", { id: "logStreamTabs", style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" } }));

    const barActions = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" } });
    const expandAllBtn = el("button", { id: "btnExpandAllLogs", type: "button", className: "btn btn-xs btn-accent-outline" }, "Expand All Rows Inline");
    expandAllBtn.addEventListener("click", function () {
      const vis = getVisibleEntries();
      const allExp = vis.length > 0 && vis.every(function (r) { return expandedIds.has(String(r.id || "")); });
      if (allExp) {
        expandedIds.clear();
      } else {
        for (const r of vis) expandedIds.add(String(r.id || ""));
      }
      renderDynamicControls();
      renderTable();
    });

    const liveBtn = el("button", { id: "btnLiveLogToggle", type: "button", className: "btn btn-xs btn-ok" }, "Live SSE: ON");
    liveBtn.addEventListener("click", function () {
      liveStreamEnabled = !liveStreamEnabled;
      renderDynamicControls();
      if (shell) shell.showToast("Live SSE log append " + (liveStreamEnabled ? "enabled" : "paused") + ".");
    });

    const refreshBtn = el("button", { id: "btnLogsRefresh", type: "button", className: "btn btn-xs btn-cyan" }, "Refresh");
    refreshBtn.addEventListener("click", loadForensicLogs);

    const exportBtn = el("button", { id: "btnExportLogsJsonl", type: "button", className: "btn btn-xs btn-ghost" }, "Export .jsonl");
    exportBtn.addEventListener("click", function () { exportLogsJsonl(false); });

    const exportOcsfBtn = el("button", { id: "btnExportLogsOcsf", type: "button", className: "btn btn-xs btn-purple" }, "Export OCSF");
    exportOcsfBtn.addEventListener("click", function () { exportLogsJsonl(true); });

    const clearBtn = el("button", { id: "btnClearRuntimeLogs", type: "button", className: "btn btn-xs btn-danger" }, "Clear Runtime & Wire");
    clearBtn.addEventListener("click", clearRuntimeLogs);

    barActions.appendChild(expandAllBtn);
    barActions.appendChild(liveBtn);
    barActions.appendChild(refreshBtn);
    barActions.appendChild(exportBtn);
    barActions.appendChild(exportOcsfBtn);
    barActions.appendChild(clearBtn);
    streamBar.appendChild(barActions);
    wrap.appendChild(streamBar);

    // Filter bar
    const filterBar = el("div", { className: "logs-filter-bar" });
    const searchInp = el("input", {
      id: "logSearchInput",
      type: "search",
      className: "input",
      placeholder: "Search run_id, trace_id, SPL, tool_name, endpoint, host, IP...",
      value: searchQuery,
      autocomplete: "off",
    });
    let logSearchTimer = null;
    searchInp.addEventListener("input", function () {
      clearTimeout(logSearchTimer);
      logSearchTimer = setTimeout(function () {
        searchQuery = searchInp.value;
        renderTable();
      }, 140);
    });
    searchInp.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") loadForensicLogs();
    });

    const lvlSel = el("select", { id: "logLevelFilter", className: "select" });
    for (const [val, lbl] of [["ALL", "Level: All"], ["INFO", "INFO"], ["WARNING", "WARNING"], ["ERROR", "ERROR"], ["DEBUG", "DEBUG"]]) {
      lvlSel.appendChild(el("option", { value: val, selected: levelFilter === val }, lbl));
    }
    lvlSel.addEventListener("change", function () {
      levelFilter = lvlSel.value;
      loadForensicLogs();
    });

    const evtSel = el("select", { id: "logEventFilter", className: "select" });
    evtSel.addEventListener("change", function () {
      eventFilter = evtSel.value;
      renderTable();
    });

    const modSel = el("select", { id: "logModuleFilter", className: "select" });
    modSel.addEventListener("change", function () {
      moduleFilter = modSel.value;
      loadForensicLogs();
    });

    const rightFlt = el("div", { style: { display: "flex", alignItems: "center", gap: "6px" } });
    const blkLbl = el("label", { style: { display: "inline-flex", alignItems: "center", gap: "4px", fontSize: "11px", color: "var(--text-muted)", cursor: "pointer", whiteSpace: "nowrap" } });
    const blkChk = el("input", { id: "logBlockedOnlyChk", type: "checkbox", checked: blockedOnly });
    blkChk.addEventListener("change", function () {
      blockedOnly = blkChk.checked;
      loadForensicLogs();
    });
    blkLbl.appendChild(blkChk);
    blkLbl.appendChild(el("span", null, "Blocked Only"));

    const resetBtn = el("button", { id: "btnResetLogFilters", type: "button", className: "btn btn-xs btn-ghost" }, "Reset");
    resetBtn.addEventListener("click", function () {
      activeStream = "ALL";
      levelFilter = "ALL";
      eventFilter = "ALL";
      moduleFilter = "ALL";
      searchQuery = "";
      blockedOnly = false;
      searchInp.value = "";
      lvlSel.value = "ALL";
      blkChk.checked = false;
      loadForensicLogs();
    });
    rightFlt.appendChild(blkLbl);
    rightFlt.appendChild(resetBtn);

    filterBar.appendChild(searchInp);
    filterBar.appendChild(lvlSel);
    filterBar.appendChild(evtSel);
    filterBar.appendChild(modSel);
    filterBar.appendChild(rightFlt);
    wrap.appendChild(filterBar);

    // Split pane
    const split = el("div", { className: "logs-split" });

    // Left table pane
    const leftPane = el("div", { className: "logs-table-pane" });
    const lHead = el("div", { className: "pane-header" });
    const lTitle = el("div", { className: "pane-title" }, "Log & Audit Event Stream ");
    lTitle.appendChild(el("span", { id: "logsVisibleBadge", className: "count-badge" }, "0 Events"));
    lHead.appendChild(lTitle);
    lHead.appendChild(el("span", { style: { fontSize: "10.8px", color: "var(--text-muted)" } },
      "Click \u25B8 for inline expansion \u2022 Right-click or \u22EF for actions"));
    leftPane.appendChild(lHead);

    const tableWrap = el("div", { style: { flex: "1 1 auto", minHeight: "0", overflow: "auto", background: "var(--bg-table)" } });
    const table = el("table", { className: "q-table" });
    const thead = el("thead");
    const hTr = el("tr");
    const curTzLbl = (shell && typeof shell.getTimezoneLabel === "function") ? shell.getTimezoneLabel() : "EST";
    for (const [w, lbl, thId] of [
      ["28px", "", ""],
      ["108px", "Time (" + curTzLbl + ")", "logsTimeColHdr"],
      ["76px", "Level", ""],
      ["135px", "Event / Module", ""],
      ["96px", "Run / Trace", ""],
      ["", "Summary, Service & Details", ""],
      ["58px", "Dur", ""],
    ]) {
      const attrs = {};
      if (w) attrs.style = { width: w };
      if (thId) attrs.id = thId;
      const th = el("th", Object.keys(attrs).length > 0 ? attrs : null, lbl);
      hTr.appendChild(th);
    }
    thead.appendChild(hTr);
    table.appendChild(thead);
    table.appendChild(el("tbody", { id: "logsTableBody" }));
    tableWrap.appendChild(table);
    leftPane.appendChild(tableWrap);
    split.appendChild(leftPane);

    // Right 5-tab inspector
    const rightPane = el("div", { className: "logs-detail-pane" });
    const rHead = el("div", { className: "pane-header" });
    rHead.appendChild(el("div", { id: "inspHeaderTitle", className: "pane-title" }, "Forensic Log Inspector"));
    const rActs = el("div", { style: { display: "flex", gap: "5px" } });
    const filterRunBtn = el("button", { id: "btnFilterSelectedRun", type: "button", className: "btn btn-xs btn-accent-outline" }, "Filter Run ID");
    filterRunBtn.addEventListener("click", function () {
      const rec = getSelectedRecord();
      if (!rec || !rec.run_id) {
        if (shell) shell.showToast("Selected log entry has no run_id.");
        return;
      }
      searchQuery = rec.run_id;
      searchInp.value = rec.run_id;
      loadForensicLogs();
    });
    const copyJsonBtn = el("button", { id: "btnCopySelectedLogJson", type: "button", className: "btn btn-xs btn-ghost" }, "Copy Raw JSON");
    copyJsonBtn.addEventListener("click", function () {
      const rec = getSelectedRecord();
      if (!rec) return;
      if (shell) shell.copyText(JSON.stringify(rec, null, 2));
    });
    rActs.appendChild(filterRunBtn);
    rActs.appendChild(copyJsonBtn);
    rHead.appendChild(rActs);
    rightPane.appendChild(rHead);

    const inspTabs = el("div", { className: "inspector-tabs" });
    for (const [tid, tlbl] of [
      ["overview", "1. Overview & Provenance"],
      ["ai", "2. Prompt, Thinking & Output"],
      ["tool", "3. Tool, SPL & Result Rows"],
      ["wire", "4. HTTP Wire & Redaction"],
      ["ocsf", "5. OCSF v1.3.0"],
      ["raw", "6. Raw JSONL"],
    ]) {
      const tbtn = el("button", {
        type: "button",
        className: "insp-tab" + (activeInspTab === tid ? " active" : ""),
        "data-insptab": tid,
      }, tlbl);
      tbtn.addEventListener("click", function () {
        activeInspTab = tid;
        renderInspector();
      });
      inspTabs.appendChild(tbtn);
    }
    rightPane.appendChild(inspTabs);
    rightPane.appendChild(el("div", { id: "logInspectorBody", className: "inspector-scroll" }));
    split.appendChild(rightPane);

    wrap.appendChild(split);
    root.appendChild(wrap);
  }

  Views.register("logs", {
    title: "Expanded Logs",
    init: function (shellApi) {
      if (initialized) return;
      initialized = true;
      shell = shellApi;
      if (!isAdminEnabled()) {
        renderLockedGate();
        return;
      }
      buildShellDom();
      loadForensicLogs();
    },
    onShow: function (payload) {
      if (!isAdminEnabled()) {
        renderLockedGate();
        return;
      }
      const root = document.getElementById("view-logs");
      if (root && !document.getElementById("logsTableBody")) {
        buildShellDom();
      }
      const pending = shell ? shell.consumePendingPivot("logs") : null;
      const pivot = payload || pending;
      if (pivot) {
        if (pivot.stream) activeStream = normalizeStreamName(pivot.stream);
        if (typeof pivot.search === "string") {
          searchQuery = pivot.search;
          const inp = document.getElementById("logSearchInput");
          if (inp) inp.value = searchQuery;
        }
      }
      loadForensicLogs();
    },
    onStatus: function () {
      if (!initialized) return;
      if (!isAdminEnabled()) {
        renderLockedGate();
      } else if (!document.getElementById("logsTableBody")) {
        buildShellDom();
        loadForensicLogs();
      }
    },
    onStreamEvent: function (eventType, data) {
      if (!initialized) return;
      if (eventType === "log" && data && liveStreamEnabled) {
        const rec = {
          id: API.generateId("sse-" + Date.now()),
          timestamp: String(data.created_utc || data.timestamp || new Date().toISOString()),
          stream: "APP_RUNTIME",
          level: String(data.level || "INFO").toUpperCase(),
          event_type: "runtime_log",
          service: String(data.source || "app"),
          module: String(data.logger_name || "soclens"),
          run_id: "",
          trace_id: "",
          summary: String(data.message || ""),
          detail: data,
          http_wire: null,
          blocked: false,
        };
        entries.unshift(rec);
        if (entries.length > 600) entries.length = 600;
        streamCounts.APP_RUNTIME = (streamCounts.APP_RUNTIME || 0) + 1;
        if (shell && shell.getState().activeView === "logs") {
          renderDynamicControls();
          renderTable();
        }
      } else if ((eventType === "tool_event" || eventType === "triage_update" || eventType === "ai_policy_updated")
        && shell && shell.getState().activeView === "logs") {
        clearTimeout(refreshTimer);
        refreshTimer = setTimeout(function () { loadForensicLogs(); }, 450);
      }
    },
    onTimezoneChange: function (tzLbl) {
      const hdr = document.getElementById("logsTimeColHdr");
      if (hdr) hdr.textContent = "Time (" + (tzLbl || "EST") + ")";
      if (initialized) {
        renderTable();
        renderInspector();
      }
    },
    onCtrlEnter: function () {
      loadForensicLogs();
    },
    onRefresh: async function () {
      if (!isAdminEnabled()) {
        renderLockedGate();
        return;
      }
      await loadForensicLogs();
    },
    onEscape: function () {
      if (expandedIds.size > 0) {
        expandedIds.clear();
        renderDynamicControls();
        renderTable();
      }
    },
  });
})();
