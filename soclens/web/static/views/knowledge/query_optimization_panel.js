(function () {
  "use strict";

  const API = window.SOCLensAPI;
  if (!API) return;

  function el(tag, attrs, text) {
    const n = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(function (kv) {
        if (kv[0] === "className") n.className = kv[1];
        else if (kv[0] === "style" && typeof kv[1] === "object") Object.assign(n.style, kv[1]);
        else if (kv[1] !== undefined && kv[1] !== null) n.setAttribute(kv[0], String(kv[1]));
      });
    }
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function showMsg(msg) {
    if (window.SOCLensShell && typeof window.SOCLensShell.showToast === "function") {
      window.SOCLensShell.showToast(msg);
    }
  }

  async function mount(container, opts) {
    const canMutate = Boolean(opts && opts.canMutate);
    container.innerHTML = "";

    const header = el("div", {
      style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap", marginBottom: "10px" },
    });
    header.appendChild(el("strong", { style: { color: "var(--text-bright)" } }, "Query Telemetry Scorecard, AI Optimization & Read-Only Sandbox"));

    const btnBar = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap" } });
    const refreshBtn = el("button", { type: "button", className: "btn btn-xs" }, "Refresh");
    const optimizeBtn = el("button", {
      type: "button",
      className: "btn btn-xs btn-primary",
      disabled: canMutate ? null : "disabled",
      title: canMutate ? "Run reflective QueryCurator on recent slow/failed queries" : "Admin or Tier-2 unlock required",
    }, "Optimize from Recent Telemetry");
    btnBar.appendChild(refreshBtn);
    btnBar.appendChild(optimizeBtn);
    header.appendChild(btnBar);
    container.appendChild(header);

    const scorecardBox = el("div", { style: { marginBottom: "12px" } });
    const strategiesBox = el("div", { style: { marginBottom: "12px" } });
    const sandboxBox = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr", gap: "8px" } });
    container.appendChild(scorecardBox);
    container.appendChild(strategiesBox);
    container.appendChild(sandboxBox);

    async function loadData() {
      scorecardBox.innerHTML = "";
      scorecardBox.appendChild(el("div", { className: "muted" }, "Loading query telemetry scorecard..."));
      try {
        const res = await API.apiFetch("/api/knowledge/query-scorecard");
        scorecardBox.innerHTML = "";
        strategiesBox.innerHTML = "";

        const sc = (res && res.scorecard) || {};
        const items = Array.isArray(sc.scorecards) ? sc.scorecards : [];
        const stats = el("div", { style: { display: "flex", gap: "12px", flexWrap: "wrap", marginBottom: "8px" } });
        stats.appendChild(el("span", { className: "pill" }, "Total Executions: " + (sc.total_executions || 0)));
        stats.appendChild(el("span", { className: "pill" }, "Scopes Tracked: " + items.length));
        scorecardBox.appendChild(stats);

        if (items.length) {
          const tbl = el("table", { className: "sl-table", style: { width: "100%", fontSize: "12px" } });
          const thead = el("thead");
          const hr = el("tr");
          ["Connector", "Scope", "Runs", "p50 ms", "p95 ms", "Timeout %", "Strategy"].forEach(function (h) { hr.appendChild(el("th", null, h)); });
          thead.appendChild(hr);
          tbl.appendChild(thead);
          const tb = el("tbody");
          items.forEach(function (c) {
            const tr = el("tr");
            tr.appendChild(el("td", null, String(c.connector || "")));
            tr.appendChild(el("td", null, String(c.target_scope || "")));
            tr.appendChild(el("td", null, String(c.executions || 0)));
            tr.appendChild(el("td", null, String(c.p50_duration_ms || 0)));
            tr.appendChild(el("td", null, String(c.p95_duration_ms || 0)));
            tr.appendChild(el("td", null, String(c.timeout_pct || 0) + "%"));
            tr.appendChild(el("td", null, String(c.latest_strategy || "")));
            tb.appendChild(tr);
          });
          tbl.appendChild(tb);
          scorecardBox.appendChild(tbl);
        }

        const strategies = (res && res.strategies) || [];
        strategiesBox.appendChild(el("div", { style: { fontWeight: "600", marginBottom: "6px" } }, "Learned Query Strategies (" + strategies.length + ")"));
        if (!strategies.length) {
          strategiesBox.appendChild(el("div", { className: "muted" }, "No learned query strategies yet."));
        } else {
          strategies.forEach(function (st) {
            const card = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr auto", gap: "8px", marginBottom: "6px" } });
            const info = el("div");
            info.appendChild(el("div", { style: { fontWeight: "600" } }, "[" + (st.status || "active") + "] " + (st.title || st.id) + (st.locked ? " (LOCKED)" : "")));
            info.appendChild(el("div", { className: "muted", style: { fontSize: "11px", whiteSpace: "pre-wrap", marginTop: "4px" } }, String(st.content || "").slice(0, 320)));
            card.appendChild(info);

            const acts = el("div", { style: { display: "flex", flexDirection: "column", gap: "4px" } });
            if (canMutate) {
              const lockBtn = el("button", { type: "button", className: "btn btn-xs" }, st.locked ? "Unlock" : "Pin / Lock");
              lockBtn.addEventListener("click", async function () {
                try {
                  await API.apiFetch("/api/knowledge/query-strategies/" + encodeURIComponent(st.id) + "/lock", {
                    method: "POST",
                    body: { locked: !st.locked, status: "active" },
                  });
                  showMsg(st.locked ? "Strategy unlocked." : "Strategy pinned and locked.");
                  loadData();
                } catch (err) {
                  showMsg("Failed: " + err.message);
                }
              });
              acts.appendChild(lockBtn);
            }
            card.appendChild(acts);
            strategiesBox.appendChild(card);
          });
        }
      } catch (err) {
        scorecardBox.innerHTML = "";
        scorecardBox.appendChild(el("div", { className: "muted" }, "Failed to load query scorecard: " + err.message));
      }
    }

    // Read-Only Benchmark Sandbox (available to all analysts)
    sandboxBox.appendChild(el("strong", null, "Read-Only SPL Benchmark Sandbox"));
    const splInput = el("textarea", {
      rows: "3",
      placeholder: "index=main sourcetype=WinEventLog:Security EventCode=4625 | stats count by user, src_ip",
      style: { width: "100%", fontFamily: "monospace", fontSize: "12px" },
    });
    const ctrlRow = el("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" } });
    const earliestIn = el("input", { type: "text", value: "-24h", style: { width: "90px" }, title: "earliest_time" });
    const latestIn = el("input", { type: "text", value: "now", style: { width: "90px" }, title: "latest_time" });
    const stratSel = el("select");
    ["auto", "windowed", "monolithic"].forEach(function (m) {
      stratSel.appendChild(el("option", { value: m }, "Strategy: " + m));
    });
    const runBtn = el("button", { type: "button", className: "btn btn-xs btn-primary" }, "Run Read-Only Benchmark");
    ctrlRow.appendChild(el("span", { className: "muted" }, "Earliest:"));
    ctrlRow.appendChild(earliestIn);
    ctrlRow.appendChild(el("span", { className: "muted" }, "Latest:"));
    ctrlRow.appendChild(latestIn);
    ctrlRow.appendChild(stratSel);
    ctrlRow.appendChild(runBtn);

    const benchOut = el("pre", { style: { fontSize: "11px", maxHeight: "220px", overflow: "auto", margin: "4px 0 0 0", whiteSpace: "pre-wrap" } });
    sandboxBox.appendChild(splInput);
    sandboxBox.appendChild(ctrlRow);
    sandboxBox.appendChild(benchOut);

    runBtn.addEventListener("click", async function () {
      const spl = (splInput.value || "").trim();
      if (!spl) { showMsg("Enter a read-only SPL query first."); return; }
      benchOut.textContent = "Running benchmark...";
      try {
        const res = await API.apiFetch("/api/knowledge/query-benchmark", {
          method: "POST",
          body: {
            spl: spl,
            earliest_time: (earliestIn.value || "-24h").trim(),
            latest_time: (latestIn.value || "now").trim(),
            execution_strategy: stratSel.value || "auto",
          },
        });
        benchOut.textContent = JSON.stringify({
          elapsed_ms: res.elapsed_ms,
          result_count: res.result_count,
          truncated: res.truncated,
          execution_strategy: res.execution_strategy,
          slice_telemetry: res.slice_telemetry,
          sample_rows: res.sample_rows,
        }, null, 2);
        loadData();
      } catch (err) {
        benchOut.textContent = "Benchmark error: " + err.message;
      }
    });

    refreshBtn.addEventListener("click", loadData);
    optimizeBtn.addEventListener("click", async function () {
      if (!canMutate) return;
      optimizeBtn.disabled = true;
      try {
        const res = await API.apiFetch("/api/knowledge/query-optimize", { method: "POST", body: {} });
        showMsg("Query Curator saved " + (res.saved_count || 0) + " strategies.");
        loadData();
      } catch (err) {
        showMsg("Optimization failed: " + err.message);
      } finally {
        optimizeBtn.disabled = false;
      }
    });

    await loadData();
  }

  window.SOCLensQueryOptimizationPanel = { mount: mount };
})();
