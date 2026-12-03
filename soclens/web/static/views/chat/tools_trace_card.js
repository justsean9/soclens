(function () {
  "use strict";

  function safeJsonStringify(val) {
    if (typeof val === "string") return val;
    try {
      return JSON.stringify(val, null, 2);
    } catch (_err) {
      return String(val || "");
    }
  }

  function createRawIoDrawer(rawPayload) {
    const rawDet = document.createElement("details");
    rawDet.className = "tool-raw-details";
    const rawSum = document.createElement("summary");
    rawSum.textContent = "Raw I/O";
    rawDet.appendChild(rawSum);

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
    rawDet.appendChild(filterRow);

    const pre = document.createElement("pre");
    pre.className = "tool-raw-pre";
    const fullText = safeJsonStringify(rawPayload);
    const fullLines = fullText.split("\n");
    pre.textContent = fullText;
    rawDet.appendChild(pre);

    filterInp.addEventListener("input", function () {
      const q = String(filterInp.value || "").trim().toLowerCase();
      if (!q) {
        pre.textContent = fullText;
        countSpan.textContent = "";
        return;
      }
      const matched = fullLines.filter(function (line) {
        return line.toLowerCase().includes(q);
      });
      pre.textContent = matched.length ? matched.join("\n") : "(No matching JSON lines)";
      countSpan.textContent = matched.length + " / " + fullLines.length + " lines";
    });

    return rawDet;
  }

  function createBox(traces, opts) {
    const list = Array.isArray(traces) ? traces : [];
    const o = opts && typeof opts === "object" ? opts : {};
    const det = document.createElement("details");
    det.className = "tools-trace-box";
    if (o.open) det.open = true;

    const sum = document.createElement("summary");
    sum.textContent = "Tool Calls (" + list.length + ")";
    det.appendChild(sum);

    const rowsWrap = document.createElement("div");
    rowsWrap.className = "tools-trace-list";

    list.forEach(function (tr) {
      const item = tr && typeof tr === "object" ? tr : {};
      const row = document.createElement("div");
      row.className = "tool-trace-row";

      const head = document.createElement("div");
      head.className = "tool-trace-head";

      const badge = document.createElement("span");
      const blocked = Boolean(item.blocked || item.status === "blocked" || item.error === "blocked");
      badge.className = blocked ? "sev-pill sev-Critical" : "readonly-badge";
      badge.textContent = blocked ? "BLOCKED" : "READ-ONLY";
      head.appendChild(badge);

      const nameEl = document.createElement("strong");
      nameEl.className = "tool-trace-name";
      nameEl.textContent = String(item.tool || item.name || "tool");
      head.appendChild(nameEl);

      if (item.duration_ms != null || item.latency_ms != null) {
        const ms = item.duration_ms != null ? item.duration_ms : item.latency_ms;
        const durEl = document.createElement("span");
        durEl.className = "tool-trace-ms";
        durEl.textContent = String(ms) + "ms";
        head.appendChild(durEl);
      }

      const compMeta = item.compaction && typeof item.compaction === "object" ? item.compaction : null;
      if (compMeta && compMeta.savings_pct > 0) {
        const savEl = document.createElement("span");
        savEl.className = "readonly-badge";
        savEl.style.marginLeft = "6px";
        savEl.textContent = "TOON -" + String(compMeta.savings_pct) + "%";
        head.appendChild(savEl);
      }

      row.appendChild(head);

      if (item.args && Object.keys(item.args).length) {
        const argsEl = document.createElement("div");
        argsEl.className = "tool-trace-args";
        argsEl.textContent = safeJsonStringify(item.args);
        row.appendChild(argsEl);
      }

      const rawPayload = {
        tool: item.tool || item.name || "",
        args: item.args || {},
        result: item.result !== undefined ? item.result : (item.output !== undefined ? item.output : null),
        error: item.error || null,
      };
      if (item.toon_output) {
        const viewToggleWrap = document.createElement("div");
        viewToggleWrap.style.cssText = "margin-top:4px;display:flex;align-items:center;gap:6px;";
        let showToon = true;
        const toggleBtn = document.createElement("button");
        toggleBtn.type = "button";
        toggleBtn.className = "btn btn-xs";
        toggleBtn.textContent = "View: Compacted TOON (Switch to Redacted Raw JSON)";
        const preBox = document.createElement("pre");
        preBox.className = "tool-raw-pre";
        preBox.textContent = String(item.toon_output);
        toggleBtn.addEventListener("click", function () {
          showToon = !showToon;
          toggleBtn.textContent = showToon
            ? "View: Compacted TOON (Switch to Redacted Raw JSON)"
            : "View: Redacted Raw JSON (Switch to Compacted TOON)";
          preBox.textContent = showToon ? String(item.toon_output) : safeJsonStringify(rawPayload);
        });
        viewToggleWrap.appendChild(toggleBtn);
        row.appendChild(viewToggleWrap);
        const drawer = document.createElement("details");
        drawer.className = "tool-raw-details";
        const dSum = document.createElement("summary");
        dSum.textContent = "Tool Payload (TOON / Raw JSON)";
        drawer.appendChild(dSum);
        drawer.appendChild(preBox);
        row.appendChild(drawer);
      } else {
        row.appendChild(createRawIoDrawer(rawPayload));
      }
      rowsWrap.appendChild(row);
    });

    if (typeof o.onInspectRun === "function") {
      const foot = document.createElement("div");
      foot.style.cssText = "margin-top:6px;display:flex;justify-content:flex-end;";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-xs btn-purple";
      btn.textContent = "Inspect Run in Logs →";
      btn.addEventListener("click", o.onInspectRun);
      foot.appendChild(btn);
      rowsWrap.appendChild(foot);
    }

    det.appendChild(rowsWrap);
    return det;
  }

  function setTracesOpen(container, openState) {
    if (!container) return;
    container.querySelectorAll(".tools-trace-box, .thinking-box, .tool-raw-details").forEach(function (d) {
      d.open = Boolean(openState);
    });
  }

  window.SOCLensChatToolsTrace = {
    createBox: createBox,
    createRawIoDrawer: createRawIoDrawer,
    setTracesOpen: setTracesOpen,
  };
})();
