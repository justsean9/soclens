/* SOCLens Queue Analyst UX Module (Filter Presets, Quick Closeout Chips & Triage Hotkeys) */
(function () {
  "use strict";

  const NS = (window.SOCLens = window.SOCLens || {});

  const CLOSE_MODAL_ACTION_SNIPPETS = [
    { label: "Expected IT / Admin", text: "Confirmed expected IT/administrative activity with asset owner." },
    { label: "Authorized Scanner", text: "Verified authorized vulnerability scanner / scheduled maintenance window." },
    { label: "No Endpoint Hits", text: "Checked 7-day SIEM & EDR telemetry; no internal host execution or callbacks observed." },
    { label: "User Verified Benign", text: "Contacted user directly and verified legitimate business action." },
    { label: "Escalated IR", text: "Confirmed suspicious activity and escalated to Incident Response for containment." },
  ];

  const memoryPresets = [];

  function readSavedQueuePresets() {
    const prefs = (NS.state && NS.state.uiPrefs && Array.isArray(NS.state.uiPrefs.queue_presets))
      ? NS.state.uiPrefs.queue_presets
      : memoryPresets;
    return prefs.slice(0, 12);
  }

  function writeSavedQueuePresets(list) {
    const trimmed = (Array.isArray(list) ? list : []).slice(0, 12);
    memoryPresets.length = 0;
    for (const item of trimmed) memoryPresets.push(item);
    if (NS.state && NS.state.uiPrefs) {
      NS.state.uiPrefs.queue_presets = trimmed;
    }
    if (NS.api && typeof NS.api.post === "function") {
      NS.api.post("/api/ui-prefs", { queue_presets: trimmed }).catch(function () {});
    }
  }

  function applyQueueFilterPreset(preset, renderQueueFn) {
    if (!preset || typeof preset !== "object") return;
    const map = [
      ["qSearch", preset.q || ""],
      ["qTenant", preset.tenant || "ALL"],
      ["qSeverity", preset.severity || "ALL"],
      ["qStateFilter", preset.lifecycle || "ALL"],
      ["qVerdict", preset.verdict || "ALL"],
    ];
    for (const pair of map) {
      const el = document.getElementById(pair[0]);
      if (el) el.value = pair[1];
    }
    if (typeof renderQueueFn === "function") renderQueueFn();
  }

  function setupQueueSavedPresetsBar(hooks) {
    const bar = document.getElementById("qSavedPresetsBar");
    if (!bar) return;
    const renderQueueFn = hooks && hooks.renderQueue;
    const showToastFn = hooks && hooks.showToast;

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
          applyQueueFilterPreset(bp, renderQueueFn);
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
          applyQueueFilterPreset(sp, renderQueueFn);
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
        if (typeof showToastFn === "function") showToastFn("Saved queue filter preset: " + autoLabel.slice(0, 36));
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

  function handleQueueHotkeys(ev, hooks) {
    if (!ev || ev.ctrlKey || ev.metaKey || ev.altKey || !hooks) return;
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
    const visible = hooks.getFilteredItems ? hooks.getFilteredItems() : [];
    if (!visible.length) return;
    const explicit = hooks.getExplicitFocusedItem ? hooks.getExplicitFocusedItem() : null;
    const curIdx = explicit ? visible.findIndex(function (x) { return x.id === explicit.id; }) : -1;
    if (low === "j" || key === "ArrowDown") {
      ev.preventDefault();
      const nextIdx = curIdx < 0 ? 0 : Math.min(visible.length - 1, curIdx + 1);
      hooks.focusQueueRow(visible[nextIdx].id, { openDetails: hooks.isDetailsOpen() });
      return;
    }
    if (low === "k" || key === "ArrowUp") {
      ev.preventDefault();
      const prevIdx = curIdx <= 0 ? 0 : (curIdx - 1);
      hooks.focusQueueRow(visible[prevIdx].id, { openDetails: hooks.isDetailsOpen() });
      return;
    }
    const target = explicit || visible[0];
    if (!target) return;
    if (low === "x") {
      ev.preventDefault();
      hooks.toggleChecked(target.id);
      return;
    }
    if (low === "a") {
      ev.preventDefault();
      hooks.assignToSelf(target);
      return;
    }
    if (low === "t") {
      ev.preventDefault();
      hooks.triageItem(target);
      return;
    }
    if (low === "c") {
      ev.preventDefault();
      hooks.openCloseModal(target);
    }
  }

  NS.QueueUX = {
    setupQueueSavedPresetsBar: setupQueueSavedPresetsBar,
    setupCloseModalQuickActionChips: setupCloseModalQuickActionChips,
    handleQueueHotkeys: handleQueueHotkeys,
  };
})();
