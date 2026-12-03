(function () {
  "use strict";

  const API = window.SOCLensAPI;
  const AHelpers = window.SOCLensAdminHelpers;
  if (!API || !AHelpers) return;
  const el = AHelpers.el;

  let personasList = [];
  let selectedId = "";
  let statusMsg = "";
  let errorMsg = "";

  async function loadPersonas() {
    errorMsg = "";
    try {
      const res = await API.apiFetch("/api/ai/personas");
      personasList = (res && Array.isArray(res.personas)) ? res.personas : [];
      if (!selectedId && personasList.length) {
        selectedId = personasList[0].id;
      }
    } catch (err) {
      errorMsg = err && err.message ? err.message : "Failed to load personas.";
    }
  }

  function render(container, opts) {
    if (!container) return;
    const o = opts && typeof opts === "object" ? opts : {};
    const shell = o.shell || null;
    const canMutate = Boolean(o.canMutate);
    container.innerHTML = "";

    const wrap = el("div", { style: { display: "grid", gridTemplateColumns: "280px 1fr", gap: "14px", alignItems: "start" } });

    // Left column: persona list + import/new buttons
    const left = el("div", { className: "card", style: { padding: "12px", display: "flex", flexDirection: "column", gap: "8px" } });
    const leftHead = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "6px" } });
    leftHead.appendChild(el("strong", { style: { fontSize: "13px" } }, "SOC Personas (" + personasList.length + ")"));
    const newBtn = el("button", { className: "btn btn-xs btn-primary", type: "button", disabled: !canMutate }, "+ New");
    newBtn.addEventListener("click", function () {
      selectedId = "__new__";
      render(container, opts);
    });
    leftHead.appendChild(newBtn);
    left.appendChild(leftHead);

    personasList.forEach(function (p) {
      const row = el("button", {
        type: "button",
        className: "btn btn-xs " + (p.id === selectedId ? "btn-primary" : "btn-ghost"),
        style: { justifyContent: "space-between", display: "flex", width: "100%", textAlign: "left", padding: "6px 8px" },
      });
      const nameSpan = el("span", null, p.display_name + (p.is_default ? " ★" : ""));
      const badge = el("span", { className: "status-pill", style: { borderColor: p.accent_color || "#2f81f7", color: p.accent_color || "#2f81f7" } }, p.badge_text || "SOC");
      row.appendChild(nameSpan);
      row.appendChild(badge);
      row.addEventListener("click", function () {
        selectedId = p.id;
        statusMsg = "";
        errorMsg = "";
        render(container, opts);
      });
      left.appendChild(row);
    });

    // SOUL.md Import box
    const impWrap = el("div", { style: { marginTop: "8px", borderTop: "1px solid var(--border)", paddingTop: "8px", display: "flex", flexDirection: "column", gap: "6px" } });
    impWrap.appendChild(el("span", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "Import SOUL.md / .hrdr Markdown"));
    const impTa = el("textarea", { className: "textarea", rows: "4", placeholder: "---\nid: custom_hunter\nname: Custom Hunter\n---\nIdentity prompt..." });
    const impBtn = el("button", { className: "btn btn-xs btn-cyan", type: "button", disabled: !canMutate }, "Import Markdown");
    impBtn.addEventListener("click", async function () {
      if (!impTa.value.trim()) return;
      try {
        const res = await API.apiFetch("/api/ai/personas/import", {
          method: "POST",
          body: { markdown: impTa.value },
        });
        if (res && res.persona) {
          selectedId = res.persona.id;
          statusMsg = "Imported persona: " + res.persona.display_name;
          await loadPersonas();
          if (window.SOCLensPersonaPicker) window.SOCLensPersonaPicker.refresh();
          render(container, opts);
        }
      } catch (err) {
        errorMsg = err && err.message ? err.message : "Import failed.";
        render(container, opts);
      }
    });
    impWrap.appendChild(impTa);
    impWrap.appendChild(impBtn);
    left.appendChild(impWrap);
    wrap.appendChild(left);

    // Right column: editor
    const right = el("div", { className: "card", style: { padding: "14px", display: "flex", flexDirection: "column", gap: "10px" } });
    if (errorMsg) right.appendChild(el("div", { style: { color: "var(--danger-bright)", fontSize: "12px" } }, errorMsg));
    if (statusMsg) right.appendChild(el("div", { style: { color: "var(--ok-bright)", fontSize: "12px" } }, statusMsg));
    if (!canMutate) {
      right.appendChild(el("div", { className: "status-pill", style: { alignSelf: "flex-start" } }, "Read-only: Unlock Admin or Tier-2 to edit personas"));
    }

    const active = selectedId === "__new__"
      ? { id: "", display_name: "", badge_text: "SOC", accent_color: "#2f81f7", description: "", identity_prompt: "", investigation_rules: "", allowed_tools: [], preferred_provider: "", preferred_model: "", temperature: "", reasoning_effort: "", max_tool_steps: "", untrusted_strict_mode: false, is_builtin: false, is_default: false, enabled: true }
      : (personasList.find(function (p) { return p.id === selectedId; }) || personasList[0] || null);

    if (!active) {
      right.appendChild(el("div", null, "No persona selected."));
      wrap.appendChild(right);
      container.appendChild(wrap);
      return;
    }

    const idInp = el("input", { className: "input", type: "text", value: active.id || "", placeholder: "slug_id (e.g. tier2_ir)", disabled: Boolean(active.id && selectedId !== "__new__") });
    const nameInp = el("input", { className: "input", type: "text", value: active.display_name || "", placeholder: "Display Name" });
    const badgeInp = el("input", { className: "input", type: "text", value: active.badge_text || "SOC", maxlength: "16" });
    const colorInp = el("input", { className: "input", type: "text", value: active.accent_color || "#2f81f7", maxlength: "16" });
    const descInp = el("input", { className: "input", type: "text", value: active.description || "", placeholder: "Short description" });
    const stepsInp = el("input", { className: "input", type: "number", value: active.max_tool_steps != null ? String(active.max_tool_steps) : "", placeholder: "Inherit policy" });
    const tempInp = el("input", { className: "input", type: "number", step: "0.1", min: "0", max: "2", value: active.temperature != null ? String(active.temperature) : "", placeholder: "Default" });
    const toolsInp = el("input", { className: "input", type: "text", value: (active.allowed_tools || []).join(", "), placeholder: "Comma-separated tool names (empty = all policy-permitted tools)" });
    const strictChk = el("input", { type: "checkbox", checked: Boolean(active.untrusted_strict_mode) });
    const defaultChk = el("input", { type: "checkbox", checked: Boolean(active.is_default) });
    const enabledChk = el("input", { type: "checkbox", checked: active.enabled !== false });
    const identTa = el("textarea", { className: "textarea", rows: "4" });
    identTa.value = active.identity_prompt || "";
    const rulesTa = el("textarea", { className: "textarea", rows: "4" });
    rulesTa.value = active.investigation_rules || "";

    function fieldRow(labelText, ctrl) {
      const r = el("label", { style: { display: "flex", flexDirection: "column", gap: "4px", fontSize: "12px" } });
      r.appendChild(el("span", { style: { color: "var(--text-muted)" } }, labelText));
      r.appendChild(ctrl);
      return r;
    }

    const grid2 = el("div", { style: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" } });
    grid2.appendChild(fieldRow("Persona ID (slug)", idInp));
    grid2.appendChild(fieldRow("Display Name", nameInp));
    grid2.appendChild(fieldRow("Badge Text", badgeInp));
    grid2.appendChild(fieldRow("Accent Color (#hex)", colorInp));
    grid2.appendChild(fieldRow("Max Tool Steps (optional)", stepsInp));
    grid2.appendChild(fieldRow("Temperature (optional)", tempInp));
    right.appendChild(grid2);
    right.appendChild(fieldRow("Description", descInp));
    right.appendChild(fieldRow("Allowed Tools Scope (intersected with AI Policy)", toolsInp));
    right.appendChild(fieldRow("Identity Prompt (SOUL.md body)", identTa));
    right.appendChild(fieldRow("Investigation Rules", rulesTa));

    const chkRow = el("div", { style: { display: "flex", gap: "14px", flexWrap: "wrap", fontSize: "12px" } });
    const l1 = el("label", { style: { display: "flex", alignItems: "center", gap: "5px" } }); l1.appendChild(strictChk); l1.appendChild(el("span", null, "Untrusted Strict Mode"));
    const l2 = el("label", { style: { display: "flex", alignItems: "center", gap: "5px" } }); l2.appendChild(defaultChk); l2.appendChild(el("span", null, "Profile Default"));
    const l3 = el("label", { style: { display: "flex", alignItems: "center", gap: "5px" } }); l3.appendChild(enabledChk); l3.appendChild(el("span", null, "Enabled"));
    chkRow.appendChild(l1); chkRow.appendChild(l2); chkRow.appendChild(l3);
    right.appendChild(chkRow);

    const actions = el("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap", marginTop: "6px" } });
    const saveBtn = el("button", { className: "btn btn-sm btn-primary", type: "button", disabled: !canMutate }, "Save Persona");
    saveBtn.addEventListener("click", async function () {
      const pid = (selectedId === "__new__" ? idInp.value : active.id).trim();
      const body = {
        id: pid,
        display_name: nameInp.value.trim() || pid,
        badge_text: badgeInp.value.trim() || "SOC",
        accent_color: colorInp.value.trim() || "#2f81f7",
        description: descInp.value.trim(),
        identity_prompt: identTa.value,
        investigation_rules: rulesTa.value,
        allowed_tools: toolsInp.value.split(",").map(function (s) { return s.trim(); }).filter(Boolean),
        max_tool_steps: stepsInp.value.trim() ? Number(stepsInp.value.trim()) : null,
        temperature: tempInp.value.trim() ? Number(tempInp.value.trim()) : null,
        untrusted_strict_mode: Boolean(strictChk.checked),
        is_default: Boolean(defaultChk.checked),
        enabled: Boolean(enabledChk.checked),
      };
      try {
        const url = selectedId === "__new__" ? "/api/ai/personas" : ("/api/ai/personas/" + encodeURIComponent(pid));
        const method = selectedId === "__new__" ? "POST" : "PUT";
        const res = await API.apiFetch(url, { method: method, body: body });
        if (res && res.persona) {
          selectedId = res.persona.id;
          statusMsg = "Saved persona " + res.persona.display_name;
          await loadPersonas();
          if (window.SOCLensPersonaPicker) window.SOCLensPersonaPicker.refresh();
          render(container, opts);
        }
      } catch (err) {
        errorMsg = err && err.message ? err.message : "Save failed.";
        render(container, opts);
      }
    });
    actions.appendChild(saveBtn);

    if (selectedId !== "__new__") {
      const expBtn = el("button", { className: "btn btn-xs btn-ghost", type: "button" }, "Export SOUL.md");
      expBtn.addEventListener("click", async function () {
        try {
          const md = await API.apiFetch("/api/ai/personas/" + encodeURIComponent(active.id) + "/export");
          if (shell && typeof shell.copyText === "function") {
            shell.copyText(String(md || ""), "Copied " + active.id + ".md to clipboard");
          }
        } catch (err) {
          errorMsg = err && err.message ? err.message : "Export failed.";
          render(container, opts);
        }
      });
      actions.appendChild(expBtn);

      if (active.is_builtin) {
        const rstBtn = el("button", { className: "btn btn-xs btn-warn", type: "button", disabled: !canMutate }, "Reset to Built-In");
        rstBtn.addEventListener("click", async function () {
          try {
            await API.apiFetch("/api/ai/personas/" + encodeURIComponent(active.id) + "/reset", { method: "POST" });
            statusMsg = "Reset built-in persona " + active.id;
            await loadPersonas();
            if (window.SOCLensPersonaPicker) window.SOCLensPersonaPicker.refresh();
            render(container, opts);
          } catch (err) {
            errorMsg = err && err.message ? err.message : "Reset failed.";
            render(container, opts);
          }
        });
        actions.appendChild(rstBtn);
      } else {
        const delBtn = el("button", { className: "btn btn-xs btn-danger", type: "button", disabled: !canMutate }, "Delete");
        delBtn.addEventListener("click", async function () {
          try {
            await API.apiFetch("/api/ai/personas/" + encodeURIComponent(active.id), { method: "DELETE" });
            selectedId = "";
            statusMsg = "Deleted persona " + active.id;
            await loadPersonas();
            if (window.SOCLensPersonaPicker) window.SOCLensPersonaPicker.refresh();
            render(container, opts);
          } catch (err) {
            errorMsg = err && err.message ? err.message : "Delete failed.";
            render(container, opts);
          }
        });
        actions.appendChild(delBtn);
      }
    }

    right.appendChild(actions);
    wrap.appendChild(right);
    container.appendChild(wrap);
  }

  window.SOCLensAdminPersonasTab = {
    load: loadPersonas,
    render: render,
  };
})();
