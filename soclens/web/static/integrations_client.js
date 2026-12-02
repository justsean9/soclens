/* SOCLens Pluggable Integrations & AI Provider Client Helper */
(function () {
  "use strict";

  const NS = (window.SOCLens = window.SOCLens || {});
  let cachedCatalog = { connectors: [], ai_providers: [], loadedAt: 0 };

  async function loadCatalog(force) {
    if (!force && cachedCatalog.loadedAt && Date.now() - cachedCatalog.loadedAt < 30000) {
      return cachedCatalog;
    }
    if (!NS.api || typeof NS.api.get !== "function") {
      return cachedCatalog;
    }
    try {
      const res = await NS.api.get("/api/integrations");
      if (res && res.ok) {
        cachedCatalog = {
          connectors: Array.isArray(res.connectors) ? res.connectors : [],
          ai_providers: Array.isArray(res.ai_providers) ? res.ai_providers : [],
          loadedAt: Date.now(),
        };
      }
    } catch (_err) {
      /* non-fatal during initial bootstrap */
    }
    return cachedCatalog;
  }

  function getConnectors() {
    return cachedCatalog.connectors.slice();
  }

  function getConnector(connectorId) {
    const clean = String(connectorId || "").trim().toLowerCase();
    return cachedCatalog.connectors.find(function (c) {
      return c.connector_id === clean || c.source_group === clean;
    }) || null;
  }

  function getAIProviders() {
    return cachedCatalog.ai_providers.slice();
  }

  async function invokeAction(connectorId, action, payload) {
    const cid = encodeURIComponent(String(connectorId || "").trim().toLowerCase());
    return NS.api.post("/api/integrations/" + cid + "/action", Object.assign({ action: action }, payload || {}));
  }

  function renderPluginCloseoutControls(connectorId, containerEl) {
    const conn = getConnector(connectorId);
    if (!conn || !conn.closeout_schema || !containerEl) return false;
    const schema = conn.closeout_schema;
    containerEl.innerHTML = "";

    function buildSelectRow(id, labelText, options) {
      if (!Array.isArray(options) || !options.length) return;
      const wrap = document.createElement("div");
      wrap.style.cssText = "display:flex;flex-direction:column;gap:4px;margin-bottom:8px;";
      const lbl = document.createElement("label");
      lbl.className = "field-label";
      lbl.htmlFor = id;
      lbl.textContent = labelText;
      const sel = document.createElement("select");
      sel.id = id;
      sel.className = "select";
      for (const opt of options) {
        const o = document.createElement("option");
        o.value = String(opt.value || "");
        o.textContent = String(opt.label || opt.value || "");
        sel.appendChild(o);
      }
      wrap.appendChild(lbl);
      wrap.appendChild(sel);
      containerEl.appendChild(wrap);
    }

    buildSelectRow("cmPluginStatusSelect", conn.display_name + " Status", schema.statuses || []);
    buildSelectRow("cmPluginVerdictSelect", conn.display_name + " Verdict / Disposition", schema.verdicts || []);
    return true;
  }

  NS.Integrations = {
    loadCatalog: loadCatalog,
    getConnectors: getConnectors,
    getConnector: getConnector,
    getAIProviders: getAIProviders,
    invokeAction: invokeAction,
    renderPluginCloseoutControls: renderPluginCloseoutControls,
  };
})();
