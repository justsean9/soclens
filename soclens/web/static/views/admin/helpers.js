(function () {
  "use strict";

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

  function guessListTypeForIoc(ioc) {
    const v = String(ioc || "").trim().toLowerCase();
    if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(v) || v.startsWith("ip:")) return "ip";
    if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(v) || v.startsWith("hash:")) return "hash";
    if (v.includes(".") && !v.includes(" ")) return "domain";
    return "entity";
  }

  function formatEntityLabel(entry) {
    const ent = (entry && entry.entity) || entry || {};
    return String(ent.name || ent.id || entry.name || entry.id || "");
  }

  function formatEntityId(entry) {
    const ent = (entry && entry.entity) || entry || {};
    return String(ent.id || ent.name || "");
  }

  function formatEntityType(entry) {
    const ent = (entry && entry.entity) || entry || {};
    return String(ent.type || "");
  }

  function clonePolicyObj(pol) {
    try {
      return JSON.parse(JSON.stringify(pol || {}));
    } catch (_e) {
      return Object.assign({}, pol || {});
    }
  }

  window.SOCLensAdminHelpers = {
    el: el,
    guessListTypeForIoc: guessListTypeForIoc,
    formatEntityLabel: formatEntityLabel,
    formatEntityId: formatEntityId,
    formatEntityType: formatEntityType,
    clonePolicyObj: clonePolicyObj,
  };
})();
