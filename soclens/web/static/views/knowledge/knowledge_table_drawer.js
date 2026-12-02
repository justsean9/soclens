(function () {
  "use strict";

  function filterKnowledgeEntries(entries, query) {
    const q = String(query || "").trim().toLowerCase();
    if (!q) return entries || [];
    return (entries || []).filter(function (e) {
      if (!e._searchText) {
        e._searchText = [
          e.id, e.title, e.category, e.scope, e.status, e.content,
          Array.isArray(e.tags) ? e.tags.join(" ") : "",
        ].filter(Boolean).join(" ").toLowerCase();
      }
      return e._searchText.includes(q);
    });
  }

  function renderRetryBanner(container, msg, onRetry) {
    if (!container) return;
    const banner = document.createElement("div");
    banner.className = "sl-retry-banner";
    banner.setAttribute("role", "alert");
    const txt = document.createElement("span");
    txt.textContent = msg || "Failed to load Knowledge entries.";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-xs btn-danger";
    btn.textContent = "Retry Load";
    btn.addEventListener("click", function () {
      if (typeof onRetry === "function") onRetry();
    });
    banner.appendChild(txt);
    banner.appendChild(btn);
    container.innerHTML = "";
    container.appendChild(banner);
  }

  window.SOCLensKnowledgeTableDrawer = {
    filterKnowledgeEntries: filterKnowledgeEntries,
    renderRetryBanner: renderRetryBanner,
  };
})();
