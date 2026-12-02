(function () {
  "use strict";

  function filterDetections(items, query) {
    const q = String(query || "").trim().toLowerCase();
    if (!q) return items || [];
    return (items || []).filter(function (d) {
      if (!d._searchText) {
        d._searchText = [d.title, d.name, d.id, d.source, d.severity, d.status, d.description]
          .filter(Boolean).join(" ").toLowerCase();
      }
      return d._searchText.includes(q);
    });
  }

  window.SOCLensAdminDetectionsTab = {
    filterDetections: filterDetections,
  };
})();
