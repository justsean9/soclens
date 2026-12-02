(function () {
  "use strict";

  function enhanceWatchlistRows(tbodyEl) {
    if (!tbodyEl) return;
    tbodyEl.querySelectorAll("tr").forEach(function (tr) {
      if (tr.classList.contains("virtual-spacer-row") || tr.dataset.a11yBound === "1") return;
      tr.dataset.a11yBound = "1";
      tr.setAttribute("tabindex", "0");
      tr.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          tr.click();
        }
      });
    });
  }

  window.SOCLensAdminWatchlistsTab = {
    enhanceWatchlistRows: enhanceWatchlistRows,
  };
})();
