(function () {
  "use strict";

  function renderSkeleton(container) {
    if (!container) return;
    container.innerHTML = '<div class="sl-skeleton-wrap">'
      + '<div class="sl-skeleton-line short"></div>'
      + '<div class="sl-skeleton-line tall"></div>'
      + '<div class="sl-skeleton-line med"></div>'
      + '<div class="sl-skeleton-line tall"></div>'
      + '</div>';
  }

  function renderRetryBanner(container, msg, onRetry) {
    if (!container) return;
    const banner = document.createElement("div");
    banner.className = "sl-retry-banner";
    banner.setAttribute("role", "alert");
    const txt = document.createElement("span");
    txt.textContent = msg || "Failed to load Admin Dashboard.";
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

  window.SOCLensAdminDashboardTab = {
    renderSkeleton: renderSkeleton,
    renderRetryBanner: renderRetryBanner,
  };
})();
