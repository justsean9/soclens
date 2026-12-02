(function () {
  "use strict";

  function isValidBrandAsset(urlOrData) {
    const v = String(urlOrData || "").trim();
    return !v || v.startsWith("/static/") || v.startsWith("data:image/");
  }

  window.SOCLensAdminBrandLogosTab = {
    isValidBrandAsset: isValidBrandAsset,
  };
})();
