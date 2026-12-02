(function () {
  "use strict";

  function bindTabAccessibility(tabBarEl) {
    if (!tabBarEl) return;
    tabBarEl.setAttribute("role", "tablist");
    tabBarEl.querySelectorAll("button").forEach(function (btn) {
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", btn.classList.contains("active") ? "true" : "false");
      btn.setAttribute("tabindex", "0");
    });
  }

  window.SOCLensAdminPolicyAuthTab = {
    bindTabAccessibility: bindTabAccessibility,
  };
})();
