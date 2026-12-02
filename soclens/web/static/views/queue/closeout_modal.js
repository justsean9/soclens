(function () {
  "use strict";

  function renderPluginControls(containerEl, item, state) {
    if (!containerEl || !item) return false;
    const integ = window.SOCLensIntegrations;
    if (integ && typeof integ.renderPluginCloseoutControls === "function") {
      try {
        return Boolean(integ.renderPluginCloseoutControls(containerEl, item, state));
      } catch (_err) {
        return false;
      }
    }
    return false;
  }

  window.SOCLensQueueCloseoutModal = {
    renderPluginControls: renderPluginControls,
  };
})();
