(function () {
  "use strict";

  function SettingsStatusCard(props) {
    const ui = window.SOCLensUI;
    if (!ui) return null;
    const h = ui.h;
    const profile = String(props.profile || "default");
    const locked = Boolean(props.locked);
    return h(
      "div",
      { className: "sl-settings-status-card" },
      h("strong", null, "Profile: " + profile),
      h("span", { className: "sl-status-badge" }, locked ? "Locked" : "Unlocked")
    );
  }

  function renderSettingsStatusCard(container, props) {
    if (!container || !window.SOCLensUI) return null;
    return window.SOCLensUI.mountPanel(container, SettingsStatusCard, props || {});
  }

  window.SOCLensSettingsStatusCard = {
    SettingsStatusCard: SettingsStatusCard,
    render: renderSettingsStatusCard,
  };
})();
