(function () {
  "use strict";

  function AdminHealthPanel(props) {
    const ui = window.SOCLensUI;
    if (!ui) return null;
    const h = ui.h;
    const dialect = String(props.dialect || "sqlite");
    const version = String(props.version || "3.3.0");
    return h(
      "div",
      { className: "sl-admin-health-panel" },
      h("span", { className: "sl-kpi-pill" }, "SOCLens v" + version),
      h("span", { className: "sl-kpi-pill" }, "DB: " + dialect)
    );
  }

  function renderAdminHealthPanel(container, props) {
    if (!container || !window.SOCLensUI) return null;
    return window.SOCLensUI.mountPanel(container, AdminHealthPanel, props || {});
  }

  window.SOCLensAdminHealthPanel = {
    AdminHealthPanel: AdminHealthPanel,
    render: renderAdminHealthPanel,
  };
})();
