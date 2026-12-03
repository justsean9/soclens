(function () {
  "use strict";

  function QueueSummaryBar(props) {
    const ui = window.SOCLensUI;
    if (!ui) return null;
    const h = ui.h;
    const total = Number(props.total || 0);
    const filtered = Number(props.filtered || 0);
    const selected = Number(props.selected || 0);
    return h(
      "div",
      { className: "sl-queue-summary-bar" },
      h("span", { className: "sl-kpi-pill" }, "Total: " + total),
      h("span", { className: "sl-kpi-pill" }, "Shown: " + filtered),
      selected > 0 ? h("span", { className: "sl-kpi-pill active" }, "Selected: " + selected) : null
    );
  }

  function renderQueueSummaryBar(container, props) {
    if (!container || !window.SOCLensUI) return null;
    return window.SOCLensUI.mountPanel(container, QueueSummaryBar, props || {});
  }

  window.SOCLensQueueSummaryBar = {
    QueueSummaryBar: QueueSummaryBar,
    render: renderQueueSummaryBar,
  };
})();
