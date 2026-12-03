(function () {
  "use strict";

  function ChatStatusBar(props) {
    const ui = window.SOCLensUI;
    if (!ui) return null;
    const h = ui.h;
    const scopeLabel = props.scope === "queue" ? "Queue Triage" : "Free-Form Hunt";
    const statusText = props.isRunning ? "Streaming..." : "Ready";
    return h(
      "div",
      { className: "sl-chat-status-bar" },
      h("span", { className: "sl-chat-scope-pill" }, scopeLabel),
      h("span", { className: "sl-chat-state-text" }, statusText),
      props.activeUsers && props.activeUsers.length
        ? h("span", { className: "sl-chat-presence-count" }, props.activeUsers.length + " active")
        : null
    );
  }

  function renderChatStatusBar(container, props) {
    if (!container || !window.SOCLensUI) return null;
    return window.SOCLensUI.mountPanel(container, ChatStatusBar, props || {});
  }

  window.SOCLensChatStatusBar = {
    ChatStatusBar: ChatStatusBar,
    render: renderChatStatusBar,
  };
})();
