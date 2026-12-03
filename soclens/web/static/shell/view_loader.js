(function () {
  "use strict";

  const loadedScripts = new Set();
  const inFlight = new Map();

  const VIEW_BUNDLES = {
    "free-chat": [
      "/static/views/chat/markdown_engine.js",
      "/static/views/chat/stream_renderer.js",
      "/static/views/chat/tools_trace_card.js",
      "/static/views/chat/scroll_controller.js",
      "/static/views/chat/persona_picker.js",
      "/static/views/chat/chat_status_bar.js",
      "/static/views/free_chat.js",
    ],
    "queue-chat": [
      "/static/views/chat/markdown_engine.js",
      "/static/views/chat/stream_renderer.js",
      "/static/views/chat/tools_trace_card.js",
      "/static/views/chat/scroll_controller.js",
      "/static/views/chat/persona_picker.js",
      "/static/views/chat/chat_status_bar.js",
      "/static/views/queue/models_and_normalizers.js",
      "/static/views/queue/queue_summary_bar.js",
      "/static/views/queue/inspector_pane.js",
      "/static/views/queue/triage_chat_dock.js",
      "/static/views/queue/bulk_actions.js",
      "/static/views/queue/closeout_modal.js",
      "/static/views/queue_ux.js",
      "/static/views/queue_closeout.js",
    ],
    settings: [
      "/static/views/settings/schemas_and_helpers.js",
      "/static/views/settings/field_validators.js",
      "/static/views/settings/dirty_state_guard.js",
      "/static/views/settings/settings_status_card.js",
      "/static/views/settings/user_profile_panel.js",
      "/static/views/settings/appearance_panel.js",
      "/static/views/settings/mappings_multi_panel.js",
      "/static/views/settings_policy.js",
    ],
    admin: [
      "/static/views/admin/helpers.js",
      "/static/views/admin/admin_health_panel.js",
      "/static/views/admin/dashboard_tab.js",
      "/static/views/admin/watchlists_tab.js",
      "/static/views/admin/detections_tab.js",
      "/static/views/admin/policy_auth_tab.js",
      "/static/views/admin/brand_logos_tab.js",
      "/static/views/admin/personas_tab.js",
      "/static/views/admin_workbench.js",
    ],
    logs: [
      "/static/views/forensic_logs.js",
    ],
    knowledge: [
      "/static/vendor/cytoscape/cytoscape.min.js",
      "/static/vendor/cytoscape/dagre.min.js",
      "/static/vendor/cytoscape/cytoscape-dagre.js",
      "/static/vendor/cytoscape/layout-base.js",
      "/static/vendor/cytoscape/cose-base.js",
      "/static/vendor/cytoscape/cytoscape-fcose.js",
      "/static/views/knowledge/knowledge_table_drawer.js",
      "/static/views/knowledge/entity_graph_panel.js",
      "/static/views/knowledge/query_optimization_panel.js",
      "/static/views/knowledge_window.js",
    ],
  };

  function isLocalStaticPath(src) {
    return typeof src === "string" && src.startsWith("/static/") && !src.includes("..");
  }

  function loadScript(src) {
    if (!isLocalStaticPath(src)) {
      return Promise.reject(new Error("Invalid local script path: " + String(src)));
    }
    if (loadedScripts.has(src)) return Promise.resolve();
    if (document.querySelector('script[src="' + src + '"]')) {
      loadedScripts.add(src);
      return Promise.resolve();
    }
    if (inFlight.has(src)) return inFlight.get(src);

    const p = new Promise(function (resolve, reject) {
      const s = document.createElement("script");
      s.src = src;
      s.async = false;
      s.onload = function () {
        loadedScripts.add(src);
        inFlight.delete(src);
        resolve();
      };
      s.onerror = function () {
        inFlight.delete(src);
        reject(new Error("Failed to load " + src));
      };
      document.body.appendChild(s);
    });
    inFlight.set(src, p);
    return p;
  }

  async function ensureBundle(viewId) {
    const scripts = VIEW_BUNDLES[viewId] || [];
    for (let i = 0; i < scripts.length; i++) {
      await loadScript(scripts[i]);
    }
  }

  window.SOCLensLoader = {
    loadScript: loadScript,
    ensureBundle: ensureBundle,
    getBundlePaths: function (viewId) {
      return (VIEW_BUNDLES[viewId] || []).slice();
    },
  };
})();
