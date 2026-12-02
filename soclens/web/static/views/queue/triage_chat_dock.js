(function () {
  "use strict";

  const API = window.SOCLensAPI;
  const DOCK_STORAGE_KEY = "soclens_queue_dock_prefs_v1";

  let dockState = {
    mode: "popout", // "tabs" | "split" | "popout"
    activeTab: "details", // "details" | "chat"
    splitRatioPct: 58,
    popoutRect: null,
  };

  function loadLocalPrefs() {
    try {
      const raw = window.localStorage ? window.localStorage.getItem(DOCK_STORAGE_KEY) : null;
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") {
        if (["tabs", "split", "popout"].includes(parsed.mode)) dockState.mode = parsed.mode;
        if (["details", "chat"].includes(parsed.activeTab)) dockState.activeTab = parsed.activeTab;
        if (typeof parsed.splitRatioPct === "number" && parsed.splitRatioPct >= 30 && parsed.splitRatioPct <= 80) {
          dockState.splitRatioPct = parsed.splitRatioPct;
        }
        if (parsed.popoutRect && typeof parsed.popoutRect === "object") {
          dockState.popoutRect = parsed.popoutRect;
        }
      }
    } catch (_err) {}
  }

  function persistPrefs() {
    try {
      if (window.localStorage) {
        window.localStorage.setItem(DOCK_STORAGE_KEY, JSON.stringify(dockState));
      }
    } catch (_err) {}
    if (API && typeof API.apiFetch === "function") {
      API.apiFetch("/api/ui-prefs", {
        method: "POST",
        body: {
          queue_dock_mode: dockState.mode,
          queue_split_ratio: dockState.splitRatioPct,
          queue_popout_rect: dockState.popoutRect,
        },
      }).catch(function () {});
    }
  }

  function applyDockMode(mode) {
    if (mode && ["tabs", "split", "popout"].includes(mode)) {
      dockState.mode = mode;
    }
    const drawer = document.getElementById("queueDetailsDrawer");
    const inspector = document.getElementById("queueInspector");
    const tabsBar = document.getElementById("qDockTabsBar");
    const dockedHost = document.getElementById("qDockedChatHost");
    const popoutBackdrop = document.getElementById("queueChatPopoutBackdrop");
    const chatWindow = document.getElementById("queueChatWindow");

    document.querySelectorAll("#qDockModeGroup .q-dock-mode-btn").forEach(function (btn) {
      const isAct = btn.dataset.dockMode === dockState.mode;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-pressed", isAct ? "true" : "false");
    });

    if (!drawer || !chatWindow || !popoutBackdrop) return;

    if (dockState.mode === "popout") {
      drawer.classList.remove("docked-split-mode");
      if (tabsBar) tabsBar.classList.add("sl-hidden");
      if (inspector) inspector.classList.remove("sl-hidden");
      if (dockedHost) dockedHost.classList.add("sl-hidden");
      if (chatWindow.parentElement !== popoutBackdrop) {
        popoutBackdrop.appendChild(chatWindow);
      }
    } else {
      if (dockedHost && chatWindow.parentElement !== dockedHost) {
        dockedHost.appendChild(chatWindow);
      }
      popoutBackdrop.classList.remove("open");
      if (dockState.mode === "split") {
        drawer.classList.add("docked-split-mode");
        if (tabsBar) tabsBar.classList.add("sl-hidden");
        if (inspector) inspector.classList.remove("sl-hidden");
        if (dockedHost) dockedHost.classList.remove("sl-hidden");
      } else {
        drawer.classList.remove("docked-split-mode");
        if (tabsBar) tabsBar.classList.remove("sl-hidden");
        const showChat = dockState.activeTab === "chat";
        if (inspector) inspector.classList.toggle("sl-hidden", showChat);
        if (dockedHost) dockedHost.classList.toggle("sl-hidden", !showChat);
        document.querySelectorAll("#qDockTabsBar .q-dock-tab-btn").forEach(function (tb) {
          const isAct = tb.dataset.dockTab === dockState.activeTab;
          tb.classList.toggle("active", isAct);
          tb.setAttribute("aria-selected", isAct ? "true" : "false");
        });
      }
    }
  }

  function setDockMode(mode, persist) {
    applyDockMode(mode);
    if (persist !== false) persistPrefs();
  }

  function setDockTab(tab) {
    dockState.activeTab = tab === "chat" ? "chat" : "details";
    applyDockMode("tabs");
    persistPrefs();
  }

  function saveSplitRatio(pct) {
    if (typeof pct === "number" && pct >= 30 && pct <= 80) {
      dockState.splitRatioPct = Math.round(pct * 10) / 10;
      persistPrefs();
    }
  }

  function savePopoutRect(rect) {
    if (rect && typeof rect === "object") {
      dockState.popoutRect = rect;
      persistPrefs();
    }
  }

  function bindDockControls() {
    loadLocalPrefs();
    document.querySelectorAll("#qDockModeGroup .q-dock-mode-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        setDockMode(btn.dataset.dockMode, true);
      });
    });
    document.querySelectorAll("#qDockTabsBar .q-dock-tab-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        setDockTab(btn.dataset.dockTab);
      });
    });
    applyDockMode(dockState.mode);
  }

  async function populateModelSelectors(opts) {
    const provSel = document.getElementById("qProviderSelect");
    const modSel = document.getElementById("qModelSelect");
    if (!provSel || !modSel || !API) return;
    try {
      const res = await API.apiFetch("/api/ai/models" + (opts && opts.probe ? "?probe=1" : ""));
      if (!res || !res.ok) return;
      const providers = Array.isArray(res.providers) ? res.providers : Object.keys(res.provider_defaults || {});
      const prevProv = provSel.value || res.active_provider || "";
      provSel.innerHTML = "";
      const autoOpt = document.createElement("option");
      autoOpt.value = "";
      autoOpt.textContent = "Provider: Auto";
      provSel.appendChild(autoOpt);
      providers.forEach(function (p) {
        const opt = document.createElement("option");
        opt.value = String(p);
        opt.textContent = String(p);
        provSel.appendChild(opt);
      });
      if (prevProv) provSel.value = prevProv;

      const models = Array.isArray(res.models) ? res.models : [];
      const selectedProv = provSel.value;
      const prevMod = modSel.value || "";
      modSel.innerHTML = "";
      const defMod = document.createElement("option");
      defMod.value = "";
      defMod.textContent = "Model: Default";
      modSel.appendChild(defMod);
      models.filter(function (m) {
        return !selectedProv || !m.provider || m.provider === selectedProv;
      }).forEach(function (m) {
        const id = typeof m === "string" ? m : String(m.id || m.model || "");
        if (!id) return;
        const opt = document.createElement("option");
        opt.value = id;
        opt.textContent = id;
        modSel.appendChild(opt);
      });
      if (prevMod) modSel.value = prevMod;
    } catch (_err) {}
  }

  function getSelectedModelOverride() {
    const provSel = document.getElementById("qProviderSelect");
    const modSel = document.getElementById("qModelSelect");
    return {
      provider: provSel ? String(provSel.value || "").trim() : "",
      model: modSel ? String(modSel.value || "").trim() : "",
    };
  }

  window.SOCLensQueueDock = {
    bindDockControls: bindDockControls,
    setDockMode: setDockMode,
    setDockTab: setDockTab,
    getState: function () { return Object.assign({}, dockState); },
    saveSplitRatio: saveSplitRatio,
    savePopoutRect: savePopoutRect,
    populateModelSelectors: populateModelSelectors,
    getSelectedModelOverride: getSelectedModelOverride,
  };
})();
