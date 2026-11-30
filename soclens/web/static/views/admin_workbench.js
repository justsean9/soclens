(function () {
  "use strict";

  const Views = window.SOCLensViews;
  const API = window.SOCLensAPI;
  const Ctx = window.SOCLensCtxMenu;
  if (!Views || !API) return;

  const SUBTABS = [
    { id: "dashboard", label: "1. Diagnostics & DB (/api/admin/dashboard)" },
    { id: "watchlists", label: "2. RF Watchlists (21 ListTypes)" },
    { id: "brands", label: "3. Brand Logo Sync & Audit" },
    { id: "branding", label: "4. Interface Branding" },
    { id: "ai_policy", label: "5. AI Policy & 32 Tools (DB)" },
    { id: "admin_settings", label: "6. Admin Settings & DB Sync" },
    { id: "mock_lab", label: "7. Mock RF & S1 Lab" },
  ];

  const TOOL_GROUPS = {
    splunk_search: "splunk_search",
    splunk_list_indexes: "splunk_search",
    splunk_list_saved_searches: "splunk_search",
    splunk_es_list_notables: "splunk_es",
    splunk_es_get_finding: "splunk_es",
    splunk_es_list_investigations: "splunk_es",
    splunk_es_list_risk_events: "splunk_es",
    splunk_es_lookup_asset: "splunk_es",
    splunk_es_lookup_identity: "splunk_es",
    splunk_es_query_threat_intel: "splunk_es",
    s1_list_threats: "sentinelone",
    s1_get_threat_timeline: "sentinelone",
    s1_list_cloud_alerts: "sentinelone",
    s1_list_agents: "sentinelone",
    s1_get_agent: "sentinelone",
    s1_list_activities: "sentinelone",
    s1_dv_query: "sentinelone",
    rf_search_alerts: "recorded_future",
    rf_get_alert: "recorded_future",
    rf_search_playbook_alerts: "recorded_future",
    rf_get_playbook_alert: "recorded_future",
    rf_lookup_ioc_or_cve: "recorded_future",
    rf_search_analyst_notes: "recorded_future",
    rf_soar_enrich: "recorded_future",
    rf_links_search: "recorded_future",
    rf_get_watchlists: "watchlists_osint",
    rf_get_watchlist_entities: "watchlists_osint",
    osint_enrich_target: "watchlists_osint",
    unified_research_target: "watchlists_osint",
    local_search_alerts_history: "local_db",
    local_lookup_ioc_sightings: "local_db",
    local_search_soc_knowledge: "local_db",
  };

  let shell = null;
  let initialized = false;
  let activeSubtab = "dashboard";
  let lastRenderedSubtab = "dashboard";

  // 4.1 Dashboard state
  let dashboardData = null;
  let dashboardError = "";
  let clusterStatusData = null;
  let clusterRefreshTimer = null;
  let dashRetentionDays = "90";
  let dashClearSource = "";
  let dashLastActionResult = null;

  // 4.2 Watchlists state
  const wlState = {
    configured: true,
    error: "",
    lists: [],
    listTypes: [],
    availableCompanyTags: [],
    maxEntityTags: 9,
    selectedListId: "",
    detail: null,
    listSearch: "",
    listTypeFilter: "ALL",
    entitySearch: "",
    entitySortField: "name",
    entitySortDesc: false,
    checkedEntityIds: new Set(),
    editingEntityId: "",
    addValue: "",
    addType: "",
    addAnnotation: "",
    entityMatchResults: [],
    dnsCheckResult: null,
    showArch: false,
    showCreateDrawer: false,
    showRawJson: false,
    newListName: "",
    newListType: "entity",
    bulkAnnotationText: "",
    lastDryRun: null,
    editCtxDraft: { annotation: "", source: "", domain: "" },
    editTagsDraft: [],
  };

  // 4.4 Brand Logo Sync state
  const brandState = {
    data: null,
    loading: false,
    selectionInitialized: false,
    targetListId: "",
    sourceListId: "",
    brandLists: [],
    domainLists: [],
    rfError: "",
    checkedDomains: new Set(),
    focusedDomain: "",
    activeDataView: "state",
    issueFilter: "all",
    domainFilter: "",
    sortAsc: true,
    showAdvanced: false,
    singleDomainInput: "",
    lastDeltaResult: null,
    lastActionMsg: "",
    overridesText: "{}",
    ignoredText: "",
    watchIntervalSec: "3600",
    watchProgressLog: [],
    previewModal: null,
    previewModalBg: "checker",
  };

  // 4.5 Interface Branding state
  const uiBrandState = {
    loading: false,
    saving: false,
    draft: null,
    saved: null,
    defaults: null,
    profileName: "default",
    storageDialect: "sqlite",
    error: "",
    statusMsg: "",
  };

  // 4.6 Admin Auth & AI Policy + Controlled DB Settings state
  const adminAuthState = {
    checked: false,
    loading: false,
    passwordConfigured: false,
    tier2PasswordConfigured: false,
    cliAdminFlag: false,
    storageOk: true,
    storageDialect: "sqlite",
    unlockError: "",
    tier2UnlockError: "",
  };

  const TIER2_SUBTABS = new Set(["watchlists", "brands"]);

  function isTier2Enabled() {
    if (isAdminEnabled()) return true;
    return Boolean(shell && shell.getState().tier2Enabled);
  }

  const aiPolicyAdminState = {
    loading: false,
    saving: false,
    policyData: null,
    policyDraft: null,
    dirty: false,
    meta: null,
    controlledItems: [],
    eligibleAiKeys: [],
    pushKey: "rf_llm_provider",
    pushValue: "",
    pushLocked: true,
    pwStatusMsg: "",
    pwErrorMsg: "",
    t2StatusMsg: "",
    t2ErrorMsg: "",
  };

  const adminSettingsState = {
    loading: false,
    saving: false,
    snapshot: null,
    activeCategory: "ai",
    edits: {},
    controlledItems: [],
    error: "",
  };

  const mockLabState = {
    loading: false,
    busy: false,
    status: null,
    preview: null,
    previewTab: "s1_threats",
    sourceProfile: "",
    shiftTimestamps: true,
    forceOpenStatuses: false,
    rfDraft: null,
    s1Draft: null,
    injectKind: "s1_threat",
    injectTitle: "",
    injectIndicator: "",
    injectHostname: "",
    targetProfileName: "mock-lab",
    isolateDb: true,
    error: "",
  };

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "className") node.className = v;
        else if (k === "style" && typeof v === "object") Object.assign(node.style, v);
        else if (k === "disabled" || k === "checked" || k === "selected") node[k] = Boolean(v);
        else if (v !== undefined && v !== null) node.setAttribute(k, String(v));
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function isDryRun() {
    return shell ? shell.isDryRun() : false;
  }

  function isAdminEnabled() {
    return shell ? shell.isAdminEnabled() : false;
  }

  function guessListTypeForIoc(ioc) {
    const v = String(ioc || "").trim().toLowerCase();
    if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(v) || v.startsWith("ip:")) return "ip";
    if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(v) || v.startsWith("hash:")) return "hash";
    if (v.includes(".") && !v.includes(" ")) return "domain";
    return "entity";
  }

  function formatEntityLabel(entry) {
    const ent = (entry && entry.entity) || entry || {};
    return String(ent.name || ent.id || entry.name || entry.id || "");
  }

  function formatEntityId(entry) {
    const ent = (entry && entry.entity) || entry || {};
    return String(ent.id || ent.name || "");
  }

  function formatEntityType(entry) {
    const ent = (entry && entry.entity) || entry || {};
    return String(ent.type || "");
  }

  async function requireConfirmUnlessDryRun(title, desc, btnLabel) {
    if (isDryRun()) return true;
    if (!shell) return true;
    return await shell.confirmDouble(title, desc, btnLabel);
  }

  async function loadDashboard() {
    if (!isAdminEnabled()) return;
    dashboardError = "";
    try {
      dashboardData = await API.apiFetch("/api/admin/dashboard");
      if (dashboardData && dashboardData.cluster_status) {
        clusterStatusData = dashboardData.cluster_status;
      }
      if (activeSubtab === "dashboard") {
        renderBody();
      }
    } catch (err) {
      dashboardError = (err && err.message) ? err.message : String(err || "Unknown error");
      if (activeSubtab === "dashboard") {
        renderBody();
      }
      if (shell) shell.showToast("Dashboard load failed: " + dashboardError);
    }
  }

  async function loadClusterStatus() {
    if (!isAdminEnabled()) return;
    try {
      clusterStatusData = await API.apiFetch("/api/admin/cluster-status");
      if (activeSubtab === "dashboard") {
        renderBody();
      }
    } catch (_ignored) {}
  }

  function scheduleClusterStatusRefresh() {
    if (clusterRefreshTimer) return;
    clusterRefreshTimer = setTimeout(function () {
      clusterRefreshTimer = null;
      loadClusterStatus();
    }, 250);
  }

  async function loadWatchlists(selectId) {
    if (!isTier2Enabled()) return;
    wlState.error = "";
    try {
      const res = await API.apiFetch("/api/admin/watchlists");
      wlState.configured = res.configured !== false;
      wlState.lists = Array.isArray(res.lists) ? res.lists : [];
      wlState.listTypes = Array.isArray(res.list_types) ? res.list_types : [];
      wlState.availableCompanyTags = Array.isArray(res.available_company_tags) ? res.available_company_tags : [];
      wlState.maxEntityTags = Number(res.max_entity_tags || 9);
      if (selectId) {
        wlState.selectedListId = selectId;
      } else if (!wlState.selectedListId && wlState.lists.length) {
        wlState.selectedListId = String(wlState.lists[0].id || "");
      }
      if (wlState.selectedListId) {
        await loadWatchlistDetail(wlState.selectedListId);
      } else {
        wlState.detail = null;
        if (activeSubtab === "watchlists") renderBody();
      }
    } catch (err) {
      wlState.error = (err && err.message) ? err.message : String(err || "Unknown error");
      if (activeSubtab === "watchlists") renderBody();
      if (shell) shell.showToast("Watchlists load failed: " + wlState.error);
    }
  }

  async function loadWatchlistDetail(listId, listType) {
    if (!isTier2Enabled() || !listId) return;
    try {
      const listObj = wlState.lists.find(function (l) { return String(l.id) === String(listId); });
      const lt = listType || (listObj && listObj.type) || "";
      const qs = "?list_id=" + encodeURIComponent(listId) + (lt ? ("&list_type=" + encodeURIComponent(lt)) : "");
      const res = await API.apiFetch("/api/admin/watchlists" + qs);
      wlState.selectedListId = listId;
      wlState.detail = res;
      wlState.checkedEntityIds.clear();
      wlState.editingEntityId = "";
      wlState.dnsCheckResult = null;
      if (Array.isArray(res.available_company_tags) && res.available_company_tags.length) {
        wlState.availableCompanyTags = res.available_company_tags;
      }
      if (activeSubtab === "watchlists") renderBody();
    } catch (err) {
      if (activeSubtab === "watchlists") renderBody();
      if (shell) shell.showToast("Watchlist detail failed: " + err.message);
    }
  }

  async function loadBrands(opts) {
    if (!isTier2Enabled()) return;
    if (opts && opts.listId !== undefined) {
      brandState.targetListId = String(opts.listId || "").trim();
      brandState.selectionInitialized = true;
    }
    if (opts && opts.sourceListId !== undefined) {
      brandState.sourceListId = String(opts.sourceListId || "").trim();
      brandState.selectionInitialized = true;
    }
    brandState.loading = true;
    if (activeSubtab === "brands") renderBody();
    try {
      const qsParts = [];
      if (brandState.selectionInitialized) {
        if (brandState.targetListId) {
          qsParts.push("list_id=" + encodeURIComponent(brandState.targetListId));
        }
        qsParts.push("source_list_id=" + encodeURIComponent(brandState.sourceListId || ""));
      }
      const qs = qsParts.length ? ("?" + qsParts.join("&")) : "";
      const bRes = await API.apiFetch("/api/admin/brand-logos" + qs);
      brandState.loading = false;
      brandState.data = bRes || null;
      brandState.rfError = (bRes && bRes.rf_error) ? String(bRes.rf_error) : "";
      brandState.brandLists = (bRes && Array.isArray(bRes.brand_lists)) ? bRes.brand_lists : [];
      brandState.domainLists = (bRes && Array.isArray(bRes.domain_lists)) ? bRes.domain_lists : [];

      if (bRes) {
        brandState.overridesText = JSON.stringify(bRes.overrides || {}, null, 2);
        brandState.ignoredText = String(bRes.ignored_hashes_text || "");
        if (!brandState.selectionInitialized) {
          if (bRes.resolved_list_id !== undefined) {
            brandState.targetListId = String(bRes.resolved_list_id || "");
          }
          if (bRes.resolved_source_list_id !== undefined) {
            brandState.sourceListId = String(bRes.resolved_source_list_id || "");
          }
          brandState.selectionInitialized = true;
        } else {
          if (!brandState.targetListId && bRes.resolved_list_id) {
            brandState.targetListId = String(bRes.resolved_list_id || "");
          }
        }
        const sites = Array.isArray(bRes.sites) ? bRes.sites : [];
        const hasFocused = sites.some(function (s) { return s.domain === brandState.focusedDomain; });
        if ((!brandState.focusedDomain || !hasFocused) && sites.length) {
          brandState.focusedDomain = String(sites[0].domain || "");
        } else if (!sites.length) {
          brandState.focusedDomain = "";
        }
      }
      renderBody();
    } catch (err) {
      brandState.loading = false;
      brandState.rfError = err.message || String(err);
      renderBody();
      if (shell) shell.showToast("Brand logos load failed: " + err.message);
    }
  }

  async function loadUiBranding() {
    if (!isAdminEnabled()) return;
    uiBrandState.loading = true;
    uiBrandState.error = "";
    if (activeSubtab === "branding") renderBody();
    try {
      const res = await API.apiFetch("/api/admin/branding");
      uiBrandState.loading = false;
      uiBrandState.saved = res.branding ? Object.assign({}, res.branding) : null;
      uiBrandState.draft = res.branding ? Object.assign({}, res.branding) : null;
      uiBrandState.defaults = res.defaults ? Object.assign({}, res.defaults) : null;
      uiBrandState.profileName = String(res.profile_name || "default");
      uiBrandState.storageDialect = String(res.storage_dialect || "sqlite");
      renderBody();
    } catch (err) {
      uiBrandState.loading = false;
      uiBrandState.error = err.message || String(err);
      renderBody();
      if (shell) shell.showToast("Interface branding load failed: " + err.message);
    }
  }

  async function loadAdminAuthStatus() {
    adminAuthState.loading = true;
    try {
      const res = await API.apiFetch("/api/admin/auth/status");
      adminAuthState.checked = true;
      adminAuthState.loading = false;
      adminAuthState.passwordConfigured = Boolean(res.password_configured);
      adminAuthState.tier2PasswordConfigured = Boolean(res.tier2_password_configured);
      adminAuthState.cliAdminFlag = Boolean(res.cli_admin_flag);
      adminAuthState.storageOk = res.storage_ok !== false;
      adminAuthState.storageDialect = String(res.storage_dialect || "sqlite");
      if (shell && (typeof res.admin_enabled === "boolean" || typeof res.tier2_enabled === "boolean")) {
        shell.applyStatusPayload({
          admin_enabled: Boolean(res.admin_enabled),
          tier2_enabled: Boolean(res.tier2_enabled),
        });
      }
      renderTopbarState();
      renderBody();
    } catch (err) {
      adminAuthState.checked = true;
      adminAuthState.loading = false;
      adminAuthState.unlockError = err.message || String(err);
      renderBody();
    }
  }

  async function unlockAdminWithPassword(password) {
    adminAuthState.unlockError = "";
    try {
      const res = await API.apiFetch("/api/admin/auth/unlock", {
        method: "POST",
        body: { password: String(password || "") },
      });
      if (shell) {
        shell.applyStatusPayload({ admin_enabled: Boolean(res.admin_enabled) });
        shell.showToast("Admin Mode unlocked.");
      }
      adminAuthState.cliAdminFlag = Boolean(res.cli_admin_flag);
      renderTopbarState();
      renderSubtabs();
      loadActiveSubtab();
    } catch (err) {
      adminAuthState.unlockError = err.message || "Unlock failed.";
      renderBody();
    }
  }

  async function lockAdminSession() {
    try {
      const res = await API.apiFetch("/api/admin/auth/lock", { method: "POST", body: {} });
      if (shell) {
        shell.applyStatusPayload({ admin_enabled: Boolean(res.admin_enabled) });
        shell.showToast("Admin Mode locked.");
      }
      renderTopbarState();
      renderSubtabs();
      renderBody();
    } catch (err) {
      if (shell) shell.showToast("Lock failed: " + err.message);
    }
  }

  async function unlockTier2WithPassword(password) {
    adminAuthState.tier2UnlockError = "";
    try {
      const res = await API.apiFetch("/api/admin/auth/unlock-tier2", {
        method: "POST",
        body: { password: String(password || "") },
      });
      if (shell) {
        shell.applyStatusPayload({
          admin_enabled: Boolean(res.admin_enabled),
          tier2_enabled: Boolean(res.tier2_enabled),
        });
        shell.showToast("Tier 2 Mode unlocked (Watchlists, Brand Sync & Knowledge Management).");
      }
      if (!isAdminEnabled() && !TIER2_SUBTABS.has(activeSubtab)) {
        activeSubtab = "watchlists";
      }
      renderTopbarState();
      renderSubtabs();
      loadActiveSubtab();
    } catch (err) {
      adminAuthState.tier2UnlockError = err.message || "Tier 2 unlock failed.";
      renderBody();
    }
  }

  async function lockTier2Session() {
    try {
      const res = await API.apiFetch("/api/admin/auth/lock-tier2", { method: "POST", body: {} });
      if (shell) {
        shell.applyStatusPayload({
          admin_enabled: Boolean(res.admin_enabled),
          tier2_enabled: Boolean(res.tier2_enabled),
        });
        shell.showToast("Tier 2 Mode locked.");
      }
      renderTopbarState();
      renderSubtabs();
      renderBody();
    } catch (err) {
      if (shell) shell.showToast("Tier 2 lock failed: " + err.message);
    }
  }

  async function setTier2PasswordInDb(password, confirmPassword) {
    aiPolicyAdminState.t2StatusMsg = "";
    aiPolicyAdminState.t2ErrorMsg = "";
    try {
      const res = await API.apiFetch("/api/admin/auth/set-tier2-password", {
        method: "POST",
        body: { password: String(password || ""), confirm_password: String(confirmPassword || "") },
      });
      adminAuthState.tier2PasswordConfigured = Boolean(res.tier2_password_configured);
      aiPolicyAdminState.t2StatusMsg = "Tier 2 shared password saved to DB.";
      if (shell) shell.showToast("Tier 2 shared password updated.");
      renderBody();
    } catch (err) {
      aiPolicyAdminState.t2ErrorMsg = err.message || "Failed to update Tier 2 password.";
      renderBody();
    }
  }

  function clonePolicyObj(pol) {
    return pol ? JSON.parse(JSON.stringify(pol)) : null;
  }

  async function loadAdminAiPolicy() {
    if (!isAdminEnabled()) return;
    aiPolicyAdminState.loading = true;
    if (activeSubtab === "ai_policy") renderBody();
    try {
      const [polRes, ctrlRes, authRes] = await Promise.all([
        API.apiFetch("/api/admin/ai-policy"),
        API.apiFetch("/api/admin/controlled-settings"),
        API.apiFetch("/api/admin/auth/status"),
      ]);
      aiPolicyAdminState.loading = false;
      aiPolicyAdminState.policyData = polRes || null;
      if (!aiPolicyAdminState.dirty && polRes && polRes.policy) {
        aiPolicyAdminState.policyDraft = clonePolicyObj(polRes.policy);
      }
      aiPolicyAdminState.meta = (polRes && polRes.meta) || null;
      aiPolicyAdminState.controlledItems = (ctrlRes && Array.isArray(ctrlRes.items)) ? ctrlRes.items : [];
      aiPolicyAdminState.eligibleAiKeys = (ctrlRes && Array.isArray(ctrlRes.eligible_ai_keys)) ? ctrlRes.eligible_ai_keys : [];
      if (aiPolicyAdminState.eligibleAiKeys.length && !aiPolicyAdminState.pushKey) {
        aiPolicyAdminState.pushKey = aiPolicyAdminState.eligibleAiKeys[0].key;
      }
      if (authRes) {
        adminAuthState.passwordConfigured = Boolean(authRes.password_configured);
        adminAuthState.tier2PasswordConfigured = Boolean(authRes.tier2_password_configured);
        adminAuthState.cliAdminFlag = Boolean(authRes.cli_admin_flag);
      }
      renderBody();
    } catch (err) {
      aiPolicyAdminState.loading = false;
      renderBody();
      if (shell) shell.showToast("Failed to load Admin AI Policy: " + err.message);
    }
  }

  async function saveAdminAiPolicy() {
    const draft = aiPolicyAdminState.policyDraft;
    if (!draft) return;
    aiPolicyAdminState.saving = true;
    try {
      const payload = {
        background_triage_enabled: Boolean(draft.background_triage_enabled),
        auto_env_discovery_enabled: Boolean(draft.auto_env_discovery_enabled),
        auto_splunk_learning_enabled: Boolean(draft.auto_splunk_learning_enabled),
        auto_s1_learning_enabled: Boolean(draft.auto_s1_learning_enabled),
        env_tenant_fields: Array.isArray(draft.env_tenant_fields)
          ? draft.env_tenant_fields
          : String(draft.env_tenant_fields || "tenant, customer, client, fi, org, bunit")
              .split(",")
              .map(function (s) { return s.trim(); })
              .filter(Boolean),
        cross_search_enabled: Boolean(draft.cross_search_enabled),
        splunk_search_enabled: Boolean(draft.splunk_search_enabled),
        splunk_es_enabled: Boolean(draft.splunk_es_enabled),
        sentinelone_enabled: Boolean(draft.sentinelone_enabled),
        recorded_future_enabled: Boolean(draft.recorded_future_enabled),
        watchlists_osint_enabled: Boolean(draft.watchlists_osint_enabled),
        local_db_enabled: Boolean(draft.local_db_enabled),
        disabled_tools: Array.isArray(draft.disabled_tools) ? draft.disabled_tools : [],
        max_tool_steps: Math.max(1, Math.min(500, Number(draft.max_tool_steps) || 25)),
        max_identical_tool_calls: Math.max(1, Math.min(50, Number(draft.max_identical_tool_calls) || 3)),
        max_same_tool_failures: Math.max(1, Math.min(100, Number(draft.max_same_tool_failures) || 4)),
        ai_kill_switch_active: Boolean(draft.ai_kill_switch_active),
        kill_switch_visible: Boolean(draft.kill_switch_visible),
        kill_switch_confirm_engage: Boolean(draft.kill_switch_confirm_engage),
        kill_switch_confirm_resume: Boolean(draft.kill_switch_confirm_resume),
        kill_switch_persist_across_restarts: Boolean(draft.kill_switch_persist_across_restarts),
        kill_switch_label: String(draft.kill_switch_label || "AI Kill Switch"),
        kill_switch_hotkey: String(draft.kill_switch_hotkey || "f12"),
        learning_mode: draft.learning_mode === "auto" ? "auto" : "manual",
      };
      const res = await API.apiFetch("/api/admin/ai-policy", { method: "POST", body: payload });
      aiPolicyAdminState.saving = false;
      aiPolicyAdminState.policyData = res;
      aiPolicyAdminState.policyDraft = clonePolicyObj(res.policy);
      aiPolicyAdminState.meta = res.meta || null;
      aiPolicyAdminState.dirty = false;
      API.broadcastSync("view_sync", { kind: "ai_policy_updated" });
      if (shell) {
        shell.applyStatusPayload({
          ai_kill_switch_active: Boolean(res.policy && res.policy.ai_kill_switch_active),
          learning_mode: (res.policy && res.policy.learning_mode) || "manual",
          auto_env_discovery_enabled: Boolean(res.policy && res.policy.auto_env_discovery_enabled),
          auto_splunk_learning_enabled: Boolean(res.policy && res.policy.auto_splunk_learning_enabled),
          auto_s1_learning_enabled: Boolean(res.policy && res.policy.auto_s1_learning_enabled),
          env_tenant_fields: Array.isArray(res.policy && res.policy.env_tenant_fields) ? res.policy.env_tenant_fields : undefined,
        });
        shell.showToast("AI Policy & 32 Tools pushed to DB source of record.");
      }
      renderBody();
    } catch (err) {
      aiPolicyAdminState.saving = false;
      if (shell) shell.showToast("Failed to save AI Policy to DB: " + err.message);
      renderBody();
    }
  }

  async function pushLocalAiControlToDb() {
    try {
      const res = await API.apiFetch("/api/admin/controlled-settings", {
        method: "POST",
        body: { action: "push_from_local" },
      });
      aiPolicyAdminState.controlledItems = Array.isArray(res.items) ? res.items : [];
      if (shell) shell.showToast("Pushed " + (res.pushed_count || 0) + " local AI Control setting(s) to DB.");
      renderBody();
    } catch (err) {
      if (shell) shell.showToast("Push failed: " + err.message);
    }
  }

  async function pushSingleControlledSetting() {
    const key = String(aiPolicyAdminState.pushKey || "").trim();
    if (!key) return;
    try {
      const items = {};
      items[key] = {
        value: String(aiPolicyAdminState.pushValue || ""),
        category: "ai_control",
        locked_for_analysts: Boolean(aiPolicyAdminState.pushLocked),
      };
      const res = await API.apiFetch("/api/admin/controlled-settings", {
        method: "POST",
        body: { action: "push", items: items },
      });
      aiPolicyAdminState.controlledItems = Array.isArray(res.items) ? res.items : [];
      aiPolicyAdminState.pushValue = "";
      if (shell) shell.showToast("Pushed '" + key + "' to DB controlled store.");
      renderBody();
    } catch (err) {
      if (shell) shell.showToast("Push failed: " + err.message);
    }
  }

  async function deleteControlledSetting(key) {
    try {
      const res = await API.apiFetch("/api/admin/controlled-settings", {
        method: "POST",
        body: { action: "delete", key: key },
      });
      aiPolicyAdminState.controlledItems = Array.isArray(res.items) ? res.items : [];
      if (shell) shell.showToast("Removed '" + key + "' from DB controlled store.");
      renderBody();
    } catch (err) {
      if (shell) shell.showToast("Delete failed: " + err.message);
    }
  }

  async function setAdminPasswordInDb(password, confirmPassword) {
    aiPolicyAdminState.pwStatusMsg = "";
    aiPolicyAdminState.pwErrorMsg = "";
    try {
      const res = await API.apiFetch("/api/admin/auth/set-password", {
        method: "POST",
        body: { password: String(password || ""), confirm_password: String(confirmPassword || "") },
      });
      adminAuthState.passwordConfigured = Boolean(res.password_configured);
      aiPolicyAdminState.pwStatusMsg = "Admin password saved to DB (" + (adminAuthState.storageDialect || "db") + ").";
      if (shell) shell.showToast("DB Admin password updated.");
      renderBody();
    } catch (err) {
      aiPolicyAdminState.pwErrorMsg = err.message || "Failed to update Admin password.";
      renderBody();
    }
  }

  async function loadAdminSettingsSubtab() {
    if (!isAdminEnabled()) return;
    if (window.SOCLensSettingsRenderer && typeof window.SOCLensSettingsRenderer.mount === "function") {
      const container = document.getElementById("adminBodyContainer");
      if (
        typeof window.SOCLensSettingsRenderer.isMounted === "function" &&
        container &&
        window.SOCLensSettingsRenderer.isMounted(container) &&
        typeof window.SOCLensSettingsRenderer.refresh === "function"
      ) {
        await window.SOCLensSettingsRenderer.refresh();
      } else if (activeSubtab === "admin_settings") {
        renderBody();
      }
      return;
    }
    adminSettingsState.loading = true;
    adminSettingsState.error = "";
    if (activeSubtab === "admin_settings") renderBody();
    try {
      const [setRes, ctrlRes] = await Promise.all([
        API.apiFetch("/api/settings"),
        API.apiFetch("/api/admin/controlled-settings"),
      ]);
      adminSettingsState.loading = false;
      adminSettingsState.snapshot = setRes || null;
      adminSettingsState.controlledItems = (ctrlRes && Array.isArray(ctrlRes.items)) ? ctrlRes.items : [];
      if (setRes && Array.isArray(setRes.categories) && setRes.categories.length) {
        const hasCat = setRes.categories.some(function (c) { return c.id === adminSettingsState.activeCategory; });
        if (!hasCat) adminSettingsState.activeCategory = setRes.categories[0].id;
      }
      renderBody();
    } catch (err) {
      adminSettingsState.loading = false;
      adminSettingsState.error = err.message || String(err);
      renderBody();
    }
  }

  async function saveAdminSettingsChanges() {
    const keys = Object.keys(adminSettingsState.edits);
    if (!keys.length) return;
    adminSettingsState.saving = true;
    renderBody();
    try {
      const res = await API.apiFetch("/api/settings", {
        method: "POST",
        body: { settings: adminSettingsState.edits },
      });
      adminSettingsState.saving = false;
      adminSettingsState.snapshot = res || adminSettingsState.snapshot;
      adminSettingsState.edits = {};
      if (shell) shell.showToast("Saved " + keys.length + " Admin setting(s) to profile.");
      renderBody();
    } catch (err) {
      adminSettingsState.saving = false;
      if (shell) shell.showToast("Save failed: " + err.message);
      renderBody();
    }
  }

  async function pushAllLocalSettingsToDb() {
    try {
      const res = await API.apiFetch("/api/admin/controlled-settings", {
        method: "POST",
        body: { action: "push_all_local" },
      });
      adminSettingsState.controlledItems = Array.isArray(res.items) ? res.items : [];
      aiPolicyAdminState.controlledItems = adminSettingsState.controlledItems;
      if (shell) shell.showToast("Pushed " + (res.pushed_count || 0) + " setting(s) to DB & rehydrated.");
      renderBody();
    } catch (err) {
      if (shell) shell.showToast("Push failed: " + err.message);
    }
  }

  async function rehydrateControlledFromDb() {
    try {
      const res = await API.apiFetch("/api/admin/controlled-settings", {
        method: "POST",
        body: { action: "rehydrate" },
      });
      adminSettingsState.controlledItems = Array.isArray(res.items) ? res.items : [];
      if (shell) shell.showToast("Rehydrated " + (res.rehydrated_count || 0) + " setting(s) from DB.");
      loadAdminSettingsSubtab();
    } catch (err) {
      if (shell) shell.showToast("Rehydrate failed: " + err.message);
    }
  }

  function loadActiveSubtab() {
    if (!isTier2Enabled()) return;
    if (!isAdminEnabled() && !TIER2_SUBTABS.has(activeSubtab)) {
      activeSubtab = "watchlists";
      renderSubtabs();
    }
    if (activeSubtab === "dashboard" && isAdminEnabled()) return loadDashboard();
    else if (activeSubtab === "watchlists") return loadWatchlists();
    else if (activeSubtab === "brands") return loadBrands();
    else if (activeSubtab === "branding" && isAdminEnabled()) return loadUiBranding();
    else if (activeSubtab === "ai_policy" && isAdminEnabled()) return loadAdminAiPolicy();
    else if (activeSubtab === "admin_settings" && isAdminEnabled()) return loadAdminSettingsSubtab();
    else if (activeSubtab === "mock_lab" && isAdminEnabled()) return loadMockLab();
    return Promise.resolve();
  }

  // ==================== SUBTAB 4.1: DASHBOARD ====================
  function renderDashboard(container) {
    const d = dashboardData || {};
    const diag = d.diagnostics || {};
    const denials = d.api_access_denials || {};
    const denialKeys = Object.keys(denials);
    const cacheAges = d.alert_cache_ages || {};

    const wrap = el("div", { className: "wl-wb-wrap" });

    if (dashboardError) {
      const errBanner = el("div", { className: "guardrail-s1-banner" });
      errBanner.appendChild(el("strong", { style: { color: "var(--danger-bright)" } }, "Dashboard load failed: "));
      errBanner.appendChild(el("span", null, dashboardError));
      wrap.appendChild(errBanner);
    }
    if (diag.storage_error) {
      const dbBanner = el("div", { className: "guardrail-s1-banner" });
      dbBanner.appendChild(el("strong", { style: { color: "var(--warn-bright)" } }, "Database Warning: "));
      dbBanner.appendChild(el("span", null, diag.storage_error));
      wrap.appendChild(dbBanner);
    }

    // 4 Summary Cards
    const cardsGrid = el("div", { className: "brand-arch-grid" });
    function addDashCard(title, rows) {
      const card = el("div", { className: "brand-arch-step" });
      card.appendChild(el("strong", null, title));
      for (const [k, v] of rows) {
        card.appendChild(el("div", { style: { fontFamily: "var(--font-mono)", fontSize: "10.3px" } }, k + ": " + v));
      }
      cardsGrid.appendChild(card);
    }
    addDashCard("1. Process & Storage", [
      ["Workspace", diag.workspace_dir || "\u2014"],
      ["DB Dialect", diag.storage_dialect || "\u2014"],
      ["Python", diag.python_version || "\u2014"],
      ["Wheelhouse", (diag.wheelhouse_wheels || 0) + " wheels"],
    ]);
    addDashCard("2. Integrations & SSL", [
      ["Recorded Future", diag.rf_configured ? "Configured" : "Unset"],
      ["Splunk / ES", diag.splunk_configured ? "Configured" : "Unset"],
      ["SentinelOne", diag.sentinelone_configured ? "Configured (Case-Only)" : "Unset"],
      ["SSL Verify", diag.ssl_status || "\u2014"],
    ]);
    addDashCard("3. LLM & Alert Cache", [
      ["LLM", (diag.llm_provider || "none") + " / " + (diag.llm_model || "none")],
      ["Audit Entries", String(d.audit_count != null ? d.audit_count : 0)],
      ["Cache Ages", Object.keys(cacheAges).length ? Object.entries(cacheAges).map(function (kv) { return kv[0] + "=" + kv[1]; }).join(", ") : "empty"],
      ["Dry-Run", isDryRun() ? "ENABLED" : "OFF"],
    ]);
    addDashCard("4. API Errors & Denials", [
      ["401/403 Denials", String(denialKeys.length)],
      ["RF API Errors", String(Array.isArray(d.api_errors) ? d.api_errors.length : 0)],
      ["Proxy", diag.proxy_summary || "direct"],
      ["Settings Path", diag.settings_path || "\u2014"],
    ]);
    wrap.appendChild(cardsGrid);

    // Maintenance Controls
    const maintBar = el("div", { className: "brand-ctrl-bar" });
    const row = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "8px" } });
    row.appendChild(el("strong", { style: { color: "var(--text-bright)" } }, "Database Maintenance, Cache & Runtime Controls"));

    const btns = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" } });
    const retInp = el("input", {
      type: "number",
      className: "input",
      style: { width: "86px" },
      min: "1",
      value: dashRetentionDays,
      title: "Retention days",
    });
    retInp.addEventListener("input", function () { dashRetentionDays = retInp.value; });
    const pruneBtn = el("button", { type: "button", className: "btn btn-xs btn-warn" }, "Prune Expired DB");
    pruneBtn.addEventListener("click", async function () {
      try {
        dashLastActionResult = await API.apiFetch("/api/admin/dashboard", {
          method: "POST",
          body: { action: "prune_expired", retention_days: Number(dashRetentionDays) || 90 },
        });
        await loadDashboard();
        if (shell) shell.showToast("Prune expired executed.");
      } catch (err) {
        if (shell) shell.showToast("Prune failed: " + err.message);
      }
    });

    const srcSel = el("select", { className: "select", style: { width: "120px" } });
    for (const [sv, sl] of [["", "Cache: All"], ["splunk_es", "Splunk ES"], ["s1", "SentinelOne"], ["rf", "Recorded Future"]]) {
      srcSel.appendChild(el("option", { value: sv, selected: dashClearSource === sv }, sl));
    }
    srcSel.addEventListener("change", function () { dashClearSource = srcSel.value; });
    const clearBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Clear Alert Cache");
    clearBtn.addEventListener("click", async function () {
      try {
        dashLastActionResult = await API.apiFetch("/api/admin/dashboard", {
          method: "POST",
          body: { action: "clear_cache", source: dashClearSource || undefined },
        });
        await loadDashboard();
        if (shell) shell.showToast("Cache cleared.");
      } catch (err) {
        if (shell) shell.showToast("Clear cache failed: " + err.message);
      }
    });

    const checkSpBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Check Splunk");
    checkSpBtn.addEventListener("click", async function () {
      try {
        dashLastActionResult = await API.apiFetch("/api/admin/dashboard", {
          method: "POST",
          body: { action: "check_splunk" },
        });
        renderBody();
        if (shell) shell.showToast(dashLastActionResult.ok ? "Splunk reachable." : ("Splunk check: " + (dashLastActionResult.error || "failed")));
      } catch (err) {
        if (shell) shell.showToast("Check Splunk error: " + err.message);
      }
    });

    const sslInsecure = String(diag.ssl_status || "").toLowerCase().includes("disabled") || String(diag.ssl_status || "").toLowerCase().includes("insecure");
    const sslBtn = el("button", { type: "button", className: "btn btn-xs btn-danger" },
      sslInsecure ? "Enable SSL Verify" : "Toggle Insecure SSL");
    sslBtn.addEventListener("click", async function () {
      if (shell) {
        const ok = await shell.confirmDouble(
          "Toggle TLS Certificate Verification",
          "Change runtime verify_ssl to " + (sslInsecure ? "ENABLED" : "DISABLED (insecure)") + "?",
          "Apply SSL Change"
        );
        if (!ok) return;
      }
      try {
        dashLastActionResult = await API.apiFetch("/api/admin/dashboard", {
          method: "POST",
          body: { action: "toggle_ssl", insecure: !sslInsecure, double_confirmed: true },
        });
        await loadDashboard();
        if (shell) shell.showToast("SSL verify updated: " + dashLastActionResult.verify_ssl);
      } catch (err) {
        if (shell) shell.showToast("Toggle SSL failed: " + err.message);
      }
    });

    const refBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Refresh");
    refBtn.addEventListener("click", loadDashboard);

    btns.appendChild(retInp);
    btns.appendChild(pruneBtn);
    btns.appendChild(srcSel);
    btns.appendChild(clearBtn);
    btns.appendChild(checkSpBtn);
    btns.appendChild(sslBtn);
    btns.appendChild(refBtn);
    row.appendChild(btns);
    maintBar.appendChild(row);
    if (dashLastActionResult) {
      maintBar.appendChild(el("pre", { className: "code-block-forensic", style: { maxHeight: "95px" } },
        JSON.stringify(dashLastActionResult, null, 2)));
    }
    wrap.appendChild(maintBar);

    // Live Cluster, Sync & Analyst Activity
    const cs = clusterStatusData || d.cluster_status || {};
    const peers = Array.isArray(cs.peers) ? cs.peers : [];
    const syncSources = Array.isArray(cs.sources) ? cs.sources : [];
    const liveActivity = Array.isArray(cs.live_activity) ? cs.live_activity : [];
    function fmtEpoch(ep) {
      if (!ep || Number(ep) <= 0) return "\u2014";
      try {
        return API.formatTs ? API.formatTs(new Date(Number(ep) * 1000).toISOString()) : new Date(Number(ep) * 1000).toLocaleTimeString();
      } catch (_e) {
        return new Date(Number(ep) * 1000).toLocaleTimeString();
      }
    }
    function fmtInterval(sec) {
      const n = Number(sec || 0);
      if (n <= 0) return "disabled";
      if (n % 3600 === 0) return (n / 3600) + "h";
      if (n % 60 === 0) return (n / 60) + "m";
      return n + "s";
    }

    const clusterCard = el("div", { className: "wl-pane-card" });
    const cHead = el("div", { className: "pane-header", style: { display: "flex", justifyContent: "space-between", alignItems: "center" } });
    cHead.appendChild(el("div", { className: "pane-title" },
      "Live Cluster, Sync & Activity (" + peers.length + " peer" + (peers.length === 1 ? "" : "s") + " connected)"));
    const cRefBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Refresh Live Status");
    cRefBtn.addEventListener("click", loadClusterStatus);
    cHead.appendChild(cRefBtn);
    clusterCard.appendChild(cHead);

    // Connected Peers table
    clusterCard.appendChild(el("div", { style: { fontWeight: "600", fontSize: "11px", padding: "6px 8px 2px", color: "var(--text-bright)" } }, "Connected Peers"));
    const pTbl = el("table", { className: "q-table" });
    const pHead = el("thead");
    const pHtr = el("tr");
    for (const h of ["Analyst", "Workstation", "Instance ID", "Connected Since", "Last Heartbeat"]) pHtr.appendChild(el("th", null, h));
    pHead.appendChild(pHtr);
    pTbl.appendChild(pHead);
    const pBody = el("tbody");
    if (!peers.length) {
      const tr = el("tr");
      const td = el("td", { colSpan: "5", style: { opacity: "0.7" } }, "No active peer heartbeats recorded yet.");
      tr.appendChild(td);
      pBody.appendChild(tr);
    } else {
      for (const p of peers) {
        const tr = el("tr");
        tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)" } }, p.analyst_id || "\u2014"));
        tr.appendChild(el("td", null, p.workstation_id || "\u2014"));
        tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)" } }, (p.instance_id || "\u2014") + (p.is_self ? " (this instance)" : "")));
        tr.appendChild(el("td", null, fmtEpoch(p.started_at)));
        tr.appendChild(el("td", null, fmtEpoch(p.updated_at)));
        pBody.appendChild(tr);
      }
    }
    pTbl.appendChild(pBody);
    clusterCard.appendChild(pTbl);

    // Source Sync Schedule & Leases table
    clusterCard.appendChild(el("div", { style: { fontWeight: "600", fontSize: "11px", padding: "10px 8px 2px", color: "var(--text-bright)" } }, "Data Source Sync Schedule & Leases (DB Cache Max " + (cs.max_cache_days || 30) + "d)"));
    const sTbl = el("table", { className: "q-table" });
    const sThead = el("thead");
    const sHtr = el("tr");
    for (const h of ["Source", "DB Cache Window", "24h Refresh", "15m Fast Poll", "Status", "Next Peer (24h / 15m)"]) sHtr.appendChild(el("th", null, h));
    sThead.appendChild(sHtr);
    sTbl.appendChild(sThead);
    const sBody = el("tbody");
    for (const s of syncSources) {
      const tr = el("tr");
      tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)" } }, s.source || "\u2014"));
      tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)" } }, s.covered_timeframe || s.timeframe || "last_24h"));
      tr.appendChild(el("td", null, fmtInterval(s.interval_seconds) + " (" + (s.age_label || "never") + ")"));
      tr.appendChild(el("td", null, fmtInterval(s.fast_poll_interval_seconds) + " (" + (s.fast_poll_age_label || "never") + ")"));
      let stTxt = "Idle";
      let stStyle = {};
      if (s.status === "running") {
        stTxt = "24h Sync (" + (s.holder_id || "peer") + ")\u2026";
        stStyle = { color: "var(--cyan-bright)", fontWeight: "600" };
      } else if (s.fast_poll_status === "running") {
        stTxt = "15m Poll (" + (s.fast_poll_holder_id || "peer") + ")\u2026";
        stStyle = { color: "var(--cyan-bright)", fontWeight: "600" };
      } else if (s.status === "error" || s.fast_poll_status === "error") {
        stTxt = "Error: " + (s.error_message || s.fast_poll_error_message || "failed");
        stStyle = { color: "var(--danger-bright)" };
      }
      tr.appendChild(el("td", { style: stStyle }, stTxt));
      const nextBoth = (s.next_owner || "\u2014") + " / " + (s.fast_poll_next_owner || "\u2014");
      tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)" } }, nextBoth));
      sBody.appendChild(tr);
    }
    sTbl.appendChild(sBody);
    clusterCard.appendChild(sTbl);

    // Active Analyst Activity table
    clusterCard.appendChild(el("div", { style: { fontWeight: "600", fontSize: "11px", padding: "10px 8px 2px", color: "var(--text-bright)" } }, "Active Analyst Activity (" + liveActivity.length + ")"));
    const aTbl = el("table", { className: "q-table" });
    const aHead = el("thead");
    const aHtr = el("tr");
    for (const h of ["Analyst", "Surface", "Target", "Activity", "Updated"]) aHtr.appendChild(el("th", null, h));
    aHead.appendChild(aHtr);
    aTbl.appendChild(aHead);
    const aBody = el("tbody");
    if (!liveActivity.length) {
      const tr = el("tr");
      const td = el("td", { colSpan: "5", style: { opacity: "0.7" } }, "No active typing or AI streaming sessions.");
      tr.appendChild(td);
      aBody.appendChild(tr);
    } else {
      for (const act of liveActivity) {
        const tr = el("tr");
        tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)" } }, act.actor_id || "\u2014"));
        tr.appendChild(el("td", null, act.scope_type || "\u2014"));
        tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)" } }, act.scope_id || "\u2014"));
        tr.appendChild(el("td", null, act.kind || "typing"));
        tr.appendChild(el("td", null, fmtEpoch(act.updated_at)));
        aBody.appendChild(tr);
      }
    }
    aTbl.appendChild(aBody);
    clusterCard.appendChild(aTbl);
    wrap.appendChild(clusterCard);

    if (denialKeys.length) {
      const denCard = el("div", { className: "guardrail-s1-banner" });
      denCard.appendChild(el("strong", { style: { color: "var(--danger-bright)" } },
        "Recorded API Access Denials (" + denialKeys.length + ")"));
      for (const k of denialKeys) {
        const v = denials[k] || {};
        denCard.appendChild(el("div", { style: { fontFamily: "var(--font-mono)", fontSize: "10.8px" } },
          k + " (HTTP " + (v.status_code || "403") + "): " + (v.reason || "denied")));
      }
      wrap.appendChild(denCard);
    }

    // API Surfaces table
    const surfCard = el("div", { className: "wl-pane-card" });
    const sHead = el("div", { className: "pane-header" });
    sHead.appendChild(el("div", { className: "pane-title" }, "SOCLens API Surfaces & Authentication Matrix"));
    surfCard.appendChild(sHead);
    const tbl = el("table", { className: "q-table" });
    const thead = el("thead");
    const htr = el("tr");
    for (const h of ["Family", "Endpoint", "Auth", "Surface"]) htr.appendChild(el("th", null, h));
    thead.appendChild(htr);
    tbl.appendChild(thead);
    const tb = el("tbody");
    for (const rowItem of (d.api_surfaces || [])) {
      const tr = el("tr");
      tr.appendChild(el("td", { style: { fontWeight: "700", color: "var(--accent-soft)" } }, rowItem.family || ""));
      tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)", fontSize: "10.5px" } }, rowItem.endpoint || ""));
      tr.appendChild(el("td", null, rowItem.auth || ""));
      tr.appendChild(el("td", { style: { color: "var(--text-muted)" } }, rowItem.surface || ""));
      tb.appendChild(tr);
    }
    tbl.appendChild(tb);
    surfCard.appendChild(tbl);
    wrap.appendChild(surfCard);

    container.appendChild(wrap);
  }

  // ==================== SUBTAB 4.2: RF WATCHLISTS ====================
  function buildWatchlistRowMenu(listObj) {
    const lid = String(listObj.id || "");
    const lt = String(listObj.type || "entity").toLowerCase();
    const items = [
      {
        label: "Inspect Watchlist Entities",
        leftParity: true,
        onClick: function () { loadWatchlistDetail(lid, lt); },
      },
      {
        label: "Copy Watchlist ID (" + lid + ")",
        onClick: function () { if (shell) shell.copyText(lid); },
      },
    ];
    if (lt === "domain" || lt === "hash" || lt === "brand") {
      items.push({ separator: true });
      items.push({
        label: "Use in Brand Logo Sync (4.4) ->",
        onClick: function () {
          brandState.selectionInitialized = true;
          if (lt === "domain") brandState.sourceListId = lid;
          else brandState.targetListId = lid;
          activeSubtab = "brands";
          renderSubtabs();
          loadBrands();
        },
      });
    }
    return { title: "Watchlist: " + (listObj.name || lid), items: items };
  }

  function buildEntityRowMenu(entry, listType) {
    const entId = formatEntityId(entry);
    const entName = formatEntityLabel(entry);
    const entType = formatEntityType(entry);
    const isReadOnly = listType === "text";
    return {
      title: "Entity: " + (entName || entId),
      items: [
        {
          label: isReadOnly ? "Read-Only Entry" : "Edit Context / Tags",
          leftParity: true,
          disabled: isReadOnly,
          onClick: function () {
            const ctx = entry.context || {};
            wlState.editingEntityId = entId;
            wlState.editCtxDraft = {
              annotation: String(ctx.annotation || ""),
              source: String(ctx.source || ""),
              domain: String(ctx.domain || ""),
            };
            wlState.editTagsDraft = Array.isArray(entry.tags)
              ? entry.tags.map(function (t) { return typeof t === "string" ? t : String(t.name || t.id || ""); }).filter(Boolean)
              : [];
            renderBody();
          },
        },
        {
          label: "Hunt Last 7d in AI Threat Hunt ->",
          onClick: function () {
            if (shell) {
              shell.switchView("free-chat", {
                prompt: "Run a 7-day SOC hunt across Splunk, SentinelOne, and Recorded Future for watchlist entity: " + (entName || entId),
              });
            }
          },
        },
        {
          label: "Copy Entity Value / ID",
          onClick: function () { if (shell) shell.copyText(entId || entName); },
        },
        { separator: true },
        {
          label: "Remove from Watchlist",
          danger: true,
          disabled: isReadOnly,
          onClick: async function () {
            const ok = await requireConfirmUnlessDryRun(
              "Remove Watchlist Entity",
              "Remove '" + (entName || entId) + "' from watchlist " + wlState.selectedListId + "?",
              "Remove Entity"
            );
            if (!ok) return;
            try {
              const res = await API.apiFetch("/api/admin/watchlists", {
                method: "POST",
                body: {
                  action: "remove_entity",
                  list_id: wlState.selectedListId,
                  list_type: listType,
                  entity_id: entId,
                  entity_type: entType,
                  double_confirmed: !isDryRun(),
                },
              });
              if (res.dry_run) wlState.lastDryRun = res;
              await loadWatchlistDetail(wlState.selectedListId, listType);
              if (shell) shell.showToast(res.dry_run ? "Dry-run preview generated." : "Entity removed.");
            } catch (err) {
              if (shell) shell.showToast("Remove failed: " + err.message);
            }
          },
        },
      ],
    };
  }

  function renderWatchlistRows(targetEl) {
    const lScroll = targetEl || document.getElementById("wlDirScroll");
    if (!lScroll) return;
    lScroll.innerHTML = "";
    const filteredLists = wlState.lists.filter(function (l) {
      if (wlState.listTypeFilter !== "ALL" && String(l.type || "").toLowerCase() !== wlState.listTypeFilter) return false;
      if (wlState.listSearch.trim()) {
        const q = wlState.listSearch.trim().toLowerCase();
        if (!String(l.name || "").toLowerCase().includes(q) && !String(l.id || "").toLowerCase().includes(q)) return false;
      }
      return true;
    });

    if (!filteredLists.length) {
      lScroll.appendChild(el("div", { style: { padding: "16px", color: "var(--text-muted)", textAlign: "center" } },
        wlState.configured ? "No watchlists match filter." : "Configure RF API token in Settings (Alt+3) to manage watchlists."));
      return;
    }

    for (const l of filteredLists) {
      const lid = String(l.id || "");
      const lt = String(l.type || "entity").toLowerCase();
      const isFocused = lid === wlState.selectedListId;
      const row = el("div", {
        className: "wl-list-row" + (isFocused ? " focused" : ""),
        "data-wl-id": lid,
      });
      row.addEventListener("click", function () {
        wlState.selectedListId = lid;
        const wlRows = lScroll.querySelectorAll(".wl-list-row[data-wl-id]");
        for (const r of wlRows) {
          r.classList.toggle("focused", r.getAttribute("data-wl-id") === lid);
        }
        loadWatchlistDetail(lid, lt);
      });
      if (Ctx) Ctx.attachContextTrigger(row, function () { return buildWatchlistRowMenu(l); });

      const rTop = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "6px" } });
      rTop.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "11.8px" } }, l.name || lid));
      const rBadges = el("div", { style: { display: "flex", gap: "4px", alignItems: "center" } });
      rBadges.appendChild(el("span", { className: "rf-immutable-pill" }, lt));
      if (Ctx) rBadges.appendChild(Ctx.createParityButton(function () { return buildWatchlistRowMenu(l); }));
      rTop.appendChild(rBadges);
      row.appendChild(rTop);
      row.appendChild(el("div", { style: { fontFamily: "var(--font-mono)", fontSize: "10px", color: "var(--text-dim)" } }, lid));
      lScroll.appendChild(row);
    }
  }

  function renderWatchlistEntitiesTable(detArg, listTypeArg, targetEl) {
    const det = detArg || wlState.detail;
    const slot = targetEl || document.getElementById("wlEntitiesTableSlot");
    if (!slot || !det || !det.list_id) return;
    slot.innerHTML = "";

    const listType = listTypeArg || String(det.list_type || "entity").toLowerCase();
    const entities = Array.isArray(det.entities) ? det.entities : [];

    const visEnts = entities.filter(function (e) {
      if (!wlState.entitySearch.trim()) return true;
      return JSON.stringify(e).toLowerCase().includes(wlState.entitySearch.trim().toLowerCase());
    });
    visEnts.sort(function (a, b) {
      const av = wlState.entitySortField === "type" ? formatEntityType(a) : formatEntityLabel(a);
      const bv = wlState.entitySortField === "type" ? formatEntityType(b) : formatEntityLabel(b);
      return wlState.entitySortDesc ? bv.localeCompare(av) : av.localeCompare(bv);
    });

    const eTbl = el("table", { className: "q-table" });
    const eHead = el("thead");
    const eHtr = el("tr");
    const chkAll = el("input", {
      type: "checkbox",
      checked: visEnts.length > 0 && visEnts.every(function (e) { return wlState.checkedEntityIds.has(formatEntityId(e)); }),
    });
    chkAll.addEventListener("change", function () {
      if (chkAll.checked) visEnts.forEach(function (e) { wlState.checkedEntityIds.add(formatEntityId(e)); });
      else wlState.checkedEntityIds.clear();
      renderBody();
    });
    const thChk = el("th", { style: { width: "28px" } });
    thChk.appendChild(chkAll);
    eHtr.appendChild(thChk);

    const thName = el("th", { className: "wl-sort-th" }, "Entity");
    thName.addEventListener("click", function () {
      wlState.entitySortField = "name";
      wlState.entitySortDesc = !wlState.entitySortDesc;
      renderWatchlistEntitiesTable();
    });
    const thType = el("th", { className: "wl-sort-th", style: { width: "130px" } }, "Type");
    thType.addEventListener("click", function () {
      wlState.entitySortField = "type";
      wlState.entitySortDesc = !wlState.entitySortDesc;
      renderWatchlistEntitiesTable();
    });
    eHtr.appendChild(thName);
    eHtr.appendChild(thType);
    eHtr.appendChild(el("th", null, listType === "company" ? "Context & Company Tags (<=9)" : "Context Annotation"));
    eHtr.appendChild(el("th", { style: { width: "145px" } }, "Actions"));
    eHead.appendChild(eHtr);
    eTbl.appendChild(eHead);

    const eBody = el("tbody");
    if (!visEnts.length) {
      const emptyTr = el("tr");
      emptyTr.appendChild(el("td", { colSpan: "5", style: { textAlign: "center", padding: "18px", color: "var(--text-muted)" } },
        "No entities in this watchlist."));
      eBody.appendChild(emptyTr);
    } else {
      for (const entry of visEnts) {
        const eid = formatEntityId(entry);
        const eName = formatEntityLabel(entry);
        const eType = formatEntityType(entry);
        const ctx = entry.context || {};
        const tags = Array.isArray(entry.tags)
          ? entry.tags.map(function (t) { return typeof t === "string" ? t : String(t.name || t.id || ""); }).filter(Boolean)
          : [];

        const tr = el("tr");
        if (Ctx) Ctx.attachContextTrigger(tr, function () { return buildEntityRowMenu(entry, listType); });

        const tdC = el("td");
        const cbox = el("input", { type: "checkbox", checked: wlState.checkedEntityIds.has(eid) });
        cbox.addEventListener("change", function () {
          if (cbox.checked) wlState.checkedEntityIds.add(eid);
          else wlState.checkedEntityIds.delete(eid);
          renderBody();
        });
        tdC.appendChild(cbox);
        tr.appendChild(tdC);

        const tdN = el("td");
        tdN.appendChild(el("div", { style: { fontWeight: "700", color: "var(--text-bright)" } }, eName));
        tdN.appendChild(el("div", { style: { fontFamily: "var(--font-mono)", fontSize: "9.8px", color: "var(--text-dim)" } }, eid));
        tr.appendChild(tdN);

        tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)", fontSize: "10.5px" } }, eType || "\u2014"));

        const tdCtx = el("td");
        if (ctx.annotation) tdCtx.appendChild(el("span", { className: "wl-ctx-kv" }, ctx.annotation));
        if (ctx.source) tdCtx.appendChild(el("span", { className: "ksrc-pill" }, "src:" + ctx.source));
        for (const t of tags) tdCtx.appendChild(el("span", { className: "wl-tag-chip" }, t));
        if (!ctx.annotation && !tags.length) tdCtx.appendChild(el("span", { style: { color: "var(--text-dim)" } }, "\u2014"));
        tr.appendChild(tdCtx);

        const tdAct = el("td");
        const actWrap = el("div", { style: { display: "flex", gap: "4px", alignItems: "center" } });
        const editBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" },
          listType === "company" ? "Ctx/Tags" : "Context");
        editBtn.addEventListener("click", function () {
          if (wlState.editingEntityId === eid) {
            wlState.editingEntityId = "";
          } else {
            wlState.editingEntityId = eid;
            wlState.editCtxDraft = {
              annotation: String(ctx.annotation || ""),
              source: String(ctx.source || ""),
              domain: String(ctx.domain || ""),
            };
            wlState.editTagsDraft = tags.slice();
          }
          renderWatchlistEntitiesTable();
        });
        const remBtn = el("button", { type: "button", className: "btn btn-xs btn-danger" }, "Remove");
        remBtn.addEventListener("click", async function () {
          const ok = await requireConfirmUnlessDryRun(
            "Remove Watchlist Entity",
            "Remove '" + (eName || eid) + "' from watchlist?",
            "Remove"
          );
          if (!ok) return;
          try {
            const res = await API.apiFetch("/api/admin/watchlists", {
              method: "POST",
              body: {
                action: "remove_entity",
                list_id: det.list_id,
                list_type: listType,
                entity_id: eid,
                entity_type: eType,
                double_confirmed: !isDryRun(),
              },
            });
            if (res.dry_run) wlState.lastDryRun = res;
            await loadWatchlistDetail(det.list_id, listType);
            if (shell) shell.showToast(res.dry_run ? "Dry-run preview generated." : "Entity removed.");
          } catch (err) {
            if (shell) shell.showToast("Remove failed: " + err.message);
          }
        });
        actWrap.appendChild(editBtn);
        actWrap.appendChild(remBtn);
        if (Ctx) actWrap.appendChild(Ctx.createParityButton(function () { return buildEntityRowMenu(entry, listType); }));
        tdAct.appendChild(actWrap);
        tr.appendChild(tdAct);
        eBody.appendChild(tr);

        // Inline Context / Company Tags drawer
        if (wlState.editingEntityId === eid) {
          const dTr = el("tr", { className: "wl-inline-drawer" });
          const dTd = el("td", { colSpan: "5" });
          const ctxRow = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" } });
          const dAnn = el("input", { className: "input", style: { flex: "1 1 200px" }, placeholder: "context.annotation", value: wlState.editCtxDraft.annotation });
          dAnn.addEventListener("input", function () { wlState.editCtxDraft.annotation = dAnn.value; });
          const dSrc = el("input", { className: "input", style: { width: "140px" }, placeholder: "context.source", value: wlState.editCtxDraft.source });
          dSrc.addEventListener("input", function () { wlState.editCtxDraft.source = dSrc.value; });
          const saveCtxBtn = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Save Context");
          saveCtxBtn.addEventListener("click", async function () {
            const ok = await requireConfirmUnlessDryRun(
              "Update Entity Context",
              "Save context metadata for '" + (eName || eid) + "'?",
              "Save Context"
            );
            if (!ok) return;
            try {
              const res = await API.apiFetch("/api/admin/watchlists", {
                method: "POST",
                body: {
                  action: "add_entity",
                  list_id: det.list_id,
                  list_type: listType,
                  entity_id: eid,
                  entity_type: eType,
                  context: { annotation: wlState.editCtxDraft.annotation, source: wlState.editCtxDraft.source },
                  double_confirmed: !isDryRun(),
                },
              });
              if (res.dry_run) wlState.lastDryRun = res;
              await loadWatchlistDetail(det.list_id, listType);
              if (shell) shell.showToast("Context saved.");
            } catch (err) {
              if (shell) shell.showToast("Save context failed: " + err.message);
            }
          });
          ctxRow.appendChild(dAnn);
          ctxRow.appendChild(dSrc);
          ctxRow.appendChild(saveCtxBtn);
          dTd.appendChild(ctxRow);

          if (listType === "company") {
            const tagHead = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "8px", marginBottom: "4px" } });
            tagHead.appendChild(el("strong", { style: { fontSize: "11px", color: "var(--accent-soft)" } },
              "Predefined Company Tags (" + wlState.editTagsDraft.length + " / " + wlState.maxEntityTags + " max from " + wlState.availableCompanyTags.length + " slugs)"));
            const saveTagsBtn = el("button", { type: "button", className: "btn btn-xs btn-purple" }, "Save Company Tags (replace_tags)");
            saveTagsBtn.addEventListener("click", async function () {
              const ok = await requireConfirmUnlessDryRun(
                "Replace Company Entity Tags",
                "Replace tags on '" + (eName || eid) + "' with [" + wlState.editTagsDraft.join(", ") + "]?",
                "Replace Tags"
              );
              if (!ok) return;
              try {
                const res = await API.apiFetch("/api/admin/watchlists", {
                  method: "POST",
                  body: {
                    action: "replace_tags",
                    list_id: det.list_id,
                    list_type: "company",
                    entity_id: eid,
                    entity_type: eType,
                    tags: wlState.editTagsDraft,
                    double_confirmed: !isDryRun(),
                  },
                });
                if (res.dry_run) wlState.lastDryRun = res;
                await loadWatchlistDetail(det.list_id, listType);
                if (shell) shell.showToast("Company tags updated.");
              } catch (err) {
                if (shell) shell.showToast("replace_tags failed: " + err.message);
              }
            });
            tagHead.appendChild(saveTagsBtn);
            dTd.appendChild(tagHead);

            const picker = el("div", { className: "rf-tag-picker" });
            for (const slug of wlState.availableCompanyTags) {
              const active = wlState.editTagsDraft.includes(slug);
              const chip = el("button", {
                type: "button",
                className: "preset-chip" + (active ? " active" : ""),
              }, slug);
              chip.addEventListener("click", function () {
                if (active) {
                  wlState.editTagsDraft = wlState.editTagsDraft.filter(function (t) { return t !== slug; });
                } else {
                  if (wlState.editTagsDraft.length >= wlState.maxEntityTags) {
                    if (shell) shell.showToast("Recorded Future allows at most " + wlState.maxEntityTags + " tags per company entity.");
                    return;
                  }
                  wlState.editTagsDraft.push(slug);
                }
                renderWatchlistEntitiesTable();
              });
              picker.appendChild(chip);
            }
            dTd.appendChild(picker);
          }

          dTr.appendChild(dTd);
          eBody.appendChild(dTr);
        }
      }
    }
    eTbl.appendChild(eBody);
    slot.appendChild(eTbl);
  }

  function renderWatchlists(container) {
    const wrap = el("div", { className: "wl-wb-wrap" });

    // Top bar
    const topBar = el("div", { className: "brand-ctrl-bar" });
    const hRow = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" } });
    const hLeft = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    hLeft.appendChild(el("strong", { style: { color: "var(--text-bright)" } }, "Recorded Future Watchlists (21 ListTypes)"));
    hLeft.appendChild(el("span", { className: wlState.configured ? "readonly-badge" : "sev-pill sev-Medium" },
      wlState.configured ? "RF CONFIGURED" : "RF NOT CONFIGURED"));
    if (isDryRun()) {
      hLeft.appendChild(el("span", { className: "sev-pill sev-Medium" }, "DRY-RUN SIMULATION"));
    }

    const hRight = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap" } });
    const rulesBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Grounded RF API Rules");
    rulesBtn.addEventListener("click", function () { wlState.showArch = !wlState.showArch; renderBody(); });
    const reloadBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Reload All 21 Types");
    reloadBtn.addEventListener("click", function () { loadWatchlists(); });
    const createToggleBtn = el("button", { type: "button", className: "btn btn-xs btn-primary" }, "+ Create Watchlist");
    createToggleBtn.addEventListener("click", function () { wlState.showCreateDrawer = !wlState.showCreateDrawer; renderBody(); });
    hRight.appendChild(rulesBtn);
    hRight.appendChild(reloadBtn);
    hRight.appendChild(createToggleBtn);
    hRow.appendChild(hLeft);
    hRow.appendChild(hRight);
    topBar.appendChild(hRow);

    if (wlState.showArch) {
      const rulesBox = el("div", { className: "es-context-card" });
      rulesBox.appendChild(el("strong", { style: { color: "var(--accent-soft)" } }, "Grounded Recorded Future Watchlist Rules"));
      rulesBox.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        "• Whole-list deletion is disabled by API policy. • 'text' lists are read-only (/textEntries). • 'brand' lists accept Hash entities only. • 'company' lists support up to 9 predefined tags from the 57-slug catalog via POST /list/{id}/entity/tags."));
      topBar.appendChild(rulesBox);
    }

    if (wlState.showCreateDrawer) {
      const cRow = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center", paddingTop: "6px", borderTop: "1px solid var(--border)" } });
      const nameInp = el("input", { className: "input", style: { width: "220px" }, placeholder: "New watchlist name...", value: wlState.newListName });
      nameInp.addEventListener("input", function () { wlState.newListName = nameInp.value; });
      const typeSel = el("select", { className: "select", style: { width: "160px" } });
      const allTypes = wlState.listTypes.length ? wlState.listTypes : ["entity", "ip", "domain", "hash", "company", "brand"];
      for (const lt of allTypes) {
        typeSel.appendChild(el("option", { value: lt, selected: lt === wlState.newListType }, lt));
      }
      typeSel.addEventListener("change", function () { wlState.newListType = typeSel.value; });
      const createGo = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Create List");
      createGo.addEventListener("click", async function () {
        if (!wlState.newListName.trim()) {
          if (shell) shell.showToast("Watchlist name is required.");
          return;
        }
        const ok = await requireConfirmUnlessDryRun(
          "Create Recorded Future Watchlist",
          "Create '" + wlState.newListName.trim() + "' (type: " + wlState.newListType + ")?",
          "Create Watchlist"
        );
        if (!ok) return;
        try {
          const res = await API.apiFetch("/api/admin/watchlists", {
            method: "POST",
            body: {
              action: "create_list",
              name: wlState.newListName.trim(),
              list_type: wlState.newListType,
              double_confirmed: !isDryRun(),
            },
          });
          if (res.dry_run) wlState.lastDryRun = res;
          wlState.showCreateDrawer = false;
          wlState.newListName = "";
          await loadWatchlists();
          if (shell) shell.showToast(res.dry_run ? "Dry-run: create_list previewed." : "Watchlist created.");
        } catch (err) {
          if (shell) shell.showToast("Create failed: " + err.message);
        }
      });
      cRow.appendChild(nameInp);
      cRow.appendChild(typeSel);
      cRow.appendChild(createGo);
      topBar.appendChild(cRow);
    }

    wrap.appendChild(topBar);

    if (wlState.error) {
      const errBanner = el("div", { className: "guardrail-s1-banner" });
      errBanner.appendChild(el("strong", { style: { color: "var(--danger-bright)" } }, "Watchlists load failed: "));
      errBanner.appendChild(el("span", null, wlState.error));
      wrap.appendChild(errBanner);
    }

    if (wlState.lastDryRun) {
      const drBox = el("div", { className: "dryrun-banner" });
      drBox.appendChild(el("strong", null, "Watchlist --dry-run Simulation Preview"));
      drBox.appendChild(el("pre", { className: "dryrun-preview-pre" }, JSON.stringify(wlState.lastDryRun, null, 2)));
      wrap.appendChild(drBox);
    }

    // Split view
    const split = el("div", { className: "wl-split" });

    // Left directory
    const leftCard = el("div", { className: "wl-pane-card" });
    const lHead = el("div", { className: "pane-header" });
    lHead.appendChild(el("div", { className: "pane-title" }, "Watchlists (" + wlState.lists.length + ")"));
    leftCard.appendChild(lHead);

    const lFilter = el("div", { style: { display: "flex", gap: "5px", padding: "7px", borderBottom: "1px solid var(--border)" } });
    const lSearch = el("input", { className: "input", type: "search", placeholder: "Filter lists...", value: wlState.listSearch });
    lSearch.addEventListener("input", function () { wlState.listSearch = lSearch.value; renderWatchlistRows(); });
    const lTypeSel = el("select", { className: "select", style: { width: "125px" } });
    lTypeSel.appendChild(el("option", { value: "ALL", selected: wlState.listTypeFilter === "ALL" }, "Type: All (21)"));
    for (const lt of wlState.listTypes) {
      lTypeSel.appendChild(el("option", { value: lt, selected: wlState.listTypeFilter === lt }, lt));
    }
    lTypeSel.addEventListener("change", function () { wlState.listTypeFilter = lTypeSel.value; renderWatchlistRows(); });
    lFilter.appendChild(lSearch);
    lFilter.appendChild(lTypeSel);
    leftCard.appendChild(lFilter);

    const lScroll = el("div", { id: "wlDirScroll", style: { flex: "1 1 auto", minHeight: "0", overflowY: "auto" } });
    renderWatchlistRows(lScroll);
    leftCard.appendChild(lScroll);
    split.appendChild(leftCard);

    // Right detail
    const rightCard = el("div", { className: "wl-pane-card", style: { overflowY: "auto" } });
    const det = wlState.detail;
    if (!det || !det.list_id) {
      rightCard.appendChild(el("div", { style: { padding: "24px", color: "var(--text-muted)" } },
        "Select a Recorded Future watchlist on the left to inspect entities, context, tags, or DNS liveness."));
      split.appendChild(rightCard);
      wrap.appendChild(split);
      container.appendChild(wrap);
      return;
    }

    const listType = String(det.list_type || "entity").toLowerCase();
    const isReadOnly = Boolean(det.read_only) || listType === "text";
    const info = det.info || {};
    const statusObj = det.status || {};
    const entities = Array.isArray(det.entities) ? det.entities : [];
    const textEntries = Array.isArray(det.text_entries) ? det.text_entries : [];
    const countItems = isReadOnly ? textEntries.length : entities.length;

    const rHead = el("div", { className: "pane-header" });
    const rTitle = el("div", { className: "pane-title" }, (info.name || det.list_id) + " ");
    rTitle.appendChild(el("span", { className: "rf-immutable-pill" }, listType));
    if (isReadOnly) rTitle.appendChild(el("span", { className: "sev-pill sev-Medium" }, "READ-ONLY (text)"));
    rHead.appendChild(rTitle);

    const rActs = el("div", { style: { display: "flex", gap: "5px", flexWrap: "wrap" } });
    const rawBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" },
      wlState.showRawJson ? "Hide Raw JSON" : "Raw /info & /status");
    rawBtn.addEventListener("click", function () { wlState.showRawJson = !wlState.showRawJson; renderBody(); });
    rActs.appendChild(rawBtn);

    if (listType === "domain") {
      const dnsBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "DNS Liveness Check");
      dnsBtn.addEventListener("click", async function () {
        try {
          wlState.dnsCheckResult = await API.apiFetch("/api/admin/watchlists", {
            method: "POST",
            body: { action: "dns_check", list_id: det.list_id },
          });
          renderBody();
        } catch (err) {
          if (shell) shell.showToast("DNS check failed: " + err.message);
        }
      });
      rActs.appendChild(dnsBtn);
    }
    if (listType === "domain" || listType === "hash" || listType === "brand") {
      const brBtn = el("button", { type: "button", className: "btn btn-xs btn-purple" }, "Use in Brand Logo Sync ->");
      brBtn.addEventListener("click", function () {
        if (listType === "domain") brandState.sourceListId = det.list_id;
        else brandState.targetListId = det.list_id;
        activeSubtab = "brands";
        renderSubtabs();
        loadBrands();
      });
      rActs.appendChild(brBtn);
    }

    const expCsvBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Export CSV");
    expCsvBtn.addEventListener("click", function () {
      const rows = isReadOnly
        ? ["text_entry"].concat(textEntries.map(function (t) { return JSON.stringify(t); }))
        : ["id,name,type,annotation,tags"].concat(entities.map(function (e) {
            const ctx = e.context || {};
            const tags = Array.isArray(e.tags)
              ? e.tags.map(function (t) {
                  return typeof t === "string" ? t : (t && (t.name || t.id) ? String(t.name || t.id) : "");
                }).filter(Boolean).join("|")
              : "";
            return [formatEntityId(e), formatEntityLabel(e), formatEntityType(e), ctx.annotation || "", tags]
              .map(function (v) { return JSON.stringify(String(v)); }).join(",");
          }));
      const blob = new Blob([rows.join("\n")], { type: "text/csv" });
      const u = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = u;
      a.download = "watchlist-" + det.list_id + ".csv";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(u);
    });
    const expJsonBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Export JSON");
    expJsonBtn.addEventListener("click", function () {
      const blob = new Blob([JSON.stringify(det, null, 2)], { type: "application/json" });
      const u = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = u;
      a.download = "watchlist-" + det.list_id + ".json";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(u);
    });
    rActs.appendChild(expCsvBtn);
    rActs.appendChild(expJsonBtn);
    rHead.appendChild(rActs);
    rightCard.appendChild(rHead);

    // Metadata grid + capacity bar
    const metaGrid = el("div", { className: "wl-meta-grid" });
    for (const [mk, mv] of [
      ["List ID", det.list_id],
      ["Type", listType],
      ["Status", statusObj.status || "ready"],
      ["Size", countItems + " / 1000"],
      ["Owner", info.owner_name || info.owner_id || "\u2014"],
    ]) {
      const kv = el("div", { className: "log-kv" });
      kv.appendChild(el("div", { className: "log-kv-k" }, mk));
      kv.appendChild(el("div", { className: "log-kv-v" }, mv));
      metaGrid.appendChild(kv);
    }
    rightCard.appendChild(metaGrid);

    const capWrap = el("div", { style: { padding: "6px 10px", borderBottom: "1px solid var(--border)" } });
    const track = el("div", { className: "wl-cap-track" });
    const pct = Math.min(100, Math.round((countItems / 1000) * 100));
    track.appendChild(el("div", {
      className: "wl-cap-fill",
      style: { width: pct + "%", background: countItems >= 900 ? "var(--warn)" : "var(--cyan)" },
    }));
    capWrap.appendChild(track);
    rightCard.appendChild(capWrap);

    if (wlState.showRawJson) {
      rightCard.appendChild(el("pre", { className: "code-block-forensic", style: { margin: "8px", maxHeight: "160px" } },
        JSON.stringify({ info: info, status: statusObj }, null, 2)));
    }

    if (wlState.dnsCheckResult) {
      const dns = wlState.dnsCheckResult;
      const nonRes = Array.isArray(dns.non_resolving) ? dns.non_resolving : [];
      const dnsBox = el("div", { className: "es-context-card", style: { margin: "8px" } });
      const dTop = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
      dTop.appendChild(el("strong", { style: { color: "var(--cyan)" } },
        "DNS Liveness: " + (dns.live ? dns.live.length : 0) + " live • " + nonRes.length + " non-resolving • " + (dns.skipped_already_tagged || 0) + " skipped"));
      if (nonRes.length) {
        const tagBtn = el("button", { type: "button", className: "btn btn-xs btn-warn" },
          "Annotate " + nonRes.length + " Non-Resolving [noninternet]");
        tagBtn.addEventListener("click", async function () {
          const ok = await requireConfirmUnlessDryRun(
            "Annotate Non-Resolving Domains",
            "Add [noninternet] annotation to " + nonRes.length + " domain(s)?",
            "Annotate Domains"
          );
          if (!ok) return;
          try {
            const res = await API.apiFetch("/api/admin/watchlists", {
              method: "POST",
              body: {
                action: "bulk_annotate",
                list_id: det.list_id,
                list_type: listType,
                items: nonRes.map(function (d) {
                  return { entity_id: d.id, entity: d.name, entity_type: "InternetDomainName", annotation: "[noninternet] " + (d.reason || "") };
                }),
                double_confirmed: !isDryRun(),
              },
            });
            if (res.dry_run) wlState.lastDryRun = res;
            await loadWatchlistDetail(det.list_id, listType);
            if (shell) shell.showToast("Annotated non-resolving domains.");
          } catch (err) {
            if (shell) shell.showToast("Bulk annotate failed: " + err.message);
          }
        });
        dTop.appendChild(tagBtn);
      }
      dnsBox.appendChild(dTop);
      rightCard.appendChild(dnsBox);
    }

    if (isReadOnly) {
      const roBanner = el("div", { className: "es-context-card", style: { margin: "8px" } });
      roBanner.appendChild(el("strong", { style: { color: "var(--warn-bright)" } },
        "Read-Only 'text' Watchlist (/textEntries)"));
      roBanner.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        "Recorded Future 'text' watchlists do not support entity writes via API."));
      rightCard.appendChild(roBanner);

      const tTbl = el("table", { className: "q-table" });
      const th = el("thead");
      const htr = el("tr");
      htr.appendChild(el("th", { style: { width: "60px" } }, "#"));
      htr.appendChild(el("th", null, "Text Entry"));
      th.appendChild(htr);
      tTbl.appendChild(th);
      const tb = el("tbody");
      textEntries.forEach(function (txt, idx) {
        const tr = el("tr");
        tr.appendChild(el("td", null, String(idx + 1)));
        tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)" } }, String(txt)));
        tb.appendChild(tr);
      });
      tTbl.appendChild(tb);
      rightCard.appendChild(tTbl);
    } else {
      // Add Entity bar
      const addBar = el("div", { style: { padding: "8px 10px", borderBottom: "1px solid var(--border)", display: "flex", flexDirection: "column", gap: "6px" } });
      if (listType === "brand") {
        addBar.appendChild(el("div", { style: { fontSize: "10.8px", color: "var(--warn-bright)" } },
          "Guardrail: 'brand' watchlists accept Hash entities only (MD5/SHA1/SHA256 or hash:<digest>)."));
      }
      const aRow = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" } });
      const valInp = el("input", { className: "input", style: { flex: "1 1 200px" }, placeholder: "Entity value or RF ID (e.g. 203.0.113.88, hash:..., idn:...)", value: wlState.addValue });
      valInp.addEventListener("input", function () { wlState.addValue = valInp.value; });
      const annInp = el("input", { className: "input", style: { flex: "1 1 180px" }, placeholder: "context.annotation (optional)", value: wlState.addAnnotation });
      annInp.addEventListener("input", function () { wlState.addAnnotation = annInp.value; });

      const matchBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Resolve /entity-match");
      matchBtn.addEventListener("click", async function () {
        if (!wlState.addValue.trim()) return;
        try {
          const res = await API.apiFetch("/api/admin/watchlists", {
            method: "POST",
            body: { action: "match_entity", name: wlState.addValue.trim(), limit: 8 },
          });
          wlState.entityMatchResults = Array.isArray(res.matches) ? res.matches : [];
          renderBody();
        } catch (err) {
          if (shell) shell.showToast("Entity match failed: " + err.message);
        }
      });

      const placeBtn = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "+ Place on List");
      placeBtn.addEventListener("click", async function () {
        const val = wlState.addValue.trim();
        if (!val) {
          if (shell) shell.showToast("Enter an entity value or RF ID.");
          return;
        }
        if (listType === "brand") {
          const isHex = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(val) || val.toLowerCase().startsWith("hash:");
          if (!isHex) {
            if (shell) shell.showToast("Brand watchlists accept Hash entities only.");
            return;
          }
        }
        const ok = await requireConfirmUnlessDryRun(
          "Add Entity to Watchlist",
          "Place '" + val + "' onto watchlist '" + (info.name || det.list_id) + "' (" + listType + ")?",
          "Place Entity"
        );
        if (!ok) return;
        try {
          const res = await API.apiFetch("/api/admin/watchlists", {
            method: "POST",
            body: {
              action: "add_entity",
              list_id: det.list_id,
              list_type: listType,
              entity: val,
              entity_type: wlState.addType || undefined,
              annotation: wlState.addAnnotation.trim() || undefined,
              double_confirmed: !isDryRun(),
            },
          });
          if (res.dry_run) wlState.lastDryRun = res;
          else {
            wlState.addValue = "";
            wlState.addAnnotation = "";
            wlState.entityMatchResults = [];
          }
          await loadWatchlistDetail(det.list_id, listType);
          if (shell) shell.showToast(res.dry_run ? "Dry-run: add_entity previewed." : "Entity added to watchlist.");
        } catch (err) {
          if (shell) shell.showToast("Add entity failed: " + err.message);
        }
      });

      aRow.appendChild(valInp);
      aRow.appendChild(annInp);
      aRow.appendChild(matchBtn);
      aRow.appendChild(placeBtn);
      addBar.appendChild(aRow);

      if (wlState.entityMatchResults.length) {
        const mRow = el("div", { style: { display: "flex", gap: "5px", flexWrap: "wrap", alignItems: "center" } });
        mRow.appendChild(el("span", { style: { fontSize: "10.5px", color: "var(--text-dim)" } }, "Matches:"));
        for (const m of wlState.entityMatchResults) {
          const chip = el("button", { type: "button", className: "preset-chip" },
            (m.name || m.id) + " (" + (m.type || "?") + ")");
          chip.addEventListener("click", function () {
            wlState.addValue = String(m.id || m.name || "");
            wlState.addType = String(m.type || "");
            renderBody();
          });
          mRow.appendChild(chip);
        }
        addBar.appendChild(mRow);
      }
      rightCard.appendChild(addBar);

      // Entity filter + bulk actions
      const fBar = el("div", { style: { padding: "6px 10px", display: "flex", gap: "6px", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", borderBottom: "1px solid var(--border)" } });
      const eSearch = el("input", { className: "input", style: { width: "220px" }, type: "search", placeholder: "Filter entities...", value: wlState.entitySearch });
      eSearch.addEventListener("input", function () { wlState.entitySearch = eSearch.value; renderWatchlistEntitiesTable(); });
      fBar.appendChild(eSearch);

      if (wlState.checkedEntityIds.size > 0) {
        const bWrap = el("div", { style: { display: "flex", gap: "5px", alignItems: "center", flexWrap: "wrap" } });
        const bAnnInp = el("input", { className: "input", style: { width: "170px" }, placeholder: "Bulk annotation...", value: wlState.bulkAnnotationText });
        bAnnInp.addEventListener("input", function () { wlState.bulkAnnotationText = bAnnInp.value; });
        const bAnnBtn = el("button", { type: "button", className: "btn btn-xs btn-accent-outline" },
          "Bulk Replace Context (" + wlState.checkedEntityIds.size + ")");
        bAnnBtn.addEventListener("click", async function () {
          const ok = await requireConfirmUnlessDryRun(
            "Bulk Annotate Entities",
            "Update annotation on " + wlState.checkedEntityIds.size + " selected entity/entities?",
            "Apply Bulk Context"
          );
          if (!ok) return;
          try {
            const items = Array.from(wlState.checkedEntityIds).map(function (eid) {
              return { entity_id: eid, annotation: wlState.bulkAnnotationText };
            });
            const res = await API.apiFetch("/api/admin/watchlists", {
              method: "POST",
              body: { action: "bulk_annotate", list_id: det.list_id, list_type: listType, items: items, double_confirmed: !isDryRun() },
            });
            if (res.dry_run) wlState.lastDryRun = res;
            await loadWatchlistDetail(det.list_id, listType);
            if (shell) shell.showToast("Bulk annotation complete.");
          } catch (err) {
            if (shell) shell.showToast("Bulk annotate failed: " + err.message);
          }
        });
        const bRemBtn = el("button", { type: "button", className: "btn btn-xs btn-danger" },
          "Bulk Remove (" + wlState.checkedEntityIds.size + ")");
        bRemBtn.addEventListener("click", async function () {
          const ok = await requireConfirmUnlessDryRun(
            "Bulk Remove Entities",
            "Remove " + wlState.checkedEntityIds.size + " selected entity/entities from watchlist?",
            "Remove Selected"
          );
          if (!ok) return;
          try {
            const res = await API.apiFetch("/api/admin/watchlists", {
              method: "POST",
              body: {
                action: "bulk_remove",
                list_id: det.list_id,
                list_type: listType,
                entities: Array.from(wlState.checkedEntityIds).map(function (eid) { return { entity_id: eid }; }),
                double_confirmed: !isDryRun(),
              },
            });
            if (res.dry_run) wlState.lastDryRun = res;
            await loadWatchlistDetail(det.list_id, listType);
            if (shell) shell.showToast("Bulk remove complete.");
          } catch (err) {
            if (shell) shell.showToast("Bulk remove failed: " + err.message);
          }
        });
        bWrap.appendChild(bAnnInp);
        bWrap.appendChild(bAnnBtn);
        bWrap.appendChild(bRemBtn);
        fBar.appendChild(bWrap);
      }
      rightCard.appendChild(fBar);

      const eTableSlot = el("div", { id: "wlEntitiesTableSlot" });
      renderWatchlistEntitiesTable(det, listType, eTableSlot);
      rightCard.appendChild(eTableSlot);
    }

    split.appendChild(rightCard);
    wrap.appendChild(split);
    container.appendChild(wrap);
  }

  // ==================== SUBTAB 4.4: BRAND LOGO SYNC ====================
  function isSafeHttpUrl(rawUrl) {
    const clean = String(rawUrl || "").trim();
    if (!clean) return false;
    try {
      const parsed = new URL(clean);
      return parsed.protocol === "https:" || parsed.protocol === "http:";
    } catch (_e) {
      return false;
    }
  }

  function isPreviewableUrl(rawUrl) {
    const clean = String(rawUrl || "").trim();
    if (!clean) return false;
    return isSafeHttpUrl(clean) || clean.toLowerCase().startsWith("data:image/");
  }

  function buildBrandPreviewUrl(imgUrl) {
    return "/api/admin/brand-logos/preview?url=" + encodeURIComponent(String(imgUrl || "").trim());
  }

  function createSafeExternalLink(rawUrl, labelText) {
    const clean = String(rawUrl || "").trim();
    const label = labelText || clean;
    if (!isSafeHttpUrl(clean)) {
      return el("span", { style: { fontSize: "10.2px", color: "var(--text-muted)", wordBreak: "break-all" } }, label);
    }
    return el(
      "a",
      {
        className: "brand-logo-url-link",
        href: clean,
        target: "_blank",
        rel: "noopener noreferrer",
        title: "Open source image URL in new tab",
      },
      label
    );
  }

  function closeBrandPreviewModal() {
    brandState.previewModal = null;
    const existing = document.getElementById("brandLogoPreviewBackdrop");
    if (existing && existing.parentNode) existing.parentNode.removeChild(existing);
  }

  function renderBrandPreviewModalDom() {
    const existing = document.getElementById("brandLogoPreviewBackdrop");
    if (existing && existing.parentNode) existing.parentNode.removeChild(existing);
    const pm = brandState.previewModal;
    if (!pm || !pm.url) return;

    const backdrop = el("div", { id: "brandLogoPreviewBackdrop", className: "brand-preview-backdrop" });
    backdrop.addEventListener("click", function (ev) {
      if (ev.target === backdrop) closeBrandPreviewModal();
    });

    const modal = el("div", { className: "brand-preview-modal", role: "dialog", "aria-modal": "true" });
    const head = el("div", { className: "brand-preview-head" });
    head.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "12.5px" } },
      "Brand Logo Preview" + (pm.domain ? (" — " + pm.domain) : "")));
    const closeBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Close (Esc)");
    closeBtn.addEventListener("click", closeBrandPreviewModal);
    head.appendChild(closeBtn);
    modal.appendChild(head);

    const body = el("div", { className: "brand-preview-body" });

    const bgRow = el("div", { style: { display: "flex", gap: "6px", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap" } });
    const bgLeft = el("div", { style: { display: "flex", gap: "5px", alignItems: "center" } });
    bgLeft.appendChild(el("span", { style: { fontSize: "10.5px", color: "var(--text-muted)" } }, "Background:"));
    for (const [bgKey, bgLbl] of [["checker", "Checkerboard"], ["dark", "Dark"], ["light", "Light"]]) {
      const chip = el("button", { type: "button", className: "preset-chip" + (brandState.previewModalBg === bgKey ? " active" : "") }, bgLbl);
      chip.addEventListener("click", function () {
        brandState.previewModalBg = bgKey;
        renderBrandPreviewModalDom();
      });
      bgLeft.appendChild(chip);
    }
    bgRow.appendChild(bgLeft);
    if (pm.sha256) {
      bgRow.appendChild(el("span", { className: "wl-tag-chip" }, "sha256:" + String(pm.sha256).slice(0, 18) + "..."));
    }
    body.appendChild(bgRow);

    const stage = el("div", { className: "brand-preview-stage bg-" + (brandState.previewModalBg || "checker") });
    const img = el("img", { src: buildBrandPreviewUrl(pm.url), alt: "Tracked brand logo preview" });
    const statusNote = el("div", { style: { fontSize: "11px", color: "var(--text-dim)" } }, "");
    img.addEventListener("error", function () {
      img.style.display = "none";
      statusNote.style.color = "var(--warn-bright)";
      statusNote.textContent = "Preview image could not be fetched from upstream (you can still open the source URL directly).";
      stage.appendChild(statusNote);
    });
    stage.appendChild(img);
    body.appendChild(stage);

    if (pm.sha256) {
      body.appendChild(el("div", { style: { fontFamily: "var(--font-mono)", fontSize: "10.2px", color: "var(--text-muted)", wordBreak: "break-all" } },
        "SHA-256: " + pm.sha256));
    }
    const urlLine = el("div", { style: { display: "flex", flexDirection: "column", gap: "4px" } });
    urlLine.appendChild(createSafeExternalLink(pm.url, pm.url));
    body.appendChild(urlLine);

    const foot = el("div", { style: { display: "flex", gap: "6px", justifyContent: "flex-end", flexWrap: "wrap" } });
    if (isSafeHttpUrl(pm.url)) {
      foot.appendChild(el("a", {
        className: "btn btn-xs btn-cyan",
        href: pm.url,
        target: "_blank",
        rel: "noopener noreferrer",
        style: { textDecoration: "none" },
      }, "Open Original File ↗"));
    }
    const copyUrlBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Copy URL");
    copyUrlBtn.addEventListener("click", function () { if (shell) shell.copyText(pm.url); });
    foot.appendChild(copyUrlBtn);
    body.appendChild(foot);

    modal.appendChild(body);
    backdrop.appendChild(modal);
    document.body.appendChild(backdrop);
  }

  function openBrandPreviewModal(url, meta) {
    brandState.previewModal = {
      url: String(url || "").trim(),
      domain: (meta && meta.domain) ? String(meta.domain) : "",
      sha256: (meta && meta.sha256) ? String(meta.sha256) : "",
    };
    renderBrandPreviewModalDom();
  }

  function createBrandLogoThumb(imgUrl, meta) {
    const box = el("button", {
      type: "button",
      className: "brand-logo-thumb-box",
      title: "Click to enlarge brand logo preview",
    });
    const img = el("img", {
      className: "brand-logo-thumb-img",
      src: buildBrandPreviewUrl(imgUrl),
      loading: "lazy",
      alt: "Brand logo preview",
    });
    img.addEventListener("error", function () {
      box.innerHTML = "";
      box.title = "Preview unavailable — click for details/link";
      box.appendChild(el("span", { className: "brand-logo-thumb-fallback" }, "N/A"));
    });
    box.appendChild(img);
    box.addEventListener("click", function (ev) {
      ev.stopPropagation();
      openBrandPreviewModal(imgUrl, meta);
    });
    return box;
  }

  function buildBrandSiteMenu(site) {
    const dom = String(site.domain || "");
    return {
      title: "Brand Site: " + dom,
      items: [
        {
          label: "Inspect S1-S8 Discovery Audit",
          leftParity: true,
          onClick: function () { focusBrandSite(dom); },
        },
        {
          label: "Preview Delta for Domain",
          onClick: function () { runBrandAction("preview_delta", [dom]); },
        },
        {
          label: "Sync Single Domain",
          onClick: function () { runBrandAction("sync_single", [dom]); },
        },
        { separator: true },
        {
          label: "Copy Domain",
          onClick: function () { if (shell) shell.copyText(dom); },
        },
      ],
    };
  }

  function buildHashPillMenu(sha256, domain) {
    return {
      title: "SHA-256: " + sha256.slice(0, 16) + "...",
      items: [
        {
          label: "Copy SHA-256",
          leftParity: true,
          onClick: function () { if (shell) shell.copyText(sha256); },
        },
        {
          label: "Hunt Hash in AI Threat Hunt ->",
          onClick: function () {
            if (shell) shell.switchView("free-chat", { prompt: "Hunt SHA-256 " + sha256 + " (brand domain " + domain + ") across last 7 days." });
          },
        },
        { separator: true },
        {
          label: "Append to ignored_hashes.txt",
          onClick: function () {
            const cur = brandState.ignoredText.trim();
            brandState.ignoredText = (cur ? (cur + "\n") : "") + sha256 + " # " + domain;
            brandState.showAdvanced = true;
            renderBody();
            if (shell) shell.showToast("Staged hash in ignored_hashes.txt editor (click Save to apply).");
          },
        },
      ],
    };
  }

  async function runBrandAction(action, domainList) {
    if (!brandState.targetListId && ["preview_delta", "sync_scoped", "sync_single", "sync_all", "watch_start"].includes(action)) {
      if (shell) shell.showToast("Target brand/hash Watchlist ID is required.");
      return;
    }
    if (["sync_scoped", "sync_single", "sync_all", "watch_start"].includes(action)) {
      const ok = await requireConfirmUnlessDryRun(
        "Brand Logo Sync (" + action + ")",
        "Execute '" + action + "' against watchlist '" + brandState.targetListId + "'?",
        "Execute " + action
      );
      if (!ok) return;
    }
    try {
      const body = {
        action: action,
        list_id: brandState.targetListId,
        source_list_id: brandState.sourceListId || undefined,
        domains: domainList && domainList.length ? domainList : undefined,
        scoped_domains: domainList && domainList.length ? domainList : undefined,
        double_confirmed: !isDryRun(),
      };
      if (action === "watch_start") {
        body.interval_seconds = Math.max(10, Number(brandState.watchIntervalSec) || 3600);
      }
      const res = await API.apiFetch("/api/admin/brand-logos", { method: "POST", body: body });
      if (action === "preview_delta") {
        brandState.lastDeltaResult = res;
        brandState.activeDataView = "delta";
      }
      brandState.lastActionMsg = action + " -> " + (res.dry_run ? "DRY-RUN" : (res.ok ? "OK" : "DONE"));
      await loadBrands();
      if (shell) shell.showToast("Brand Logos: " + brandState.lastActionMsg);
    } catch (err) {
      if (shell) shell.showToast("Brand Logo action failed: " + err.message);
    }
  }

  function syncBrandSelectionControls() {
    const syncBtn = document.getElementById("brandSyncSelBtn");
    if (syncBtn) {
      const cnt = brandState.checkedDomains.size;
      syncBtn.textContent = "Sync Selected (" + cnt + ")";
      syncBtn.disabled = cnt === 0;
    }
  }

  function focusBrandSite(dom) {
    brandState.focusedDomain = String(dom || "");
    const siteScroll = document.getElementById("brandSitesScroll");
    if (siteScroll) {
      const rows = siteScroll.querySelectorAll(".brand-site-row[data-brand-domain]");
      for (const r of rows) {
        r.classList.toggle("focused", r.getAttribute("data-brand-domain") === brandState.focusedDomain);
      }
    }
    const rightPane = document.getElementById("brandRightPane");
    if (rightPane) {
      renderBrandRightPane(rightPane);
    } else {
      renderBody();
    }
  }

  function renderBrandSitesList(targetEl) {
    const siteScroll = targetEl || document.getElementById("brandSitesScroll");
    if (!siteScroll) return;
    const savedScrollTop = siteScroll.scrollTop;
    siteScroll.innerHTML = "";

    const data = brandState.data || {};
    const sites = Array.isArray(data.sites) ? data.sites : [];

    const filteredSites = sites.filter(function (s) {
      const dom = String(s.domain || "").toLowerCase();
      if (brandState.domainFilter.trim() && !dom.includes(brandState.domainFilter.trim().toLowerCase())) return false;
      if (brandState.issueFilter === "missing_hashes" && (s.active_hashes || []).length > 0) return false;
      if (brandState.issueFilter === "failing_grace" && (Number(s.consecutive_empty_runs) || 0) < 1) return false;
      if (brandState.issueFilter === "shared_hash_collision" && !s.shared_hash_collision) return false;
      if (brandState.issueFilter === "has_override" && !s.has_override) return false;
      return true;
    });
    filteredSites.sort(function (a, b) {
      return brandState.sortAsc
        ? String(a.domain || "").localeCompare(String(b.domain || ""))
        : String(b.domain || "").localeCompare(String(a.domain || ""));
    });

    if (!filteredSites.length) {
      siteScroll.appendChild(el("div", { style: { padding: "16px", color: "var(--text-muted)", textAlign: "center" } },
        "No monitored brand domains match this filter."));
      return;
    }

    for (const s of filteredSites) {
      const dom = String(s.domain || "");
      const row = el("div", {
        className: "brand-site-row" + (dom === brandState.focusedDomain ? " focused" : ""),
        "data-brand-domain": dom,
      });
      row.addEventListener("click", function () { focusBrandSite(dom); });
      if (Ctx) Ctx.attachContextTrigger(row, function () { return buildBrandSiteMenu(s); });

      const sLeft = el("div", { style: { display: "flex", alignItems: "center", gap: "7px", minWidth: "0" } });
      const chk = el("input", { type: "checkbox", checked: brandState.checkedDomains.has(dom) });
      chk.addEventListener("click", function (ev) { ev.stopPropagation(); });
      chk.addEventListener("change", function () {
        if (chk.checked) brandState.checkedDomains.add(dom);
        else brandState.checkedDomains.delete(dom);
        syncBrandSelectionControls();
      });
      sLeft.appendChild(chk);
      const info = el("div", { style: { minWidth: "0" } });
      info.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "11.5px" } }, dom));
      const siteStatus = String(s.status || ((s.active_hashes && s.active_hashes.length) ? "SYNCED" : "NEVER SYNCED"));
      info.appendChild(el("div", { style: { fontSize: "10px", color: "var(--text-dim)" } },
        "Hashes: " + (s.active_hashes ? s.active_hashes.length : 0) + " • " + siteStatus + (s.consecutive_empty_runs ? (" • Empty: " + s.consecutive_empty_runs + "/3") : "")));
      sLeft.appendChild(info);

      const sRight = el("div", { style: { display: "flex", gap: "4px", alignItems: "center" } });
      if ((s.consecutive_empty_runs || 0) >= 3) sRight.appendChild(el("span", { className: "sev-pill sev-Critical" }, "3-STRIKE"));
      else if (String(s.status || "").toUpperCase() === "NEVER SYNCED") sRight.appendChild(el("span", { className: "sev-pill sev-Medium" }, "UNSYNCED"));
      if (s.in_watchlist) sRight.appendChild(el("span", { className: "ksrc-pill" }, "WL"));
      if (s.shared_hash_collision) sRight.appendChild(el("span", { className: "sev-pill sev-High" }, "COLLISION"));
      if (s.has_override) sRight.appendChild(el("span", { className: "stage-tag" }, "OVR"));
      if (Ctx) sRight.appendChild(Ctx.createParityButton(function () { return buildBrandSiteMenu(s); }));
      row.appendChild(sLeft);
      row.appendChild(sRight);
      siteScroll.appendChild(row);
    }
    siteScroll.scrollTop = savedScrollTop;
  }

  function renderBrands(container) {
    const data = brandState.data || {};
    const sites = Array.isArray(data.sites) ? data.sites : [];
    const discovered = Array.isArray(data.discovered_images) ? data.discovered_images : [];
    const existingHashes = Array.isArray(data.existing_hashes) ? data.existing_hashes : [];
    const issuesObj = data.issues || {};
    const issuesList = Array.isArray(issuesObj.issues) ? issuesObj.issues : [];

    const brandLists = brandState.brandLists.length
      ? brandState.brandLists
      : wlState.lists.filter(function (l) {
          const t = String(l.type || "").toLowerCase();
          return t === "brand" || t === "hash";
        });
    const domainLists = brandState.domainLists.length
      ? brandState.domainLists
      : wlState.lists.filter(function (l) {
          return String(l.type || "").toLowerCase() === "domain";
        });

    const wrap = el("div", { className: "brand-wb-wrap" });

    // S1-S8 Pipeline explainer
    const arch = el("details", { className: "brand-arch-details" });
    const sum = el("summary");
    sum.appendChild(el("span", null, "8-Stage Brand Logo Sync & S1-S8 Audit Pipeline (soclens/logos/brand_sync.py + extractor.py)"));
    sum.appendChild(el("span", { style: { fontFamily: "var(--font-mono)", fontSize: "10px", color: "var(--text-muted)" } }, "Click to Expand/Collapse"));
    arch.appendChild(sum);
    const aGrid = el("div", { className: "brand-arch-grid" });
    for (const [h, d] of [
      ["S1-S2: Domain & Override Fetch", "Fetches domain homepage/overrides (logo_overrides.json) with browser-safe headers."],
      ["S3-S4: HTML/SVG/CSS Extraction", "Discovers favicon, apple-touch-icon, og:image, and SVG brand marks."],
      ["S5-S6: Filter & Perceptual/SHA Hash", "Rejects trackers/noise, honors ignored_hashes.txt, computes SHA-256."],
      ["S7-S8: 3-Strike Grace & RF Delta", "Protects against transient 0-hash scrapes via 3-strike grace before removing hashes."],
    ]) {
      const step = el("div", { className: "brand-arch-step" });
      step.appendChild(el("strong", null, h));
      step.appendChild(el("span", null, d));
      aGrid.appendChild(step);
    }
    arch.appendChild(aGrid);
    wrap.appendChild(arch);

    // Live RF status strip
    const rfStrip = el("div", {
      style: {
        display: "flex",
        justifyContent: "space-between",
        alignItems: "center",
        flexWrap: "wrap",
        gap: "8px",
        padding: "7px 10px",
        borderRadius: "6px",
        border: "1px solid var(--border)",
        background: "var(--bg-card)",
        fontSize: "11px",
        flexShrink: "0",
      },
    });
    if (brandState.loading) {
      rfStrip.appendChild(el("span", { style: { color: "var(--cyan)" } },
        "Loading current watchlists, live hashes, and monitored domains from Recorded Future..."));
    } else if (brandState.rfError) {
      rfStrip.appendChild(el("span", { style: { color: "var(--danger-bright)" } },
        "RF Load Warning: " + brandState.rfError));
    } else if (data.rf_configured === false) {
      rfStrip.appendChild(el("span", { style: { color: "var(--warn-bright)" } },
        "Recorded Future token is not configured in Settings (Alt+3). Showing local workspace files only."));
    } else if (data.rf_loaded) {
      const targetLabel = data.resolved_list_name
        ? (data.resolved_list_name + " (" + (data.resolved_list_id || brandState.targetListId) + ")")
        : (data.resolved_list_id || brandState.targetListId || "none");
      const srcLabel = data.resolved_source_list_id
        ? ((data.resolved_source_list_name ? (data.resolved_source_list_name + " ") : "") + "(" + data.resolved_source_list_id + ")")
        : "none";
      const skippedText = data.skipped_noninternet_count
        ? (", skipped " + data.skipped_noninternet_count + " [noninternet]")
        : "";
      rfStrip.appendChild(el("span", { style: { color: "var(--ok-bright)" } },
        "RF Live: " + targetLabel + " — " + existingHashes.length + " hash(es) across " + (data.rf_attributed_domains_count || 0) + " domain(s) • Source: " + srcLabel + " (" + (data.watchlist_domains_count || 0) + " domains" + skippedText + ")"));
    } else {
      rfStrip.appendChild(el("span", { style: { color: "var(--text-muted)" } },
        "Brand Logo Sync ready. Click Refresh from RF to load live Recorded Future state."));
    }
    const totalDom = Number(issuesObj.total_domains || sites.length || 0);
    const healthyDom = Number(issuesObj.healthy_domains || 0);
    const missingDom = Number(issuesObj.missing_hashes_count || 0);
    const neverDom = Number(issuesObj.never_synced_count || 0);
    rfStrip.appendChild(el("span", { style: { fontFamily: "var(--font-mono)", fontSize: "10.3px", color: "var(--text-muted)" } },
      "Domains: " + totalDom + " | Healthy: " + healthyDom + " | Missing Hashes: " + missingDom + (neverDom ? (" (" + neverDom + " unsynced)") : "")));
    wrap.appendChild(rfStrip);

    // Controls bar
    const ctrl = el("div", { className: "brand-ctrl-bar" });
    const r1 = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" } });
    r1.appendChild(el("span", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "Target Brand/Hash List:"));
    const tgtInp = el("input", { className: "input", style: { width: "170px" }, placeholder: "Target RF list_id", value: brandState.targetListId });
    tgtInp.addEventListener("input", function () { brandState.targetListId = tgtInp.value; });
    tgtInp.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") loadBrands({ listId: tgtInp.value.trim() });
    });
    r1.appendChild(tgtInp);

    const bSel = el("select", { className: "select", style: { width: "210px" } });
    bSel.appendChild(el("option", { value: "" }, brandLists.length ? "-- Pick Brand/Hash List --" : "-- No Brand/Hash Lists Loaded --"));
    for (const l of brandLists) {
      bSel.appendChild(el("option", { value: l.id, selected: String(l.id) === String(brandState.targetListId) }, (l.name || l.id) + " (" + l.type + ")"));
    }
    bSel.addEventListener("change", function () {
      const val = String(bSel.value || "").trim();
      brandState.targetListId = val;
      tgtInp.value = val;
      if (val) loadBrands({ listId: val });
    });
    r1.appendChild(bSel);

    r1.appendChild(el("span", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "Source Domain List:"));
    const srcInp = el("input", { className: "input", style: { width: "165px" }, placeholder: "Optional domain list_id", value: brandState.sourceListId });
    srcInp.addEventListener("input", function () { brandState.sourceListId = srcInp.value; });
    srcInp.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") loadBrands({ sourceListId: srcInp.value.trim() });
    });
    r1.appendChild(srcInp);

    const srcSel = el("select", { className: "select", style: { width: "200px" } });
    srcSel.appendChild(el("option", { value: "" }, domainLists.length ? "-- Optional Domain List --" : "-- No Domain Lists Loaded --"));
    for (const l of domainLists) {
      srcSel.appendChild(el("option", { value: l.id, selected: String(l.id) === String(brandState.sourceListId) }, (l.name || l.id) + " (" + l.type + ")"));
    }
    srcSel.addEventListener("change", function () {
      const val = String(srcSel.value || "").trim();
      brandState.sourceListId = val;
      srcInp.value = val;
      loadBrands({ sourceListId: val });
    });
    r1.appendChild(srcSel);

    const refreshRfBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan", disabled: brandState.loading },
      brandState.loading ? "Loading RF..." : "Refresh from RF");
    refreshRfBtn.addEventListener("click", function () {
      loadBrands({ listId: brandState.targetListId, sourceListId: brandState.sourceListId });
    });
    r1.appendChild(refreshRfBtn);

    const watchBadge = el("span", { className: data.continuous_watch_running ? "readonly-badge" : "ksrc-pill" },
      data.continuous_watch_running ? "WATCH RUNNING" : "WATCH IDLE");
    r1.appendChild(watchBadge);
    ctrl.appendChild(r1);

    const r2 = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" } });
    const singleInp = el("input", { className: "input", style: { width: "180px" }, placeholder: "Add & sync single domain...", value: brandState.singleDomainInput });
    singleInp.addEventListener("input", function () { brandState.singleDomainInput = singleInp.value; });
    const addSyncBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "+ Add & Sync 1 Site");
    addSyncBtn.addEventListener("click", function () {
      const dom = brandState.singleDomainInput.trim();
      if (!dom) return;
      runBrandAction("sync_single", [dom]);
    });
    const prevBtn = el("button", { type: "button", className: "btn btn-xs btn-accent-outline" }, "Preview Delta");
    prevBtn.addEventListener("click", function () {
      runBrandAction("preview_delta", Array.from(brandState.checkedDomains));
    });
    const syncSelBtn = el("button", { id: "brandSyncSelBtn", type: "button", className: "btn btn-xs btn-ok", disabled: brandState.checkedDomains.size === 0 },
      "Sync Selected (" + brandState.checkedDomains.size + ")");
    syncSelBtn.addEventListener("click", function () {
      runBrandAction("sync_scoped", Array.from(brandState.checkedDomains));
    });
    const syncAllBtn = el("button", { type: "button", className: "btn btn-xs btn-warn" }, "Sync ALL");
    syncAllBtn.addEventListener("click", function () { runBrandAction("sync_all", []); });
    const advBtn = el("button", { type: "button", className: "btn btn-xs btn-purple" }, "Overrides & Watch");
    advBtn.addEventListener("click", function () { brandState.showAdvanced = !brandState.showAdvanced; renderBody(); });
    const logsBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Brand Sync Logs ->");
    logsBtn.addEventListener("click", function () { if (shell) shell.switchView("logs", { search: "brand", stream: "ALL" }); });

    r2.appendChild(singleInp);
    r2.appendChild(addSyncBtn);
    r2.appendChild(prevBtn);
    r2.appendChild(syncSelBtn);
    r2.appendChild(syncAllBtn);
    r2.appendChild(advBtn);
    r2.appendChild(logsBtn);
    ctrl.appendChild(r2);
    wrap.appendChild(ctrl);

    // Overrides & Watch drawer
    const advDrawer = el("div", { className: "brand-adv-drawer" + (brandState.showAdvanced ? " open" : "") });
    const advGrid = el("div", { className: "form-2col" });

    const ovFg = el("div", { className: "field-group" });
    ovFg.appendChild(el("label", { className: "field-label" }, "logo_overrides.json"));
    const ovTa = el("textarea", { className: "textarea", style: { height: "110px", fontFamily: "var(--font-mono)" } }, brandState.overridesText);
    ovTa.addEventListener("input", function () { brandState.overridesText = ovTa.value; });
    const saveOvBtn = el("button", { type: "button", className: "btn btn-xs btn-ok", style: { width: "fit-content" } }, "Save Overrides");
    saveOvBtn.addEventListener("click", async function () {
      const ok = await requireConfirmUnlessDryRun("Save logo_overrides.json", "Overwrite workspace logo_overrides.json?", "Save Overrides");
      if (!ok) return;
      try {
        await API.apiFetch("/api/admin/brand-logos", {
          method: "POST",
          body: { action: "save_overrides", content: brandState.overridesText, double_confirmed: !isDryRun() },
        });
        await loadBrands();
        if (shell) shell.showToast("Saved logo_overrides.json.");
      } catch (err) {
        if (shell) shell.showToast("Save overrides failed: " + err.message);
      }
    });
    ovFg.appendChild(ovTa);
    ovFg.appendChild(saveOvBtn);

    const igFg = el("div", { className: "field-group" });
    igFg.appendChild(el("label", { className: "field-label" }, "ignored_hashes.txt (" + (data.ignored_hashes_count || 0) + " entries)"));
    const igTa = el("textarea", { className: "textarea", style: { height: "110px", fontFamily: "var(--font-mono)" } }, brandState.ignoredText);
    igTa.addEventListener("input", function () { brandState.ignoredText = igTa.value; });
    const saveIgBtn = el("button", { type: "button", className: "btn btn-xs btn-ok", style: { width: "fit-content" } }, "Save Ignored Hashes");
    saveIgBtn.addEventListener("click", async function () {
      const ok = await requireConfirmUnlessDryRun("Save ignored_hashes.txt", "Save workspace ignored_hashes.txt?", "Save Hashes");
      if (!ok) return;
      try {
        await API.apiFetch("/api/admin/brand-logos", {
          method: "POST",
          body: { action: "save_ignored_hashes", content: brandState.ignoredText, double_confirmed: !isDryRun() },
        });
        await loadBrands();
        if (shell) shell.showToast("Saved ignored_hashes.txt.");
      } catch (err) {
        if (shell) shell.showToast("Save ignored hashes failed: " + err.message);
      }
    });
    igFg.appendChild(igTa);
    igFg.appendChild(saveIgBtn);
    advGrid.appendChild(ovFg);
    advGrid.appendChild(igFg);
    advDrawer.appendChild(advGrid);

    const watchBar = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap", borderTop: "1px solid var(--border)", paddingTop: "8px" } });
    watchBar.appendChild(el("span", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "Continuous Watch Interval (s):"));
    const wInt = el("input", { type: "number", className: "input", style: { width: "95px" }, min: "10", value: brandState.watchIntervalSec });
    wInt.addEventListener("input", function () { brandState.watchIntervalSec = wInt.value; });
    const wStartBtn = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Start Watch");
    wStartBtn.addEventListener("click", function () { runBrandAction("watch_start", Array.from(brandState.checkedDomains)); });
    const wStopBtn = el("button", { type: "button", className: "btn btn-xs btn-danger" }, "Stop Watch");
    wStopBtn.addEventListener("click", async function () {
      try {
        await API.apiFetch("/api/admin/brand-logos", { method: "POST", body: { action: "watch_stop" } });
        await loadBrands();
        if (shell) shell.showToast("Stopped continuous brand watch.");
      } catch (err) {
        if (shell) shell.showToast("Stop watch failed: " + err.message);
      }
    });
    watchBar.appendChild(wInt);
    watchBar.appendChild(wStartBtn);
    watchBar.appendChild(wStopBtn);
    if (brandState.watchProgressLog.length) {
      watchBar.appendChild(el("span", { style: { fontFamily: "var(--font-mono)", fontSize: "10px", color: "var(--cyan)" } },
        "Last SSE: " + brandState.watchProgressLog[0]));
    }
    advDrawer.appendChild(watchBar);
    wrap.appendChild(advDrawer);

    // Issue strip
    const missingTotal = sites.filter(function (s) { return (s.active_hashes || []).length === 0; }).length;
    const graceTotal = sites.filter(function (s) { return (Number(s.consecutive_empty_runs) || 0) >= 1; }).length;
    const collisionTotal = sites.filter(function (s) { return Boolean(s.shared_hash_collision); }).length;
    const ovrTotal = sites.filter(function (s) { return Boolean(s.has_override); }).length;

    const iStrip = el("div", { className: "brand-issue-strip" });
    const iLeft = el("div", { style: { display: "flex", gap: "5px", flexWrap: "wrap", alignItems: "center" } });
    for (const [fid, flbl] of [
      ["all", "All Sites (" + sites.length + ")"],
      ["missing_hashes", "Missing Hashes (" + missingTotal + ")"],
      ["failing_grace", "3-Strike Grace (" + graceTotal + ")"],
      ["shared_hash_collision", "Shared Hash Collision (" + collisionTotal + ")"],
      ["has_override", "Has Override (" + ovrTotal + ")"],
    ]) {
      const chip = el("button", { type: "button", className: "preset-chip" + (brandState.issueFilter === fid ? " active" : "") }, flbl);
      chip.addEventListener("click", function () { brandState.issueFilter = fid; renderBody(); });
      iLeft.appendChild(chip);
    }
    const iRight = el("div", { style: { display: "flex", gap: "5px", flexWrap: "wrap" } });
    for (const [vid, vlbl] of [
      ["state", "Site State"],
      ["hashes", "RF Hashes (" + existingHashes.length + ")"],
      ["delta", "Delta Preview"],
      ["issues", "Issues Report (" + issuesList.length + ")"],
    ]) {
      const vb = el("button", { type: "button", className: "preset-chip" + (brandState.activeDataView === vid ? " active" : "") }, vlbl);
      vb.addEventListener("click", function () { brandState.activeDataView = vid; renderBody(); });
      iRight.appendChild(vb);
    }
    iStrip.appendChild(iLeft);
    iStrip.appendChild(iRight);
    wrap.appendChild(iStrip);

    // Split
    const split = el("div", { className: "brand-split" });

    // Left monitored sites
    const leftPane = el("div", { className: "brand-pane-card" });
    const lHead = el("div", { className: "pane-header" });
    lHead.appendChild(el("div", { className: "pane-title" }, "Monitored Sites (" + sites.length + ")"));
    const lTools = el("div", { style: { display: "flex", gap: "4px", alignItems: "center" } });
    const dFilterInp = el("input", { className: "input", style: { width: "145px" }, type: "search", placeholder: "Filter domains...", value: brandState.domainFilter });
    dFilterInp.addEventListener("input", function () { brandState.domainFilter = dFilterInp.value; renderBrandSitesList(); });
    const selAllBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost", title: "Select all visible/filtered sites" }, "All");
    selAllBtn.addEventListener("click", function () {
      const q = brandState.domainFilter.trim().toLowerCase();
      for (const s of sites) {
        const dom = String(s.domain || "");
        if (q && !dom.toLowerCase().includes(q)) continue;
        brandState.checkedDomains.add(dom);
      }
      renderBody();
    });
    const selNoneBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost", title: "Clear domain selection" }, "None");
    selNoneBtn.addEventListener("click", function () {
      brandState.checkedDomains.clear();
      renderBody();
    });
    lTools.appendChild(dFilterInp);
    lTools.appendChild(selAllBtn);
    lTools.appendChild(selNoneBtn);
    lHead.appendChild(lTools);
    leftPane.appendChild(lHead);

    const siteScroll = el("div", { id: "brandSitesScroll", className: "brand-sites-scroll" });
    renderBrandSitesList(siteScroll);
    leftPane.appendChild(siteScroll);
    split.appendChild(leftPane);

    // Right: top summary / live RF hashes + bottom S1-S8 Audit
    const rightPane = el("div", { id: "brandRightPane", className: "brand-pane-card brand-right-pane" });
    renderBrandRightPane(rightPane);

    split.appendChild(rightPane);
    wrap.appendChild(split);
    container.appendChild(wrap);
  }

  function renderBrandRightPane(targetEl) {
    const rightPane = targetEl || document.getElementById("brandRightPane");
    if (!rightPane) return;
    rightPane.innerHTML = "";

    const data = brandState.data || {};
    const sites = Array.isArray(data.sites) ? data.sites : [];
    const discovered = Array.isArray(data.discovered_images) ? data.discovered_images : [];
    const existingHashes = Array.isArray(data.existing_hashes) ? data.existing_hashes : [];
    const issuesObj = data.issues || {};
    const issuesList = Array.isArray(issuesObj.issues) ? issuesObj.issues : [];

    if (brandState.activeDataView === "hashes") {
      rightPane.appendChild(el("strong", { style: { color: "var(--cyan)" } },
        "Live Recorded Future Watchlist Hashes (" + existingHashes.length + ")"));
      const filterQ = brandState.domainFilter.trim().toLowerCase();
      const shownHashes = existingHashes.filter(function (item) {
        if (!filterQ) return true;
        const hay = (String(item.sha256 || "") + " " + (item.domains || []).join(" ") + " " + String(item.image_url || "") + " " + String(item.annotation || "")).toLowerCase();
        return hay.includes(filterQ);
      });
      if (!shownHashes.length) {
        rightPane.appendChild(el("div", { style: { color: "var(--text-dim)", fontSize: "11px" } },
          "No live hashes loaded from the target Recorded Future watchlist."));
      } else {
        const hScroll = el("div", { style: { maxHeight: "clamp(200px, 38vh, 520px)", overflowY: "auto", display: "flex", flexDirection: "column", gap: "6px" } });
        for (const hItem of shownHashes.slice(0, 150)) {
          const domLabel = (hItem.domains && hItem.domains.length) ? hItem.domains.join(", ") : (hItem.domain || "unattributed");
          const card = el("div", { className: "log-kv", style: { display: "flex", gap: "9px", alignItems: "flex-start" } });
          if (isPreviewableUrl(hItem.image_url)) {
            card.appendChild(createBrandLogoThumb(hItem.image_url, { domain: domLabel, sha256: hItem.sha256 }));
          }
          const cBody = el("div", { style: { flex: "1 1 auto", minWidth: "0" } });
          cBody.appendChild(el("div", { className: "log-kv-k" }, domLabel + (hItem.sync_time ? (" • " + hItem.sync_time) : "") + (hItem.source ? (" • " + hItem.source) : "")));
          if (hItem.image_url) {
            cBody.appendChild(createSafeExternalLink(hItem.image_url, hItem.image_url));
          } else if (hItem.annotation) {
            cBody.appendChild(el("div", { style: { fontSize: "10.2px", color: "var(--text-muted)", wordBreak: "break-all" } }, hItem.annotation));
          }
          const pillRow = el("div", { style: { display: "flex", alignItems: "center", gap: "5px", marginTop: "4px", flexWrap: "wrap" } });
          const pill = el("span", { className: "wl-tag-chip", title: "Right-click or ⋯ for SHA-256 actions" }, "sha256:" + String(hItem.sha256 || "").slice(0, 18) + "...");
          if (Ctx) {
            Ctx.attachContextTrigger(pill, function () { return buildHashPillMenu(hItem.sha256, domLabel); });
            pillRow.appendChild(pill);
            pillRow.appendChild(Ctx.createParityButton(function () { return buildHashPillMenu(hItem.sha256, domLabel); }));
          } else {
            pillRow.appendChild(pill);
          }
          if (isPreviewableUrl(hItem.image_url)) {
            const pvBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Preview");
            pvBtn.addEventListener("click", function () { openBrandPreviewModal(hItem.image_url, { domain: domLabel, sha256: hItem.sha256 }); });
            pillRow.appendChild(pvBtn);
          }
          cBody.appendChild(pillRow);
          card.appendChild(cBody);
          hScroll.appendChild(card);
        }
        rightPane.appendChild(hScroll);
      }
    } else if (brandState.activeDataView === "delta") {
      rightPane.appendChild(el("strong", { style: { color: "var(--cyan)" } }, "Delta Preview Result"));
      if (brandState.lastDeltaResult) {
        rightPane.appendChild(el("pre", { className: "code-block-forensic", style: { maxHeight: "clamp(200px, 38vh, 520px)" } },
          JSON.stringify(brandState.lastDeltaResult, null, 2)));
      } else {
        rightPane.appendChild(el("div", { style: { color: "var(--text-dim)", fontSize: "11px" } },
          "Click 'Preview Delta' to scrape selected domains and compare against live RF hashes."));
      }
    } else if (brandState.activeDataView === "issues") {
      rightPane.appendChild(el("strong", { style: { color: "var(--warn-bright)" } }, "Brand Sync Issues Report (" + issuesList.length + ")"));
      rightPane.appendChild(el("pre", { className: "code-block-forensic", style: { maxHeight: "clamp(200px, 38vh, 520px)" } },
        JSON.stringify(issuesObj, null, 2)));
    } else {
      const focusedSite = sites.find(function (s) { return s.domain === brandState.focusedDomain; }) || sites[0];
      if (focusedSite) {
        const siteHead = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
        siteHead.appendChild(el("strong", { style: { color: "var(--text-bright)" } },
          "Site State: " + focusedSite.domain + " (" + (focusedSite.status || "SYNCED") + ")"));
        siteHead.appendChild(el("span", { style: { fontSize: "10.3px", color: "var(--text-muted)" } },
          (focusedSite.in_watchlist ? "In Domain Watchlist" : "Not in selected Domain Watchlist") + (focusedSite.last_checked ? (" • Last: " + focusedSite.last_checked) : "")));
        rightPane.appendChild(siteHead);
        if (focusedSite.last_error) {
          rightPane.appendChild(el("div", { style: { color: "var(--danger-bright)", fontSize: "11px" } }, focusedSite.last_error));
        }
        const siteRfEntries = Array.isArray(focusedSite.rf_entries) ? focusedSite.rf_entries : [];
        const siteHashes = Array.isArray(focusedSite.active_hashes) ? focusedSite.active_hashes : [];
        if (siteRfEntries.length || siteHashes.length) {
          const hWrap = el("div", { style: { display: "flex", flexDirection: "column", gap: "6px", maxHeight: "clamp(180px, 34vh, 460px)", overflowY: "auto" } });
          const renderList = siteRfEntries.length
            ? siteRfEntries
            : siteHashes.map(function (h) { return { sha256: h, image_url: "", sync_time: "" }; });
          for (const entry of renderList) {
            const hRow = el("div", { className: "log-kv", style: { display: "flex", gap: "9px", alignItems: "flex-start" } });
            if (isPreviewableUrl(entry.image_url)) {
              hRow.appendChild(createBrandLogoThumb(entry.image_url, { domain: focusedSite.domain || "", sha256: entry.sha256 }));
            }
            const hBody = el("div", { style: { flex: "1 1 auto", minWidth: "0" } });
            const pillRow = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" } });
            const pill = el("span", { className: "wl-tag-chip", title: "Right-click or ⋯ for SHA-256 actions" }, "sha256:" + String(entry.sha256 || "").slice(0, 16) + "...");
            if (Ctx) {
              Ctx.attachContextTrigger(pill, function () { return buildHashPillMenu(entry.sha256, focusedSite.domain || ""); });
              pillRow.appendChild(pill);
              pillRow.appendChild(Ctx.createParityButton(function () { return buildHashPillMenu(entry.sha256, focusedSite.domain || ""); }));
            } else {
              pillRow.appendChild(pill);
            }
            if (entry.sync_time) {
              pillRow.appendChild(el("span", { style: { fontSize: "10px", color: "var(--text-dim)" } }, entry.sync_time));
            }
            if (isPreviewableUrl(entry.image_url)) {
              const pvBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Preview");
              pvBtn.addEventListener("click", function () { openBrandPreviewModal(entry.image_url, { domain: focusedSite.domain || "", sha256: entry.sha256 }); });
              pillRow.appendChild(pvBtn);
            }
            hBody.appendChild(pillRow);
            if (entry.image_url) {
              hBody.appendChild(el("div", { style: { marginTop: "3px" } }, createSafeExternalLink(entry.image_url, entry.image_url)));
            }
            hRow.appendChild(hBody);
            hWrap.appendChild(hRow);
          }
          rightPane.appendChild(hWrap);
        } else {
          rightPane.appendChild(el("div", { style: { color: "var(--text-dim)", fontSize: "11px" } },
            "No active SHA-256 logo hashes currently synced in Recorded Future for this domain."));
        }
      } else {
        rightPane.appendChild(el("div", { style: { color: "var(--text-dim)", fontSize: "11px" } },
          "Select a Brand Hash List and Domain Watchlist (or click Refresh from RF) to load current domains and hashes."));
      }
    }

    // S1-S8 Discovery & Exclusion Audit
    const focusDomLower = String(brandState.focusedDomain || "").toLowerCase();
    const domDisc = discovered.filter(function (item) {
      return !focusDomLower || String(item.domain || "").toLowerCase() === focusDomLower;
    });
    const included = domDisc.filter(function (i) { return i.status === "included"; });
    const excluded = domDisc.filter(function (i) { return i.status !== "included"; });

    rightPane.appendChild(el("strong", { style: { color: "var(--accent-soft)" } },
      "discovered_images.json — S1-S8 Audit (" + included.length + " Included / " + excluded.length + " Excluded)"));

    const candGrid = el("div", { className: "brand-cand-grid" });

    const incBox = el("div");
    incBox.appendChild(el("div", { style: { fontWeight: "700", color: "var(--ok-bright)", marginBottom: "5px", fontSize: "11px" } },
      "INCLUDED (" + included.length + ")"));
    if (!included.length) {
      incBox.appendChild(el("div", { style: { color: "var(--text-dim)", fontSize: "11px" } }, "No included logos recorded."));
    } else {
      for (const c of included) {
        const card = el("div", { className: "log-kv", style: { marginBottom: "5px", display: "flex", gap: "8px", alignItems: "flex-start" } });
        if (isPreviewableUrl(c.url)) {
          card.appendChild(createBrandLogoThumb(c.url, { domain: c.domain || "", sha256: c.sha256 || "" }));
        }
        const cBody = el("div", { style: { flex: "1 1 auto", minWidth: "0" } });
        cBody.appendChild(el("div", { className: "log-kv-k" }, (c.source || "S?") + " • " + (c.format || "?") + " • " + (c.dimensions || "?")));
        cBody.appendChild(createSafeExternalLink(c.url || "", c.url || ""));
        if (c.sha256) {
          const pillRow = el("div", { style: { display: "flex", alignItems: "center", gap: "4px", marginTop: "3px" } });
          const pill = el("span", { className: "wl-tag-chip", title: "Right-click or ⋯ for SHA-256 actions" }, "sha256:" + c.sha256.slice(0, 14) + "...");
          if (Ctx) {
            Ctx.attachContextTrigger(pill, function () { return buildHashPillMenu(c.sha256, c.domain || ""); });
            pillRow.appendChild(pill);
            pillRow.appendChild(Ctx.createParityButton(function () { return buildHashPillMenu(c.sha256, c.domain || ""); }));
          } else {
            pillRow.appendChild(pill);
          }
          cBody.appendChild(pillRow);
        }
        card.appendChild(cBody);
        incBox.appendChild(card);
      }
    }

    const excBox = el("div");
    excBox.appendChild(el("div", { style: { fontWeight: "700", color: "var(--warn-bright)", marginBottom: "5px", fontSize: "11px" } },
      "EXCLUDED / REJECTED NOISE (" + excluded.length + ")"));
    if (!excluded.length) {
      excBox.appendChild(el("div", { style: { color: "var(--text-dim)", fontSize: "11px" } }, "No excluded candidates recorded."));
    } else {
      for (const c of excluded) {
        const card = el("div", { className: "log-kv", style: { marginBottom: "5px", display: "flex", gap: "8px", alignItems: "flex-start" } });
        if (isPreviewableUrl(c.url)) {
          card.appendChild(createBrandLogoThumb(c.url, { domain: c.domain || "", sha256: c.sha256 || "" }));
        }
        const cBody = el("div", { style: { flex: "1 1 auto", minWidth: "0" } });
        cBody.appendChild(el("div", { className: "log-kv-k" }, (c.status || "excluded") + " • " + (c.exclusion_reason || c.error || "filtered")));
        cBody.appendChild(createSafeExternalLink(c.url || "", c.url || ""));
        card.appendChild(cBody);
        excBox.appendChild(card);
      }
    }

    candGrid.appendChild(incBox);
    candGrid.appendChild(excBox);
    rightPane.appendChild(candGrid);
  }

  // ==================== SUBTAB 4.4: INTERFACE BRANDING ====================
  function renderUiBranding(container) {
    const wrap = el("div", { className: "wl-wb-wrap" });

    if (uiBrandState.loading && !uiBrandState.draft) {
      wrap.appendChild(el("div", { className: "card" }, "Loading interface branding configuration from database..."));
      container.appendChild(wrap);
      return;
    }

    const draft = uiBrandState.draft || {
      app_title: "SOCLens",
      subtitle: "SOC Triage, Hunt & Governance Workbench",
      logo_text: "SL",
      logo_data_url: "",
      logo_url: "",
      accent_color: "",
      accent_secondary: "",
      header_bg: "",
      banner_text: "",
      banner_tone: "info",
      show_version_badge: true,
    };
    const saved = uiBrandState.saved || draft;

    // Storage & Status Header Card
    const infoCard = el("div", { className: "card" });
    const infoHead = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "8px" } });
    const infoLeft = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    infoLeft.appendChild(el("strong", { style: { fontSize: "13px", color: "var(--text-bright)" } }, "Interface Branding (Database-Backed)"));
    infoLeft.appendChild(el("span", { className: "status-pill" }, "DB: " + uiBrandState.storageDialect + " • Profile: " + uiBrandState.profileName));
    infoLeft.appendChild(el("span", { className: saved.customized ? "sev-pill sev-Low" : "sev-pill sev-Info" }, saved.customized ? "CUSTOMIZED" : "DEFAULT"));
    if (saved.updated_by) {
      infoLeft.appendChild(el("span", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "Updated by " + saved.updated_by));
    }
    infoHead.appendChild(infoLeft);

    const refreshBtn = el("button", { className: "btn btn-xs btn-ghost", type: "button", disabled: uiBrandState.loading }, "Reload from DB");
    refreshBtn.addEventListener("click", function () { loadUiBranding(); });
    infoHead.appendChild(refreshBtn);
    infoCard.appendChild(infoHead);
    infoCard.appendChild(el("div", { style: { fontSize: "11.5px", color: "var(--text-muted)", marginTop: "6px" } },
      "Branding settings are stored in the active database connection (ui_branding table) and broadcast live to all connected analysts."
    ));
    if (uiBrandState.error) {
      infoCard.appendChild(el("div", { style: { marginTop: "8px", color: "var(--danger-bright)", fontSize: "11.5px" } }, "Error: " + uiBrandState.error));
    }
    if (uiBrandState.statusMsg) {
      infoCard.appendChild(el("div", { style: { marginTop: "8px", color: "var(--ok-bright)", fontSize: "11.5px" } }, uiBrandState.statusMsg));
    }
    wrap.appendChild(infoCard);

    // Live Topbar Preview Card
    const prevCard = el("div", { className: "card" });
    prevCard.appendChild(el("div", { style: { fontSize: "11px", fontWeight: "700", color: "var(--text-muted)", marginBottom: "8px", textTransform: "uppercase", letterSpacing: "0.4px" } }, "Live Topbar Preview"));
    const prevBar = el("div", {
      id: "uiBrandLivePreviewBar",
      className: "ui-branding-preview",
      style: draft.header_bg ? { background: draft.header_bg } : {},
    });
    const prevGroup = el("div", { className: "brand-group" });
    const imgSrc = String(draft.logo_data_url || draft.logo_url || "").trim();
    if (imgSrc) {
      prevGroup.appendChild(el("img", { className: "brand-logo-img", src: imgSrc, alt: draft.app_title || "Logo" }));
    } else {
      const logoStyle = {};
      if (draft.accent_color || draft.accent_secondary) {
        const c1 = draft.accent_color || "#1f6feb";
        const c2 = draft.accent_secondary || "#39c5cf";
        logoStyle.background = "linear-gradient(135deg, " + c1 + ", " + c2 + ")";
      }
      prevGroup.appendChild(el("span", { className: "brand-logo", style: logoStyle }, (draft.logo_text || "SL").trim() || "SL"));
    }
    prevGroup.appendChild(el("span", { className: "brand-title" }, (draft.app_title || "SOCLens").trim() || "SOCLens"));
    if (draft.show_version_badge !== false) {
      prevGroup.appendChild(el("span", { className: "proto-pill" }, "v" + ((shell && shell.getState && shell.getState().version) || "2.8")));
    }
    prevGroup.appendChild(el("span", { className: "status-pill" }, uiBrandState.profileName + " • " + uiBrandState.storageDialect));
    if (String(draft.banner_text || "").trim()) {
      prevGroup.appendChild(el("span", {
        className: "brand-banner-pill",
        "data-tone": draft.banner_tone || "info",
      }, String(draft.banner_text).trim()));
    }
    prevBar.appendChild(prevGroup);
    prevCard.appendChild(prevBar);
    wrap.appendChild(prevCard);

    function updatePreviewOnly() {
      const existing = document.getElementById("uiBrandLivePreviewBar");
      if (existing && existing.parentElement) {
        renderBody();
      }
    }

    // Form Card
    const formCard = el("div", { className: "card" });
    const grid = el("div", { className: "ui-branding-grid" });

    function addTextField(label, key, placeholder, maxLen, hint) {
      const box = el("div", { className: "ui-branding-field" });
      box.appendChild(el("label", { className: "ui-branding-label" }, label));
      const inp = el("input", {
        className: "input",
        type: "text",
        value: draft[key] != null ? String(draft[key]) : "",
        placeholder: placeholder || "",
        maxlength: String(maxLen || 120),
      });
      inp.addEventListener("input", function () {
        draft[key] = inp.value;
        uiBrandState.draft = draft;
      });
      inp.addEventListener("change", updatePreviewOnly);
      box.appendChild(inp);
      if (hint) box.appendChild(el("div", { className: "ui-branding-hint" }, hint));
      grid.appendChild(box);
    }

    addTextField("Application Title", "app_title", "SOCLens", 80, "Displayed in the topbar and browser tab title.");
    addTextField("Browser Tab Subtitle", "subtitle", "SOC Triage, Hunt & Governance Workbench", 120, "Appended to the browser tab title.");
    addTextField("Monogram / Logo Text", "logo_text", "SL", 8, "Shown in the badge when no custom image is set (max 8 chars).");

    // Show version badge checkbox
    const verBox = el("div", { className: "ui-branding-field" });
    verBox.appendChild(el("label", { className: "ui-branding-label" }, "Version Badge"));
    const verLbl = el("label", { style: { display: "inline-flex", alignItems: "center", gap: "8px", cursor: "pointer", padding: "6px 0" } });
    const verChk = el("input", { type: "checkbox", checked: draft.show_version_badge !== false });
    verChk.addEventListener("change", function () {
      draft.show_version_badge = verChk.checked;
      uiBrandState.draft = draft;
      renderBody();
    });
    verLbl.appendChild(verChk);
    verLbl.appendChild(el("span", null, "Show version pill (v2.8) in topbar"));
    verBox.appendChild(verLbl);
    grid.appendChild(verBox);

    // Logo Upload
    const uploadBox = el("div", { className: "ui-branding-field" });
    uploadBox.appendChild(el("label", { className: "ui-branding-label" }, "Custom Logo Image (PNG, JPEG, WebP, GIF)"));
    const uploadRow = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    const fileInput = el("input", {
      type: "file",
      accept: "image/png,image/jpeg,image/webp,image/gif",
      style: { fontSize: "11.5px", maxWidth: "240px" },
    });
    fileInput.addEventListener("change", function () {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      if (file.size > 240 * 1024) {
        if (shell) shell.showToast("Logo image must be 240 KB or smaller.");
        return;
      }
      const reader = new FileReader();
      reader.onload = function () {
        draft.logo_data_url = String(reader.result || "");
        uiBrandState.draft = draft;
        renderBody();
      };
      reader.readAsDataURL(file);
    });
    uploadRow.appendChild(fileInput);
    if (draft.logo_data_url) {
      const clrImgBtn = el("button", { className: "btn btn-xs btn-ghost", type: "button" }, "Clear Uploaded Image");
      clrImgBtn.addEventListener("click", function () {
        draft.logo_data_url = "";
        uiBrandState.draft = draft;
        renderBody();
      });
      uploadRow.appendChild(clrImgBtn);
    }
    uploadBox.appendChild(uploadRow);
    uploadBox.appendChild(el("div", { className: "ui-branding-hint" }, "Stored directly in the DB (max 240 KB) so all workstations see it offline."));
    grid.appendChild(uploadBox);

    addTextField("External Logo URL (optional fallback)", "logo_url", "Optional external image URL", 512, "Used only if no uploaded logo image is set.");

    // Color pickers
    function addColorField(label, key, defaultHex, hint) {
      const box = el("div", { className: "ui-branding-field" });
      box.appendChild(el("label", { className: "ui-branding-label" }, label));
      const row = el("div", { style: { display: "flex", alignItems: "center", gap: "6px" } });
      const picker = el("input", {
        type: "color",
        value: /^#[0-9a-f]{6}$/i.test(String(draft[key] || "")) ? draft[key] : defaultHex,
        style: { width: "36px", height: "30px", padding: "2px", border: "1px solid var(--border)", borderRadius: "4px", background: "var(--bg-deep)", cursor: "pointer" },
      });
      const txt = el("input", {
        className: "input",
        type: "text",
        value: String(draft[key] || ""),
        placeholder: defaultHex + " (default)",
        maxlength: "7",
        style: { flex: "1", fontFamily: "var(--font-mono)" },
      });
      picker.addEventListener("input", function () {
        draft[key] = picker.value;
        txt.value = picker.value;
        uiBrandState.draft = draft;
      });
      picker.addEventListener("change", updatePreviewOnly);
      txt.addEventListener("change", function () {
        const v = txt.value.trim();
        draft[key] = v;
        if (/^#[0-9a-f]{6}$/i.test(v)) picker.value = v;
        uiBrandState.draft = draft;
        renderBody();
      });
      const clr = el("button", { className: "btn btn-xs btn-ghost", type: "button" }, "Default");
      clr.addEventListener("click", function () {
        draft[key] = "";
        uiBrandState.draft = draft;
        renderBody();
      });
      row.appendChild(picker);
      row.appendChild(txt);
      row.appendChild(clr);
      box.appendChild(row);
      if (hint) box.appendChild(el("div", { className: "ui-branding-hint" }, hint));
      grid.appendChild(box);
    }

    addColorField("Primary Accent Color", "accent_color", "#2f81f7", "Updates buttons, active highlights, and logo gradient start.");
    addColorField("Secondary Gradient Color", "accent_secondary", "#39c5cf", "Updates logo badge gradient end.");
    addColorField("Topbar Background Color", "header_bg", "#0f1523", "Customizes the top navigation bar background.");

    addTextField("Topbar Banner / Classification Pill", "banner_text", "e.g. ACME SOC • TLP:AMBER", 200, "Optional organization or classification badge in the topbar.");

    // Banner tone select
    const toneBox = el("div", { className: "ui-branding-field" });
    toneBox.appendChild(el("label", { className: "ui-branding-label" }, "Banner Pill Tone"));
    const toneSel = el("select", { className: "select" });
    for (const opt of [["info", "Info (Blue)"], ["ok", "OK (Green)"], ["warn", "Warning (Amber)"], ["danger", "Critical (Red)"]]) {
      const o = el("option", { value: opt[0], selected: (draft.banner_tone || "info") === opt[0] }, opt[1]);
      toneSel.appendChild(o);
    }
    toneSel.addEventListener("change", function () {
      draft.banner_tone = toneSel.value;
      uiBrandState.draft = draft;
      renderBody();
    });
    toneBox.appendChild(toneSel);
    grid.appendChild(toneBox);

    formCard.appendChild(grid);

    // Actions row
    const actionsRow = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap", marginTop: "14px", paddingTop: "12px", borderTop: "1px solid var(--border)" } });
    const saveBtn = el("button", {
      className: "btn btn-sm btn-primary",
      type: "button",
      disabled: uiBrandState.saving,
    }, uiBrandState.saving ? "Saving..." : (isDryRun() ? "Simulate Save (--dry-run)" : "Save Branding to DB"));
    saveBtn.addEventListener("click", async function () {
      uiBrandState.saving = true;
      uiBrandState.error = "";
      uiBrandState.statusMsg = "";
      renderBody();
      try {
        const res = await API.apiFetch("/api/admin/branding", {
          method: "POST",
          body: { action: "save", branding: draft, dry_run: isDryRun() },
        });
        uiBrandState.saving = false;
        if (res.dry_run) {
          uiBrandState.statusMsg = "Dry-run simulation succeeded (no DB changes written).";
          if (shell) shell.showToast("Branding save simulated (--dry-run).");
        } else {
          uiBrandState.saved = Object.assign({}, res.branding);
          uiBrandState.draft = Object.assign({}, res.branding);
          uiBrandState.statusMsg = "Branding saved to database and applied across all connected sessions.";
          if (shell && shell.applyStatusPayload) {
            shell.applyStatusPayload({ branding: res.branding });
          }
          if (shell) shell.showToast("Interface branding saved to DB.");
        }
        renderBody();
      } catch (err) {
        uiBrandState.saving = false;
        uiBrandState.error = err.message || String(err);
        renderBody();
        if (shell) shell.showToast("Save branding failed: " + err.message);
      }
    });
    actionsRow.appendChild(saveBtn);

    const discardBtn = el("button", { className: "btn btn-sm btn-ghost", type: "button", disabled: uiBrandState.saving }, "Discard Unsaved Changes");
    discardBtn.addEventListener("click", function () {
      uiBrandState.draft = Object.assign({}, saved);
      uiBrandState.error = "";
      uiBrandState.statusMsg = "";
      renderBody();
    });
    actionsRow.appendChild(discardBtn);

    const resetBtn = el("button", { className: "btn btn-sm btn-danger", type: "button", disabled: uiBrandState.saving }, "Reset to SOCLens Defaults");
    resetBtn.addEventListener("click", async function () {
      const ok = await requireConfirmUnlessDryRun(
        "Reset Interface Branding",
        "Reset all interface branding in the database back to SOCLens defaults?",
        "Reset Branding"
      );
      if (!ok) return;
      uiBrandState.saving = true;
      uiBrandState.error = "";
      uiBrandState.statusMsg = "";
      renderBody();
      try {
        const res = await API.apiFetch("/api/admin/branding", {
          method: "POST",
          body: { action: "reset", dry_run: isDryRun() },
        });
        uiBrandState.saving = false;
        if (res.dry_run) {
          uiBrandState.statusMsg = "Dry-run reset simulated (no DB changes written).";
          if (shell) shell.showToast("Branding reset simulated (--dry-run).");
        } else {
          uiBrandState.saved = Object.assign({}, res.branding);
          uiBrandState.draft = Object.assign({}, res.branding);
          uiBrandState.statusMsg = "Interface branding reset to defaults.";
          if (shell && shell.applyStatusPayload) {
            shell.applyStatusPayload({ branding: res.branding });
          }
          if (shell) shell.showToast("Interface branding reset to defaults.");
        }
        renderBody();
      } catch (err) {
        uiBrandState.saving = false;
        uiBrandState.error = err.message || String(err);
        renderBody();
        if (shell) shell.showToast("Reset branding failed: " + err.message);
      }
    });
    actionsRow.appendChild(resetBtn);

    formCard.appendChild(actionsRow);
    wrap.appendChild(formCard);
    container.appendChild(wrap);
  }

  function renderAiPolicyAndControl(container) {
    const polData = aiPolicyAdminState.policyData || {};
    const pol = aiPolicyAdminState.policyDraft || polData.policy || {};
    const tools = Array.isArray(polData.readonly_tools) && polData.readonly_tools.length
      ? polData.readonly_tools
      : Object.keys(TOOL_GROUPS);
    const disabledSet = new Set(Array.isArray(pol.disabled_tools) ? pol.disabled_tools : []);
    const enabledCount = tools.filter(function (t) { return !disabledSet.has(t); }).length;
    const meta = aiPolicyAdminState.meta || {};
    const dialect = polData.storage_dialect || adminAuthState.storageDialect || "sqlite";
    const profName = polData.profile_name || "default";

    const wrap = el("div", { className: "wl-wb-wrap" });

    // 1. DB Source of Record & AI Policy Card
    const topCard = el("div", {
      className: "es-context-card",
      style: { background: "rgba(47,129,247,0.1)", borderColor: "rgba(88,166,255,0.45)" },
    });
    const topHead = el("div", {
      style: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" },
    });
    const titleWrap = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    titleWrap.appendChild(el("strong", { style: { color: "var(--accent-soft)", fontSize: "12.5px" } },
      "Admin AI Policy & " + tools.length + " Allowlisted Read-Only Tools"));
    titleWrap.appendChild(el("span", { className: "readonly-badge" },
      "DB Source of Record: " + dialect + " (" + profName + ")"));
    if (meta.scope) {
      titleWrap.appendChild(el("span", { className: "kbd" }, "Scope: " + meta.scope));
    }
    topHead.appendChild(titleWrap);

    const headActions = el("div", { style: { display: "flex", alignItems: "center", gap: "6px" } });
    headActions.appendChild(el("span", { className: "readonly-badge" }, enabledCount + " / " + tools.length + " Enabled"));
    const savePolBtn = el("button", {
      type: "button",
      className: "btn btn-xs btn-ok",
      disabled: aiPolicyAdminState.saving,
    }, aiPolicyAdminState.saving ? "Saving..." : (aiPolicyAdminState.dirty ? "Push AI Policy to DB *" : "Push AI Policy to DB"));
    savePolBtn.addEventListener("click", saveAdminAiPolicy);
    headActions.appendChild(savePolBtn);
    topHead.appendChild(headActions);
    topCard.appendChild(topHead);

    const grid = el("div", { className: "form-2col", style: { marginTop: "8px" } });

    function addNumberField(labelTxt, key, minVal, maxVal) {
      const fg = el("div", { className: "field-group" });
      fg.appendChild(el("label", { className: "field-label" }, labelTxt));
      const inp = el("input", {
        type: "number",
        className: "input",
        min: String(minVal),
        max: String(maxVal),
        value: String(pol[key] != null ? pol[key] : minVal),
      });
      inp.addEventListener("change", function () {
        if (!aiPolicyAdminState.policyDraft) aiPolicyAdminState.policyDraft = clonePolicyObj(pol) || {};
        aiPolicyAdminState.policyDraft[key] = Math.max(minVal, Math.min(maxVal, Number(inp.value) || minVal));
        aiPolicyAdminState.dirty = true;
        renderBody();
      });
      fg.appendChild(inp);
      grid.appendChild(fg);
    }

    addNumberField("Max Autonomous Tool Steps (max_tool_steps, 1..500)", "max_tool_steps", 1, 500);
    addNumberField("Max Identical Tool Calls (max_identical_tool_calls, 1..50)", "max_identical_tool_calls", 1, 50);
    addNumberField("Max Same Tool Failures (max_same_tool_failures, 1..100)", "max_same_tool_failures", 1, 100);

    const learnFg = el("div", { className: "field-group" });
    learnFg.appendChild(el("label", { className: "field-label" }, "Self-Learning Governance Mode (learning_mode)"));
    const learnSel = el("select", { className: "select" });
    for (const optVal of ["manual", "auto"]) {
      learnSel.appendChild(el("option", { value: optVal, selected: (pol.learning_mode || "manual") === optVal },
        optVal === "manual" ? "manual (Stage Pending Review)" : "auto (Promote conf >= 0.80 or seen >= 2)"));
    }
    learnSel.addEventListener("change", function () {
      if (!aiPolicyAdminState.policyDraft) aiPolicyAdminState.policyDraft = clonePolicyObj(pol) || {};
      aiPolicyAdminState.policyDraft.learning_mode = learnSel.value;
      aiPolicyAdminState.dirty = true;
      renderBody();
    });
    learnFg.appendChild(learnSel);
    grid.appendChild(learnFg);

    const tenFg = el("div", { className: "field-group" });
    tenFg.appendChild(el("label", { className: "field-label" }, "Tenant / Grouping Field Auto-Detection (env_tenant_fields)"));
    const tenVal = Array.isArray(pol.env_tenant_fields)
      ? pol.env_tenant_fields.join(", ")
      : String(pol.env_tenant_fields || "tenant, customer, client, fi, org, bunit");
    const tenInp = el("input", {
      type: "text",
      className: "input",
      value: tenVal,
      placeholder: "tenant, customer, client, fi, org, bunit",
    });
    tenInp.addEventListener("input", function () {
      if (!aiPolicyAdminState.policyDraft) aiPolicyAdminState.policyDraft = clonePolicyObj(pol) || {};
      aiPolicyAdminState.policyDraft.env_tenant_fields = tenInp.value
        .split(",")
        .map(function (s) { return s.trim(); })
        .filter(Boolean);
      aiPolicyAdminState.dirty = true;
    });
    tenFg.appendChild(tenInp);
    grid.appendChild(tenFg);

    const hkFg = el("div", { className: "field-group" });
    hkFg.appendChild(el("label", { className: "field-label" }, "Kill Switch Hotkey & Label"));
    const hkRow = el("div", { style: { display: "flex", gap: "6px" } });
    const hkSel = el("select", { className: "select", style: { width: "150px" } });
    for (const hk of ["f12", "f11", "ctrl+backslash", "none"]) {
      hkSel.appendChild(el("option", { value: hk, selected: (pol.kill_switch_hotkey || "f12") === hk }, hk));
    }
    hkSel.addEventListener("change", function () {
      if (!aiPolicyAdminState.policyDraft) aiPolicyAdminState.policyDraft = clonePolicyObj(pol) || {};
      aiPolicyAdminState.policyDraft.kill_switch_hotkey = hkSel.value;
      aiPolicyAdminState.dirty = true;
      renderBody();
    });
    const lblInp = el("input", {
      type: "text",
      className: "input",
      value: String(pol.kill_switch_label || "AI Kill Switch"),
      placeholder: "Kill Switch button label",
    });
    lblInp.addEventListener("input", function () {
      if (!aiPolicyAdminState.policyDraft) aiPolicyAdminState.policyDraft = clonePolicyObj(pol) || {};
      aiPolicyAdminState.policyDraft.kill_switch_label = lblInp.value;
      aiPolicyAdminState.dirty = true;
    });
    hkRow.appendChild(hkSel);
    hkRow.appendChild(lblInp);
    hkFg.appendChild(hkRow);
    grid.appendChild(hkFg);
    topCard.appendChild(grid);

    const togglesWrap = el("div", {
      style: { display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))", gap: "6px", marginTop: "8px" },
    });
    const boolFlags = [
      ["background_triage_enabled", "Background Auto-Triage"],
      ["auto_splunk_learning_enabled", "Background Learning: Splunk Searches"],
      ["auto_s1_learning_enabled", "Background Learning: SentinelOne API"],
      ["auto_env_discovery_enabled", "Auto-Triage Env Scan (Full Splunk + S1)"],
      ["cross_search_enabled", "Cross-Source Search"],
      ["splunk_search_enabled", "Gate: Splunk Core Search"],
      ["splunk_es_enabled", "Gate: Splunk ES Findings"],
      ["sentinelone_enabled", "Gate: SentinelOne (Read-Only)"],
      ["recorded_future_enabled", "Gate: Recorded Future"],
      ["watchlists_osint_enabled", "Gate: Watchlists & OSINT"],
      ["local_db_enabled", "Gate: Local DB & Knowledge"],
      ["ai_kill_switch_active", "AI Kill Switch Engaged"],
      ["kill_switch_visible", "Kill Switch Visible"],
      ["kill_switch_confirm_engage", "Confirm Engage Kill Switch"],
      ["kill_switch_confirm_resume", "Confirm Resume AI"],
      ["kill_switch_persist_across_restarts", "Persist Kill Switch"],
    ];
    for (const [bKey, bLabel] of boolFlags) {
      const lbl = el("label", { className: "tool-toggle-card", style: { cursor: "pointer" } });
      lbl.appendChild(el("span", { style: { color: "var(--text)", fontWeight: "600" } }, bLabel));
      const chk = el("input", { type: "checkbox", checked: Boolean(pol[bKey]) });
      chk.addEventListener("change", function () {
        if (!aiPolicyAdminState.policyDraft) aiPolicyAdminState.policyDraft = clonePolicyObj(pol) || {};
        aiPolicyAdminState.policyDraft[bKey] = chk.checked;
        aiPolicyAdminState.dirty = true;
        renderBody();
      });
      lbl.appendChild(chk);
      togglesWrap.appendChild(lbl);
    }
    topCard.appendChild(togglesWrap);
    wrap.appendChild(topCard);

    // 2. 32 Allowlisted Read-Only Tools
    const toolsHeader = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "6px" } });
    toolsHeader.appendChild(el("strong", { style: { color: "var(--text-bright)" } },
      "Allowlisted Read-Only Agent Tools (soclens/agent_tools.py)"));
    const bulkBtns = el("div", { style: { display: "flex", gap: "6px" } });
    const btnEnableAll = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Enable All " + tools.length);
    btnEnableAll.addEventListener("click", function () {
      if (!aiPolicyAdminState.policyDraft) aiPolicyAdminState.policyDraft = clonePolicyObj(pol) || {};
      aiPolicyAdminState.policyDraft.disabled_tools = [];
      aiPolicyAdminState.dirty = true;
      renderBody();
    });
    const btnDisableAll = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Disable All");
    btnDisableAll.addEventListener("click", function () {
      if (!aiPolicyAdminState.policyDraft) aiPolicyAdminState.policyDraft = clonePolicyObj(pol) || {};
      aiPolicyAdminState.policyDraft.disabled_tools = tools.slice();
      aiPolicyAdminState.dirty = true;
      renderBody();
    });
    bulkBtns.appendChild(btnEnableAll);
    bulkBtns.appendChild(btnDisableAll);
    toolsHeader.appendChild(bulkBtns);
    wrap.appendChild(toolsHeader);

    const toolGrid = el("div", { className: "tool-grid-32" });
    for (const tName of tools) {
      const isEnabled = !disabledSet.has(tName);
      const card = el("div", { className: "tool-toggle-card" });
      const info = el("div", { style: { minWidth: "0", flex: "1 1 auto" } });
      info.appendChild(el("div", {
        style: { fontFamily: "var(--font-mono)", fontWeight: "700", color: "var(--accent-soft)", fontSize: "10.8px", overflow: "hidden", textOverflow: "ellipsis" },
      }, tName));
      info.appendChild(el("div", { style: { fontSize: "9.8px", color: "var(--text-dim)" } }, TOOL_GROUPS[tName] || "readonly"));
      const chk = el("input", { type: "checkbox", checked: isEnabled });
      chk.addEventListener("change", function () {
        if (!aiPolicyAdminState.policyDraft) aiPolicyAdminState.policyDraft = clonePolicyObj(pol) || {};
        const nextSet = new Set(Array.isArray(aiPolicyAdminState.policyDraft.disabled_tools) ? aiPolicyAdminState.policyDraft.disabled_tools : []);
        if (chk.checked) nextSet.delete(tName);
        else nextSet.add(tName);
        aiPolicyAdminState.policyDraft.disabled_tools = Array.from(nextSet).sort();
        aiPolicyAdminState.dirty = true;
        renderBody();
      });
      card.appendChild(info);
      card.appendChild(chk);
      toolGrid.appendChild(card);
    }
    wrap.appendChild(toolGrid);

    // 3. Controlled Sensitive / AI Control Settings in DB
    const ctrlCard = el("div", { className: "es-context-card", style: { marginTop: "8px" } });
    const ctrlHead = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" } });
    ctrlHead.appendChild(el("strong", { style: { color: "var(--text-bright)" } },
      "Controlled AI Settings in DB (admin_controlled_settings)"));
    const pushLocalBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" },
      "Push Local AI Control Settings -> DB");
    pushLocalBtn.addEventListener("click", pushLocalAiControlToDb);
    ctrlHead.appendChild(pushLocalBtn);
    ctrlCard.appendChild(ctrlHead);
    ctrlCard.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" } },
      "Push sensitive or AI-control settings (model, provider, API keys, endpoints, Copilot config) into the Admin-controlled DB table. Sensitive values are masked in Web responses."));

    const pushRow = el("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center", marginTop: "8px" } });
    const keySel = el("select", { className: "select", style: { width: "260px" } });
    const eligible = aiPolicyAdminState.eligibleAiKeys || [];
    for (const spec of eligible) {
      keySel.appendChild(el("option", {
        value: spec.key,
        selected: aiPolicyAdminState.pushKey === spec.key,
      }, "[" + (spec.category || "ai") + "] " + spec.key + (spec.is_secret ? " (secret)" : "")));
    }
    keySel.addEventListener("change", function () {
      aiPolicyAdminState.pushKey = keySel.value;
    });
    const valInp = el("input", {
      type: "text",
      className: "input",
      style: { flex: "1 1 220px" },
      placeholder: "Value to push to DB...",
      value: aiPolicyAdminState.pushValue || "",
    });
    valInp.addEventListener("input", function () {
      aiPolicyAdminState.pushValue = valInp.value;
    });
    const lockChkLbl = el("label", { style: { display: "inline-flex", alignItems: "center", gap: "4px", fontSize: "11px" } });
    const lockChk = el("input", { type: "checkbox", checked: Boolean(aiPolicyAdminState.pushLocked) });
    lockChk.addEventListener("change", function () {
      aiPolicyAdminState.pushLocked = lockChk.checked;
    });
    lockChkLbl.appendChild(lockChk);
    lockChkLbl.appendChild(el("span", null, "Lock for analysts"));
    const pushOneBtn = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Push Setting");
    pushOneBtn.addEventListener("click", pushSingleControlledSetting);
    pushRow.appendChild(keySel);
    pushRow.appendChild(valInp);
    pushRow.appendChild(lockChkLbl);
    pushRow.appendChild(pushOneBtn);
    ctrlCard.appendChild(pushRow);

    const ctrlList = el("div", { style: { display: "flex", flexDirection: "column", gap: "4px", marginTop: "8px" } });
    const items = aiPolicyAdminState.controlledItems || [];
    if (!items.length) {
      ctrlList.appendChild(el("div", { style: { color: "var(--text-muted)", fontSize: "11px" } },
        "No Admin-controlled settings pushed to the DB yet."));
    } else {
      for (const item of items) {
        const row = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr auto" } });
        const left = el("div");
        left.appendChild(el("strong", { style: { fontFamily: "var(--font-mono)", fontSize: "11.5px", color: "var(--accent-soft)" } }, item.key));
        left.appendChild(el("span", { className: "kbd", style: { marginLeft: "6px" } }, item.is_sensitive ? "SENSITIVE (MASKED)" : item.category));
        if (item.locked_for_analysts) {
          left.appendChild(el("span", { className: "readonly-badge", style: { marginLeft: "6px" } }, "ADMIN LOCKED"));
        }
        left.appendChild(el("div", { style: { fontFamily: "var(--font-mono)", fontSize: "11px", color: "var(--text)", marginTop: "2px" } },
          "Value: " + (item.value_display || "(empty)")));
        const delBtn = el("button", { type: "button", className: "btn btn-xs btn-danger" }, "Remove");
        delBtn.addEventListener("click", function () { deleteControlledSetting(item.key); });
        row.appendChild(left);
        row.appendChild(delBtn);
        ctrlList.appendChild(row);
      }
    }
    ctrlCard.appendChild(ctrlList);
    wrap.appendChild(ctrlCard);

    // 4. DB Admin Password Configuration Card
    const pwCard = el("div", { className: "es-context-card", style: { marginTop: "8px" } });
    const pwHead = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" } });
    pwHead.appendChild(el("strong", { style: { color: "var(--text-bright)" } }, "Database Admin Password"));
    pwHead.appendChild(el("span", {
      className: adminAuthState.passwordConfigured ? "readonly-badge" : "sev-pill sev-Medium",
    }, adminAuthState.passwordConfigured ? "PASSWORD CONFIGURED IN DB" : "NOT SET"));
    pwCard.appendChild(pwHead);
    pwCard.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" } },
      "Configure the Scrypt-hashed Admin password stored in the DB. Analysts must enter this password to unlock Admin Mode when launched without --admin."));
    const pwRow = el("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center", marginTop: "8px" } });
    const pwInp1 = el("input", { id: "adminNewPwInp", type: "password", className: "input", style: { width: "240px" }, placeholder: "New Admin password (min 20 chars)", autocomplete: "new-password" });
    const pwInp2 = el("input", { id: "adminConfirmPwInp", type: "password", className: "input", style: { width: "210px" }, placeholder: "Confirm Admin password", autocomplete: "new-password" });
    const pwSaveBtn = el("button", { type: "button", className: "btn btn-xs btn-primary" },
      adminAuthState.passwordConfigured ? "Rotate Admin Password" : "Set Admin Password");
    pwSaveBtn.addEventListener("click", function () {
      setAdminPasswordInDb(pwInp1.value, pwInp2.value);
    });
    pwRow.appendChild(pwInp1);
    pwRow.appendChild(pwInp2);
    pwRow.appendChild(pwSaveBtn);
    pwCard.appendChild(pwRow);
    if (aiPolicyAdminState.pwErrorMsg) {
      pwCard.appendChild(el("div", { style: { color: "var(--danger-bright)", fontSize: "11px", marginTop: "4px" } }, aiPolicyAdminState.pwErrorMsg));
    }
    if (aiPolicyAdminState.pwStatusMsg) {
      pwCard.appendChild(el("div", { style: { color: "var(--ok-bright)", fontSize: "11px", marginTop: "4px" } }, aiPolicyAdminState.pwStatusMsg));
    }
    wrap.appendChild(pwCard);

    // 5. Tier 2 Shared Password Configuration Card
    const t2Card = el("div", { className: "es-context-card", style: { marginTop: "8px" } });
    const t2Head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" } });
    t2Head.appendChild(el("strong", { style: { color: "var(--text-bright)" } }, "Tier 2 Shared Password (Watchlists, Brand Sync & Knowledge Management)"));
    t2Head.appendChild(el("span", {
      className: adminAuthState.tier2PasswordConfigured ? "readonly-badge" : "sev-pill sev-Medium",
    }, adminAuthState.tier2PasswordConfigured ? "TIER 2 PASSWORD SET" : "NOT SET"));
    t2Card.appendChild(t2Head);
    t2Card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" } },
      "Set a shared Tier 2 password (min 20 chars) to grant analysts access to RF Watchlists, Brand Logo Sync, and Knowledge edit/approve/delete without full Admin privileges."));
    const t2Row = el("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center", marginTop: "8px" } });
    const t2Inp1 = el("input", { id: "tier2NewPwInp", type: "password", className: "input", style: { width: "240px" }, placeholder: "Tier 2 password (min 20 chars)", autocomplete: "new-password" });
    const t2Inp2 = el("input", { id: "tier2ConfirmPwInp", type: "password", className: "input", style: { width: "210px" }, placeholder: "Confirm Tier 2 password", autocomplete: "new-password" });
    const t2SaveBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" },
      adminAuthState.tier2PasswordConfigured ? "Rotate Tier 2 Password" : "Set Tier 2 Password");
    t2SaveBtn.addEventListener("click", function () {
      setTier2PasswordInDb(t2Inp1.value, t2Inp2.value);
    });
    t2Row.appendChild(t2Inp1);
    t2Row.appendChild(t2Inp2);
    t2Row.appendChild(t2SaveBtn);
    t2Card.appendChild(t2Row);
    if (aiPolicyAdminState.t2ErrorMsg) {
      t2Card.appendChild(el("div", { style: { color: "var(--danger-bright)", fontSize: "11px", marginTop: "4px" } }, aiPolicyAdminState.t2ErrorMsg));
    }
    if (aiPolicyAdminState.t2StatusMsg) {
      t2Card.appendChild(el("div", { style: { color: "var(--ok-bright)", fontSize: "11px", marginTop: "4px" } }, aiPolicyAdminState.t2StatusMsg));
    }
    wrap.appendChild(t2Card);

    container.appendChild(wrap);
  }

  function renderAdminSettingsSubtab(container) {
    if (window.SOCLensSettingsRenderer && typeof window.SOCLensSettingsRenderer.mount === "function") {
      window.SOCLensSettingsRenderer.mount(container, { shellApi: shell, isAdminView: true });
      return;
    }
    const snap = adminSettingsState.snapshot || {};
    const cats = Array.isArray(snap.categories) ? snap.categories : [];
    const allSettings = Array.isArray(snap.settings) ? snap.settings : [];
    const ctrlSet = new Set((adminSettingsState.controlledItems || []).map(function (it) { return it.key; }));

    const wrap = el("div", { className: "wl-wb-wrap" });

    const topCard = el("div", {
      className: "es-context-card",
      style: { display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" },
    });
    const left = el("div");
    left.appendChild(el("strong", { style: { color: "var(--text-bright)" } },
      "All Admin Settings & DB Source-of-Record Sync (" + allSettings.length + " Settings / " + cats.length + " Categories)"));
    left.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "2px" } },
      "Non-admin users only see User Settings (Workspace & Appearance). Push all or selected settings to the DB so analysts rehydrate them automatically."));
    const right = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap" } });
    const editCount = Object.keys(adminSettingsState.edits).length;
    const saveBtn = el("button", {
      type: "button",
      className: "btn btn-xs btn-ok",
      disabled: editCount === 0 || adminSettingsState.saving,
    }, adminSettingsState.saving ? "Saving..." : ("Save Profile Edits (" + editCount + ")"));
    saveBtn.addEventListener("click", saveAdminSettingsChanges);
    const pushAllBtn = el("button", { type: "button", className: "btn btn-xs btn-primary" }, "Push All Local Settings -> DB");
    pushAllBtn.addEventListener("click", pushAllLocalSettingsToDb);
    const rehydBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Rehydrate from DB");
    rehydBtn.addEventListener("click", rehydrateControlledFromDb);
    right.appendChild(saveBtn);
    right.appendChild(pushAllBtn);
    right.appendChild(rehydBtn);
    topCard.appendChild(left);
    topCard.appendChild(right);
    wrap.appendChild(topCard);

    if (adminSettingsState.error) {
      wrap.appendChild(el("div", { className: "guardrail-s1-banner" }, adminSettingsState.error));
    }

    const catBar = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap" } });
    for (const c of cats) {
      const btn = el("button", {
        type: "button",
        className: "btn btn-xs" + (adminSettingsState.activeCategory === c.id ? " btn-primary" : " btn-ghost"),
      }, c.label);
      btn.addEventListener("click", function () {
        adminSettingsState.activeCategory = c.id;
        renderBody();
      });
      catBar.appendChild(btn);
    }
    wrap.appendChild(catBar);

    const catSettings = allSettings.filter(function (s) { return s.category === adminSettingsState.activeCategory; });
    const list = el("div", { style: { display: "flex", flexDirection: "column", gap: "6px" } });
    for (const s of catSettings) {
      const row = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr auto" } });
      const info = el("div");
      const head = el("div", { style: { display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" } });
      head.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "12px" } }, s.label || s.key));
      head.appendChild(el("span", { className: "kbd" }, s.key));
      if (ctrlSet.has(s.key) || s.admin_controlled) {
        head.appendChild(el("span", { className: "readonly-badge" }, "DB CONTROLLED"));
      }
      info.appendChild(head);
      if (s.description) {
        info.appendChild(el("div", { style: { fontSize: "10.8px", color: "var(--text-muted)", marginTop: "2px" } }, s.description));
      }

      const ctrl = el("div", { style: { display: "flex", gap: "6px", alignItems: "center" } });
      const curVal = Object.prototype.hasOwnProperty.call(adminSettingsState.edits, s.key)
        ? adminSettingsState.edits[s.key]
        : (s.value != null ? String(s.value) : "");
      let inp;
      if (Array.isArray(s.choices) && s.choices.length) {
        inp = el("select", { className: "select", style: { width: "220px" } });
        for (const ch of s.choices) {
          inp.appendChild(el("option", { value: String(ch), selected: curVal === String(ch) }, String(ch)));
        }
        inp.addEventListener("change", function () {
          adminSettingsState.edits[s.key] = inp.value;
          renderBody();
        });
      } else {
        inp = el("input", {
          type: s.secret ? "password" : "text",
          className: "input",
          style: { width: "220px" },
          value: curVal,
          placeholder: s.secret ? "********" : "Value...",
        });
        inp.addEventListener("input", function () {
          adminSettingsState.edits[s.key] = inp.value;
        });
      }
      ctrl.appendChild(inp);
      row.appendChild(info);
      row.appendChild(ctrl);
      list.appendChild(row);
    }
    wrap.appendChild(list);
    container.appendChild(wrap);
  }

  // ==================== SUBTAB 4.7: MOCK RF & S1 LAB ====================
  function syncMockDraftsFromStatus(st) {
    if (!st || typeof st !== "object") return;
    if (st.rf) {
      mockLabState.rfDraft = {
        enabled: st.rf.enabled !== false,
        host: String(st.rf.host || "127.0.0.1"),
        port: String(st.rf.configured_port != null ? st.rf.configured_port : (st.rf.port || 0)),
        api_token: String(st.rf.api_token || ""),
        require_auth: st.rf.require_auth !== false,
        latency_ms: String(st.rf.latency_ms != null ? st.rf.latency_ms : 0),
        page_size_cap: st.rf.page_size_cap != null ? String(st.rf.page_size_cap) : "",
      };
    }
    if (st.s1) {
      mockLabState.s1Draft = {
        enabled: st.s1.enabled !== false,
        host: String(st.s1.host || "127.0.0.1"),
        port: String(st.s1.configured_port != null ? st.s1.configured_port : (st.s1.port || 0)),
        api_token: String(st.s1.api_token || ""),
        require_auth: st.s1.require_auth !== false,
        latency_ms: String(st.s1.latency_ms != null ? st.s1.latency_ms : 0),
        page_size_cap: st.s1.page_size_cap != null ? String(st.s1.page_size_cap) : "",
      };
    }
    if (st.settings) {
      mockLabState.shiftTimestamps = st.settings.shift_timestamps_to_now !== false;
      mockLabState.forceOpenStatuses = Boolean(st.settings.force_open_statuses);
      if (typeof st.settings.source_profile === "string") {
        mockLabState.sourceProfile = st.settings.source_profile;
      }
    }
  }

  async function loadMockLab(opts) {
    if (!isAdminEnabled()) return;
    mockLabState.loading = true;
    mockLabState.error = "";
    if (!opts || opts.render !== false) renderBody();
    try {
      const [stRes, prevRes] = await Promise.all([
        API.apiFetch("/api/admin/mock-api/status"),
        API.apiFetch("/api/admin/mock-api/preview?limit=15"),
      ]);
      mockLabState.loading = false;
      mockLabState.status = stRes || null;
      mockLabState.preview = prevRes || null;
      syncMockDraftsFromStatus(stRes);
      renderBody();
    } catch (err) {
      mockLabState.loading = false;
      mockLabState.error = err.message || String(err);
      renderBody();
    }
  }

  async function mockLabAction(endpoint, bodyObj, toastMsg) {
    mockLabState.busy = true;
    mockLabState.error = "";
    renderBody();
    try {
      const res = await API.apiFetch(endpoint, {
        method: "POST",
        body: bodyObj || {},
      });
      mockLabState.busy = false;
      const nextStatus = (res && res.rf && res.s1) ? res : (res && res.status ? res.status : null);
      if (nextStatus) {
        mockLabState.status = nextStatus;
        syncMockDraftsFromStatus(nextStatus);
      }
      if (res && res.available_profiles && mockLabState.status) {
        mockLabState.status.available_profiles = res.available_profiles;
      }
      if (shell && shell.loadStatus) shell.loadStatus();
      if (shell && toastMsg) shell.showToast(toastMsg);
      const prevRes = await API.apiFetch("/api/admin/mock-api/preview?limit=15");
      mockLabState.preview = prevRes || mockLabState.preview;
      renderBody();
      return res;
    } catch (err) {
      mockLabState.busy = false;
      mockLabState.error = err.message || String(err);
      if (shell) shell.showToast("Mock Lab action failed: " + mockLabState.error);
      renderBody();
      return null;
    }
  }

  function renderMockEndpointCard(title, serviceKey, svcStatus, draftObj, runningUrl) {
    const card = el("div", { className: "brand-panel-card", style: { flex: "1 1 380px" } });
    const head = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", marginBottom: "8px", flexWrap: "wrap" } });
    const hLeft = el("div", { style: { display: "flex", alignItems: "center", gap: "8px" } });
    hLeft.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "12.5px" } }, title));
    hLeft.appendChild(el("span", {
      className: svcStatus && svcStatus.running ? "readonly-badge" : "sev-pill sev-Medium",
    }, svcStatus && svcStatus.running ? ("RUNNING :" + svcStatus.port) : "STOPPED"));
    if (svcStatus && svcStatus.active_in_soclens) {
      hLeft.appendChild(el("span", {
        className: "status-pill",
        style: { background: "rgba(16,185,129,.18)", color: "#34d399", border: "1px solid rgba(16,185,129,.4)" },
      }, "WIRED LIVE"));
    }
    head.appendChild(hLeft);

    const hBtns = el("div", { style: { display: "flex", gap: "6px" } });
    const toggleBtn = el("button", {
      type: "button",
      className: "btn btn-xs " + (svcStatus && svcStatus.running ? "btn-danger" : "btn-ok"),
      disabled: mockLabState.busy,
    }, svcStatus && svcStatus.running ? "Stop Server" : "Start Server");
    toggleBtn.addEventListener("click", function () {
      const ep = (svcStatus && svcStatus.running) ? "/api/admin/mock-api/stop" : "/api/admin/mock-api/start";
      mockLabAction(ep, { service: serviceKey }, title + ((svcStatus && svcStatus.running) ? " stopped." : " started."));
    });
    hBtns.appendChild(toggleBtn);
    head.appendChild(hBtns);
    card.appendChild(head);

    card.appendChild(el("div", {
      style: { fontFamily: "var(--font-mono)", fontSize: "10.8px", color: "var(--cyan-bright)", marginBottom: "8px", wordBreak: "break-all" },
    }, (runningUrl ? "Endpoint URL: " + runningUrl : ("Bind Target: " + draftObj.host + ":" + (draftObj.port === "0" ? "<auto>" : draftObj.port) + (serviceKey === "s1" ? " (/web/api/v2.1)" : "")))));

    const grid = el("div", { style: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: "8px", marginBottom: "8px" } });

    function addField(lblTxt, key, placeholder, opts) {
      const fWrap = el("div", { style: { display: "flex", flexDirection: "column", gap: "3px" } });
      fWrap.appendChild(el("span", { style: { fontSize: "10.5px", color: "var(--text-muted)" } }, lblTxt));
      const inp = el("input", {
        type: (opts && opts.type) || "text",
        className: "input",
        value: draftObj[key] != null ? String(draftObj[key]) : "",
        placeholder: placeholder || "",
      });
      inp.addEventListener("input", function () {
        draftObj[key] = inp.value;
      });
      fWrap.appendChild(inp);
      grid.appendChild(fWrap);
    }

    addField("Loopback Host", "host", "127.0.0.1");
    addField("Port (0 = auto)", "port", "0");
    addField("API Token", "api_token", "mock-token...");
    addField("Latency (ms)", "latency_ms", "0");
    addField("Page Cap (opt)", "page_size_cap", "Unlimited");

    const authWrap = el("label", { style: { display: "flex", alignItems: "center", gap: "6px", fontSize: "11px", color: "var(--text-muted)", alignSelf: "end", paddingBottom: "6px", cursor: "pointer" } });
    const chkAuth = el("input", { type: "checkbox", checked: Boolean(draftObj.require_auth) });
    chkAuth.addEventListener("change", function () {
      draftObj.require_auth = chkAuth.checked;
    });
    authWrap.appendChild(chkAuth);
    authWrap.appendChild(el("span", null, "Enforce Token Auth"));
    grid.appendChild(authWrap);

    card.appendChild(grid);

    const foot = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", flexWrap: "wrap" } });
    foot.appendChild(el("span", { style: { fontSize: "10.5px", color: "var(--text-dim)" } },
      "Requests logged: " + String((svcStatus && svcStatus.requests_logged) || 0)));
    const saveCfgBtn = el("button", {
      type: "button",
      className: "btn btn-xs btn-cyan",
      disabled: mockLabState.busy,
    }, "Apply " + serviceKey.toUpperCase() + " Endpoint Config");
    saveCfgBtn.addEventListener("click", function () {
      const payload = {};
      payload[serviceKey] = {
        enabled: true,
        host: String(draftObj.host || "127.0.0.1").trim(),
        port: parseInt(draftObj.port || "0", 10) || 0,
        api_token: String(draftObj.api_token || "").trim(),
        require_auth: Boolean(draftObj.require_auth),
        latency_ms: parseInt(draftObj.latency_ms || "0", 10) || 0,
        page_size_cap: String(draftObj.page_size_cap || "").trim() ? (parseInt(draftObj.page_size_cap, 10) || null) : null,
      };
      mockLabAction("/api/admin/mock-api/config", payload, title + " configuration updated.");
    });
    foot.appendChild(saveCfgBtn);
    card.appendChild(foot);
    return card;
  }

  function renderMockLab(container) {
    const wrap = el("div", { className: "wl-wb-wrap" });
    const st = mockLabState.status || {};
    const meta = st.meta || {};
    const audit = meta.audit || {};
    const sanCounts = meta.sanitized_counts || {};
    const srcCounts = meta.source_counts || {};
    const rfDraft = mockLabState.rfDraft || { enabled: true, host: "127.0.0.1", port: "0", api_token: "", require_auth: true, latency_ms: "0", page_size_cap: "" };
    const s1Draft = mockLabState.s1Draft || { enabled: true, host: "127.0.0.1", port: "0", api_token: "", require_auth: true, latency_ms: "0", page_size_cap: "" };

    // Top Header & Isolation Status Banner
    const headCard = el("div", { className: "brand-panel-card" });
    const headTop = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "10px", flexWrap: "wrap" } });
    const titleBox = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    titleBox.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "13px" } }, "Sanitized RF & SentinelOne Mock API Lab"));
    titleBox.appendChild(el("span", {
      className: st.mock_ai_real_data_isolation ? "status-pill" : "sev-pill sev-Medium",
      style: st.mock_ai_real_data_isolation ? { background: "rgba(16,185,129,.18)", color: "#34d399", border: "1px solid rgba(16,185,129,.4)" } : {},
    }, st.mock_ai_real_data_isolation ? "AI REAL-DATA ISOLATION: ON" : "ISOLATION: OFF"));
    titleBox.appendChild(el("span", {
      className: audit.verified_clean ? "readonly-badge" : "sev-pill sev-High",
    }, audit.verified_clean ? "ZERO LEAKS VERIFIED (0)" : (meta.synthesized_at ? ("LEAKS CHECK: " + String(audit.leaks_detected || "?")) : "NOT YET SYNTHESIZED")));
    titleBox.appendChild(el("span", { className: "kbd" }, "Profile: " + (st.active_profile || "default")));
    headTop.appendChild(titleBox);

    const topBtns = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap" } });
    const startAllBtn = el("button", { type: "button", className: "btn btn-xs btn-ok", disabled: mockLabState.busy }, "Start Both Endpoints");
    startAllBtn.addEventListener("click", function () {
      mockLabAction("/api/admin/mock-api/start", { service: "both" }, "Both mock endpoints started.");
    });
    const stopAllBtn = el("button", { type: "button", className: "btn btn-xs btn-danger", disabled: mockLabState.busy }, "Stop Both");
    stopAllBtn.addEventListener("click", function () {
      mockLabAction("/api/admin/mock-api/stop", { service: "both" }, "Both mock endpoints stopped.");
    });
    const reloadBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost", disabled: mockLabState.loading }, mockLabState.loading ? "Refreshing..." : "Refresh Lab");
    reloadBtn.addEventListener("click", function () { loadMockLab(); });
    topBtns.appendChild(startAllBtn);
    topBtns.appendChild(stopAllBtn);
    topBtns.appendChild(reloadBtn);
    headTop.appendChild(topBtns);
    headCard.appendChild(headTop);

    headCard.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "6px" } },
      "Synthesizes pseudonymized RF Alerts v3, Playbook Alerts (with wireframe PNGs), S1 Threats, Agents, DV Telemetry, RF v2 IOCs, Notes, and Links from your DB while blocking the AI from seeing any real DB records or production keys."));

    if (mockLabState.error) {
      headCard.appendChild(el("div", { style: { color: "var(--danger-bright)", fontSize: "11.5px", marginTop: "6px" } }, mockLabState.error));
    }
    wrap.appendChild(headCard);

    // Step 1: DB Synthesizer & Profile Switch
    const step1Grid = el("div", { style: { display: "flex", gap: "10px", flexWrap: "wrap" } });

    const synthCard = el("div", { className: "brand-panel-card", style: { flex: "1 1 380px" } });
    synthCard.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "12px" } }, "Step 1: Generate Sanitized Mock Data from Database"));
    const synthRow = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap", marginTop: "8px" } });
    const profSel = el("select", { className: "select", style: { width: "200px" }, "aria-label": "Source DB Profile" });
    profSel.appendChild(el("option", { value: "", selected: !mockLabState.sourceProfile }, "Active Runtime DB"));
    for (const pName of (st.available_profiles || [])) {
      profSel.appendChild(el("option", { value: pName, selected: mockLabState.sourceProfile === pName }, "Profile DB: " + pName));
    }
    profSel.addEventListener("change", function () { mockLabState.sourceProfile = profSel.value; });
    synthRow.appendChild(profSel);

    const chkShift = el("input", { type: "checkbox", checked: mockLabState.shiftTimestamps });
    chkShift.addEventListener("change", function () { mockLabState.shiftTimestamps = chkShift.checked; });
    const lblShift = el("label", { style: { display: "flex", alignItems: "center", gap: "5px", fontSize: "11px", cursor: "pointer" } });
    lblShift.appendChild(chkShift);
    lblShift.appendChild(el("span", null, "Shift timestamps to live UTC"));
    synthRow.appendChild(lblShift);

    const chkOpen = el("input", { type: "checkbox", checked: mockLabState.forceOpenStatuses });
    chkOpen.addEventListener("change", function () { mockLabState.forceOpenStatuses = chkOpen.checked; });
    const lblOpen = el("label", { style: { display: "flex", alignItems: "center", gap: "5px", fontSize: "11px", cursor: "pointer" } });
    lblOpen.appendChild(chkOpen);
    lblOpen.appendChild(el("span", null, "Reset statuses to Open/New"));
    synthRow.appendChild(lblOpen);

    const genBtn = el("button", { type: "button", className: "btn btn-sm btn-primary", disabled: mockLabState.busy }, "Generate Fake RF & S1 Data");
    genBtn.addEventListener("click", function () {
      mockLabAction("/api/admin/mock-api/generate", {
        source_profile: mockLabState.sourceProfile,
        shift_timestamps_to_now: mockLabState.shiftTimestamps,
        force_open_statuses: mockLabState.forceOpenStatuses,
        include_baseline_if_empty: true,
      }, "Generated clean synthetic RF & S1 datasets.");
    });
    synthRow.appendChild(genBtn);
    synthCard.appendChild(synthRow);

    if (meta.synthesized_at) {
      synthCard.appendChild(el("div", { style: { fontFamily: "var(--font-mono)", fontSize: "10.3px", color: "var(--text-dim)", marginTop: "8px" } },
        "Source (" + (meta.source_mode || "db") + "): RF v3=" + (srcCounts.rf_alerts || 0) + ", Playbook=" + (srcCounts.rf_playbook || 0) + ", S1=" + (srcCounts.s1_threats || 0) + ", Sites=" + (srcCounts.s1_site_mappings || 0)));
      synthCard.appendChild(el("div", { style: { fontFamily: "var(--font-mono)", fontSize: "10.3px", color: "var(--cyan-bright)", marginTop: "2px" } },
        "Generated: RF v3=" + (sanCounts.rf_alerts_v3 || 0) + ", Playbook=" + (sanCounts.rf_playbook_alerts || 0) + ", v2 IOCs=" + (sanCounts.rf_v2_entities || 0) + ", S1 Threats=" + (sanCounts.s1_threats || 0) + ", Agents=" + (sanCounts.s1_agents || 0) + ", DV=" + (sanCounts.s1_dv_events || 0)));
    }
    step1Grid.appendChild(synthCard);

    // Wire SOCLens & Isolation Controls + Live Event Injection
    const wireCard = el("div", { className: "brand-panel-card", style: { flex: "1 1 380px" } });
    wireCard.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "12px" } }, "Step 2: Point SOCLens & AI Live to Fake Endpoints (Isolated)"));
    const wireBtns = el("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center", marginTop: "8px" } });
    const applyBtn = el("button", { type: "button", className: "btn btn-sm btn-ok", disabled: mockLabState.busy }, "Activate Isolated 'mock-lab' Profile");
    applyBtn.addEventListener("click", async function () {
      const res = await mockLabAction("/api/admin/mock-api/apply-profile", {
        profile_name: mockLabState.targetProfileName || "mock-lab",
        isolate_db: true,
        switch_profile: true,
      }, "Switched SOCLens live to isolated 'mock-lab' profile!");
      if (res && API && typeof API.broadcastSync === "function") {
        API.broadcastSync("view_sync", { kind: "settings_updated", keys: ["rf_base_url", "s1_console_url", "mock_ai_real_data_isolation"] });
      }
    });
    const restoreBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost", disabled: mockLabState.busy }, "Restore Previous Profile");
    restoreBtn.addEventListener("click", async function () {
      const res = await mockLabAction("/api/admin/mock-api/restore-profile", {}, "Restored previous SOCLens profile.");
      if (res && API && typeof API.broadcastSync === "function") {
        API.broadcastSync("view_sync", { kind: "settings_updated", keys: ["rf_base_url", "s1_console_url", "mock_ai_real_data_isolation"] });
      }
    });
    const goQueueBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Open Live Queue →");
    goQueueBtn.addEventListener("click", function () {
      if (shell && typeof shell.switchView === "function") shell.switchView("queue-chat");
    });
    const goHuntBtn = el("button", { type: "button", className: "btn btn-xs btn-purple" }, "Open AI Threat Hunt →");
    goHuntBtn.addEventListener("click", function () {
      if (shell && typeof shell.switchView === "function") shell.switchView("free-chat");
    });
    wireBtns.appendChild(applyBtn);
    wireBtns.appendChild(restoreBtn);
    wireBtns.appendChild(goQueueBtn);
    wireBtns.appendChild(goHuntBtn);
    wireCard.appendChild(wireBtns);

    // Live Alert Injector Row
    const injRow = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center", marginTop: "10px", paddingTop: "8px", borderTop: "1px solid var(--border)" } });
    injRow.appendChild(el("span", { style: { fontSize: "10.8px", fontWeight: "700", color: "var(--text-muted)" } }, "Inject Live Event:"));
    const kSel = el("select", { className: "select", style: { width: "130px" } });
    for (const [kv, kl] of [["s1_threat", "S1 Threat"], ["rf_v3", "RF Alert v3"], ["rf_playbook", "RF Playbook"]]) {
      kSel.appendChild(el("option", { value: kv, selected: mockLabState.injectKind === kv }, kl));
    }
    kSel.addEventListener("change", function () { mockLabState.injectKind = kSel.value; });
    const tInp = el("input", { type: "text", className: "input", style: { flex: "1 1 140px" }, placeholder: "Optional synthetic title...", value: mockLabState.injectTitle });
    tInp.addEventListener("input", function () { mockLabState.injectTitle = tInp.value; });
    const injBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan", disabled: mockLabState.busy }, "+ Inject Now");
    injBtn.addEventListener("click", function () {
      mockLabAction("/api/admin/mock-api/inject", {
        kind: mockLabState.injectKind,
        title: mockLabState.injectTitle || undefined,
      }, "Injected new live synthetic event into running mock endpoint.");
    });
    injRow.appendChild(kSel);
    injRow.appendChild(tInp);
    injRow.appendChild(injBtn);
    wireCard.appendChild(injRow);
    step1Grid.appendChild(wireCard);
    wrap.appendChild(step1Grid);

    // Configurable Endpoint Cards (RF & S1 side-by-side)
    const epGrid = el("div", { style: { display: "flex", gap: "10px", flexWrap: "wrap" } });
    epGrid.appendChild(renderMockEndpointCard("Recorded Future Fake API", "rf", st.rf, rfDraft, st.rf && st.rf.base_url));
    epGrid.appendChild(renderMockEndpointCard("SentinelOne Fake API (v2.1)", "s1", st.s1, s1Draft, st.s1 && st.s1.api_v21_url));
    wrap.appendChild(epGrid);

    // Sanitized Preview & Live HTTP Wire Log Tabs
    const prev = mockLabState.preview || {};
    const prevCard = el("div", { className: "brand-panel-card" });
    const tabBar = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center", marginBottom: "8px" } });
    tabBar.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "12px", marginRight: "6px" } }, "Live Sanitized Data & Endpoint Requests:"));
    for (const [tk, tl] of [
      ["s1_threats", "S1 Threats (" + ((prev.s1_threats && prev.s1_threats.length) || 0) + ")"],
      ["rf_v3", "RF Alerts v3 (" + ((prev.rf_v3 && prev.rf_v3.length) || 0) + ")"],
      ["rf_playbook", "RF Playbook (" + ((prev.rf_playbook && prev.rf_playbook.length) || 0) + ")"],
      ["v2_iocs", "RF v2 IOCs (" + ((prev.v2_iocs && prev.v2_iocs.length) || 0) + ")"],
      ["wire", "HTTP Request Logs"],
    ]) {
      const tb = el("button", {
        type: "button",
        className: "btn btn-xs" + (mockLabState.previewTab === tk ? " btn-primary" : " btn-ghost"),
      }, tl);
      tb.addEventListener("click", function () {
        mockLabState.previewTab = tk;
        renderBody();
      });
      tabBar.appendChild(tb);
    }
    prevCard.appendChild(tabBar);

    const listBox = el("div", { style: { maxHeight: "300px", overflowY: "auto", fontFamily: "var(--font-mono)", fontSize: "10.5px", display: "flex", flexDirection: "column", gap: "4px" } });
    if (mockLabState.previewTab === "wire") {
      const rfLogs = (prev.wire_logs && prev.wire_logs.rf) || [];
      const s1Logs = (prev.wire_logs && prev.wire_logs.s1) || [];
      const merged = rfLogs.map(function (r) { return Object.assign({ svc: "RF" }, r); })
        .concat(s1Logs.map(function (r) { return Object.assign({ svc: "S1" }, r); }))
        .sort(function (a, b) { return String(b.timestamp || "").localeCompare(String(a.timestamp || "")); });
      if (!merged.length) {
        listBox.appendChild(el("div", { style: { color: "var(--text-dim)" } }, "No requests logged yet. Start endpoints & refresh Queue or ask AI to search."));
      } else {
        for (const r of merged.slice(0, 40)) {
          listBox.appendChild(el("div", { className: "brand-site-row" },
            "[" + r.svc + "] " + r.timestamp + " • " + r.method + " " + r.path + (r.query ? ("?" + r.query) : "") + " -> HTTP " + r.status + " (" + r.duration_ms + "ms)"));
        }
      }
    } else if (mockLabState.previewTab === "v2_iocs") {
      const iocs = prev.v2_iocs || [];
      for (const ic of iocs) {
        listBox.appendChild(el("div", { className: "brand-site-row" },
          "[" + String(ic.type || "").toUpperCase() + "] " + ic.value + " • score=" + String(ic.score || 0)));
      }
      if (!iocs.length) listBox.appendChild(el("div", { style: { color: "var(--text-dim)" } }, "No v2 IOCs synthesized yet."));
    } else {
      const items = prev[mockLabState.previewTab] || [];
      for (const it of items) {
        const subInfo = mockLabState.previewTab === "s1_threats"
          ? ((it.computerName || "-") + " • " + (it.siteName || "-") + " • " + (it.incidentStatus || "-") + " • sha256=" + String(it.sha256 || "").slice(0, 16) + "…")
          : ((it.category || it.rule_name || "-") + " • " + (it.priority || "-") + " • " + (it.status || "-") + " • " + (it.entity_name || it.primary_entity || "-"));
        listBox.appendChild(el("div", { className: "brand-site-row" },
          String(it.id || "-") + " | " + String(it.title || "-") + " (" + subInfo + ")"));
      }
      if (!items.length) listBox.appendChild(el("div", { style: { color: "var(--text-dim)" } }, "No items generated for this view yet."));
    }
    prevCard.appendChild(listBox);
    wrap.appendChild(prevCard);
    container.appendChild(wrap);
  }

  function renderSubtabs() {
    const bar = document.getElementById("adminSubtabsBar");
    if (!bar) return;
    bar.innerHTML = "";
    const adminOn = isAdminEnabled();
    for (const st of SUBTABS) {
      if (!adminOn && !TIER2_SUBTABS.has(st.id)) continue;
      const btn = el("button", {
        type: "button",
        className: "btn btn-sm" + (activeSubtab === st.id ? " btn-primary" : ""),
        "data-admintab": st.id,
      }, st.label);
      btn.addEventListener("click", function () {
        activeSubtab = st.id;
        renderSubtabs();
        loadActiveSubtab();
      });
      bar.appendChild(btn);
    }
  }

  function renderBody() {
    const body = document.getElementById("adminBodyContainer");
    if (!body) return;

    const sameSubtab = lastRenderedSubtab === activeSubtab;
    const savedBodyScroll = sameSubtab ? body.scrollTop : 0;
    const scrollIds = ["brandSitesScroll", "wlDirScroll", "wlEntitiesTableSlot"];
    const savedInnerScrolls = {};
    if (sameSubtab) {
      for (const sid of scrollIds) {
        const sEl = document.getElementById(sid);
        if (sEl) savedInnerScrolls[sid] = sEl.scrollTop;
      }
    }

    body.innerHTML = "";
    body.classList.toggle("admin-body-fill", isTier2Enabled() && (activeSubtab === "brands" || activeSubtab === "watchlists"));
    body.classList.toggle("admin-body-settings", isAdminEnabled() && activeSubtab === "admin_settings");

    if (!isTier2Enabled()) {
      if (!adminAuthState.checked && !adminAuthState.loading) {
        loadAdminAuthStatus();
      }
      const gate = el("div", { className: "admin-locked-gate" });
      gate.appendChild(el("span", { className: "sev-pill sev-Critical" }, "ADMIN / TIER 2 MODE LOCKED • PASSWORD REQUIRED"));
      gate.appendChild(el("strong", { style: { fontSize: "15px", color: "var(--text-bright)" } },
        "Unlock Admin Workbench or Tier 2 Operations"));
      if (adminAuthState.passwordConfigured) {
        gate.appendChild(el("div", { style: { color: "var(--text-muted)", maxWidth: "520px" } },
          "Enter the database Admin Password for full Admin Mode:"));
        const row = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap", justifyContent: "center" } });
        const pwInp = el("input", {
          id: "adminUnlockPasswordInput",
          type: "password",
          className: "input",
          style: { width: "240px" },
          placeholder: "Admin password...",
          autocomplete: "current-password",
        });
        const unlockBtn = el("button", { type: "button", className: "btn btn-primary" }, "Unlock Admin Mode");
        unlockBtn.addEventListener("click", function () {
          unlockAdminWithPassword(pwInp.value);
        });
        pwInp.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter") unlockAdminWithPassword(pwInp.value);
        });
        row.appendChild(pwInp);
        row.appendChild(unlockBtn);
        gate.appendChild(row);
        if (adminAuthState.unlockError) {
          gate.appendChild(el("div", { style: { color: "var(--danger-bright)", fontSize: "11.5px" } }, adminAuthState.unlockError));
        }
      } else {
        gate.appendChild(el("div", { style: { color: "var(--text-muted)", maxWidth: "560px" } },
          "No Admin password is configured in the database yet. Run 'uv run soclens db setup' or 'uv run soclens db set-admin-password' to configure one."));
      }
      if (adminAuthState.tier2PasswordConfigured) {
        gate.appendChild(el("div", { style: { color: "var(--text-muted)", maxWidth: "520px", marginTop: "12px" } },
          "Or enter the Tier 2 Shared Password (RF Watchlists, Brand Logo Sync & Knowledge Management):"));
        const t2Row = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap", justifyContent: "center" } });
        const t2Inp = el("input", {
          id: "tier2UnlockPasswordInput",
          type: "password",
          className: "input",
          style: { width: "240px" },
          placeholder: "Tier 2 shared password...",
          autocomplete: "current-password",
        });
        const t2Btn = el("button", { type: "button", className: "btn btn-cyan" }, "Unlock Tier 2 Mode");
        t2Btn.addEventListener("click", function () {
          unlockTier2WithPassword(t2Inp.value);
        });
        t2Inp.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter") unlockTier2WithPassword(t2Inp.value);
        });
        t2Row.appendChild(t2Inp);
        t2Row.appendChild(t2Btn);
        gate.appendChild(t2Row);
        if (adminAuthState.tier2UnlockError) {
          gate.appendChild(el("div", { style: { color: "var(--danger-bright)", fontSize: "11.5px" } }, adminAuthState.tier2UnlockError));
        }
      }
      body.appendChild(gate);
      return;
    }

    if (!isAdminEnabled() && !TIER2_SUBTABS.has(activeSubtab)) {
      activeSubtab = "watchlists";
    }

    lastRenderedSubtab = activeSubtab;
    if (activeSubtab === "dashboard") renderDashboard(body);
    else if (activeSubtab === "watchlists") renderWatchlists(body);
    else if (activeSubtab === "brands") renderBrands(body);
    else if (activeSubtab === "branding") renderUiBranding(body);
    else if (activeSubtab === "ai_policy") renderAiPolicyAndControl(body);
    else if (activeSubtab === "admin_settings") renderAdminSettingsSubtab(body);
    else if (activeSubtab === "mock_lab") renderMockLab(body);

    if (sameSubtab) {
      for (const [sid, topVal] of Object.entries(savedInnerScrolls)) {
        const nextInner = document.getElementById(sid);
        if (nextInner) nextInner.scrollTop = topVal;
      }
      body.scrollTop = savedBodyScroll;
    } else {
      body.scrollTop = 0;
    }
  }

  function renderTopbarState() {
    const adminGate = document.getElementById("adminGateBadge");
    if (adminGate) {
      if (isAdminEnabled()) {
        adminGate.className = "readonly-badge";
        adminGate.textContent = "ADMIN GATE: UNLOCKED";
      } else if (isTier2Enabled()) {
        adminGate.className = "readonly-badge";
        adminGate.textContent = "TIER 2 GATE: UNLOCKED";
      } else {
        adminGate.className = "sev-pill sev-Medium";
        adminGate.textContent = "ADMIN GATE: LOCKED";
      }
    }
    const lockBtn = document.getElementById("adminLockSessionBtn");
    if (lockBtn) {
      if (isAdminEnabled() && !adminAuthState.cliAdminFlag) {
        lockBtn.style.display = "inline-flex";
        lockBtn.textContent = "Lock Admin";
        lockBtn.onclick = lockAdminSession;
      } else if (!isAdminEnabled() && isTier2Enabled()) {
        lockBtn.style.display = "inline-flex";
        lockBtn.textContent = "Lock Tier 2";
        lockBtn.onclick = lockTier2Session;
      } else {
        lockBtn.style.display = "none";
      }
    }
    const chkDryRun = document.getElementById("chkDryRun");
    if (chkDryRun) {
      chkDryRun.checked = isDryRun();
      chkDryRun.disabled = !isAdminEnabled();
    }
    const subBar = document.getElementById("adminSubtabsBar");
    if (subBar) {
      subBar.style.display = isTier2Enabled() ? "flex" : "none";
    }
  }

  function buildShellDom() {
    const root = document.getElementById("view-admin");
    if (!root) return;
    root.innerHTML = "";

    const wrap = el("div", { className: "admin-shell" });

    // Topbar
    const topbar = el("div", { className: "admin-topbar" });
    const tLeft = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    tLeft.appendChild(el("strong", { style: { fontSize: "13.2px", color: "var(--text-bright)" } }, "SOCLens Admin Workbench (Alt+4)"));
    tLeft.appendChild(el("span", { className: "sev-pill sev-Critical" }, "S1 AGENT CONTROL: PERMANENTLY LOCKED"));
    tLeft.appendChild(el("span", { id: "adminGateBadge", className: "sev-pill sev-Medium" }, "--admin GATE"));

    const tRight = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    const dryLbl = el("label", {
      style: { display: "inline-flex", alignItems: "center", gap: "6px", padding: "4px 9px", borderRadius: "5px", background: "var(--warn-bg)", border: "1px solid rgba(210,153,34,0.5)", color: "var(--warn-bright)", cursor: "pointer", fontSize: "11.5px", fontWeight: "600" },
    });
    const chkDry = el("input", { id: "chkDryRun", type: "checkbox", checked: isDryRun() });
    chkDry.addEventListener("change", async function () {
      if (!isAdminEnabled()) return;
      try {
        const res = await API.apiFetch("/api/admin/dashboard", {
          method: "POST",
          body: { action: "set_dry_run", enabled: chkDry.checked },
        });
        if (shell) shell.applyStatusPayload({ dry_run: Boolean(res.dry_run) });
        if (shell) shell.showToast("--dry-run " + (res.dry_run ? "ENABLED" : "DISABLED") + ".");
      } catch (err) {
        chkDry.checked = isDryRun();
        if (shell) shell.showToast("Failed to toggle dry-run: " + err.message);
      }
    });
    dryLbl.appendChild(chkDry);
    dryLbl.appendChild(el("span", null, "--dry-run Safe Simulation"));
    tRight.appendChild(dryLbl);

    const lockBtn = el("button", {
      id: "adminLockSessionBtn",
      type: "button",
      className: "btn btn-xs btn-ghost",
      style: { display: "none" },
    }, "Lock Admin");
    tRight.appendChild(lockBtn);

    topbar.appendChild(tLeft);
    topbar.appendChild(tRight);
    wrap.appendChild(topbar);

    wrap.appendChild(el("div", { id: "adminSubtabsBar", className: "admin-subtabs" }));
    wrap.appendChild(el("div", { id: "adminBodyContainer", className: "admin-body" }));

    root.appendChild(wrap);
    renderTopbarState();
    renderSubtabs();
    renderBody();
  }

  Views.register("admin", {
    title: "Admin Workbench",
    init: function (shellApi) {
      if (initialized) return;
      initialized = true;
      shell = shellApi;
      buildShellDom();
      if (isTier2Enabled()) loadActiveSubtab();
    },
    onShow: async function (payload) {
      const pending = shell ? shell.consumePendingPivot("admin") : null;
      const pivot = payload || pending;
      renderTopbarState();
      renderSubtabs();
      if (!isTier2Enabled()) {
        renderBody();
        return;
      }
      if (pivot) {
        if (pivot.subtab && SUBTABS.some(function (s) { return s.id === pivot.subtab; })) {
          activeSubtab = pivot.subtab;
          renderSubtabs();
        }
        if (pivot.action === "stage_ioc" && pivot.ioc) {
          activeSubtab = "watchlists";
          renderSubtabs();
          wlState.addValue = String(pivot.ioc);
          wlState.addAnnotation = String(pivot.annotation || "");
          await loadWatchlists();
          const preferredType = guessListTypeForIoc(pivot.ioc);
          const bestList = wlState.lists.find(function (l) { return String(l.type || "").toLowerCase() === preferredType; })
            || wlState.lists.find(function (l) { return String(l.type || "").toLowerCase() !== "text"; });
          if (bestList && String(bestList.id) !== wlState.selectedListId) {
            await loadWatchlistDetail(bestList.id, bestList.type);
          } else {
            renderBody();
          }
          return;
        }
      }
      loadActiveSubtab();
    },
    onStatus: function () {
      if (!initialized) return;
      renderTopbarState();
      renderSubtabs();
      if (!isTier2Enabled()) {
        renderBody();
      }
    },
    onStreamEvent: function (eventType, data) {
      if (!initialized || !isAdminEnabled()) return;
      if (eventType === "sync_status" || eventType === "cache_updated" || eventType === "chat_live_state") {
        if (activeSubtab === "dashboard") {
          scheduleClusterStatusRefresh();
        }
        return;
      }
      if (eventType === "settings_updated") {
        const updatedKeys = data && Array.isArray(data.keys) ? data.keys : [];
        const affectsRf = !updatedKeys.length || updatedKeys.some(function (k) {
          return String(k || "").indexOf("rf_") === 0 || String(k || "").indexOf("recorded_future") >= 0;
        });
        if (affectsRf) {
          brandState.selectionInitialized = false;
          if (activeSubtab === "brands" || activeSubtab === "watchlists" || activeSubtab === "dashboard") {
            loadActiveSubtab();
          }
        }
        return;
      }
      if (eventType === "brand_sync_progress" && data) {
        const msg = (data.event || "update") + " (" + (data.list_id || "") + (data.dry_run ? " DRY-RUN" : "") + ")";
        brandState.watchProgressLog.unshift(msg);
        if (brandState.watchProgressLog.length > 10) brandState.watchProgressLog.length = 10;
        if (data.event === "run_complete" || data.event === "stopped" || data.event === "error") {
          if (activeSubtab === "brands") loadBrands();
        } else if (activeSubtab === "brands") {
          renderBody();
        }
      }
    },
    onRefresh: async function () {
      if (!isTier2Enabled()) return;
      if (activeSubtab === "brands") {
        brandState.selectionInitialized = false;
      }
      await loadActiveSubtab();
    },
    onEscape: function () {
      if (brandState.previewModal) {
        closeBrandPreviewModal();
        return;
      }
      if (wlState.showCreateDrawer || wlState.editingEntityId || brandState.showAdvanced) {
        wlState.showCreateDrawer = false;
        wlState.editingEntityId = "";
        brandState.showAdvanced = false;
        if (activeSubtab === "watchlists" || activeSubtab === "brands") {
          renderBody();
        }
      }
    },
  });
})();
