(function () {
  "use strict";

  const Views = window.SOCLensViews;
  const API = window.SOCLensAPI;
  const Ctx = window.SOCLensCtxMenu;
  if (!Views || !API) return;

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
  let loading = false;
  let reloadQueued = false;
  let queuedOpts = null;

  let snapshot = null;
  let healthData = null;
  let policyData = null;
  let policyDraft = null;
  let policyDirty = false;
  let pendingKnowledge = [];
  let userProfileData = null;
  let esUsersCache = [];
  let rfUsersCache = [];
  let rfMappingsData = null;
  let rfMappingsLoading = false;
  let rfMappingsError = "";
  let rfAutoMapResult = null;
  let rfMapEditKey = "";
  let rfMapForm = null;

  const MANUAL_MODEL_VALUE = "__manual__";
  const MODEL_SENTINELS = new Set(["", "default", "models/default", "auto", "none", "null"]);
  const AI_CACHE_KEY_PREFIXES = [
    "rf_llm_",
    "gemini_api_key",
    "llm_visible_providers",
    "ms_copilot_",
    "ms_security_copilot_",
  ];

  let activeCat = "recorded_future";
  let mountTargetEl = null;
  let adminMountMode = false;
  let searchQuery = "";
  let showSecretInputs = false;
  let showCreateProfile = false;
  let showUnlockPrompt = false;
  let lastEsSchemaNote = "";
  let lastDbTestResult = null;
  let s1MappingsData = null;
  let s1MappingsLoading = false;
  let s1MappingsError = "";
  let s1AutoMapResult = null;
  let s1MapEditKey = "";
  let s1MapForm = null;
  const dirtyEdits = new Map();

  let aiModelsMeta = { default_provider: "", default_model: "", provider_defaults: {} };
  const aiDiscoveredByProvider = new Map();
  let aiModelsLoading = false;
  let aiManualModelMode = false;
  let aiModelsLoaded = false;
  let aiModelsLastError = "";
  const dropdownState = new Map();
  let secretsStatusData = null;
  let secretsTestLoading = false;
  let secretsTestResult = null;
  let secretsCatalogData = null;
  let secretsCatalogLoading = false;
  let secretsCatalogError = "";
  let secretsCatalogQuery = "";
  let secretsSelectedItemId = "";
  let secretsFieldsList = [];
  let secretsFieldsLoading = false;
  let secretsSelectedRef = "";
  let secretsTargetType = "admin";
  let secretsTargetKey = "rf_api_token";
  let secretsOverwriteEnv = false;
  const secretsInlineCreds = new Map();

  const SECRET_PROVIDER_QUICK_SPECS = {
    hashicorp_vault: {
      label: "HashiCorp Vault / OpenBao",
      urlKey: "vault_addr",
      urlLabel: "Vault Address URL",
      urlPlaceholder: "vault.internal:8200",
      authModeKey: "vault_auth_mode",
      authModes: ["token", "approle"],
      authFields: {
        token: [{ key: "vault_token", label: "Vault Token", type: "password", placeholder: "hvs...." }],
        approle: [
          { key: "vault_role_id", label: "AppRole Role ID", type: "text", placeholder: "Role ID" },
          { key: "vault_secret_id", label: "AppRole Secret ID", type: "password", placeholder: "Secret ID" },
        ],
      },
    },
    secret_server: {
      label: "Delinea / Thycotic Secret Server",
      urlKey: "tss_base_url",
      urlLabel: "Secret Server Base URL",
      urlPlaceholder: "tss.internal/SecretServer",
      authModeKey: "tss_auth_mode",
      authModes: ["password", "platform", "token"],
      authFields: {
        password: [
          { key: "tss_username", label: "Username", type: "text", placeholder: "DOMAIN\\user" },
          { key: "tss_password", label: "Password", type: "password", placeholder: "Password" },
          { key: "tss_domain", label: "Domain (Optional)", type: "text", placeholder: "AD Domain" },
        ],
        platform: [
          { key: "tss_client_id", label: "Platform Client ID", type: "text", placeholder: "Client ID" },
          { key: "tss_client_secret", label: "Platform Client Secret", type: "password", placeholder: "Client Secret" },
        ],
        token: [{ key: "tss_access_token", label: "Access Token", type: "password", placeholder: "Bearer token" }],
      },
    },
    onepassword_connect: {
      label: "1Password Connect",
      urlKey: "op_connect_url",
      urlLabel: "1Password Connect URL",
      urlPlaceholder: "op-connect.internal:8080",
      authFields: {
        default: [{ key: "op_connect_token", label: "Connect API Token", type: "password", placeholder: "Connect token" }],
      },
    },
    bitwarden: {
      label: "Bitwarden (bw serve)",
      urlKey: "bw_serve_url",
      urlLabel: "Bitwarden bw serve URL",
      urlPlaceholder: "127.0.0.1:8087",
      authFields: {
        default: [{ key: "bw_master_password", label: "Bitwarden Master Password", type: "password", placeholder: "Master password" }],
      },
    },
    akeyless: {
      label: "Akeyless Vault",
      urlKey: "akeyless_api_url",
      urlLabel: "Akeyless Gateway URL",
      urlPlaceholder: "api.akeyless.io",
      authModeKey: "akeyless_auth_mode",
      authModes: ["access_key", "token"],
      authFields: {
        access_key: [
          { key: "akeyless_access_id", label: "Access ID", type: "text", placeholder: "p-..." },
          { key: "akeyless_access_key", label: "Access Key", type: "password", placeholder: "Access key" },
        ],
        token: [{ key: "akeyless_token", label: "Akeyless Token", type: "password", placeholder: "Token" }],
      },
    },
  };
  let multiInstancesDraft = {
    rf_additional_tokens: [],
    s1_instances: [],
    splunk_instances: [],
  };

  const MULTI_INSTANCE_KEYS = new Set([
    "rf_additional_tokens",
    "s1_instances",
    "splunk_instances",
  ]);

  const AI_GENERAL_KEYS = [
    "rf_llm_provider",
    "rf_llm_model",
    "llm_visible_providers",
    "rf_llm_verify_ssl",
  ];

  const AI_PROVIDER_DROPDOWNS = [
    {
      id: "ollama",
      label: "Ollama (Local LLM)",
      desc: "Local Ollama server endpoint and model settings.",
      keys: ["rf_llm_base_url"],
    },
    {
      id: "openai",
      label: "OpenAI / OpenAI-Compatible",
      desc: "OpenAI or compatible local/remote API base URL and key.",
      keys: ["rf_llm_base_url", "rf_llm_api_key"],
    },
    {
      id: "gemini",
      label: "Google Gemini",
      desc: "Google AI Studio / Gemini Developer API key and endpoint.",
      keys: ["gemini_api_key", "rf_llm_base_url"],
    },
    {
      id: "m365_copilot",
      label: "Microsoft 365 Copilot (Graph Chat)",
      desc: "Enterprise M365 Copilot Chat over Microsoft Graph with MSAL Entra ID delegated OAuth 2.0.",
      keys: [
        "ms_copilot_auth_mode",
        "ms_copilot_tenant_id",
        "ms_copilot_client_id",
        "ms_copilot_client_secret",
        "ms_copilot_client_cert_path",
        "ms_copilot_oauth_scope",
        "ms_copilot_authority_host",
        "ms_copilot_account",
        "ms_copilot_bearer_token",
        "ms_copilot_graph_base_url",
        "ms_copilot_web_grounding",
      ],
    },
    {
      id: "copilot_studio",
      label: "Copilot Studio Direct (D2E + Microsoft Auth)",
      desc: "Direct-to-Engine Power Platform SSE API — natively supports 'Authenticate with Microsoft' via MSAL + Entra ID.",
      keys: [
        "ms_copilot_auth_mode",
        "ms_copilot_tenant_id",
        "ms_copilot_client_id",
        "ms_copilot_client_secret",
        "ms_copilot_client_cert_path",
        "ms_copilot_oauth_scope",
        "ms_copilot_authority_host",
        "ms_copilot_account",
        "ms_copilot_d2e_url",
        "ms_copilot_environment_id",
        "ms_copilot_agent_schema",
        "ms_copilot_bearer_token",
        "ms_copilot_agents_json",
      ],
    },
    {
      id: "copilot_directline",
      label: "Copilot Studio (Direct Line v3 + Microsoft SSO)",
      desc: "Bot Framework Direct Line v3 / Token Endpoint with optional Entra ID v2 OAuthCard SSO via MSAL.",
      keys: [
        "ms_copilot_directline_url",
        "ms_copilot_token_endpoint",
        "ms_copilot_directline_secret",
        "ms_copilot_directline_user_id",
        "ms_copilot_auth_mode",
        "ms_copilot_tenant_id",
        "ms_copilot_client_id",
        "ms_copilot_client_secret",
        "ms_copilot_client_cert_path",
        "ms_copilot_oauth_scope",
        "ms_copilot_authority_host",
        "ms_copilot_account",
        "ms_copilot_bearer_token",
        "ms_copilot_agents_json",
      ],
    },
    {
      id: "security_copilot",
      label: "Microsoft Security Copilot",
      desc: "Security Copilot workspace, polling interval, and MSAL Entra ID auth.",
      keys: [
        "ms_copilot_auth_mode",
        "ms_copilot_tenant_id",
        "ms_copilot_client_id",
        "ms_copilot_client_secret",
        "ms_copilot_client_cert_path",
        "ms_copilot_oauth_scope",
        "ms_copilot_authority_host",
        "ms_copilot_account",
        "ms_copilot_bearer_token",
        "ms_security_copilot_workspace",
        "ms_security_copilot_poll_interval",
      ],
    },
  ];

  function syncMultiInstancesDraftFromSnapshot() {
    const mi = (snapshot && snapshot.multi_instances) ? snapshot.multi_instances : {};
    for (const key of MULTI_INSTANCE_KEYS) {
      if (dirtyEdits.has(key)) continue;
      const src = Array.isArray(mi[key]) ? mi[key] : [];
      multiInstancesDraft[key] = src.map(function (item) {
        return Object.assign({}, item);
      });
    }
  }

  function isDropdownOpen(dropId, defaultOpen) {
    if (dropdownState.has(dropId)) {
      return Boolean(dropdownState.get(dropId));
    }
    return Boolean(defaultOpen);
  }

  function commitMultiInstancesEdit(multiKey) {
    const list = Array.isArray(multiInstancesDraft[multiKey]) ? multiInstancesDraft[multiKey] : [];
    const payload = list.map(function (item) {
      const copy = Object.assign({}, item);
      delete copy.cred_configured;
      delete copy.pass_configured;
      return copy;
    });
    dirtyEdits.set(multiKey, JSON.stringify(payload));
    updateDirtyBadges();
  }

  function normalizeModelName(raw) {
    if (raw == null) return "";
    const cleaned = String(raw).trim();
    if (!cleaned || MODEL_SENTINELS.has(cleaned.toLowerCase())) return "";
    return cleaned;
  }

  function isAiRelatedKey(key) {
    const k = String(key || "");
    return AI_CACHE_KEY_PREFIXES.some(function (prefix) { return k.startsWith(prefix); });
  }

  function getEffectiveAiProvider() {
    if (dirtyEdits.has("rf_llm_provider")) {
      return String(dirtyEdits.get("rf_llm_provider") || "").trim().toLowerCase();
    }
    const list = (snapshot && Array.isArray(snapshot.settings)) ? snapshot.settings : [];
    const provSpec = list.find(function (item) { return item && item.key === "rf_llm_provider"; });
    if (provSpec) {
      const val = getSettingCurrentValue(provSpec);
      if (val) return String(val).trim().toLowerCase();
    }
    return String(aiModelsMeta.default_provider || "").trim().toLowerCase();
  }

  function esc(v) {
    return shell ? shell.escapeHtml(v) : (Ctx ? Ctx.escapeHtml(v) : String(v == null ? "" : v));
  }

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

  function getOriginMeta(item) {
    if (item && item.vault_hydrated) {
      return { label: "HYDRATED", cls: "origin-HYDRATED" };
    }
    const raw = String((item && item.source) || "default").trim().toUpperCase();
    if (raw === "SESSION") return { label: "SESSION", cls: "origin-SESSION" };
    if (raw === "ENV" || raw.startsWith("ENV:")) return { label: "ENV", cls: "origin-ENV" };
    if (raw === "PROFILE" || raw === "SETTINGS") return { label: "PROFILE", cls: "origin-PROFILE" };
    if (raw === "UNSET") return { label: "UNSET", cls: "origin-DEFAULT" };
    return { label: "DEFAULT", cls: "origin-DEFAULT" };
  }

  function getSettingSpecByKey(key) {
    const list = (snapshot && Array.isArray(snapshot.settings)) ? snapshot.settings : [];
    return list.find(function (s) { return s && s.key === key; }) || null;
  }

  function canResetSetting(item) {
    if (!item) return false;
    const src = String(item.source || "").trim().toLowerCase();
    if (
      item.has_saved ||
      item.vault_hydrated ||
      item.admin_controlled ||
      src === "session"
    ) {
      return true;
    }
    if (item.env_override) return false;
    if (item.secret && item.configured) return true;
    const curVal = item.value != null ? String(item.value) : "";
    const defVal = item.default != null ? String(item.default) : "";
    return Boolean(curVal && curVal !== defVal);
  }

  function canResetKey(key) {
    return canResetSetting(getSettingSpecByKey(key));
  }

  function createMiniResetBtn(opts) {
    const o = opts || {};
    const attrs = {
      type: "button",
      className: "btn btn-xs " + (o.variant || "btn-ghost") + " setting-mini-btn",
      title: o.title || "Reset",
    };
    if (o.disabled) attrs.disabled = true;
    if (o.resetKey) attrs["data-reset-key"] = o.resetKey;
    if (o.resetField) attrs["data-reset-field"] = o.resetField;
    const btn = el("button", attrs, o.label || "Reset");
    btn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      if (typeof o.onClick === "function") o.onClick(ev);
    });
    return btn;
  }

  function getSettingCurrentValue(item) {
    if (dirtyEdits.has(item.key)) {
      return dirtyEdits.get(item.key);
    }
    if (item.secret) {
      return "";
    }
    if (item.value !== undefined && item.value !== null) {
      return String(item.value);
    }
    if (item.default !== undefined && item.default !== null) {
      return String(item.default);
    }
    return "";
  }

  function isTruthyStr(val) {
    const s = String(val == null ? "" : val).trim().toLowerCase();
    return s === "true" || s === "1" || s === "yes" || s === "on";
  }

  function clearUnsavedSettings() {
    dirtyEdits.clear();
    secretsInlineCreds.clear();
    secretsTestResult = null;
    secretsCatalogError = "";
    aiManualModelMode = false;
    if (policyData && policyData.policy) {
      policyDraft = clonePolicy(policyData.policy);
    }
    policyDirty = false;
    syncMultiInstancesDraftFromSnapshot();
    updateDirtyBadges();
    renderMain();
    if (shell) shell.showToast("Cleared all unsaved settings changes.");
  }

  function updateDirtyBadges() {
    const totalDirty = dirtyEdits.size + (policyDirty ? 1 : 0);
    const badge = document.getElementById("settingsDirtyBadge");
    if (badge) {
      badge.textContent = totalDirty + " Unsaved Edit" + (totalDirty === 1 ? "" : "s");
    }
    const clearBtn = document.getElementById("btnClearUnsavedSettings");
    if (clearBtn) {
      clearBtn.disabled = totalDirty === 0;
    }
    const saveBtn = document.getElementById("btnSaveSettingsProfile");
    if (saveBtn) {
      saveBtn.textContent = totalDirty > 0 ? ("Save Settings (" + totalDirty + ")*") : "Save Settings";
      saveBtn.classList.toggle("btn-save-prominent", totalDirty > 0);
    }
    const unsavedBar = document.getElementById("settingsUnsavedBar");
    if (unsavedBar) {
      unsavedBar.classList.toggle("sl-hidden", totalDirty === 0);
      const cntEl = document.getElementById("settingsUnsavedBarCount");
      if (cntEl) {
        cntEl.textContent = totalDirty + " unsaved setting change" + (totalDirty === 1 ? "" : "s") + " pending";
      }
    }
  }

  function clonePolicy(pol) {
    const p = Object.assign({}, pol || {});
    p.disabled_tools = Array.isArray(p.disabled_tools) ? p.disabled_tools.slice() : [];
    return p;
  }

  function ingestAiModelsPayload(data) {
    if (!data || typeof data !== "object") return;
    aiModelsMeta = {
      default_provider: String(data.default_provider || ""),
      default_model: normalizeModelName(data.default_model),
      provider_defaults: (data.provider_defaults && typeof data.provider_defaults === "object")
        ? data.provider_defaults
        : {},
    };
    const rawList = Array.isArray(data.discovered) ? data.discovered : [];
    for (const entry of rawList) {
      if (entry && entry.provider) {
        aiDiscoveredByProvider.set(String(entry.provider).trim().toLowerCase(), entry);
      }
    }
    aiModelsLoaded = true;
  }

  async function loadAiModels(opts) {
    const o = opts || {};
    const params = new URLSearchParams();
    if (o.probe) params.set("probe", "1");
    if (o.provider) params.set("provider", String(o.provider));
    const qs = params.toString();
    aiModelsLoading = true;
    aiModelsLastError = "";
    if (!o.skipPreRender && (activeCat === "ai" || searchQuery)) {
      renderMain();
    }
    try {
      const data = await API.apiFetch("/api/ai/models" + (qs ? "?" + qs : ""));
      ingestAiModelsPayload(data);
      const effProv = String(o.provider || getEffectiveAiProvider() || "").trim().toLowerCase();
      const probedEntry = effProv ? aiDiscoveredByProvider.get(effProv) : null;
      if (o.probe && o.userTriggered && shell) {
        if (probedEntry) {
          if (probedEntry.ok === false && probedEntry.error) {
            shell.showToast("AI model probe (" + effProv + ") failed: " + probedEntry.error);
          } else {
            const cnt = Array.isArray(probedEntry.models) ? probedEntry.models.length : 0;
            shell.showToast("Discovered " + cnt + " model(s) for " + effProv + ".");
          }
        } else {
          const allOk = Array.from(aiDiscoveredByProvider.values()).filter(function (e) { return e && e.ok; });
          shell.showToast("Probed AI models across " + aiDiscoveredByProvider.size + " provider(s) (" + allOk.length + " healthy).");
        }
      }
    } catch (err) {
      aiModelsLastError = err ? err.message : "Failed to load AI models";
      if (o.userTriggered && shell) {
        shell.showToast("AI model discovery failed: " + aiModelsLastError);
      }
    } finally {
      aiModelsLoading = false;
      if (!o.skipRender && (activeCat === "ai" || searchQuery)) {
        renderMain();
      }
    }
  }

  async function loadAllData(opts) {
    if (loading) {
      reloadQueued = true;
      if (opts) queuedOpts = Object.assign({}, queuedOpts || {}, opts);
      return;
    }
    loading = true;
    reloadQueued = false;
    const cfg = opts || {};
    const params = [];
    params.push("scope=" + (adminMountMode ? "admin" : "user"));
    if (cfg.profile) params.push("profile=" + encodeURIComponent(cfg.profile));
    const profileParam = "?" + params.join("&");
    const healthPath = cfg.probeHealth ? "/api/settings/health?probe=1&refresh=1" : "/api/settings/health";
    try {
      const [snapRes, healthRes, polRes, knowRes, modelsRes, userProfRes, secretsStRes] = await Promise.allSettled([
        API.apiFetch("/api/settings" + profileParam),
        API.apiFetch(healthPath),
        API.apiFetch("/api/ai/policy"),
        API.apiFetch("/api/knowledge?status=pending&limit=50"),
        API.apiFetch("/api/ai/models"),
        API.apiFetch("/api/user/profile"),
        API.apiFetch("/api/settings/secrets/status"),
      ]);

      if (userProfRes.status === "fulfilled" && userProfRes.value) {
        userProfileData = userProfRes.value;
      }
      if (secretsStRes.status === "fulfilled" && secretsStRes.value) {
        secretsStatusData = secretsStRes.value;
      }
      if (snapRes.status === "fulfilled" && snapRes.value) {
        snapshot = snapRes.value;
        if (snapshot.locked === false) showUnlockPrompt = false;
        if (Array.isArray(snapshot.categories) && snapshot.categories.length) {
          const validCats = snapshot.categories.map(function (c) { return c.id; });
          if (adminMountMode) {
            if (validCats.indexOf(activeCat) === -1) {
              activeCat = snapshot.categories[0].id;
            }
          } else if (activeCat === "recorded_future" && validCats.indexOf(activeCat) === -1) {
            activeCat = "user_credentials";
          } else if (activeCat !== "appearance" && activeCat !== "ai_policy" && activeCat !== "user_credentials" && validCats.indexOf(activeCat) === -1) {
            activeCat = snapshot.categories[0].id;
          }
        }
        syncMultiInstancesDraftFromSnapshot();
      }
      if (healthRes.status === "fulfilled" && healthRes.value) {
        healthData = healthRes.value;
      }
      if (polRes.status === "fulfilled" && polRes.value) {
        policyData = polRes.value;
        if (!policyDirty) {
          policyDraft = clonePolicy(policyData.policy);
        }
      }
      if (knowRes.status === "fulfilled" && knowRes.value) {
        pendingKnowledge = Array.isArray(knowRes.value.entries) ? knowRes.value.entries : [];
      }
      if (modelsRes.status === "fulfilled" && modelsRes.value) {
        ingestAiModelsPayload(modelsRes.value);
      }
    } finally {
      loading = false;
      render();
      if (reloadQueued) {
        const nextOpts = queuedOpts;
        reloadQueued = false;
        queuedOpts = null;
        await loadAllData(nextOpts);
      }
    }
  }

  async function refreshHealthOnly(probe) {
    try {
      const path = probe ? "/api/settings/health?probe=1&refresh=1" : "/api/settings/health";
      healthData = await API.apiFetch(path);
      renderHealthStrip();
      if (probe && shell) shell.showToast("Health probe completed across all 6 services.");
    } catch (err) {
      if (shell) shell.showToast("Health probe failed: " + err.message);
    }
  }

  async function runTestAllConnections() {
    try {
      if (shell) shell.showToast("Probing all platform & database connections...");
      const [hRes, tRes] = await Promise.allSettled([
        API.apiFetch("/api/settings/health?probe=1&refresh=1"),
        API.apiFetch("/api/settings/test-connections", { method: "POST", body: {} }),
      ]);
      if (hRes.status === "fulfilled" && hRes.value) {
        healthData = hRes.value;
      }
      renderHealthStrip();
      if (tRes.status === "fulfilled" && tRes.value && tRes.value.results) {
        const res = tRes.value.results;
        const okCnt = Object.values(res).filter(function (r) { return r && r.ok; }).length;
        const totalCnt = Object.keys(res).length;
        if (shell) shell.showToast("Connection suite finished: " + okCnt + "/" + totalCnt + " checks passed.");
      } else if (shell) {
        shell.showToast("Connection probe finished.");
      }
    } catch (err) {
      if (shell) shell.showToast("Connection test failed: " + err.message);
    }
  }

  function isAdminPrivilegeActive() {
    return Boolean(
      adminMountMode ||
      (shell && shell.getState().adminEnabled) ||
      (secretsStatusData && secretsStatusData.is_admin)
    );
  }

  function isActiveSettingsSurface() {
    if (!shell) return false;
    const st = shell.getState();
    return Boolean(st.activeView === "settings" || (adminMountMode && st.activeView === "admin"));
  }

  function buildSecretKeySets() {
    const authOnly = new Set();
    const allKnown = new Set([
      "secret_provider",
      "secret_store_verify_ssl",
      "secret_store_timeout",
      "vault_secret_map",
      "user_secret_map",
    ]);
    if (snapshot && Array.isArray(snapshot.settings)) {
      snapshot.settings.forEach(function (s) {
        if (s && s.category === "secret_manager" && s.key) allKnown.add(s.key);
      });
    }
    Object.values(SECRET_PROVIDER_QUICK_SPECS).forEach(function (spec) {
      if (spec.urlKey) allKnown.add(spec.urlKey);
      if (spec.authModeKey) allKnown.add(spec.authModeKey);
      Object.values(spec.authFields || {}).forEach(function (arr) {
        arr.forEach(function (f) {
          authOnly.add(f.key);
          allKnown.add(f.key);
        });
      });
    });
    return { authOnly: authOnly, allKnown: allKnown };
  }

  function getEffectiveSecretSettingVal(key, fallback) {
    const isAdminNow = isAdminPrivilegeActive();
    if (isAdminNow && dirtyEdits.has(key)) return String(dirtyEdits.get(key) || "");
    if ((isAdminNow || buildSecretKeySets().authOnly.has(key)) && secretsInlineCreds.has(key)) {
      return String(secretsInlineCreds.get(key) || "");
    }
    if (isAdminNow && snapshot && Array.isArray(snapshot.settings)) {
      const spec = snapshot.settings.find(function (s) { return s && s.key === key; });
      if (spec) {
        if (spec.secret) return "";
        if (spec.value !== undefined && spec.value !== null && String(spec.value) !== "") return String(spec.value);
        if (spec.default !== undefined && spec.default !== null) return String(spec.default);
      }
    }
    if (key === "secret_provider" && secretsStatusData && secretsStatusData.provider) {
      return String(secretsStatusData.provider);
    }
    return fallback !== undefined ? String(fallback) : "";
  }

  function collectSecretStoreOverrides(opts) {
    const includeNonAuth = Boolean(!opts || opts.includeNonAuth !== false);
    const sets = buildSecretKeySets();
    const out = {};
    for (const key of sets.allKnown) {
      if (!includeNonAuth && !sets.authOnly.has(key)) continue;
      let val = "";
      if (dirtyEdits.has(key)) {
        val = String(dirtyEdits.get(key) || "").trim();
      } else if (secretsInlineCreds.has(key)) {
        val = String(secretsInlineCreds.get(key) || "").trim();
      }
      if (!val || val === "********") continue;
      out[key] = val;
    }
    return out;
  }

  function buildChoicesSelect(choices, curVal, opts) {
    const o = opts || {};
    const attrs = { className: o.className || "select" };
    if (o.id) attrs.id = o.id;
    const sel = el("select", attrs);
    const norm = String(curVal == null ? "" : curVal).trim();
    const normLow = norm.toLowerCase();
    const normalizedChoices = Array.isArray(choices) ? choices.map(function (c) {
      if (c && typeof c === "object") return { value: String(c.value || ""), label: String(c.label || c.value || "") };
      return { value: String(c), label: String(c) };
    }) : [];
    const matched = normalizedChoices.find(function (c) { return c.value.toLowerCase() === normLow; });
    if (norm && !matched && o.preserveUnknown !== false) {
      sel.appendChild(el("option", { value: norm, selected: true }, norm));
    }
    if (!norm && o.allowEmpty !== false) {
      sel.appendChild(el("option", { value: "", selected: true }, o.emptyLabel || "-- Select --"));
    }
    for (const ch of normalizedChoices) {
      const isSel = Boolean(matched && ch.value === matched.value);
      sel.appendChild(el("option", { value: ch.value, selected: isSel }, ch.label));
    }
    sel.value = matched ? matched.value : (norm || "");
    if (typeof o.onChange === "function") {
      sel.addEventListener("change", function () {
        o.onChange(sel.value, sel);
      });
    }
    return sel;
  }

  async function refreshSecretsStatus() {
    try {
      secretsStatusData = await API.apiFetch("/api/settings/secrets/status");
    } catch (_err) {}
  }

  async function hydratePersonalUserPam(opts) {
    const o = opts || {};
    const authOvr = collectSecretStoreOverrides({ includeNonAuth: false });
    const body = Object.assign({}, authOvr);
    if (o.sessionSlotRefs && typeof o.sessionSlotRefs === "object") {
      body.session_slot_refs = o.sessionSlotRefs;
    }
    try {
      userProfileData = await API.apiFetch("/api/user/hydrate-secrets", { method: "POST", body: body });
      await refreshSecretsStatus();
      if (o.syncShellUserStatus && typeof o.syncShellUserStatus === "function") {
        o.syncShellUserStatus(userProfileData);
      } else if (shell && typeof shell.applyStatusPayload === "function" && userProfileData) {
        shell.applyStatusPayload({
          user_unlocked: Boolean(userProfileData.user_unlocked),
          user_analyst_id: userProfileData.analyst_id || "",
          personal_credentials_active: userProfileData.personal_credentials_active || {},
        });
      }
      if (shell) shell.showToast(userProfileData.message || "Personal keys hydrated from PAM.");
      renderSidebar();
      renderMain();
    } catch (err) {
      if (shell) shell.showToast("PAM hydration failed: " + err.message);
    }
  }

  async function hydrateVaultSecrets() {
    if (!adminMountMode && !isAdminPrivilegeActive()) {
      return hydratePersonalUserPam();
    }
    try {
      const ovr = collectSecretStoreOverrides({ includeNonAuth: true });
      const body = { force: true, overwrite_existing: Boolean(secretsOverwriteEnv) };
      if (Object.keys(ovr).length > 0) {
        body.secret_store = ovr;
      }
      const res = await API.apiFetch("/api/settings/hydrate-secrets", {
        method: "POST",
        body: body,
      });
      if (shell) {
        if ((res.count || 0) > 0) {
          shell.showToast("Hydrated " + res.count + " secret(s): " + (res.hydrated_keys || []).join(", "));
        } else if (res.warning) {
          shell.showToast(res.warning);
        } else {
          shell.showToast("Hydrated " + (res.count || 0) + " secret(s) from configured vault/PAM store.");
        }
      }
      await loadAllData({ probeHealth: false });
    } catch (err) {
      if (shell) shell.showToast("Vault hydration failed: " + err.message);
    }
  }

  async function runTestSecretStore() {
    const isAdmin = isAdminPrivilegeActive();
    secretsTestLoading = true;
    secretsTestResult = null;
    renderMain();
    try {
      const ovr = collectSecretStoreOverrides({ includeNonAuth: isAdmin });
      const res = await API.apiFetch("/api/settings/secrets/test", {
        method: "POST",
        body: ovr,
      });
      secretsTestResult = res;
      if (shell) shell.showToast("Secret Store connected (" + (res.provider || "ok") + ").");
    } catch (err) {
      secretsTestResult = { ok: false, error: err.message || String(err) };
      if (shell) shell.showToast("Secret Store test failed: " + secretsTestResult.error);
    } finally {
      secretsTestLoading = false;
      renderMain();
    }
  }

  async function runLoadSecretFields(itemId) {
    if (!itemId) {
      secretsFieldsList = [];
      secretsSelectedRef = "";
      renderMain();
      return;
    }
    const isAdmin = isAdminPrivilegeActive();
    secretsFieldsLoading = true;
    renderMain();
    try {
      const ovr = collectSecretStoreOverrides({ includeNonAuth: isAdmin });
      const res = await API.apiFetch("/api/settings/secrets/fields", {
        method: "POST",
        body: Object.assign({ item_id: itemId }, ovr),
      });
      secretsFieldsList = Array.isArray(res.fields) ? res.fields : [];
      secretsSelectedRef = secretsFieldsList.length ? String(secretsFieldsList[0].ref || "") : "";
    } catch (err) {
      secretsFieldsList = [];
      secretsSelectedRef = "";
      secretsCatalogError = err.message || String(err);
    } finally {
      secretsFieldsLoading = false;
      renderMain();
    }
  }

  async function runLoadSecretsCatalog() {
    const isAdmin = isAdminPrivilegeActive();
    secretsCatalogLoading = true;
    secretsCatalogError = "";
    renderMain();
    try {
      const ovr = collectSecretStoreOverrides({ includeNonAuth: isAdmin });
      const res = await API.apiFetch("/api/settings/secrets/catalog", {
        method: "POST",
        body: Object.assign({ query: secretsCatalogQuery, limit: 150 }, ovr),
      });
      secretsCatalogData = res;
      const items = Array.isArray(res.items) ? res.items : [];
      if (!items.length) {
        secretsSelectedItemId = "";
        secretsFieldsList = [];
        secretsSelectedRef = "";
        if (shell) shell.showToast("No secret entries matched in " + (res.provider || "store") + ".");
      } else {
        const curItem = items.find(function (it) { return it.item_id === secretsSelectedItemId; }) || items[0];
        secretsSelectedItemId = curItem.item_id;
        if (Array.isArray(curItem.fields) && curItem.fields.length) {
          secretsFieldsList = curItem.fields;
          secretsSelectedRef = String(curItem.fields[0].ref || "");
        } else {
          secretsCatalogLoading = false;
          await runLoadSecretFields(curItem.item_id);
          return;
        }
        if (shell) shell.showToast("Loaded " + items.length + " secret item(s) from " + (res.provider || "store") + ".");
      }
    } catch (err) {
      secretsCatalogError = err.message || String(err);
      if (shell) shell.showToast("Secret discovery failed: " + secretsCatalogError);
    } finally {
      secretsCatalogLoading = false;
      renderMain();
    }
  }

  async function runMapOrUnmapSecret(opts) {
    const o = opts || {};
    const isAdmin = isAdminPrivilegeActive();
    if (!isAdmin) {
      if (o.action === "map" && o.targetKey && o.secretRef) {
        const slotMap = {};
        slotMap[o.targetKey] = o.secretRef;
        return hydratePersonalUserPam({ sessionSlotRefs: slotMap });
      }
      if (shell) shell.showToast("Admin mode is required to modify saved secret mappings.");
      return;
    }
    const ovr = collectSecretStoreOverrides({ includeNonAuth: true });
    try {
      const res = await API.apiFetch("/api/settings/secrets/map", {
        method: "POST",
        body: Object.assign({
          action: o.action || "map",
          target_type: o.targetType || secretsTargetType || "admin",
          target_key: o.targetKey || secretsTargetKey,
          secret_ref: o.secretRef || secretsSelectedRef,
          hydrate_now: o.hydrateNow !== false,
          overwrite_existing: Boolean(secretsOverwriteEnv),
          save_store_config: true,
        }, Object.keys(ovr).length ? { secret_store: ovr } : {}),
      });
      secretsStatusData = res;
      if (o.action !== "unmap") {
        const sets = buildSecretKeySets();
        for (const k of sets.allKnown) {
          dirtyEdits.delete(k);
          secretsInlineCreds.delete(k);
        }
        updateDirtyBadges();
      }
      if (shell) {
        shell.showToast(res.warning || res.message || "Updated secret mapping.");
      }
      await loadAllData({ probeHealth: false });
    } catch (err) {
      if (shell) shell.showToast("Secret mapping failed: " + err.message);
    }
  }

  function buildTargetOptionsForScope(targetType, ssMeta) {
    const FALLBACK_ADMIN = [
      { key: "rf_api_token", label: "Recorded Future API Token", category: "recorded_future" },
      { key: "s1_api_token", label: "SentinelOne API Token", category: "sentinelone" },
      { key: "splunk_token", label: "Splunk Bearer Token", category: "splunk" },
      { key: "splunk_password", label: "Splunk Password", category: "splunk" },
      { key: "splunk_username", label: "Splunk Username", category: "splunk" },
      { key: "rf_sandbox_token", label: "RF Sandbox API Token", category: "recorded_future" },
      { key: "rf_llm_api_key", label: "Local / OpenAI LLM API Key", category: "ai" },
      { key: "gemini_api_key", label: "Google Gemini API Key", category: "ai" },
      { key: "db_password", label: "Database Password", category: "database" },
      { key: "db_dsn", label: "Custom Database DSN", category: "database" },
    ];
    if (targetType === "admin") {
      const src = (secretsStatusData && Array.isArray(secretsStatusData.admin_targets) && secretsStatusData.admin_targets.length)
        ? secretsStatusData.admin_targets
        : FALLBACK_ADMIN;
      return src.map(function (t) {
        const flags = [];
        if (t.vault_hydrated) flags.push("HYDRATED");
        else if (t.mapped) flags.push("MAPPED");
        else if (t.configured) flags.push("SET");
        return {
          value: t.key,
          label: (t.label || t.key) + " (" + t.key + ")" + (flags.length ? (" [" + flags.join("/") + "]") : ""),
        };
      });
    }
    const out = [];
    const userSlots = (secretsStatusData && Array.isArray(secretsStatusData.user_slots))
      ? secretsStatusData.user_slots
      : [];
    if (userSlots.length > 0) {
      userSlots.forEach(function (sl) {
        const fields = Array.isArray(sl.available_fields) && sl.available_fields.length
          ? sl.available_fields
          : ["api_token"];
        fields.forEach(function (fld) {
          const fullKey = sl.slot_key + ":" + fld;
          const isMapped = Array.isArray(sl.fields) && sl.fields.includes(fld);
          out.push({
            value: fullKey,
            label: (sl.label || sl.slot_key) + " — " + fld + " (" + fullKey + ")" + (isMapped ? " [MAPPED]" : ""),
          });
        });
      });
    } else if (userProfileData && userProfileData.slots) {
      const slotGroups = [
        ["sentinelone", userProfileData.slots.sentinelone || [], ["api_token"]],
        ["splunk", userProfileData.slots.splunk || [], ["token", "password", "username"]],
        ["recorded_future", userProfileData.slots.recorded_future || [], ["api_token", "sandbox_token"]],
      ];
      slotGroups.forEach(function (g) {
        const svc = g[0], list = g[1], defFields = g[2];
        list.forEach(function (sl) {
          const fields = svc === "recorded_future" && sl.instance_id !== "primary" ? ["api_token"] : defFields;
          fields.forEach(function (fld) {
            const fullKey = svc + ":" + sl.instance_id + ":" + fld;
            out.push({
              value: fullKey,
              label: (sl.label || fullKey) + " — " + fld + " (" + fullKey + ")",
            });
          });
        });
      });
    }
    if (!out.length) {
      out.push(
        { value: "sentinelone:primary:api_token", label: "Primary SentinelOne — api_token" },
        { value: "splunk:primary:token", label: "Primary Splunk / ES — token" },
        { value: "recorded_future:primary:api_token", label: "Primary Recorded Future — api_token" }
      );
    }
    return out;
  }

  function renderSecretManagerWorkbench(parentEl, opts) {
    const o = opts || {};
    const surface = o.surface || "admin";
    const data = o.data || userProfileData || {};
    const ssMeta = (data && data.secret_store) || {};
    const isAdmin = isAdminPrivilegeActive();
    const stData = secretsStatusData || {};
    const effProv = (getEffectiveSecretSettingVal("secret_provider", ssMeta.provider || stData.provider || "none") || "none").trim().toLowerCase();
    const provSpec = SECRET_PROVIDER_QUICK_SPECS[effProv] || null;
    const effAuthMode = provSpec && provSpec.authModeKey
      ? (getEffectiveSecretSettingVal(provSpec.authModeKey, ssMeta.auth_mode || stData.auth_mode || provSpec.authModes[0]) || provSpec.authModes[0]).trim().toLowerCase()
      : (provSpec ? Object.keys(provSpec.authFields || {})[0] || "default" : "");

    const card = el("div", {
      id: "secretManagerWorkbench",
      className: "es-context-card",
      style: { marginBottom: "12px", borderColor: "rgba(137, 87, 229, 0.45)" },
    });

    const head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    const titleTxt = surface === "user"
      ? ("Secret Management & Backend Token Rehydration (" + (effProv !== "none" ? effProv.toUpperCase() : "NOT CONFIGURED") + ")")
      : ("Secret Store Catalog, Mapping & Token Rehydration (" + (effProv !== "none" ? effProv.toUpperCase() : "SELECT PROVIDER") + ")");
    head.appendChild(el("strong", { style: { color: "var(--warn-bright)" } }, titleTxt));

    const badgeWrap = el("div", { style: { display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" } });
    const adminHydCount = Array.isArray(stData.hydrated_admin_keys) ? stData.hydrated_admin_keys.length : 0;
    const userHydCount = Array.isArray(stData.hydrated_user_slots)
      ? stData.hydrated_user_slots.length
      : (Array.isArray(ssMeta.hydrated_slots) ? ssMeta.hydrated_slots.length : 0);
    if (isAdmin) {
      badgeWrap.appendChild(el("span", {
        className: adminHydCount > 0 ? "origin-badge origin-HYDRATED" : "admin-pill-badge",
      }, adminHydCount > 0 ? ("ADMIN TOKENS HYDRATED: " + adminHydCount) : "0 ADMIN TOKENS HYDRATED"));
    }
    badgeWrap.appendChild(el("span", {
      className: userHydCount > 0 ? "readonly-badge" : "sev-pill sev-Medium",
    }, userHydCount > 0 ? ("PERSONAL PAM SLOTS: " + userHydCount) : "PERSONAL PAM: NOT HYDRATED"));
    head.appendChild(badgeWrap);
    card.appendChild(head);

    card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "3px" } },
      isAdmin
        ? "Select your Secret Manager provider, set the auth key, discover secret entries/fields from the catalog dropdowns, map them to Admin Backend Service API Tokens or Personal Slots, and rehydrate directly into memory (never saved as plaintext)."
        : "Authenticate against the configured PAM / Secret Manager to discover allowed secrets and hydrate your personal service tokens in memory."));

    if ((stData.last_error || ssMeta.last_error)) {
      card.appendChild(el("div", { style: { fontSize: "11.5px", color: "var(--danger-bright)", marginTop: "4px" } },
        "Last PAM Error: " + (stData.last_error || ssMeta.last_error)));
    }

    if (!isAdmin && !ssMeta.enabled && !stData.enabled) {
      const noAdminRow = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap", marginTop: "8px" } });
      noAdminRow.appendChild(el("span", { style: { fontSize: "11.5px", color: "var(--text-muted)" } },
        "No Secret Manager provider is currently enabled on this profile. Unlock Admin Mode to configure a Secret Manager provider and Admin backend service API tokens."));
      if (shell && typeof shell.switchView === "function") {
        const goAdmBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Open Admin Mode (Alt+4)");
        goAdmBtn.addEventListener("click", function () { shell.switchView("admin"); });
        noAdminRow.appendChild(goAdmBtn);
      }
      card.appendChild(noAdminRow);
      parentEl.appendChild(card);
      return;
    }

    // Inline Provider / Endpoint / Auth Key section (full controls in User Settings for Admin; auth inputs in User Settings for Analysts)
    const showQuickProviderControls = Boolean(isAdmin && surface === "user");
    const authFieldsList = provSpec
      ? (provSpec.authFields[effAuthMode] || provSpec.authFields.default || [])
      : (Array.isArray(ssMeta.required_fields) ? ssMeta.required_fields : []);

    if (showQuickProviderControls || (!isAdmin && authFieldsList.length > 0)) {
      const cfgGrid = el("div", { className: "settings-instance-grid", style: { marginTop: "8px" } });
      if (showQuickProviderControls) {
        const provFg = el("div", { className: "field-group" });
        provFg.appendChild(el("label", { className: "field-label" }, "Secret Manager Provider"));
        const provSel = buildChoicesSelect(
          [
            { value: "none", label: "none (Disabled)" },
            { value: "hashicorp_vault", label: "HashiCorp Vault / OpenBao" },
            { value: "secret_server", label: "Delinea / Thycotic Secret Server" },
            { value: "onepassword_connect", label: "1Password Connect" },
            { value: "bitwarden", label: "Bitwarden (bw serve)" },
            { value: "akeyless", label: "Akeyless Vault" },
          ],
          effProv,
          {
            id: "secretsQuickProviderSelect",
            allowEmpty: false,
            onChange: function (val) {
              dirtyEdits.set("secret_provider", val);
              secretsInlineCreds.set("secret_provider", val);
              secretsCatalogData = null;
              secretsFieldsList = [];
              secretsSelectedItemId = "";
              secretsSelectedRef = "";
              secretsTestResult = null;
              updateDirtyBadges();
              renderMain();
            },
          }
        );
        provFg.appendChild(provSel);
        cfgGrid.appendChild(provFg);

        if (provSpec && provSpec.urlKey) {
          const urlFg = el("div", { className: "field-group" });
          const urlLblRow = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "4px" } });
          urlLblRow.appendChild(el("label", { className: "field-label" }, provSpec.urlLabel));
          const urlBtns = el("div", { style: { display: "flex", alignItems: "center", gap: "4px" } });
          if (dirtyEdits.has(provSpec.urlKey)) {
            urlBtns.appendChild(createMiniResetBtn({
              label: "\u21BA",
              title: "Discard unsaved edit",
              onClick: function () {
                dirtyEdits.delete(provSpec.urlKey);
                secretsInlineCreds.delete(provSpec.urlKey);
                updateDirtyBadges();
                renderMain();
              },
            }));
          }
          if (canResetKey(provSpec.urlKey)) {
            urlBtns.appendChild(createMiniResetBtn({
              label: "Reset",
              resetKey: provSpec.urlKey,
              title: "Reset " + provSpec.urlLabel + " (" + provSpec.urlKey + ")",
              onClick: function () { resetSettingsKeys([provSpec.urlKey]); },
            }));
          }
          if (urlBtns.children.length) urlLblRow.appendChild(urlBtns);
          urlFg.appendChild(urlLblRow);
          const urlInp = el("input", {
            id: "secretsQuickUrlInput",
            type: "text",
            className: "input",
            style: { fontFamily: "var(--font-mono)" },
            value: getEffectiveSecretSettingVal(provSpec.urlKey, stData.url || ssMeta.url || ""),
            placeholder: provSpec.urlPlaceholder || "Enter Secret Store endpoint URL...",
            autocomplete: "off",
          });
          urlInp.addEventListener("input", function () {
            dirtyEdits.set(provSpec.urlKey, urlInp.value);
            secretsInlineCreds.set(provSpec.urlKey, urlInp.value);
            updateDirtyBadges();
          });
          urlFg.appendChild(urlInp);
          cfgGrid.appendChild(urlFg);
        }

        if (provSpec && provSpec.authModeKey && Array.isArray(provSpec.authModes)) {
          const amFg = el("div", { className: "field-group" });
          amFg.appendChild(el("label", { className: "field-label" }, "Auth Mode"));
          const amSel = buildChoicesSelect(provSpec.authModes, effAuthMode, {
            id: "secretsQuickAuthModeSelect",
            allowEmpty: false,
            onChange: function (val) {
              dirtyEdits.set(provSpec.authModeKey, val);
              secretsInlineCreds.set(provSpec.authModeKey, val);
              updateDirtyBadges();
              renderMain();
            },
          });
          amFg.appendChild(amSel);
          cfgGrid.appendChild(amFg);
        }
      }

      for (const rf of authFieldsList) {
        const keyFg = el("div", { className: "field-group" });
        const lblRow = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "4px" } });
        lblRow.appendChild(el("label", { className: "field-label" }, rf.label || rf.key));
        const stRf = Array.isArray(stData.required_fields)
          ? stData.required_fields.find(function (x) { return x && x.key === rf.key; })
          : null;
        const rfBadges = el("div", { style: { display: "flex", alignItems: "center", gap: "4px" } });
        if (rf.type === "password" && stRf && stRf.configured) {
          rfBadges.appendChild(el("span", { className: "readonly-badge", style: { fontSize: "9.5px", padding: "1px 5px" } }, "SET"));
        }
        if (isAdmin) {
          if (dirtyEdits.has(rf.key)) {
            rfBadges.appendChild(createMiniResetBtn({
              label: "\u21BA",
              title: "Discard unsaved edit",
              onClick: function () {
                dirtyEdits.delete(rf.key);
                secretsInlineCreds.delete(rf.key);
                updateDirtyBadges();
                renderMain();
              },
            }));
          }
          if (canResetKey(rf.key) || (stRf && stRf.configured && !getSettingSpecByKey(rf.key))) {
            rfBadges.appendChild(createMiniResetBtn({
              label: "Reset",
              resetKey: rf.key,
              title: "Clear " + (rf.label || rf.key) + " (" + rf.key + ")",
              onClick: function () { resetSettingsKeys([rf.key]); },
            }));
          }
        } else if (secretsInlineCreds.has(rf.key)) {
          rfBadges.appendChild(createMiniResetBtn({
            label: "Clear",
            title: "Clear entered transient secret",
            onClick: function () {
              secretsInlineCreds.delete(rf.key);
              renderMain();
            },
          }));
        }
        if (rfBadges.children.length) lblRow.appendChild(rfBadges);
        keyFg.appendChild(lblRow);
        const curRfVal = rf.type === "password"
          ? (secretsInlineCreds.has(rf.key) ? secretsInlineCreds.get(rf.key) : (dirtyEdits.has(rf.key) ? dirtyEdits.get(rf.key) : ""))
          : getEffectiveSecretSettingVal(rf.key, "");
        const rfInp = el("input", {
          id: "secretsAuthInput_" + rf.key,
          type: rf.type === "password" && !showSecretInputs ? "password" : "text",
          className: "input",
          style: { fontFamily: "var(--font-mono)" },
          value: curRfVal || "",
          placeholder: (stRf && stRf.configured && rf.type === "password") ? "******** (saved — enter to override)" : (rf.placeholder || ""),
          autocomplete: "off",
        });
        rfInp.addEventListener("input", function () {
          const val = rfInp.value;
          if (!val || val === "********") {
            secretsInlineCreds.delete(rf.key);
            if (isAdmin) dirtyEdits.delete(rf.key);
          } else {
            secretsInlineCreds.set(rf.key, val);
            if (isAdmin) dirtyEdits.set(rf.key, val);
          }
          if (isAdmin) updateDirtyBadges();
        });
        keyFg.appendChild(rfInp);
        cfgGrid.appendChild(keyFg);
      }
      card.appendChild(cfgGrid);
    }

    // Step 1: Connection Test, Catalog Discovery & Direct Rehydrate Action Row
    const actionBar = el("div", { style: { display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap", marginTop: "9px" } });
    const filterInp = el("input", {
      id: "secretsCatalogFilterInput",
      type: "search",
      className: "input",
      style: { width: "175px" },
      value: secretsCatalogQuery,
      placeholder: "Filter catalog secrets...",
      autocomplete: "off",
    });
    filterInp.addEventListener("input", function () {
      secretsCatalogQuery = filterInp.value;
    });
    filterInp.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") {
        ev.preventDefault();
        runLoadSecretsCatalog();
      }
    });
    actionBar.appendChild(filterInp);

    if (showQuickProviderControls) {
      const saveStoreBtn = el("button", {
        id: "btnSaveSecretStoreQuick",
        type: "button",
        className: "btn btn-xs btn-ok",
      }, "Save Provider & Key");
      saveStoreBtn.addEventListener("click", function () {
        applySettingsChanges("PROFILE");
      });
      actionBar.appendChild(saveStoreBtn);
    }

    const testBtn = el("button", {
      id: "btnTestSecretStore",
      type: "button",
      className: "btn btn-xs btn-cyan",
      disabled: secretsTestLoading || effProv === "none",
    }, secretsTestLoading ? "Testing..." : "Test Connection");
    testBtn.addEventListener("click", runTestSecretStore);
    actionBar.appendChild(testBtn);

    const loadCatBtn = el("button", {
      id: "btnLoadSecretsCatalog",
      type: "button",
      className: "btn btn-xs btn-primary",
      disabled: secretsCatalogLoading || effProv === "none",
    }, secretsCatalogLoading ? "Loading..." : "Load Secrets Catalog");
    loadCatBtn.addEventListener("click", runLoadSecretsCatalog);
    actionBar.appendChild(loadCatBtn);

    if (isAdmin) {
      const hydAdminBtn = el("button", {
        id: "btnRehydrateAdminTokens",
        type: "button",
        className: "btn btn-xs btn-purple",
        disabled: effProv === "none",
      }, "Rehydrate Admin Backend Tokens");
      hydAdminBtn.addEventListener("click", hydrateVaultSecrets);
      actionBar.appendChild(hydAdminBtn);

      const ovrLbl = el("label", { style: { display: "inline-flex", alignItems: "center", gap: "4px", fontSize: "11px", color: "var(--text-muted)", cursor: "pointer" } });
      const ovrChk = el("input", { type: "checkbox", checked: secretsOverwriteEnv });
      ovrChk.addEventListener("change", function () { secretsOverwriteEnv = Boolean(ovrChk.checked); });
      ovrLbl.appendChild(ovrChk);
      ovrLbl.appendChild(el("span", null, "Overwrite ENV"));
      actionBar.appendChild(ovrLbl);
    }

    const hydUserBtn = el("button", {
      id: "btnHydratePersonalPam",
      type: "button",
      className: "btn btn-xs " + (isAdmin ? "btn-ghost" : "btn-purple"),
      disabled: effProv === "none",
    }, "Authenticate & Hydrate Personal Keys");
    hydUserBtn.addEventListener("click", function () {
      hydratePersonalUserPam({ syncShellUserStatus: o.syncShellUserStatus });
    });
    actionBar.appendChild(hydUserBtn);
    card.appendChild(actionBar);

    if (secretsTestResult) {
      card.appendChild(el("div", {
        style: {
          marginTop: "6px",
          fontSize: "11px",
          color: secretsTestResult.ok ? "var(--ok-bright)" : "var(--danger-bright)",
        },
      }, secretsTestResult.ok
        ? ("CONNECTED: " + String(secretsTestResult.provider || effProv).toUpperCase() + (secretsTestResult.auth_mode ? (" (" + secretsTestResult.auth_mode + ")") : ""))
        : ("CONNECTION FAILED: " + (secretsTestResult.error || "Unknown error"))));
    }
    if (secretsCatalogError) {
      card.appendChild(el("div", { style: { marginTop: "4px", fontSize: "11px", color: "var(--danger-bright)" } },
        "Catalog Error: " + secretsCatalogError));
    }

    // Step 2: Secret Item -> Field -> Target Token / Slot Mapping Dropdowns
    if (!isAdmin) secretsTargetType = "user";
    const items = (secretsCatalogData && Array.isArray(secretsCatalogData.items)) ? secretsCatalogData.items : [];
    const targetOpts = buildTargetOptionsForScope(secretsTargetType, ssMeta);
    if (!targetOpts.some(function (t) { return t.value === secretsTargetKey; })) {
      secretsTargetKey = targetOpts.length ? targetOpts[0].value : "";
    }

    const pickerGrid = el("div", { className: "settings-instance-grid", style: { marginTop: "10px", paddingTop: "8px", borderTop: "1px solid var(--border)" } });

    const itemFg = el("div", { className: "field-group" });
    itemFg.appendChild(el("label", { className: "field-label" }, "1. Secret Catalog Item (" + items.length + ")"));
    const itemChoices = items.map(function (it) {
      const fCnt = Array.isArray(it.fields) ? it.fields.length : 0;
      const title = it.item_title || it.path || it.item_id;
      return {
        value: it.item_id,
        label: fCnt ? (title + " (" + fCnt + " field" + (fCnt === 1 ? "" : "s") + ")") : title,
      };
    });
    const itemSel = buildChoicesSelect(itemChoices, secretsSelectedItemId, {
      id: "secretsItemSelect",
      emptyLabel: items.length ? "-- Select Secret Item --" : "-- Click 'Load Secrets Catalog' --",
      onChange: function (val) {
        secretsSelectedItemId = val;
        const found = items.find(function (it) { return it.item_id === val; });
        if (found && Array.isArray(found.fields) && found.fields.length) {
          secretsFieldsList = found.fields;
          secretsSelectedRef = String(found.fields[0].ref || "");
          renderMain();
        } else {
          runLoadSecretFields(val);
        }
      },
    });
    itemFg.appendChild(itemSel);
    pickerGrid.appendChild(itemFg);

    const fldFg = el("div", { className: "field-group" });
    fldFg.appendChild(el("label", { className: "field-label" }, secretsFieldsLoading ? "2. Secret Field (loading...)" : "2. Secret Field (" + secretsFieldsList.length + ")"));
    const fldChoices = secretsFieldsList.map(function (f) {
      return {
        value: f.ref,
        label: (f.field_key || f.display_label || f.ref) + (f.is_secret ? " (secret)" : ""),
      };
    });
    if (!fldChoices.some(function (c) { return c.value === secretsSelectedRef; })) {
      secretsSelectedRef = fldChoices.length ? fldChoices[0].value : "";
    }
    const fldSel = buildChoicesSelect(fldChoices, secretsSelectedRef, {
      id: "secretsFieldSelect",
      emptyLabel: secretsFieldsList.length ? "-- Select Field --" : "-- Select an Item first --",
      onChange: function (val) {
        secretsSelectedRef = val;
        const previewEl = document.getElementById("secretsSelectedRefPreview");
        if (previewEl) {
          previewEl.textContent = val ? ("Selected Vault Ref: " + val) : "";
        }
        const mBtn = document.getElementById("btnMapAndHydrateSecret");
        if (mBtn) {
          mBtn.disabled = !secretsSelectedRef || !secretsTargetKey;
        }
      },
    });
    fldFg.appendChild(fldSel);
    pickerGrid.appendChild(fldFg);

    if (isAdmin) {
      const scopeFg = el("div", { className: "field-group" });
      scopeFg.appendChild(el("label", { className: "field-label" }, "3. Target Token Scope"));
      const scopeSel = buildChoicesSelect([
        { value: "admin", label: "Admin Backend Service Token (Global)" },
        { value: "user", label: "Personal Analyst Slot (User PAM)" },
      ], secretsTargetType, {
        id: "secretsTargetTypeSelect",
        allowEmpty: false,
        onChange: function (val) {
          secretsTargetType = val || "admin";
          const nextOpts = buildTargetOptionsForScope(secretsTargetType, ssMeta);
          secretsTargetKey = nextOpts.length ? nextOpts[0].value : "";
          renderMain();
        },
      });
      scopeFg.appendChild(scopeSel);
      pickerGrid.appendChild(scopeFg);
    }

    const tgtFg = el("div", { className: "field-group" });
    tgtFg.appendChild(el("label", { className: "field-label" },
      isAdmin ? (secretsTargetType === "admin" ? "4. Admin Backend Service Token" : "4. Personal Credential Slot") : "3. Personal Credential Slot"));
    const tgtSel = buildChoicesSelect(targetOpts, secretsTargetKey, {
      id: "secretsTargetKeySelect",
      allowEmpty: false,
      onChange: function (val) {
        secretsTargetKey = val;
      },
    });
    tgtFg.appendChild(tgtSel);
    pickerGrid.appendChild(tgtFg);
    card.appendChild(pickerGrid);

    const mapBar = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap", marginTop: "8px" } });
    const mapBtn = el("button", {
      id: "btnMapAndHydrateSecret",
      type: "button",
      className: "btn btn-xs btn-ok",
      disabled: !secretsSelectedRef || !secretsTargetKey,
    }, isAdmin
      ? (secretsTargetType === "admin" ? "Map to Admin Token & Rehydrate Now" : "Save User Slot Mapping")
      : "Hydrate Selected Personal Slot");
    mapBtn.addEventListener("click", function () {
      runMapOrUnmapSecret({
        action: "map",
        targetType: secretsTargetType,
        targetKey: secretsTargetKey,
        secretRef: secretsSelectedRef,
        hydrateNow: true,
      });
    });
    mapBar.appendChild(mapBtn);
    mapBar.appendChild(el("span", {
      id: "secretsSelectedRefPreview",
      style: { fontSize: "10.5px", fontFamily: "var(--font-mono)", color: "var(--accent-soft)" },
    }, secretsSelectedRef ? ("Selected Vault Ref: " + secretsSelectedRef) : ""));
    card.appendChild(mapBar);

    // Step 3: Current Admin Backend Service API Tokens & Mapped User Slots Status Table
    if (isAdmin && Array.isArray(stData.admin_targets) && stData.admin_targets.length) {
      const importantKeys = new Set([
        "rf_api_token",
        "s1_api_token",
        "splunk_token",
        "splunk_password",
        "rf_llm_api_key",
        "gemini_api_key",
        "db_password",
      ]);
      const visibleTargets = stData.admin_targets.filter(function (t) {
        return t.mapped || t.vault_hydrated || t.configured || importantKeys.has(t.key);
      });
      const stWrap = el("div", { style: { marginTop: "10px", paddingTop: "8px", borderTop: "1px solid var(--border)" } });
      stWrap.appendChild(el("div", { style: { fontSize: "11px", fontWeight: "700", color: "var(--text-bright)", marginBottom: "6px" } },
        "Admin Backend Service API Token Posture"));
      const grid = el("div", { style: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: "6px" } });
      visibleTargets.forEach(function (t) {
        const chip = el("div", {
          style: {
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "6px",
            padding: "5px 8px",
            background: "var(--bg-surface)",
            border: "1px solid var(--border)",
            borderRadius: "4px",
          },
        });
        const leftInfo = el("div", { style: { minWidth: "0" } });
        leftInfo.appendChild(el("div", { style: { fontSize: "11px", fontWeight: "600", color: "var(--text-bright)" } }, t.label || t.key));
        leftInfo.appendChild(el("div", { style: { fontSize: "10px", fontFamily: "var(--font-mono)", color: "var(--text-muted)" } },
          t.key + (t.mapped_summary ? (" • " + t.mapped_summary) : "")));
        chip.appendChild(leftInfo);

        const rightInfo = el("div", { style: { display: "flex", alignItems: "center", gap: "4px", flexShrink: 0 } });
        let stCls = "admin-pill-badge";
        let stTxt = "UNSET";
        if (t.vault_hydrated) {
          stCls = "origin-badge origin-HYDRATED";
          stTxt = "HYDRATED";
        } else if (t.env_override) {
          stCls = "origin-badge origin-ENV";
          stTxt = "ENV";
        } else if (t.configured) {
          stCls = "readonly-badge";
          stTxt = String(t.source || "PROFILE").toUpperCase();
        } else if (t.mapped) {
          stCls = "sev-pill sev-Medium";
          stTxt = "MAPPED";
        }
        rightInfo.appendChild(el("span", { className: stCls, style: { fontSize: "9.5px", padding: "1px 5px" } }, stTxt));
        if (canResetKey(t.key) || t.vault_hydrated || (t.configured && !t.env_override)) {
          rightInfo.appendChild(createMiniResetBtn({
            label: "Reset",
            variant: "btn-warn",
            resetKey: t.key,
            title: "Clear saved/session key for " + t.key,
            onClick: function () { resetSettingsKeys([t.key]); },
          }));
        }
        if (t.mapped) {
          const unBtn = el("button", { type: "button", className: "btn btn-xs btn-danger", style: { padding: "1px 5px", fontSize: "9.5px" } }, "Unmap");
          unBtn.addEventListener("click", function () {
            runMapOrUnmapSecret({ action: "unmap", targetType: "admin", targetKey: t.key, hydrateNow: false });
          });
          rightInfo.appendChild(unBtn);
        }
        chip.appendChild(rightInfo);
        grid.appendChild(chip);
      });
      stWrap.appendChild(grid);
      card.appendChild(stWrap);
    }

    const mappedUserSlots = Array.isArray(stData.user_slots)
      ? stData.user_slots.filter(function (sl) { return sl.managed; })
      : [];
    if (isAdmin && mappedUserSlots.length) {
      const uWrap = el("div", { style: { marginTop: "8px", display: "flex", flexWrap: "wrap", gap: "6px", alignItems: "center" } });
      uWrap.appendChild(el("span", { style: { fontSize: "10.5px", color: "var(--text-muted)", fontWeight: "600" } }, "Mapped User PAM Slots:"));
      mappedUserSlots.forEach(function (sl) {
        (sl.fields || []).forEach(function (fld) {
          const fullSlotKey = sl.slot_key + ":" + fld;
          const chip = el("span", { className: "readonly-badge", style: { display: "inline-flex", alignItems: "center", gap: "5px" } });
          chip.appendChild(el("span", null, fullSlotKey));
          const xBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost", style: { padding: "0 4px", fontSize: "9.5px" }, title: "Unmap " + fullSlotKey }, "x");
          xBtn.addEventListener("click", function () {
            runMapOrUnmapSecret({ action: "unmap", targetType: "user", targetKey: fullSlotKey, hydrateNow: false });
          });
          chip.appendChild(xBtn);
          uWrap.appendChild(chip);
        });
      });
      card.appendChild(uWrap);
    }

    parentEl.appendChild(card);
  }

  async function applySettingsChanges(mode) {
    const edits = {};
    const allSettings = (snapshot && Array.isArray(snapshot.settings)) ? snapshot.settings : [];
    const byKey = new Map(allSettings.map(function (s) { return [s.key, s]; }));

    for (const [k, v] of dirtyEdits.entries()) {
      const spec = byKey.get(k);
      if (spec && spec.secret && String(v || "").trim() === "********") {
        continue;
      }
      if (k === "rf_llm_model") {
        edits[k] = normalizeModelName(v);
      } else {
        edits[k] = v;
      }
    }

    if (Object.keys(edits).length === 0) {
      if (activeCat === "ai_policy" && policyDirty) {
        await saveAiPolicy();
        return;
      }
      if (shell) shell.showToast("No unsaved setting edits to apply.");
      return;
    }

    const aiChanged = Object.keys(edits).some(isAiRelatedKey);
    try {
      const scopeMode = adminMountMode ? "admin" : "user";
      const body = mode === "SESSION"
        ? { session_overrides: edits, scope: scopeMode }
        : { settings: edits, profile: (snapshot && snapshot.active_profile) || undefined, scope: scopeMode };
      const res = await API.apiFetch("/api/settings", { method: "POST", body: body });
      snapshot = res;
      dirtyEdits.clear();
      secretsInlineCreds.clear();
      syncMultiInstancesDraftFromSnapshot();
      if (aiChanged) {
        aiDiscoveredByProvider.clear();
        aiModelsLoaded = false;
        aiManualModelMode = false;
        const effProv = getEffectiveAiProvider();
        const shouldProbe = Boolean(activeCat === "ai" && effProv);
        await loadAiModels({
          probe: shouldProbe,
          provider: effProv || undefined,
          userTriggered: false,
          skipPreRender: true,
          skipRender: true,
        });
      }
      if (shell) {
        shell.showToast(res.message || ("Saved " + Object.keys(edits).length + " setting(s) (" + mode + ")."));
      }
      API.broadcastSync("view_sync", { kind: "settings_updated", keys: Object.keys(edits) });
      window.dispatchEvent(new CustomEvent("soclens:settings_updated", { detail: { keys: Object.keys(edits) } }));
      await refreshStatusAndHealth();
      try {
        userProfileData = await API.apiFetch("/api/user/profile");
      } catch (_err) {}
      await refreshSecretsStatus();
      render();
    } catch (err) {
      if (shell) shell.showToast("Save failed: " + err.message);
    }
  }

  async function finalizeResetResponse(res, resetKeysList) {
    const resetSet = new Set(Array.isArray(resetKeysList) ? resetKeysList : []);
    snapshot = res;
    for (const rk of resetSet) {
      dirtyEdits.delete(rk);
      secretsInlineCreds.delete(rk);
      if (rk === "rf_llm_model") aiManualModelMode = false;
    }
    const mi = (snapshot && snapshot.multi_instances) ? snapshot.multi_instances : {};
    for (const miKey of MULTI_INSTANCE_KEYS) {
      if (resetSet.has(miKey) || !dirtyEdits.has(miKey)) {
        const src = Array.isArray(mi[miKey]) ? mi[miKey] : [];
        multiInstancesDraft[miKey] = src.map(function (item) {
          return Object.assign({}, item);
        });
      }
    }
    const aiChanged = Array.from(resetSet).some(isAiRelatedKey);
    if (aiChanged) {
      aiDiscoveredByProvider.clear();
      aiModelsLoaded = false;
      aiManualModelMode = false;
      const effProv = getEffectiveAiProvider();
      await loadAiModels({
        probe: Boolean(activeCat === "ai" && effProv),
        provider: effProv || undefined,
        userTriggered: false,
        skipPreRender: true,
        skipRender: true,
      });
    }
    if (shell) {
      shell.showToast((res && res.message) || ("Reset " + resetSet.size + " setting(s)."));
    }
    API.broadcastSync("view_sync", { kind: "settings_updated", keys: Array.from(resetSet) });
    window.dispatchEvent(new CustomEvent("soclens:settings_updated", { detail: { keys: Array.from(resetSet) } }));
    await refreshStatusAndHealth();
    try {
      userProfileData = await API.apiFetch("/api/user/profile");
    } catch (_err) {}
    await refreshSecretsStatus();
    updateDirtyBadges();
    render();
  }

  async function resetSettingsKeys(rawKeys, opts) {
    const o = opts || {};
    const uniqKeys = [];
    const seen = new Set();
    for (const rk of (Array.isArray(rawKeys) ? rawKeys : [rawKeys])) {
      const k = String(rk || "").trim();
      if (k && !seen.has(k)) {
        seen.add(k);
        uniqKeys.push(k);
      }
    }
    if (!uniqKeys.length && !o.category) return false;

    const serverKeys = uniqKeys.filter(canResetKey);
    const dirtyOnlyKeys = uniqKeys.filter(function (k) {
      return !canResetKey(k) && (dirtyEdits.has(k) || secretsInlineCreds.has(k));
    });

    if (!serverKeys.length && !o.category) {
      if (!dirtyOnlyKeys.length) {
        if (shell) shell.showToast("Already at default / unset state.");
        return false;
      }
      for (const dk of dirtyOnlyKeys) {
        dirtyEdits.delete(dk);
        secretsInlineCreds.delete(dk);
        if (dk === "rf_llm_model") aiManualModelMode = false;
      }
      syncMultiInstancesDraftFromSnapshot();
      updateDirtyBadges();
      renderMain();
      if (shell) shell.showToast("Discarded unsaved edit(s) for " + dirtyOnlyKeys.join(", ") + ".");
      return true;
    }

    if (shell && typeof shell.confirmDouble === "function" && !o.skipConfirm) {
      let title = o.title;
      let desc = o.description;
      let confirmLabel = o.confirmLabel || "Reset";
      if (serverKeys.length === 1 && !o.category) {
        const spec = getSettingSpecByKey(serverKeys[0]);
        const lbl = (spec && spec.label) || serverKeys[0];
        const defVal = spec && spec.default != null && String(spec.default) !== ""
          ? ("default ('" + spec.default + "')")
          : "unset";
        title = title || ("Reset " + lbl);
        desc = desc || (
          "Reset '" + lbl + "' (" + serverKeys[0] + ") to " + defVal +
          "? This clears any saved profile value, session/PAM override, and DB admin override." +
          (spec && spec.env_override ? (" Note: OS ENV override " + spec.env_override + " will remain active.") : "")
        );
        confirmLabel = o.confirmLabel || (spec && spec.secret ? "Clear Key" : "Reset Setting");
      } else {
        title = title || "Reset Settings Section";
        const preview = serverKeys.slice(0, 6).join(", ") + (serverKeys.length > 6 ? (" +" + (serverKeys.length - 6) + " more") : "");
        desc = desc || (
          "Reset " + serverKeys.length + " configured setting(s) back to defaults/unset" +
          (preview ? (" (" + preview + ")") : "") +
          "? Environment variables and built-in defaults will remain active."
        );
      }
      const ok = await shell.confirmDouble(title, desc, confirmLabel);
      if (!ok) return false;
    }

    try {
      const scopeMode = adminMountMode ? "admin" : "user";
      const body = {
        profile: (snapshot && snapshot.active_profile) || undefined,
        scope: scopeMode,
      };
      if (o.category && !o.explicitKeysOnly) {
        body.category = o.category;
      } else {
        body.keys = serverKeys;
      }
      const res = await API.apiFetch("/api/settings/reset", { method: "POST", body: body });
      const returnedKeys = Array.isArray(res && res.reset_keys) && res.reset_keys.length
        ? res.reset_keys
        : uniqKeys;
      await finalizeResetResponse(res, returnedKeys.concat(dirtyOnlyKeys));
      return true;
    } catch (err) {
      if (shell) shell.showToast("Reset failed: " + err.message);
      return false;
    }
  }

  async function resetCategoryLocation(catId, catLabel) {
    const allSettings = (snapshot && Array.isArray(snapshot.settings)) ? snapshot.settings : [];
    const catKeys = allSettings
      .filter(function (s) { return s && s.category === catId; })
      .map(function (s) { return s.key; });
    const resettable = catKeys.filter(function (k) {
      return canResetKey(k) || dirtyEdits.has(k);
    });
    if (!resettable.length) {
      if (shell) shell.showToast("No configured or modified settings to reset in " + (catLabel || catId) + ".");
      return false;
    }
    return resetSettingsKeys(resettable, {
      category: catId,
      title: "Reset Category: " + (catLabel || catId),
      confirmLabel: "Reset Category",
      description: "Reset all " + resettable.length + " configured/modified setting(s) in '" + (catLabel || catId) + "' (including any saved keys, session/PAM overrides, and DB overrides)?",
    });
  }

  async function resetMultiInstanceLocation(multiKey, inst, idx, fieldsList, opts) {
    const o = opts || {};
    const instId = String((inst && inst.id) || "");
    const miSaved = (snapshot && snapshot.multi_instances && Array.isArray(snapshot.multi_instances[multiKey]))
      ? snapshot.multi_instances[multiKey]
      : [];
    const savedInst = miSaved.find(function (x) { return x && x.id === instId; }) || null;
    const isSingleField = Array.isArray(fieldsList) && fieldsList.length === 1;
    const fldName = isSingleField ? fieldsList[0] : "";

    const DEFAULTS = {
      rf_additional_tokens: { api_token: "", base_url: "" },
      s1_instances: { console_url: "", api_token: "", account_id: "", site_id: "", verify_ssl: "", timeout: "30.0" },
      splunk_instances: { host: "", token: "", username: "", password: "", app: "SplunkEnterpriseSecuritySuite", verify_ssl: "false" },
    };
    const defMap = DEFAULTS[multiKey] || {};

    function applyDraftFieldReset(targetInst) {
      for (const fld of fieldsList) {
        if (fld === "label") {
          const pfx = multiKey === "rf_additional_tokens" ? "RF Token" : (multiKey === "s1_instances" ? "SentinelOne" : "Splunk");
          targetInst.label = pfx + " " + (idx + 2);
        } else if (fld === "enabled") {
          targetInst.enabled = true;
        } else {
          targetInst[fld] = Object.prototype.hasOwnProperty.call(defMap, fld) ? defMap[fld] : "";
          if (fld === "api_token" || fld === "token") targetInst.cred_configured = false;
          if (fld === "password") targetInst.pass_configured = false;
        }
      }
    }

    function isSavedFieldActive(sItem, fld) {
      if (!sItem) return false;
      if (fld === "api_token" || fld === "token") return Boolean(sItem.cred_configured);
      if (fld === "password") return Boolean(sItem.pass_configured);
      const cur = sItem[fld] != null ? String(sItem[fld]).trim() : "";
      const def = Object.prototype.hasOwnProperty.call(defMap, fld) ? String(defMap[fld]) : "";
      return Boolean(cur && cur !== def);
    }

    const needsServerReset = Boolean(
      savedInst && fieldsList.some(function (fld) { return isSavedFieldActive(savedInst, fld); })
    );

    if (!needsServerReset) {
      applyDraftFieldReset(inst);
      commitMultiInstancesEdit(multiKey);
      renderMain();
      if (shell) {
        shell.showToast(
          isSingleField
            ? ("Reset unsaved " + fldName + " on " + (inst.label || instId) + ".")
            : ("Reset unsaved fields on " + (inst.label || instId) + ".")
        );
      }
      return true;
    }

    if (shell && typeof shell.confirmDouble === "function" && !o.skipConfirm) {
      const lbl = (inst && inst.label) || instId;
      const title = o.title || (isSingleField ? ("Reset " + lbl + " — " + fldName) : ("Reset Instance Fields: " + lbl));
      const desc = o.description || (
        isSingleField
          ? ("Reset '" + fldName + "' on '" + lbl + "' back to default/unset?")
          : ("Reset all configurable fields and credentials on '" + lbl + "' back to defaults/unset (keeping the instance slot)?")
      );
      const ok = await shell.confirmDouble(title, desc, o.confirmLabel || "Reset");
      if (!ok) return false;
    }

    try {
      const scopeMode = adminMountMode ? "admin" : "user";
      const hadDirtyMulti = dirtyEdits.has(multiKey);
      const res = await API.apiFetch("/api/settings/reset", {
        method: "POST",
        body: {
          multi_instance: { key: multiKey, instance_id: instId, fields: fieldsList },
          profile: (snapshot && snapshot.active_profile) || undefined,
          scope: scopeMode,
        },
      });
      snapshot = res;
      if (hadDirtyMulti) {
        applyDraftFieldReset(inst);
        commitMultiInstancesEdit(multiKey);
      } else {
        dirtyEdits.delete(multiKey);
        syncMultiInstancesDraftFromSnapshot();
      }
      if (shell) shell.showToast((res && res.message) || "Updated multi-instance settings.");
      API.broadcastSync("view_sync", { kind: "settings_updated", keys: [multiKey] });
      window.dispatchEvent(new CustomEvent("soclens:settings_updated", { detail: { keys: [multiKey] } }));
      await refreshStatusAndHealth();
      try {
        userProfileData = await API.apiFetch("/api/user/profile");
      } catch (_err) {}
      await refreshSecretsStatus();
      updateDirtyBadges();
      render();
      return true;
    } catch (err) {
      if (shell) shell.showToast("Reset instance field failed: " + err.message);
      return false;
    }
  }

  async function refreshStatusAndHealth() {
    try {
      const [st, h] = await Promise.allSettled([
        API.apiFetch("/api/status"),
        API.apiFetch("/api/settings/health"),
      ]);
      if (st.status === "fulfilled" && st.value && shell) {
        shell.applyStatusPayload(st.value);
      }
      if (h.status === "fulfilled" && h.value) {
        healthData = h.value;
      }
    } catch (_err) {}
  }

  async function switchProfile(profileName, createNew) {
    if (!profileName) return;
    try {
      const res = await API.apiFetch("/api/settings/profiles/activate", {
        method: "POST",
        body: { profile: profileName, create: Boolean(createNew) },
      });
      snapshot = res;
      dirtyEdits.clear();
      syncMultiInstancesDraftFromSnapshot();
      showCreateProfile = false;
      await refreshStatusAndHealth();
      API.broadcastSync("view_sync", {
        kind: "profile_switched",
        profile_name: (res && res.active_profile) || profileName,
      });
      try {
        userProfileData = await API.apiFetch("/api/user/profile");
      } catch (_err) {}
      render();
      if (shell) shell.showToast("Active profile: " + (res.active_profile || profileName));
    } catch (err) {
      if (shell) shell.showToast("Profile switch failed: " + err.message);
    }
  }

  async function clearActiveProfile() {
    const prof = (snapshot && snapshot.active_profile) || "default";
    if (shell) {
      const ok = await shell.confirmDouble(
        "Clear Profile Settings (" + prof + ")",
        "Remove all saved keys from profile '" + prof + "'? Environment variables and defaults will remain active.",
        "Clear Profile"
      );
      if (!ok) return;
    }
    try {
      const res = await API.apiFetch("/api/settings/profiles/clear", {
        method: "POST",
        body: { profile: prof },
      });
      snapshot = res;
      dirtyEdits.clear();
      syncMultiInstancesDraftFromSnapshot();
      await refreshStatusAndHealth();
      API.broadcastSync("view_sync", {
        kind: "profile_switched",
        action: "cleared",
        profile_name: (res && res.active_profile) || prof,
      });
      try {
        userProfileData = await API.apiFetch("/api/user/profile");
      } catch (_err) {}
      render();
      if (shell) shell.showToast("Cleared saved settings in profile '" + prof + "'.");
    } catch (err) {
      if (shell) shell.showToast("Clear profile failed: " + err.message);
    }
  }

  async function deleteActiveProfile() {
    const prof = (snapshot && snapshot.active_profile) || "default";
    if (prof === "default") {
      if (shell) shell.showToast("Cannot delete the built-in 'default' profile.");
      return;
    }
    if (shell) {
      const ok = await shell.confirmDouble(
        "Delete Profile (" + prof + ")",
        "Permanently delete settings profile '" + prof + "' and revert to 'default'?",
        "Delete Profile"
      );
      if (!ok) return;
    }
    try {
      const res = await API.apiFetch("/api/settings/profiles/delete", {
        method: "POST",
        body: { profile: prof },
      });
      snapshot = res;
      dirtyEdits.clear();
      syncMultiInstancesDraftFromSnapshot();
      await refreshStatusAndHealth();
      API.broadcastSync("view_sync", {
        kind: "profile_switched",
        profile_name: (res && res.active_profile) || "default",
      });
      try {
        userProfileData = await API.apiFetch("/api/user/profile");
      } catch (_err) {}
      render();
      if (shell) shell.showToast("Deleted profile '" + prof + "'.");
    } catch (err) {
      if (shell) shell.showToast("Delete profile failed: " + err.message);
    }
  }

  async function lockStore() {
    try {
      const res = await API.apiFetch("/api/settings/lock", { method: "POST", body: {} });
      snapshot = res;
      showUnlockPrompt = true;
      dirtyEdits.clear();
      render();
      if (shell) shell.showToast("Settings store locked in process memory.");
    } catch (err) {
      if (shell) shell.showToast("Lock failed: " + err.message);
    }
  }

  async function unlockStore(passphrase) {
    try {
      const res = await API.apiFetch("/api/settings/unlock", {
        method: "POST",
        body: { passphrase: passphrase || "" },
      });
      snapshot = res;
      showUnlockPrompt = false;
      await refreshStatusAndHealth();
      try {
        userProfileData = await API.apiFetch("/api/user/profile");
      } catch (_err) {}
      render();
      if (shell) shell.showToast("Settings store unlocked.");
    } catch (err) {
      if (shell) shell.showToast("Unlock failed: " + err.message);
    }
  }

  async function testDatabaseFromForm() {
    const allSettings = (snapshot && Array.isArray(snapshot.settings)) ? snapshot.settings : [];
    const payload = {};
    for (const s of allSettings) {
      if (s.category !== "database") continue;
      const val = dirtyEdits.has(s.key) ? dirtyEdits.get(s.key) : (s.secret ? "" : s.value);
      if (val === undefined || val === null) continue;
      const strVal = String(val).trim();
      if (!strVal || (s.secret && strVal === "********")) continue;
      payload[s.key] = strVal;
    }
    try {
      const res = await API.apiFetch("/api/settings/test-db", { method: "POST", body: payload });
      lastDbTestResult = res;
      renderMain();
      if (shell) {
        shell.showToast(res.ok
          ? ("DB check passed (" + (res.dialect || "db") + (res.version ? " " + res.version : "") + ")")
          : ("DB check failed: " + (res.error || "error")));
      }
    } catch (err) {
      lastDbTestResult = { ok: false, error: err.message };
      renderMain();
      if (shell) shell.showToast("DB test error: " + err.message);
    }
  }

  async function syncEsSchemaNow() {
    try {
      const instIds = ["primary"];
      let configuredInsts = [];
      if (dirtyEdits.has("splunk_instances")) {
        try {
          const parsedInsts = JSON.parse(String(dirtyEdits.get("splunk_instances") || "[]"));
          if (Array.isArray(parsedInsts)) configuredInsts = parsedInsts;
        } catch (_ignored) {}
      } else if (multiInstancesDraft && Array.isArray(multiInstancesDraft.splunk_instances) && multiInstancesDraft.splunk_instances.length > 0) {
        configuredInsts = multiInstancesDraft.splunk_instances;
      } else if (snapshot && snapshot.multi_instances && Array.isArray(snapshot.multi_instances.splunk_instances)) {
        configuredInsts = snapshot.multi_instances.splunk_instances;
      }
      configuredInsts.forEach(function (it, idx) {
        if (!it || it.enabled === false) return;
        const cid = String(it.id || ("splunk-" + (idx + 2))).trim();
        if (cid && instIds.indexOf(cid) === -1) instIds.push(cid);
      });
      if (userProfileData && userProfileData.slots && Array.isArray(userProfileData.slots.splunk)) {
        userProfileData.slots.splunk.forEach(function (sl) {
          if (!sl || sl.enabled === false) return;
          const cid = String(sl.instance_id || "").trim();
          if (cid && instIds.indexOf(cid) === -1) instIds.push(cid);
        });
      }

      const notes = [];
      let anyError = false;
      for (let i = 0; i < instIds.length; i += 1) {
        const cid = instIds[i];
        const path = "/api/splunk-es/closing-schema?refresh=1" + (cid !== "primary" ? ("&instance_id=" + encodeURIComponent(cid)) : "");
        const res = await API.apiFetch(path) || {};
        const statuses = Array.isArray(res.statuses) ? res.statuses : [];
        const dispositions = Array.isArray(res.dispositions) ? res.dispositions : [];
        const users = Array.isArray(res.users) ? res.users : [];
        if (i === 0 && users.length > 0) {
          esUsersCache = users;
        } else if (users.length > 0 && esUsersCache.length === 0) {
          esUsersCache = users;
        }
        const customCnt = statuses.filter(function (st) { return st && (st.is_custom || st.isCustom); }).length;
        const preview = statuses.slice(0, 10).map(function (st) {
          if (!st) return "";
          const codeTxt = st.code != null ? st.code : (st.value != null ? st.value : "");
          return String(st.label || codeTxt || "") + (codeTxt !== "" ? (" (" + String(codeTxt) + ")") : "");
        }).filter(Boolean).join(", ");
        const srcTag = String(res.source || "fallback");
        const prefix = instIds.length > 1 ? ("[" + String(res.instance_label || cid) + "] ") : "";
        if (srcTag !== "live") {
          anyError = true;
          notes.push(
            prefix + "FALLBACK defaults only (" + statuses.length + " statuses, " + dispositions.length + " dispositions" +
            (res.error ? (": " + String(res.error)) : "") + ")."
          );
        } else {
          const epShort = String(res.endpoint || "").split("?")[0].split("/").pop() || "live";
          notes.push(
            prefix + "Synced " + statuses.length + " ES status(es) (" + customCnt + " custom), " +
            dispositions.length + " disposition(s), " + users.length + " user(s) [" + epShort + "]" +
            (preview ? (": " + preview) : ".")
          );
        }
      }
      lastEsSchemaNote = (anyError ? "ES schema sync incomplete — " : "") + notes.join(" | ");
      renderMain();
      if (shell) shell.showToast(lastEsSchemaNote);
    } catch (err) {
      lastEsSchemaNote = "ES schema sync failed: " + ((err && err.message) ? err.message : String(err));
      renderMain();
      if (shell) shell.showToast(lastEsSchemaNote);
    }
  }

  async function saveAiPolicy() {
    if (!policyDraft) return;
    try {
      const payload = {
        background_triage_enabled: Boolean(policyDraft.background_triage_enabled),
        auto_env_discovery_enabled: Boolean(policyDraft.auto_env_discovery_enabled),
        auto_splunk_learning_enabled: Boolean(policyDraft.auto_splunk_learning_enabled),
        auto_s1_learning_enabled: Boolean(policyDraft.auto_s1_learning_enabled),
        env_tenant_fields: Array.isArray(policyDraft.env_tenant_fields) ? policyDraft.env_tenant_fields : undefined,
        cross_search_enabled: Boolean(policyDraft.cross_search_enabled),
        splunk_search_enabled: Boolean(policyDraft.splunk_search_enabled),
        splunk_es_enabled: Boolean(policyDraft.splunk_es_enabled),
        sentinelone_enabled: Boolean(policyDraft.sentinelone_enabled),
        recorded_future_enabled: Boolean(policyDraft.recorded_future_enabled),
        watchlists_osint_enabled: Boolean(policyDraft.watchlists_osint_enabled),
        local_db_enabled: Boolean(policyDraft.local_db_enabled),
        disabled_tools: Array.isArray(policyDraft.disabled_tools) ? policyDraft.disabled_tools : [],
        max_tool_steps: Math.max(1, Math.min(500, Number(policyDraft.max_tool_steps) || 25)),
        max_identical_tool_calls: Math.max(1, Math.min(50, Number(policyDraft.max_identical_tool_calls) || 3)),
        max_same_tool_failures: Math.max(1, Math.min(100, Number(policyDraft.max_same_tool_failures) || 4)),
        ai_kill_switch_active: Boolean(policyDraft.ai_kill_switch_active),
        kill_switch_visible: Boolean(policyDraft.kill_switch_visible),
        kill_switch_confirm_engage: Boolean(policyDraft.kill_switch_confirm_engage),
        kill_switch_confirm_resume: Boolean(policyDraft.kill_switch_confirm_resume),
        kill_switch_persist_across_restarts: Boolean(policyDraft.kill_switch_persist_across_restarts),
        kill_switch_label: String(policyDraft.kill_switch_label || "AI Kill Switch"),
        kill_switch_hotkey: String(policyDraft.kill_switch_hotkey || "f12"),
        learning_mode: policyDraft.learning_mode === "auto" ? "auto" : "manual",
      };
      const res = await API.apiFetch("/api/ai/policy", { method: "POST", body: payload });
      policyData = res;
      policyDraft = clonePolicy(res.policy);
      policyDirty = false;
      API.broadcastSync("view_sync", { kind: "ai_policy_updated" });
      await refreshStatusAndHealth();
      try {
        userProfileData = await API.apiFetch("/api/user/profile");
      } catch (_err) {}
      render();
      if (shell) shell.showToast("AI Policy & 32-tool allowlist saved.");
    } catch (err) {
      if (shell) shell.showToast("Failed to save AI Policy: " + err.message);
    }
  }

  async function approvePendingKnowledge(entryId) {
    try {
      await API.apiFetch("/api/knowledge/" + encodeURIComponent(entryId) + "/approve", {
        method: "POST",
        body: { actor: "settings-policy-ui" },
      });
      const res = await API.apiFetch("/api/knowledge?status=pending&limit=50");
      pendingKnowledge = Array.isArray(res.entries) ? res.entries : [];
      API.broadcastSync("view_sync", { kind: "knowledge_updated" });
      await refreshStatusAndHealth();
      renderMain();
      if (shell) shell.showToast("Approved pending knowledge entry.");
    } catch (err) {
      if (shell) shell.showToast("Approve failed: " + err.message);
    }
  }

  async function deletePendingKnowledge(entry) {
    if (shell) {
      const ok = await shell.confirmDouble(
        "Delete Knowledge Entry (" + entry.id + ")",
        "Delete pending knowledge item '" + (entry.title || entry.id) + "'?",
        "Delete Entry"
      );
      if (!ok) return;
    }
    try {
      await API.apiFetch("/api/knowledge/" + encodeURIComponent(entry.id), {
        method: "DELETE",
      });
      const res = await API.apiFetch("/api/knowledge?status=pending&limit=50");
      pendingKnowledge = Array.isArray(res.entries) ? res.entries : [];
      API.broadcastSync("view_sync", { kind: "knowledge_updated" });
      await refreshStatusAndHealth();
      renderMain();
      if (shell) shell.showToast("Deleted knowledge entry.");
    } catch (err) {
      if (shell) shell.showToast("Delete failed: " + err.message);
    }
  }

  function buildHealthMenu(svc) {
    return {
      title: "Health: " + (svc.label || svc.id),
      items: [
        {
          label: "Jump to Matching Settings Category",
          leftParity: true,
          onClick: function () {
            const cat = svc.id === "splunk_es" ? "splunk" : svc.id;
            activeCat = cat;
            searchQuery = "";
            const inp = document.getElementById("settingsSearch");
            if (inp) inp.value = "";
            render();
          },
        },
        {
          label: "Probe All Services Live (?probe=1)",
          onClick: function () { refreshHealthOnly(true); },
        },
        { separator: true },
        {
          label: "Copy Health Diagnostic JSON",
          onClick: function () {
            if (shell) shell.copyText(JSON.stringify(svc, null, 2));
          },
        },
      ],
    };
  }

  function buildSettingRowMenu(item) {
    const envPrimary = Array.isArray(item.env_vars) && item.env_vars.length ? item.env_vars[0] : item.key.toUpperCase();
    const items = [
      {
        label: "Copy Setting Key (" + item.key + ")",
        leftParity: true,
        onClick: function () { if (shell) shell.copyText(item.key); },
      },
      {
        label: "Copy ENV Export Line",
        onClick: function () {
          const val = item.secret ? "<REDACTED>" : getSettingCurrentValue(item);
          if (shell) shell.copyText("export " + envPrimary + "=" + JSON.stringify(val));
        },
      },
      { separator: true },
      {
        label: "Reset Unsaved Edit",
        disabled: !dirtyEdits.has(item.key),
        onClick: function () {
          dirtyEdits.delete(item.key);
          if (item.key === "rf_llm_model") aiManualModelMode = false;
          updateDirtyBadges();
          renderMain();
        },
      },
      {
        label: item.secret ? "Clear Key / Reset Setting" : "Reset to Default / Unset",
        disabled: !canResetSetting(item),
        onClick: function () {
          resetSettingsKeys([item.key]);
        },
      },
    ];
    if (item.secret) {
      items.push({
        label: "Hydrate Secrets from PAM / Vault",
        onClick: function () { hydrateVaultSecrets(); },
      });
    }
    return { title: "Setting: " + item.key, items: items };
  }

  function buildToolCardMenu(toolName, isEnabled) {
    const group = TOOL_GROUPS[toolName] || "readonly";
    return {
      title: "Tool: " + toolName,
      items: [
        {
          label: isEnabled ? "Disable Tool in AI Policy" : "Enable Tool in AI Policy",
          leftParity: true,
          onClick: function () {
            toggleToolInDraft(toolName, !isEnabled);
          },
        },
        {
          label: "Stage Tool Inquiry in AI Threat Hunt (Alt+1)",
          onClick: function () {
            if (shell) {
              shell.switchView("free-chat", {
                prompt: "Explain and demonstrate how tool '" + toolName + "' (" + group + ") is used safely in SOCLens.",
              });
            }
          },
        },
        {
          label: "Inspect Tool Calls in Forensic Logs (Alt+5)",
          onClick: function () {
            if (shell) shell.switchView("logs", { search: toolName, stream: "AI_AUDIT" });
          },
        },
        { separator: true },
        {
          label: "Copy Tool Name",
          onClick: function () { if (shell) shell.copyText(toolName); },
        },
      ],
    };
  }

  function toggleToolInDraft(toolName, enabled) {
    if (!policyDraft) return;
    const set = new Set(Array.isArray(policyDraft.disabled_tools) ? policyDraft.disabled_tools : []);
    if (enabled) set.delete(toolName);
    else set.add(toolName);
    policyDraft.disabled_tools = Array.from(set).sort();
    policyDirty = true;
    updateDirtyBadges();
    renderMain();
  }

  function renderHealthStrip() {
    const strip = document.getElementById("connHealthStrip");
    if (!strip) return;
    strip.innerHTML = "";
    const curStatus = (shell && typeof shell.getState === "function" && shell.getState().status) || {};
    if (curStatus.mock_isolation_active) {
      const mBanner = el("div", {
        className: "conn-card",
        style: { gridColumn: "1 / -1", borderColor: "rgba(16,185,129,.45)", background: "rgba(16,185,129,.08)" },
      });
      const mLeft = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
      mLeft.appendChild(el("span", { className: "dot" }));
      mLeft.appendChild(el("strong", { style: { color: "#34d399" } }, "MOCK RF & S1 LAB ACTIVE"));
      mLeft.appendChild(el("span", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "SOCLens & AI are isolated to synthetic localhost endpoints and cannot see real DB records."));
      const mBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Open Mock Lab →");
      mBtn.addEventListener("click", function () {
        if (shell && typeof shell.pivotTo === "function") shell.pivotTo("admin", { subtab: "mock_lab" });
      });
      mBanner.appendChild(mLeft);
      mBanner.appendChild(mBtn);
      strip.appendChild(mBanner);
    }
    const services = (healthData && Array.isArray(healthData.services)) ? healthData.services : [];
    if (!services.length) {
      for (const fallbackId of ["recorded_future", "splunk", "splunk_es", "sentinelone", "database", "ai"]) {
        const card = el("div", { className: "conn-card" });
        card.appendChild(el("span", { style: { color: "var(--text-dim)" } }, fallbackId + ": loading..."));
        strip.appendChild(card);
      }
      return;
    }

    for (const svc of services) {
      const card = el("div", { className: "conn-card", title: "Right-click or click ⋯ for service actions" });
      const left = el("div", { style: { display: "flex", flexDirection: "column", gap: "2px", minWidth: "0", flex: "1 1 auto" } });
      const topRow = el("div", { style: { display: "flex", alignItems: "center", gap: "5px" } });

      const dot = el("span", { className: "dot" });
      if (svc.denied || svc.status === "error" || svc.status === "denied") {
        dot.classList.add("danger");
      } else if (!svc.ok || svc.status === "unconfigured") {
        dot.classList.add("warn");
      }
      topRow.appendChild(dot);

      const lbl = el("strong", {
        style: { color: "var(--text-bright)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" },
      }, svc.label || svc.id);
      topRow.appendChild(lbl);

      if (svc.denied) {
        const codeTxt = svc.denial_status_code ? ("HTTP " + svc.denial_status_code) : "DENIED";
        topRow.appendChild(el("span", {
          className: "sev-pill sev-Critical",
          title: svc.denial_reason || "API access denied",
        }, codeTxt));
      }
      left.appendChild(topRow);

      const detailTxt = svc.error ? svc.error : (svc.detail || svc.status || "");
      left.appendChild(el("span", {
        style: { fontSize: "10px", color: svc.denied ? "var(--danger-bright)" : "var(--text-dim)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" },
        title: detailTxt,
      }, detailTxt));

      const right = el("div", { style: { display: "flex", alignItems: "center", gap: "4px", flexShrink: "0" } });
      const latTxt = svc.latency_ms ? (svc.latency_ms + "ms") : (svc.configured ? "cfg" : "unset");
      right.appendChild(el("span", {
        style: { fontFamily: "var(--font-mono)", fontSize: "10px", color: svc.ok ? "var(--ok-bright)" : "var(--text-muted)" },
      }, latTxt));
      if (Ctx) {
        right.appendChild(Ctx.createParityButton(function () { return buildHealthMenu(svc); }));
        Ctx.attachContextTrigger(card, function () { return buildHealthMenu(svc); });
      }

      card.appendChild(left);
      card.appendChild(right);
      strip.appendChild(card);
    }
  }

  function renderSidebar() {
    const nav = document.getElementById("settingsCategoryNav");
    if (!nav) return;
    nav.innerHTML = "";

    const cats = (snapshot && Array.isArray(snapshot.categories)) ? snapshot.categories : [];

    if (!adminMountMode) {
      const upBtn = el("button", {
        type: "button",
        className: "s-cat-btn" + (activeCat === "user_credentials" && !searchQuery ? " active" : ""),
      });
      const alertCnt = (userProfileData && Array.isArray(userProfileData.expiring_alerts)) ? userProfileData.expiring_alerts.length : 0;
      upBtn.appendChild(el("span", null, "0. User Profile & API Keys"));
      if (alertCnt > 0) {
        upBtn.appendChild(el("span", { className: "sev-pill sev-High" }, alertCnt + " Expiring"));
      }
      upBtn.addEventListener("click", function () {
        activeCat = "user_credentials";
        searchQuery = "";
        const sInp = document.getElementById("settingsSearch");
        if (sInp) sInp.value = "";
        renderSidebar();
        renderMain();
      });
      nav.appendChild(upBtn);
    }

    cats.forEach(function (c, idx) {
      const btn = el("button", {
        type: "button",
        className: "s-cat-btn" + (activeCat === c.id && !searchQuery ? " active" : ""),
      });
      btn.appendChild(el("span", null, (idx + 1) + ". " + c.label));
      btn.addEventListener("click", function () {
        activeCat = c.id;
        searchQuery = "";
        const sInp = document.getElementById("settingsSearch");
        if (sInp) sInp.value = "";
        renderSidebar();
        renderMain();
      });
      nav.appendChild(btn);
    });

    if (!adminMountMode) {
      const appBtn = el("button", {
        type: "button",
        className: "s-cat-btn" + (activeCat === "appearance" && !searchQuery ? " active" : ""),
      });
      appBtn.appendChild(el("span", null, (cats.length + 1) + ". Appearance & Theme"));
      appBtn.addEventListener("click", function () {
        activeCat = "appearance";
        searchQuery = "";
        const sInp = document.getElementById("settingsSearch");
        if (sInp) sInp.value = "";
        renderSidebar();
        renderMain();
      });
      nav.appendChild(appBtn);
    }
  }

  function renderUserProfileAndCredentialsPanel(container) {
    const data = userProfileData || {
      analyst_id: "",
      user_unlocked: false,
      password_configured: false,
      min_user_password_length: 12,
      profile: { analyst_id: "", display_name: "", splunk_es_user: "", token_expiry_warn_days: 14 },
      slots: { sentinelone: [], splunk: [], recorded_future: [] },
      expiring_alerts: [],
    };
    const prof = data.profile || {};
    const unlocked = Boolean(data.user_unlocked);
    const runtimeUnlocked = Boolean(data.runtime_user_unlocked);
    const pwConfigured = Boolean(data.password_configured);
    const knownProfiles = Array.isArray(data.known_user_profiles) ? data.known_user_profiles : [];
    const otherProfileCreds = Array.isArray(data.other_profiles_with_credentials) ? data.other_profiles_with_credentials : [];

    function syncShellUserStatus(d) {
      if (!shell || typeof shell.applyStatusPayload !== "function" || !d || typeof d !== "object") return;
      shell.applyStatusPayload({
        user_unlocked: Boolean(d.user_unlocked),
        user_analyst_id: d.analyst_id || "",
        runtime_user_unlocked: Boolean(d.runtime_user_unlocked),
        runtime_user_analyst_id: d.runtime_user_analyst_id || "",
        any_user_password_configured: Boolean(d.any_user_password_configured),
        known_user_profiles: Array.isArray(d.known_user_profiles) ? d.known_user_profiles : knownProfiles,
        personal_credentials_active: d.personal_credentials_active || {},
      });
      try {
        window.dispatchEvent(new CustomEvent("soclens:user_unlocked", { detail: d }));
      } catch (_err) {}
    }

    async function refreshUserPanel(toastMsg) {
      try {
        userProfileData = await API.apiFetch("/api/user/profile");
        syncShellUserStatus(userProfileData);
        if (toastMsg && shell) shell.showToast(toastMsg);
      } catch (err) {
        if (shell) shell.showToast("Refresh failed: " + err.message);
      }
      renderSidebar();
      renderMain();
    }

    if (Array.isArray(data.expiring_alerts) && data.expiring_alerts.length > 0) {
      const alertBanner = el("div", { className: "guardrail-s1-banner", style: { marginBottom: "10px" } });
      alertBanner.appendChild(el("strong", { style: { color: "var(--warn-bright)" } },
        "Personal API Token Expiration Warning (" + data.expiring_alerts.length + ")"));
      const msgParts = data.expiring_alerts.map(function (a) {
        return a.service + " (" + a.instance_id + "): " + (a.expiry_status === "expired" ? "EXPIRED" : ("expires in " + a.days_until_expiry + "d (" + a.expires_at_iso + ")"));
      });
      alertBanner.appendChild(el("div", { style: { fontSize: "11.5px", color: "var(--text-muted)", marginTop: "4px" } }, msgParts.join(" • ")));
      container.appendChild(alertBanner);
    }

    // 1. Individual User Password & Lock/Unlock
    const authCard = el("div", { className: "es-context-card", style: { marginBottom: "12px" } });
    const authHead = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    authHead.appendChild(el("strong", { style: { color: "var(--warn-bright)" } }, "Individual User Password & Credential Vault"));
    const authBadge = el("span", {
      className: unlocked ? "readonly-badge" : (pwConfigured ? "sev-pill sev-High" : "sev-pill sev-Medium"),
    }, unlocked ? ("UNLOCKED: " + (data.analyst_id || "user")) : (pwConfigured ? "LOCKED" : "PASSWORD NOT SET"));
    authHead.appendChild(authBadge);
    authCard.appendChild(authHead);
    authCard.appendChild(el("div", { style: { fontSize: "11.5px", color: "var(--text-muted)", marginTop: "4px" } },
      "Your personal S1, Splunk, and RF API tokens are encrypted with a key derived from your individual user password and stored in the database for seamless rehydration."));

    if (unlocked) {
      const lockRow = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", marginTop: "8px", flexWrap: "wrap" } });
      const lockBtn = el("button", { type: "button", className: "btn btn-xs btn-warn" }, "Lock User Session");
      lockBtn.addEventListener("click", async function () {
        try {
          userProfileData = await API.apiFetch("/api/user/auth/lock", { method: "POST", body: {} });
          syncShellUserStatus(userProfileData);
          if (shell) shell.showToast("User session locked; personal credentials cleared from memory.");
          renderSidebar();
          renderMain();
        } catch (err) {
          if (shell) shell.showToast("Lock failed: " + err.message);
        }
      });
      lockRow.appendChild(lockBtn);
      authCard.appendChild(lockRow);
    } else {
      const lockedWarn = el("div", {
        className: "guardrail-s1-banner",
        style: { marginTop: "8px", borderColor: "rgba(210,153,34,.55)", background: "rgba(210,153,34,.10)" },
      });
      lockedWarn.appendChild(el("div", { style: { fontSize: "11.5px", color: "var(--warn-bright)", fontWeight: 700 } },
        runtimeUnlocked
          ? ("Runtime unlocked as '" + (data.runtime_user_analyst_id || data.analyst_id || "") + "', but this browser session is locked for credential editing.")
          : "PERSONAL KEYS LOCKED IN MEMORY — Keys saved in DB are encrypted and will NOT work for Assign to Self, Notes, or Closing until you unlock below for this session."));
      authCard.appendChild(lockedWarn);

      if (knownProfiles.length > 0) {
        const chipRow = el("div", { style: { display: "flex", gap: "6px", alignItems: "center", marginTop: "8px", flexWrap: "wrap" } });
        chipRow.appendChild(el("span", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "DB User Profiles:"));
        for (const kp of knownProfiles) {
          const aidTxt = String(kp.analyst_id || "");
          const chipBtn = el("button", {
            type: "button",
            className: "btn btn-xs btn-ghost",
            style: aidTxt.toLowerCase() === String(data.analyst_id || "").toLowerCase() ? { borderColor: "var(--accent)", color: "var(--text-bright)" } : {},
          }, aidTxt + (kp.display_name ? (" (" + kp.display_name + ")") : ""));
          chipBtn.addEventListener("click", function () {
            const idEl = document.getElementById("userUnlockIdInp");
            const pwEl = document.getElementById("userUnlockPwInp");
            if (idEl) idEl.value = aidTxt;
            if (pwEl) pwEl.focus();
          });
          chipRow.appendChild(chipBtn);
        }
        authCard.appendChild(chipRow);
      }

      const unlockRow = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", marginTop: "8px", flexWrap: "wrap" } });
      const uIdInp = el("input", { id: "userUnlockIdInp", type: "text", className: "input", style: { width: "170px" }, placeholder: "Analyst ID", value: data.analyst_id || "" });
      const uPwInp = el("input", { id: "userUnlockPwInp", type: "password", className: "input", style: { width: "210px" }, placeholder: "User password...", autocomplete: "current-password" });
      const uBtn = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Unlock & Activate Personal Keys");
      async function submitInlineUnlock() {
        try {
          userProfileData = await API.apiFetch("/api/user/auth/unlock", {
            method: "POST",
            body: { analyst_id: uIdInp.value.trim(), password: uPwInp.value },
          });
          syncShellUserStatus(userProfileData);
          if (shell) shell.showToast("User unlocked and personal credentials rehydrated.");
          renderSidebar();
          renderMain();
        } catch (err) {
          if (shell) shell.showToast("Unlock failed: " + err.message);
        }
      }
      uBtn.addEventListener("click", submitInlineUnlock);
      uPwInp.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") {
          ev.preventDefault();
          submitInlineUnlock();
        }
      });
      unlockRow.appendChild(uIdInp);
      unlockRow.appendChild(uPwInp);
      unlockRow.appendChild(uBtn);
      authCard.appendChild(unlockRow);
    }

    if (otherProfileCreds.length > 0) {
      const otherNote = el("div", {
        style: { marginTop: "8px", padding: "7px 9px", borderRadius: "6px", border: "1px solid rgba(88,166,255,.35)", background: "rgba(88,166,255,.08)", fontSize: "11px", color: "var(--accent-soft)" },
      },
        "Stored personal credentials also exist in other settings profile(s): " +
        otherProfileCreds.map(function (p) { return "'" + p.profile_name + "' (" + p.count + " slot(s))"; }).join(", ") +
        " — current active profile is '" + (data.profile_name || "default") + "'."
      );
      authCard.appendChild(otherNote);
    }

    const setPwRow = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", marginTop: "8px", flexWrap: "wrap" } });
    const pwAidInp = el("input", { type: "text", className: "input", style: { width: "150px" }, placeholder: "Analyst ID", value: data.analyst_id || "" });
    const curPwInp = pwConfigured ? el("input", { type: "password", className: "input", style: { width: "160px" }, placeholder: "Current password" }) : null;
    const newPw1 = el("input", { type: "password", className: "input", style: { width: "185px" }, placeholder: "New password (min 12 chars)", autocomplete: "new-password" });
    const newPw2 = el("input", { type: "password", className: "input", style: { width: "165px" }, placeholder: "Confirm password", autocomplete: "new-password" });
    const setPwBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, pwConfigured ? "Rotate User Password" : "Create User Password");
    setPwBtn.addEventListener("click", async function () {
      if (newPw1.value !== newPw2.value) {
        if (shell) shell.showToast("User passwords do not match.");
        return;
      }
      try {
        const body = {
          analyst_id: pwAidInp.value.trim(),
          password: newPw1.value,
          confirm_password: newPw2.value,
        };
        if (curPwInp) body.current_password = curPwInp.value;
        userProfileData = await API.apiFetch("/api/user/auth/setup", { method: "POST", body: body });
        syncShellUserStatus(userProfileData);
        if (shell) shell.showToast("User password saved and unlocked.");
        renderSidebar();
        renderMain();
      } catch (err) {
        if (shell) shell.showToast("Password setup failed: " + err.message);
      }
    });
    setPwRow.appendChild(pwAidInp);
    if (curPwInp) setPwRow.appendChild(curPwInp);
    setPwRow.appendChild(newPw1);
    setPwRow.appendChild(newPw2);
    setPwRow.appendChild(setPwBtn);
    authCard.appendChild(setPwRow);
    container.appendChild(authCard);

    // 2. User Profile (Analyst ID, Display Name, Splunk ES & RF Assignee, Expiry Warn Days)
    const profCard = el("div", { className: "es-context-card", style: { marginBottom: "12px" } });
    const profHead = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    profHead.appendChild(el("strong", { style: { color: "var(--text-bright)" } }, "User Profile, Splunk ES & Recorded Future Assignee"));
    const hydrateBtnRow = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap" } });
    const hydrateEsBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Hydrate Splunk ES Users");
    hydrateEsBtn.addEventListener("click", async function () {
      try {
        const schema = await API.apiFetch("/api/splunk-es/closing-schema?refresh=1");
        esUsersCache = Array.isArray(schema.users) ? schema.users : [];
        const stCount = Array.isArray(schema.statuses) ? schema.statuses.length : 0;
        if (schema.source !== "live" && schema.error) {
          if (shell) shell.showToast("ES hydration fell back to defaults (" + stCount + " statuses, " + esUsersCache.length + " users): " + schema.error);
        } else if (shell) {
          shell.showToast("Hydrated " + esUsersCache.length + " Splunk ES user(s) and " + stCount + " status(es) (source: " + (schema.source || "live") + ").");
        }
        renderMain();
      } catch (err) {
        if (shell) shell.showToast("ES user hydration failed: " + err.message);
      }
    });
    const hydrateRfBtn = el("button", { type: "button", className: "btn btn-xs btn-purple" }, "Hydrate RF Users");
    hydrateRfBtn.addEventListener("click", async function () {
      try {
        const rfRes = await API.apiFetch("/api/rf/user-mappings?discover=1");
        rfMappingsData = rfRes;
        rfUsersCache = Array.isArray(rfRes.discovered_users) ? rfRes.discovered_users : [];
        if (shell) {
          shell.showToast("Discovered " + rfUsersCache.length + " Recorded Future user(s).");
        }
        renderMain();
      } catch (err) {
        if (shell) shell.showToast("RF user hydration failed: " + err.message);
      }
    });
    hydrateBtnRow.appendChild(hydrateEsBtn);
    hydrateBtnRow.appendChild(hydrateRfBtn);
    profHead.appendChild(hydrateBtnRow);
    profCard.appendChild(profHead);

    const profGrid = el("div", { className: "form-2col", style: { marginTop: "8px", gap: "8px" } });
    const pAid = el("input", { type: "text", className: "input", value: prof.analyst_id || data.analyst_id || "", placeholder: "Analyst ID" });
    const pDisp = el("input", { type: "text", className: "input", value: prof.display_name || "", placeholder: "Display Name" });
    const pEsInput = el("input", { type: "text", className: "input", value: prof.splunk_es_user || "", placeholder: "Splunk ES username (e.g. jdoe)" });
    let pEsSelect = null;
    if (esUsersCache.length > 0) {
      pEsSelect = el("select", { className: "select", style: { marginBottom: "4px" } });
      pEsSelect.appendChild(el("option", { value: "" }, "-- Select Splunk ES User --"));
      for (const u of esUsersCache) {
        const opt = el("option", { value: u.username }, u.realname ? (u.realname + " (" + u.username + ")") : u.username);
        if (u.username === (prof.splunk_es_user || "")) opt.selected = true;
        pEsSelect.appendChild(opt);
      }
      pEsSelect.addEventListener("change", function () {
        if (pEsSelect.value) pEsInput.value = pEsSelect.value;
      });
    }
    const existingRfMap = data.rf_user_mapping || null;
    const initRfVal = prof.rf_user || (existingRfMap && (existingRfMap.rf_user_id || existingRfMap.rf_email || existingRfMap.rf_username)) || "";
    const pRfInput = el("input", { type: "text", className: "input", value: initRfVal, placeholder: "RF user ID (uhash:...) or email" });
    let selectedRfMeta = existingRfMap ? {
      rf_user_id: existingRfMap.rf_user_id || "",
      rf_email: existingRfMap.rf_email || "",
      rf_username: existingRfMap.rf_username || "",
      rf_display_name: existingRfMap.rf_display_name || "",
    } : null;
    let pRfSelect = null;
    if (rfUsersCache.length > 0) {
      pRfSelect = el("select", { className: "select", style: { marginBottom: "4px" } });
      pRfSelect.appendChild(el("option", { value: "" }, "-- Select Recorded Future User --"));
      for (const u of rfUsersCache) {
        const lblParts = [u.name || u.username || u.id];
        if (u.email && u.email !== u.name) lblParts.push(u.email);
        if (u.id && u.id !== u.email) lblParts.push(u.id);
        const opt = el("option", { value: u.id }, lblParts.join(" • "));
        if (u.id === initRfVal || (u.email && u.email === initRfVal)) opt.selected = true;
        pRfSelect.appendChild(opt);
      }
      pRfSelect.addEventListener("change", function () {
        if (pRfSelect.value) {
          pRfInput.value = pRfSelect.value;
          const match = rfUsersCache.find(function (u) { return u && u.id === pRfSelect.value; });
          if (match) {
            selectedRfMeta = {
              rf_user_id: match.id || "",
              rf_email: match.email || "",
              rf_username: match.username || "",
              rf_display_name: match.name || "",
            };
          }
        }
      });
    }
    pRfInput.addEventListener("input", function () {
      if (selectedRfMeta && pRfInput.value.trim() !== selectedRfMeta.rf_user_id) {
        selectedRfMeta = null;
      }
    });
    const pWarn = el("input", { type: "number", min: "1", max: "365", className: "input", value: String(prof.token_expiry_warn_days || 14) });

    const initAid = String(prof.analyst_id || data.analyst_id || "").trim();
    const canResetAid = canResetKey("analyst_id");
    async function resetProfileFieldsPatch(fieldLabel, payloadPatch) {
      const ok = (!shell || typeof shell.confirmDouble !== "function")
        ? true
        : await shell.confirmDouble(
            "Reset " + fieldLabel,
            "Reset '" + fieldLabel + "' on your User Profile back to its default/unset value?",
            "Reset"
          );
      if (!ok) return;
      try {
        const body = Object.assign({ analyst_id: pAid.value.trim() || initAid }, payloadPatch);
        userProfileData = await API.apiFetch("/api/user/profile", {
          method: "POST",
          body: body,
        });
        rfMappingsData = null;
        if (shell) shell.showToast("Reset " + fieldLabel + ".");
        renderSidebar();
        renderMain();
      } catch (err) {
        if (shell) shell.showToast("Reset failed: " + err.message);
      }
    }

    function mkProfField(lbl, inner, resetOpts) {
      const g = el("div", { className: "field-group" });
      if (resetOpts && (resetOpts.onReset || resetOpts.canReset !== undefined)) {
        const lblRow = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "4px", flexWrap: "wrap" } });
        lblRow.appendChild(el("label", { className: "field-label" }, lbl));
        const rWrap = el("div", { style: { display: "flex", alignItems: "center", gap: "4px" } });
        if (resetOpts.badgeText) {
          rWrap.appendChild(el("span", {
            className: resetOpts.badgeCls || "readonly-badge",
            style: { fontSize: "9.5px", padding: "1px 5px" },
          }, resetOpts.badgeText));
        }
        rWrap.appendChild(createMiniResetBtn({
          label: resetOpts.label || "Reset",
          title: resetOpts.title || ("Reset " + lbl),
          variant: resetOpts.variant || "btn-ghost",
          disabled: Boolean(resetOpts.disabled),
          resetField: resetOpts.resetField,
          resetKey: resetOpts.resetKey,
          onClick: resetOpts.onReset,
        }));
        lblRow.appendChild(rWrap);
        g.appendChild(lblRow);
      } else {
        g.appendChild(el("label", { className: "field-label" }, lbl));
      }
      if (Array.isArray(inner)) {
        inner.forEach(function (x) { if (x) g.appendChild(x); });
      } else {
        g.appendChild(inner);
      }
      return g;
    }
    profGrid.appendChild(mkProfField("Analyst ID", pAid, {
      resetKey: "analyst_id",
      disabled: !canResetAid,
      title: canResetAid ? "Reset Analyst ID setting to system/environment default" : "Already at default",
      onReset: function () {
        resetSettingsKeys(["analyst_id"], {
          explicitKeysOnly: true,
          title: "Reset Analyst ID",
          confirmLabel: "Reset Analyst ID",
        });
      },
    }));
    profGrid.appendChild(mkProfField("Display Name", pDisp, {
      resetField: "display_name",
      disabled: !String(prof.display_name || "").trim(),
      onReset: function () { resetProfileFieldsPatch("Display Name", { display_name: "" }); },
    }));
    profGrid.appendChild(mkProfField("Splunk ES User Profile (Default Owner)", [pEsSelect, pEsInput], {
      resetField: "splunk_es_user",
      disabled: !String(prof.splunk_es_user || "").trim(),
      onReset: function () { resetProfileFieldsPatch("Splunk ES User Profile", { splunk_es_user: "" }); },
    }));
    profGrid.appendChild(mkProfField("Recorded Future User Account (Global Fallback)", [pRfSelect, pRfInput], {
      resetField: "rf_user",
      disabled: !String(initRfVal || "").trim(),
      onReset: function () {
        resetProfileFieldsPatch("Recorded Future User Account", {
          rf_user: "",
          rf_user_id: "",
          rf_email: "",
          rf_username: "",
          rf_display_name: "",
        });
      },
    }));
    profGrid.appendChild(mkProfField("Token Expiration Warning (Days)", pWarn, {
      resetField: "token_expiry_warn_days",
      disabled: Number(prof.token_expiry_warn_days || 14) === 14,
      onReset: function () { resetProfileFieldsPatch("Token Expiration Warning (Days)", { token_expiry_warn_days: 14 }); },
    }));
    profCard.appendChild(profGrid);

    const profActs = el("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap", marginTop: "8px" } });
    const saveProfBtn = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Save User Profile");
    saveProfBtn.addEventListener("click", async function () {
      try {
        const cleanRf = pRfInput.value.trim();
        const postBody = {
          analyst_id: pAid.value.trim(),
          display_name: pDisp.value.trim(),
          splunk_es_user: pEsInput.value.trim(),
          rf_user: cleanRf,
          token_expiry_warn_days: Number(pWarn.value || 14),
        };
        if (cleanRf && selectedRfMeta) {
          postBody.rf_user_id = selectedRfMeta.rf_user_id;
          postBody.rf_email = selectedRfMeta.rf_email;
          postBody.rf_username = selectedRfMeta.rf_username;
          postBody.rf_display_name = selectedRfMeta.rf_display_name;
        }
        userProfileData = await API.apiFetch("/api/user/profile", {
          method: "POST",
          body: postBody,
        });
        rfMappingsData = null;
        if (shell) shell.showToast("User profile saved.");
        renderSidebar();
        renderMain();
      } catch (err) {
        if (shell) shell.showToast("Save profile failed: " + err.message);
      }
    });
    profActs.appendChild(saveProfBtn);
    const hasCustomProfFields = Boolean(
      String(prof.display_name || "").trim() ||
      String(prof.splunk_es_user || "").trim() ||
      String(initRfVal || "").trim() ||
      Number(prof.token_expiry_warn_days || 14) !== 14
    );
    const resetProfFieldsBtn = el("button", {
      type: "button",
      className: "btn btn-xs btn-ghost",
      disabled: !hasCustomProfFields,
      title: "Clear display name, Splunk ES owner, RF fallback account, and reset expiry warning days to 14",
    }, "Reset Profile Fields");
    resetProfFieldsBtn.addEventListener("click", function () {
      resetProfileFieldsPatch("All User Profile Fields", {
        display_name: "",
        splunk_es_user: "",
        rf_user: "",
        rf_user_id: "",
        rf_email: "",
        rf_username: "",
        rf_display_name: "",
        token_expiry_warn_days: 14,
      });
    });
    profActs.appendChild(resetProfFieldsBtn);
    profCard.appendChild(profActs);
    container.appendChild(profCard);

    // 2b. Secret Management (PAM / Vault) Discovery, Mapping & Hydration (Admin + User)
    renderSecretManagerWorkbench(container, {
      surface: "user",
      data: data,
      syncShellUserStatus: syncShellUserStatus,
      refreshUserPanel: refreshUserPanel,
    });

    // 3. Personal Multi-Instance Credentials (S1, Splunk, RF)
    function renderServiceSlots(serviceKey, title, subtitle, slotsList) {
      const sec = el("div", { className: "es-context-card", style: { marginBottom: "12px" } });
      sec.appendChild(el("strong", { style: { color: "var(--warn-bright)" } }, title + " (" + slotsList.length + " configured spot" + (slotsList.length === 1 ? "" : "s") + ")"));
      if (subtitle) {
        sec.appendChild(el("div", { style: { fontSize: "11.5px", color: "var(--text-muted)", marginTop: "2px", marginBottom: "8px" } }, subtitle));
      }

      if (!slotsList.length) {
        sec.appendChild(el("div", { style: { fontSize: "11.5px", color: "var(--text-muted)" } }, "No instances configured by Admin."));
        container.appendChild(sec);
        return;
      }

      for (const slot of slotsList) {
        const cred = slot.credential || {};
        const isPamManaged = Boolean(slot.pam_managed || cred.pam_managed);
        const row = el("div", { style: { borderTop: "1px solid var(--border)", paddingTop: "8px", marginTop: "8px" } });
        const head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
        head.appendChild(el("span", { style: { fontWeight: "600", color: "var(--text-bright)" } },
          slot.label + (slot.url ? (" — " + slot.url) : "")));

        const badges = el("div", { style: { display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" } });
        if (isPamManaged) {
          badges.appendChild(el("span", { className: "sev-pill sev-Medium" },
            "MANAGED BY PAM (" + String(cred.pam_provider || ssMeta.provider || "vault").toUpperCase() + ")"));
        }
        if (cred.input_at_iso) {
          badges.appendChild(el("span", { className: "kbd" }, "Input: " + cred.input_at_iso.replace("T", " ").replace("Z", " UTC")));
        }
        if (cred.expiry_status === "expired") {
          badges.appendChild(el("span", { className: "sev-pill sev-Critical" }, "EXPIRED (" + cred.expires_at_iso + ")"));
        } else if (cred.expiry_status === "expiring_soon") {
          badges.appendChild(el("span", { className: "sev-pill sev-High" }, "EXPIRES IN " + cred.days_until_expiry + "d"));
        } else if (cred.expiry_status === "valid") {
          badges.appendChild(el("span", { className: "readonly-badge" }, "Expires: " + cred.expires_at_iso));
        }
        if (serviceKey === "recorded_future" && slot.global_key_configured) {
          badges.appendChild(el("span", { className: "kbd" }, "Global Key Active (Sync & Read-Only)"));
        }
        let credBadgeCls = "sev-pill sev-Medium";
        let credBadgeTxt = "NOT SET";
        if (cred.pam_hydrated) {
          credBadgeCls = "readonly-badge";
          credBadgeTxt = "HYDRATED FROM PAM";
        } else if (cred.cred_configured) {
          if (unlocked || runtimeUnlocked) {
            credBadgeCls = "readonly-badge";
            credBadgeTxt = "PERSONAL KEY ACTIVE";
          } else {
            credBadgeCls = "sev-pill sev-High";
            credBadgeTxt = "SAVED IN DB (LOCKED — UNLOCK ABOVE)";
          }
        }
        badges.appendChild(el("span", { className: credBadgeCls }, credBadgeTxt));
        head.appendChild(badges);
        row.appendChild(head);

        const inputs = el("div", { className: "settings-instance-grid", style: { marginTop: "6px" } });
        const pwSet = typeof cred.password_configured === "boolean" ? cred.password_configured : Boolean(cred.cred_configured);
        const tokSet = typeof cred.token_configured === "boolean" ? cred.token_configured : Boolean(cred.cred_configured);
        const apiTokSet = typeof cred.api_token_configured === "boolean" ? cred.api_token_configured : Boolean(cred.cred_configured);

        async function resetPersonalField(fieldName, fieldLabel) {
          if (shell && typeof shell.confirmDouble === "function") {
            const ok = await shell.confirmDouble(
              "Reset Personal " + slot.label + " — " + fieldLabel,
              "Clear only '" + fieldLabel + "' for personal " + slot.label + " without clearing other saved fields on this slot?",
              "Clear Field"
            );
            if (!ok) return;
          }
          try {
            userProfileData = await API.apiFetch(
              "/api/user/credentials?service=" + encodeURIComponent(serviceKey) +
                "&instance_id=" + encodeURIComponent(slot.instance_id) +
                "&field=" + encodeURIComponent(fieldName),
              { method: "DELETE" }
            );
            await refreshUserPanel("Cleared " + fieldLabel + " on personal " + slot.label + ".");
          } catch (err) {
            if (shell) shell.showToast("Clear failed: " + err.message);
          }
        }

        let inpUser = null;
        let inpPass = null;
        let inpTok = null;
        if (serviceKey === "splunk") {
          inpUser = el("input", { type: "text", className: "input", disabled: isPamManaged, placeholder: isPamManaged ? "Managed by PAM" : "Personal Splunk username", value: cred.username || "" });
          inpPass = el("input", { type: "password", className: "input", disabled: isPamManaged, placeholder: isPamManaged ? "Managed by PAM (locked)" : (pwSet ? "******** (leave blank to keep)" : "Personal Splunk password") });
          inpTok = el("input", { type: "password", className: "input", disabled: isPamManaged, placeholder: isPamManaged ? "Managed by PAM (locked)" : (tokSet ? "******** (leave blank to keep)" : "Personal Splunk Bearer token") });
          inputs.appendChild(mkProfField("Username", inpUser, {
            label: "Reset",
            resetField: "username",
            disabled: isPamManaged || !unlocked || !cred.username,
            title: isPamManaged ? "Managed by PAM" : (cred.username ? "Clear personal Splunk username" : "Not set"),
            onReset: function () { resetPersonalField("username", "Username"); },
          }));
          inputs.appendChild(mkProfField("Password", inpPass, {
            label: "Clear",
            resetField: "password",
            disabled: isPamManaged || !unlocked || !pwSet,
            title: isPamManaged ? "Managed by PAM" : (pwSet ? "Clear personal Splunk password" : "Not set"),
            onReset: function () { resetPersonalField("password", "Password"); },
          }));
          inputs.appendChild(mkProfField("Bearer Token", inpTok, {
            label: "Clear",
            resetField: "token",
            disabled: isPamManaged || !unlocked || !tokSet,
            title: isPamManaged ? "Managed by PAM" : (tokSet ? "Clear personal Splunk Bearer token" : "Not set"),
            onReset: function () { resetPersonalField("token", "Bearer Token"); },
          }));
        } else {
          inpTok = el("input", { type: "password", className: "input", disabled: isPamManaged, placeholder: isPamManaged ? "Managed by PAM (locked)" : (apiTokSet ? "******** (leave blank to keep)" : "Personal API token...") });
          inputs.appendChild(mkProfField("Personal API Token", inpTok, {
            label: "Clear",
            resetField: "api_token",
            disabled: isPamManaged || !unlocked || !apiTokSet,
            title: isPamManaged ? "Managed by PAM" : (apiTokSet ? "Clear personal API token" : "Not set"),
            onReset: function () { resetPersonalField("api_token", "Personal API Token"); },
          }));
        }
        const inpExp = el("input", { type: "date", className: "input", disabled: isPamManaged, value: cred.expires_at_iso || "" });
        inputs.appendChild(mkProfField("Expiration Date (Optional)", inpExp, {
          label: "Reset",
          resetField: "expires_at",
          disabled: isPamManaged || !unlocked || !cred.expires_at_iso,
          title: isPamManaged ? "Managed by PAM" : (cred.expires_at_iso ? "Clear expiration date" : "Not set"),
          onReset: function () { resetPersonalField("expires_at", "Expiration Date"); },
        }));
        row.appendChild(inputs);

        if (isPamManaged) {
          row.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" } },
            "This credential is governed by Secret Management; manual entry is disabled."));
        } else {
          const acts = el("div", { style: { display: "flex", gap: "8px", marginTop: "6px" } });
          const saveBtn = el("button", { type: "button", className: "btn btn-xs btn-ok", disabled: !unlocked }, unlocked ? "Save Personal Key" : "Unlock User to Save");
        saveBtn.addEventListener("click", async function () {
          const body = {
            service: serviceKey,
            instance_id: slot.instance_id,
            expires_at: inpExp.value || "",
          };
          if (serviceKey === "splunk") {
            body.username = inpUser ? inpUser.value.trim() : "";
            if (inpPass && inpPass.value.trim()) body.password = inpPass.value.trim();
            if (inpTok && inpTok.value.trim()) body.token = inpTok.value.trim();
          } else if (inpTok && inpTok.value.trim()) {
            body.api_token = inpTok.value.trim();
          }
          try {
            userProfileData = await API.apiFetch("/api/user/credentials", { method: "POST", body: body });
      if (shell) shell.showToast("Saved personal " + serviceKey + " (" + slot.label + ") credential.");
      syncShellUserStatus(userProfileData);
      renderSidebar();
      renderMain();
          } catch (err) {
            if (shell) shell.showToast("Save failed: " + err.message);
          }
        });
        acts.appendChild(saveBtn);
        if (cred.cred_configured || cred.username || cred.expires_at_iso) {
          const delBtn = el("button", { type: "button", className: "btn btn-xs btn-danger", disabled: !unlocked }, "Clear");
          delBtn.addEventListener("click", async function () {
            try {
              userProfileData = await API.apiFetch(
                "/api/user/credentials?service=" + encodeURIComponent(serviceKey) + "&instance_id=" + encodeURIComponent(slot.instance_id),
                { method: "DELETE" }
              );
              await refreshUserPanel("Cleared personal " + slot.label + " credential.");
            } catch (err) {
              if (shell) shell.showToast("Clear failed: " + err.message);
            }
          });
          acts.appendChild(delBtn);
          }
          row.appendChild(acts);
        }
        sec.appendChild(row);
      }
      container.appendChild(sec);
    }

    const slots = data.slots || {};
    renderServiceSlots(
      "sentinelone",
      "SentinelOne Personal API Tokens",
      "One personal token slot for each SentinelOne console configured in Admin. Used when taking actions (closing cases, updating verdicts/statuses, adding notes); live cluster sync and Refresh Queue always use global API settings.",
      Array.isArray(slots.sentinelone) ? slots.sentinelone : []
    );
    renderServiceSlots(
      "splunk",
      "Splunk / Splunk ES Personal Credentials",
      "Personal username, password, or Bearer token for each Splunk instance configured in Admin. Used when taking actions (triaging notables, closing alerts, adding notes, detection changes); live cluster sync and Refresh Queue always use global API settings.",
      Array.isArray(slots.splunk) ? slots.splunk : []
    );
    renderServiceSlots(
      "recorded_future",
      "Recorded Future Personal API Keys (Alert Actions & Assignment)",
      "Used when taking actions (closing or updating alerts/cases, adding notes, Assign to Self). Assign to Self & Add Note fall back to Admin Global RF key using your mapped RF user account when no personal key is set; Closing requires a personal key.",
      Array.isArray(slots.recorded_future) ? slots.recorded_future : []
    );
    renderRfUserMappingsSection(container);
  }

  async function loadRfUserMappings(discover) {
    rfMappingsLoading = true;
    rfMappingsError = "";
    try {
      const qs = discover ? "?discover=1" : "";
      const res = await API.apiFetch("/api/rf/user-mappings" + qs);
      rfMappingsData = res;
      if (Array.isArray(res && res.discovered_users) && res.discovered_users.length > 0) {
        rfUsersCache = res.discovered_users;
      }
    } catch (err) {
      rfMappingsError = (err && err.message) ? err.message : String(err);
    } finally {
      rfMappingsLoading = false;
      renderMain();
    }
  }

  async function saveRfUserMapping(payload) {
    rfMappingsError = "";
    try {
      const res = await API.apiFetch("/api/rf/user-mappings", {
        method: "POST",
        body: payload,
      });
      rfMapEditKey = "";
      rfMapForm = null;
      if (rfMappingsData && Array.isArray(res.mappings)) {
        rfMappingsData.mappings = res.mappings;
      } else {
        rfMappingsData = null;
      }
      userProfileData = null;
      if (shell) shell.showToast("Saved Recorded Future user mapping for " + payload.analyst_id + ".");
      renderMain();
    } catch (err) {
      rfMappingsError = (err && err.message) ? err.message : String(err);
      if (shell) shell.showToast("RF user mapping save failed: " + rfMappingsError);
      renderMain();
    }
  }

  async function deleteRfUserMapping(analystId, instanceId) {
    rfMappingsError = "";
    try {
      const res = await API.apiFetch("/api/rf/user-mappings", {
        method: "DELETE",
        body: { analyst_id: analystId, instance_id: instanceId || "primary" },
      });
      if (rfMappingsData && Array.isArray(res.mappings)) {
        rfMappingsData.mappings = res.mappings;
      } else {
        rfMappingsData = null;
      }
      userProfileData = null;
      if (shell) shell.showToast("Removed Recorded Future user mapping for " + analystId + ".");
      renderMain();
    } catch (err) {
      rfMappingsError = (err && err.message) ? err.message : String(err);
      if (shell) shell.showToast("Delete RF user mapping failed: " + rfMappingsError);
      renderMain();
    }
  }

  async function triggerAutoMapRfUsers() {
    rfMappingsLoading = true;
    rfMappingsError = "";
    renderMain();
    try {
      const res = await API.apiFetch("/api/rf/user-mappings/auto-map", {
        method: "POST",
        body: { respect_locked: true },
      });
      rfAutoMapResult = res;
      if (Array.isArray(res.discovered_users) && res.discovered_users.length > 0) {
        rfUsersCache = res.discovered_users;
      }
      rfMappingsData = Object.assign({}, rfMappingsData || {}, {
        mappings: Array.isArray(res.mappings) ? res.mappings : [],
        discovered_users: Array.isArray(res.discovered_users) ? res.discovered_users : rfUsersCache,
      });
      userProfileData = null;
      if (shell) {
        shell.showToast("RF user auto-map complete: " + (res.matched_count || 0) + " matched.");
      }
    } catch (err) {
      rfMappingsError = (err && err.message) ? err.message : String(err);
      if (shell) shell.showToast("RF auto-map failed: " + rfMappingsError);
    } finally {
      rfMappingsLoading = false;
      renderMain();
    }
  }

  function renderRfUserMappingsSection(targetContainer) {
    if (rfMappingsData === null && !rfMappingsLoading && !rfMappingsError) {
      loadRfUserMappings(false);
    }
    const isAdmin = Boolean(
      adminMountMode || (rfMappingsData && rfMappingsData.is_admin) || (shell && shell.getState().adminEnabled)
    );
    const currentAid = String(
      (rfMappingsData && rfMappingsData.current_analyst_id)
      || (userProfileData && userProfileData.analyst_id)
      || ""
    ).trim();
    const mappedList = (rfMappingsData && Array.isArray(rfMappingsData.mappings)) ? rfMappingsData.mappings : [];
    const profilesList = (rfMappingsData && Array.isArray(rfMappingsData.profiles)) ? rfMappingsData.profiles : [];
    const discUsers = (rfMappingsData && Array.isArray(rfMappingsData.discovered_users) && rfMappingsData.discovered_users.length)
      ? rfMappingsData.discovered_users
      : rfUsersCache;

    const card = el("div", {
      className: "es-context-card",
      style: { display: "flex", flexDirection: "column", gap: "8px", marginTop: "8px" },
    });
    const hdr = el("div", {
      style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" },
    });
    const titleGrp = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    titleGrp.appendChild(el("strong", { style: { color: "var(--text-bright)" } },
      "Recorded Future User-to-Analyst Mappings (Global-Token Assign-to-Self)"));
    titleGrp.appendChild(el("span", { className: "readonly-badge" }, mappedList.length + " mapped"));
    if (discUsers.length > 0) {
      titleGrp.appendChild(el("span", { className: "admin-pill-badge" }, discUsers.length + " RF users"));
    }
    hdr.appendChild(titleGrp);

    const actBtns = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap" } });
    const discBtn = el("button", {
      type: "button",
      className: "btn btn-xs btn-ghost",
      disabled: rfMappingsLoading,
    }, rfMappingsLoading ? "Discovering..." : "Discover RF Users");
    discBtn.addEventListener("click", function () { loadRfUserMappings(true); });
    actBtns.appendChild(discBtn);

    const autoBtn = el("button", {
      type: "button",
      className: "btn btn-xs btn-cyan",
      disabled: rfMappingsLoading,
    }, rfMappingsLoading ? "Matching..." : (isAdmin ? "Auto-Map All Analysts" : "Auto-Map My User"));
    autoBtn.addEventListener("click", triggerAutoMapRfUsers);
    actBtns.appendChild(autoBtn);

    const addBtn = el("button", { type: "button", className: "btn btn-xs btn-purple" }, "+ Map Analyst to RF User");
    addBtn.addEventListener("click", function () {
      rfMapEditKey = "__new__";
      rfMapForm = {
        analyst_id: currentAid,
        instance_id: "primary",
        rf_user_id: "",
        rf_username: "",
        rf_email: "",
        rf_display_name: "",
        locked: true,
      };
      renderMain();
    });
    actBtns.appendChild(addBtn);
    hdr.appendChild(actBtns);
    card.appendChild(hdr);

    card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
      "Maps SOCLens analysts to Recorded Future user accounts so 'Assign to Self' can assign alerts accurately using the Global RF token whenever a personal RF token is absent."));

    if (rfMappingsError) {
      card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--danger-bright)" } }, rfMappingsError));
    }
    if (rfAutoMapResult) {
      card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ok-bright)" } },
        "Auto-map found " + (rfAutoMapResult.discovered_users ? rfAutoMapResult.discovered_users.length : 0) +
        " RF account(s), matched " + (rfAutoMapResult.matched_count || 0) + " analyst(s)" +
        ((rfAutoMapResult.unmatched_analysts && rfAutoMapResult.unmatched_analysts.length)
          ? ("; unmatched: " + rfAutoMapResult.unmatched_analysts.join(", "))
          : ".")));
    }

    if (rfMapEditKey && rfMapForm) {
      const fBox = el("div", {
        style: {
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))",
          gap: "8px",
          padding: "8px",
          background: "var(--bg-deep)",
          borderRadius: "6px",
          border: "1px solid var(--border-strong)",
        },
      });
      const aidInp = el("input", {
        type: "text",
        className: "input",
        value: rfMapForm.analyst_id || "",
        placeholder: "SOCLens analyst_id",
        disabled: !isAdmin && Boolean(currentAid),
      });
      const instInp = el("input", {
        type: "text",
        className: "input",
        value: rfMapForm.instance_id || "primary",
        placeholder: "instance_id (primary)",
      });
      const rfIdInp = el("input", {
        type: "text",
        className: "input",
        value: rfMapForm.rf_user_id || "",
        placeholder: "RF User ID (uhash:... or email)",
      });
      const rfNameInp = el("input", {
        type: "text",
        className: "input",
        value: rfMapForm.rf_display_name || "",
        placeholder: "RF Display Name",
      });
      const rfEmailInp = el("input", {
        type: "text",
        className: "input",
        value: rfMapForm.rf_email || "",
        placeholder: "RF Email",
      });
      if (discUsers.length > 0) {
        const pickSel = el("select", { className: "select" });
        pickSel.appendChild(el("option", { value: "" }, "-- Pick Discovered RF User --"));
        for (const u of discUsers) {
          const lbl = (u.name || u.username || u.id) + (u.email ? (" (" + u.email + ")") : "");
          const opt = el("option", { value: u.id }, lbl);
          if (u.id === rfMapForm.rf_user_id) opt.selected = true;
          pickSel.appendChild(opt);
        }
        pickSel.addEventListener("change", function () {
          const hit = discUsers.find(function (u) { return u && u.id === pickSel.value; });
          if (hit) {
            rfIdInp.value = hit.id || "";
            rfNameInp.value = hit.name || "";
            rfEmailInp.value = hit.email || "";
            rfMapForm.rf_username = hit.username || "";
          }
        });
        fBox.appendChild(pickSel);
      }
      const lockLbl = el("label", { style: { display: "flex", alignItems: "center", gap: "5px", fontSize: "11px" } });
      const lockCb = el("input", { type: "checkbox", checked: Boolean(rfMapForm.locked) });
      lockLbl.appendChild(lockCb);
      lockLbl.appendChild(el("span", null, "Lock override"));

      fBox.appendChild(aidInp);
      fBox.appendChild(instInp);
      fBox.appendChild(rfIdInp);
      fBox.appendChild(rfNameInp);
      fBox.appendChild(rfEmailInp);
      fBox.appendChild(lockLbl);

      const fAct = el("div", { style: { display: "flex", gap: "6px", alignItems: "center" } });
      const saveBtn = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Save Mapping");
      saveBtn.addEventListener("click", function () {
        saveRfUserMapping({
          analyst_id: aidInp.value.trim(),
          instance_id: instInp.value.trim() || "primary",
          rf_user_id: rfIdInp.value.trim(),
          rf_display_name: rfNameInp.value.trim(),
          rf_email: rfEmailInp.value.trim(),
          rf_username: rfMapForm.rf_username || "",
          locked: Boolean(lockCb.checked),
        });
      });
      const cancelBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Cancel");
      cancelBtn.addEventListener("click", function () {
        rfMapEditKey = "";
        rfMapForm = null;
        renderMain();
      });
      fAct.appendChild(saveBtn);
      fAct.appendChild(cancelBtn);
      fBox.appendChild(fAct);
      card.appendChild(fBox);
    }

    if (mappedList.length > 0) {
      const mListBox = el("div", { style: { display: "flex", flexDirection: "column", gap: "4px" } });
      for (const m of mappedList) {
        const mRow = el("div", {
          style: {
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: "8px",
            padding: "5px 8px",
            background: "var(--bg-surface)",
            borderRadius: "5px",
            border: "1px solid var(--border-subtle)",
            fontSize: "11px",
            flexWrap: "wrap",
          },
        });
        const left = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" } });
        left.appendChild(el("strong", { style: { color: "var(--text-bright)" } }, m.analyst_id));
        left.appendChild(el("span", { style: { color: "var(--text-dim)" } }, "→"));
        left.appendChild(el("span", { style: { fontFamily: "var(--font-mono)", color: "var(--cyan)" } },
          (m.rf_display_name ? (m.rf_display_name + " ") : "") + "(" + (m.rf_user_id || m.rf_email || m.rf_username) + ")"));
        left.appendChild(el("span", { className: "status-pill" }, (m.source || "manual") + (m.locked ? " • LOCKED" : "")));
        if (m.instance_id && m.instance_id !== "primary") {
          left.appendChild(el("span", { className: "admin-pill-badge" }, m.instance_id));
        }
        mRow.appendChild(left);

        const canEditRow = isAdmin || (currentAid && m.analyst_id === currentAid);
        if (canEditRow) {
          const right = el("div", { style: { display: "flex", gap: "4px" } });
          const editBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Edit");
          editBtn.addEventListener("click", function () {
            rfMapEditKey = m.analyst_id + "::" + (m.instance_id || "primary");
            rfMapForm = Object.assign({}, m);
            renderMain();
          });
          const delBtn = el("button", { type: "button", className: "btn btn-xs btn-danger" }, "Remove");
          delBtn.addEventListener("click", function () {
            deleteRfUserMapping(m.analyst_id, m.instance_id || "primary");
          });
          right.appendChild(editBtn);
          right.appendChild(delBtn);
          mRow.appendChild(right);
        }
        mListBox.appendChild(mRow);
      }
      card.appendChild(mListBox);
    } else if (profilesList.length > 0) {
      card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        "No RF user mappings persisted yet (" + profilesList.length + " analyst profile(s) available). Click Auto-Map or Map Analyst to RF User."));
    }

    targetContainer.appendChild(card);
  }

  function renderAiPolicyPanel(container) {
    const card = el("div", { className: "admin-locked-gate" });
    card.appendChild(el("span", { className: "sev-pill sev-Medium" }, "MOVED TO ADMIN WORKBENCH (DB SOURCE OF RECORD)"));
    card.appendChild(el("strong", { style: { fontSize: "15px", color: "var(--text-bright)" } },
      "AI Policy & 32 Tools is now managed in the Admin section"));
    card.appendChild(el("div", { style: { color: "var(--text-muted)", maxWidth: "540px" } },
      "AI guardrails, tool allowlists, and DB-controlled AI settings live in Admin (Alt+4) and are persisted to the database as the source of record."));
    const goBtn = el("button", { type: "button", className: "btn btn-primary" }, "Open AI Policy & Tools in Admin (Alt+4) ->");
    goBtn.addEventListener("click", function () {
      if (shell) shell.switchView("admin", { subtab: "ai_policy" });
    });
    card.appendChild(goBtn);
    container.appendChild(card);
  }

  let draftThemeId = null;

  function renderAppearancePanel(container) {
    const Themes = window.SOCLensThemes;
    const themesList = (Themes && typeof Themes.listThemes === "function") ? Themes.listThemes() : [];
    const savedId = (shell && typeof shell.getAnalystTheme === "function") ? shell.getAnalystTheme() : "default";
    if (!draftThemeId) {
      draftThemeId = savedId;
    }
    const previewTheme = (Themes && typeof Themes.getTheme === "function")
      ? Themes.getTheme(draftThemeId)
      : { id: "default", name: "SOCLens Default", mode: "dark", description: "", vars: null };
    const hasUnsavedTheme = previewTheme.id !== savedId;
    const idInfo = (shell && typeof shell.getAnalystIdentity === "function") ? shell.getAnalystIdentity() : {};
    const analystLabel = String(idInfo.analyst_id || "current analyst");
    const navLayout = (shell && typeof shell.getState === "function" && shell.getState().navLayout === "vertical")
      ? "vertical"
      : "horizontal";

    const card = el("div", { className: "es-context-card" });
    const head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    head.appendChild(el("strong", { style: { fontSize: "13px", color: "var(--text-bright)" } }, "Personal Interface Theme & Layout (Local Per System)"));
    const headBadges = el("div", { style: { display: "flex", alignItems: "center", gap: "6px" } });
    if (hasUnsavedTheme) {
      headBadges.appendChild(el("span", { className: "sev-pill sev-Medium" }, "PREVIEWING UNSAVED"));
    }
    headBadges.appendChild(el("span", { className: "status-pill" }, "Local Browser • " + analystLabel));
    head.appendChild(headBadges);
    card.appendChild(head);
    card.appendChild(el("div", { style: { fontSize: "11.5px", color: "var(--text-muted)", marginTop: "6px" } },
      "Select a theme to preview Free-Form Chat & Queue below. Click Save Theme to apply it to the entire interface and store it locally on this system."
    ));

    const ctrlRow = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap", marginTop: "12px" } });
    const sel = el("select", { id: "settingsAnalystThemeSelect", className: "select", style: { minWidth: "240px", flex: "1" } });
    for (const t of themesList) {
      sel.appendChild(el("option", { value: t.id, selected: t.id === previewTheme.id }, t.name + (t.mode === "light" ? "" : " (Dark)")));
    }
    sel.addEventListener("change", function () {
      draftThemeId = sel.value;
      renderMain();
    });
    ctrlRow.appendChild(sel);

    const saveBtn = el("button", {
      id: "settingsAnalystThemeSaveBtn",
      type: "button",
      className: "btn btn-sm btn-primary",
      disabled: !hasUnsavedTheme,
    }, "Save Theme");
    saveBtn.addEventListener("click", function () {
      if (shell && typeof shell.setAnalystTheme === "function") {
        shell.setAnalystTheme(previewTheme.id);
      }
      draftThemeId = previewTheme.id;
      if (shell) shell.showToast("Theme saved: " + previewTheme.name);
      renderMain();
    });
    ctrlRow.appendChild(saveBtn);

    if (hasUnsavedTheme) {
      const revertBtn = el("button", {
        id: "settingsAnalystThemeRevertBtn",
        type: "button",
        className: "btn btn-sm btn-ghost",
      }, "Revert");
      revertBtn.addEventListener("click", function () {
        draftThemeId = savedId;
        renderMain();
      });
      ctrlRow.appendChild(revertBtn);
    }

    const navSel = el("select", { id: "settingsNavLayoutSelect", className: "select", style: { minWidth: "190px" } });
    navSel.appendChild(el("option", { value: "horizontal", selected: navLayout === "horizontal" }, "Nav Bar: Horizontal Top Bar"));
    navSel.appendChild(el("option", { value: "vertical", selected: navLayout === "vertical" }, "Nav Bar: Vertical Side Menu"));
    navSel.addEventListener("change", function () {
      const nextLayout = navSel.value === "vertical" ? "vertical" : "horizontal";
      if (shell && typeof shell.setNavLayout === "function") {
        shell.setNavLayout(nextLayout);
      }
      if (shell) shell.showToast("Navigation layout saved locally: " + nextLayout);
      renderMain();
    });
    ctrlRow.appendChild(navSel);

    const resetBtn = el("button", {
      id: "settingsAnalystThemeResetBtn",
      type: "button",
      className: "btn btn-sm btn-ghost",
      disabled: savedId === "default" && previewTheme.id === "default",
    }, "Reset Default");
    resetBtn.addEventListener("click", function () {
      draftThemeId = "default";
      if (shell && typeof shell.setAnalystTheme === "function") {
        shell.setAnalystTheme("default");
      }
      if (shell) shell.showToast("Theme reset to SOCLens Default.");
      renderMain();
    });
    ctrlRow.appendChild(resetBtn);
    card.appendChild(ctrlRow);

    if (previewTheme.description) {
      card.appendChild(el("div", { style: { fontSize: "11.5px", color: "var(--text-muted)", marginTop: "10px" } }, previewTheme.description));
    }

    // Swatch preview (scoped to previewTheme)
    const swatchRow = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap", marginTop: "12px", paddingTop: "10px", borderTop: "1px solid var(--border)" } });
    if (Themes && typeof Themes.applyThemeToElement === "function") {
      Themes.applyThemeToElement(previewTheme.id, swatchRow);
    }
    const swatchVars = [
      ["Canvas", "--bg-canvas"],
      ["Surface", "--bg-surface"],
      ["Panel", "--bg-panel"],
      ["Accent", "--accent"],
      ["Text", "--text"],
      ["OK", "--ok"],
      ["Warn", "--warn"],
      ["Danger", "--danger"],
    ];
    for (const [label, cssVar] of swatchVars) {
      const chip = el("div", { style: { display: "inline-flex", alignItems: "center", gap: "5px", padding: "3px 8px", borderRadius: "4px", border: "1px solid var(--border)", background: "var(--bg-deep)", color: "var(--text)", fontSize: "10.5px" } });
      const dot = el("span", { style: { width: "12px", height: "12px", borderRadius: "3px", border: "1px solid var(--border-strong)", background: "var(" + cssVar + ")" } });
      chip.appendChild(dot);
      chip.appendChild(el("span", null, label));
      swatchRow.appendChild(chip);
    }
    card.appendChild(swatchRow);
    container.appendChild(card);

    // Live UI Previews: Free-Form Chat & Queue & Closeout (scoped to previewTheme)
    const prevCard = el("div", { id: "settingsThemePreviewCard", className: "es-context-card" });
    if (Themes && typeof Themes.applyThemeToElement === "function") {
      Themes.applyThemeToElement(previewTheme.id, prevCard);
    }
    prevCard.appendChild(el("strong", { style: { fontSize: "12.5px", color: "var(--text-bright)" } },
      "Theme Preview: " + previewTheme.name + (hasUnsavedTheme ? " (Unsaved — click Save Theme to apply)" : " (Active)")));
    const prevGrid = el("div", { className: "theme-preview-grid" });

    // 1. Free-Form Chat Preview
    const ffFrame = el("div", { id: "themePreviewFreeChat", className: "theme-preview-frame" });
    const ffHead = el("div", { className: "theme-preview-head" });
    ffHead.appendChild(el("span", null, "AI Threat Hunt"));
    ffHead.appendChild(el("span", { className: "theme-preview-pill", style: { background: "var(--cyan-bg)", color: "var(--cyan)" } }, "0 TICKET"));
    ffFrame.appendChild(ffHead);

    const ffBody = el("div", { className: "theme-preview-body" });
    const ffSide = el("div", { className: "theme-preview-sidebar" });
    ffSide.appendChild(el("div", { className: "theme-preview-item active" }, "Lateral Movement Hunt"));
    ffSide.appendChild(el("div", { className: "theme-preview-item" }, "CVE-2025-1234 Triage"));
    ffSide.appendChild(el("div", { className: "theme-preview-item" }, "Suspicious PowerShell"));
    ffBody.appendChild(ffSide);

    const ffMain = el("div", { className: "theme-preview-main" });
    const ffMsgs = el("div", { style: { display: "flex", flexDirection: "column", gap: "6px" } });
    ffMsgs.appendChild(el("div", { className: "theme-preview-bubble user" }, "Pivot on 10.24.8.19 across Splunk & S1"));
    const ffAsst = el("div", { className: "theme-preview-bubble" });
    const ffPills = el("div", { className: "theme-preview-pill-row", style: { marginBottom: "4px" } });
    ffPills.appendChild(el("span", { className: "theme-preview-pill", style: { background: "var(--purple-bg)", color: "var(--purple)" } }, "Thinking"));
    ffPills.appendChild(el("span", { className: "theme-preview-pill", style: { background: "var(--ok-bg)", color: "var(--ok-bright)" } }, "splunk_search"));
    ffAsst.appendChild(ffPills);
    ffAsst.appendChild(el("div", null, "Found 3 Kerberoasting events on DC01; no active S1 isolation needed."));
    ffMsgs.appendChild(ffAsst);
    ffMain.appendChild(ffMsgs);
    const ffComp = el("div", { className: "theme-preview-composer" });
    ffComp.appendChild(el("span", null, "Ask SOCLens anything..."));
    ffComp.appendChild(el("span", { className: "theme-preview-btn" }, "Send"));
    ffMain.appendChild(ffComp);
    ffBody.appendChild(ffMain);
    ffFrame.appendChild(ffBody);
    prevGrid.appendChild(ffFrame);

    // 2. Queue & Closeout Preview
    const qFrame = el("div", { id: "themePreviewQueue", className: "theme-preview-frame" });
    const qHead = el("div", { className: "theme-preview-head" });
    qHead.appendChild(el("span", null, "Queue & Closeout"));
    qHead.appendChild(el("span", { className: "theme-preview-pill", style: { background: "var(--danger-bg)", color: "var(--danger-bright)" } }, "3 OPEN"));
    qFrame.appendChild(qHead);

    const qBody = el("div", { className: "theme-preview-body" });
    const qSide = el("div", { className: "theme-preview-sidebar" });
    qSide.appendChild(el("div", { className: "theme-preview-item active" }, "CRIT • LSASS Dump"));
    qSide.appendChild(el("div", { className: "theme-preview-item" }, "HIGH • Beacon C2"));
    qSide.appendChild(el("div", { className: "theme-preview-item" }, "MED • Impossible Travel"));
    qBody.appendChild(qSide);

    const qMain = el("div", { className: "theme-preview-main" });
    const qTop = el("div", { style: { display: "flex", flexDirection: "column", gap: "6px" } });
    const qTabs = el("div", { className: "theme-preview-pill-row" });
    qTabs.appendChild(el("span", { className: "theme-preview-pill", style: { background: "var(--bg-active)", color: "var(--text-bright)", border: "1px solid var(--accent)" } }, "Triage Chat 1"));
    qTabs.appendChild(el("span", { className: "theme-preview-pill", style: { background: "var(--bg-panel)", color: "var(--text-muted)" } }, "Splunk Pivot"));
    qTop.appendChild(qTabs);

    const qCard = el("div", { className: "theme-preview-bubble" });
    const qBadges = el("div", { className: "theme-preview-pill-row", style: { marginBottom: "4px" } });
    qBadges.appendChild(el("span", { className: "theme-preview-pill", style: { background: "var(--danger-bg)", color: "var(--danger-bright)" } }, "Critical"));
    qBadges.appendChild(el("span", { className: "theme-preview-pill", style: { background: "var(--warn-bg)", color: "var(--warn-bright)" } }, "In Progress"));
    qBadges.appendChild(el("span", { className: "theme-preview-pill", style: { background: "var(--ok-bg)", color: "var(--ok-bright)" } }, "True Positive"));
    qCard.appendChild(qBadges);
    qCard.appendChild(el("div", null, "AI Triage: Verified credential access on WKS-42. Ready for closeout."));
    qTop.appendChild(qCard);
    qMain.appendChild(qTop);

    const qFoot = el("div", { className: "theme-preview-composer" });
    qFoot.appendChild(el("span", null, "Disposition: True Positive"));
    qFoot.appendChild(el("span", { className: "theme-preview-btn" }, "Close Out"));
    qMain.appendChild(qFoot);
    qBody.appendChild(qMain);
    qFrame.appendChild(qBody);
    prevGrid.appendChild(qFrame);

    prevCard.appendChild(prevGrid);
    container.appendChild(prevCard);
  }

  function renderMain() {
    const titleEl = document.getElementById("settingsActiveCatTitle");
    const container = document.getElementById("settingsContentScroll");
    if (!container) return;

    updateDirtyBadges();
    const cats = (snapshot && Array.isArray(snapshot.categories)) ? snapshot.categories : [];
    const catObj = cats.find(function (c) { return c.id === activeCat; }) || { id: activeCat, label: activeCat };

    if (titleEl) {
      if (searchQuery) {
        titleEl.textContent = "Filtered Settings Matching \"" + searchQuery + "\"";
      } else if (activeCat === "user_credentials") {
        titleEl.textContent = "0. User Profile & Personal API Credentials";
      } else if (activeCat === "appearance") {
        titleEl.textContent = (cats.length + 1) + ". Appearance & Theme";
      } else if (activeCat === "ai_policy") {
        titleEl.textContent = (cats.length + 2) + ". AI Policy & 32 Tools";
      } else {
        const idx = cats.findIndex(function (c) { return c.id === activeCat; });
        titleEl.textContent = (idx >= 0 ? (idx + 1) + ". " : "") + catObj.label;
      }
    }

    const resetCatBtn = document.getElementById("btnResetSettingsCategory");
    if (resetCatBtn) {
      const isStdCat = !searchQuery && Boolean(cats.find(function (c) { return c.id === activeCat; }));
      resetCatBtn.classList.toggle("sl-hidden", !isStdCat);
      if (isStdCat) {
        const allSettings = (snapshot && Array.isArray(snapshot.settings)) ? snapshot.settings : [];
        const hasResettable = allSettings.some(function (s) {
          return s && s.category === activeCat && (canResetSetting(s) || dirtyEdits.has(s.key));
        });
        resetCatBtn.disabled = !hasResettable;
        resetCatBtn.textContent = "Reset " + catObj.label;
        resetCatBtn.title = hasResettable
          ? ("Reset all configured/modified settings in '" + catObj.label + "' to defaults/unset")
          : ("All settings in '" + catObj.label + "' are already at default/unset");
      }
    }

    container.innerHTML = "";

    const totalDirtyMain = dirtyEdits.size + (policyDirty ? 1 : 0);
    const unsavedBar = el("div", {
      id: "settingsUnsavedBar",
      className: "settings-unsaved-bar" + (totalDirtyMain === 0 ? " sl-hidden" : ""),
    });
    unsavedBar.appendChild(el("strong", {
      id: "settingsUnsavedBarCount",
      style: { color: "var(--ok-bright)", fontSize: "12px" },
    }, totalDirtyMain + " unsaved setting change" + (totalDirtyMain === 1 ? "" : "s") + " pending"));
    const unsavedActions = el("div", { style: { display: "flex", alignItems: "center", gap: "8px" } });
    const barClearBtn = el("button", { type: "button", className: "btn btn-xs btn-danger" }, "Clear Unsaved");
    barClearBtn.addEventListener("click", clearUnsavedSettings);
    const barSaveBtn = el("button", { type: "button", className: "btn btn-sm btn-ok btn-save-prominent" }, "Save Settings");
    barSaveBtn.addEventListener("click", function () {
      if (activeCat === "ai_policy" && policyDirty && dirtyEdits.size === 0) {
        saveAiPolicy();
      } else {
        applySettingsChanges("PROFILE");
      }
    });
    unsavedActions.appendChild(barClearBtn);
    unsavedActions.appendChild(barSaveBtn);
    unsavedBar.appendChild(unsavedActions);
    container.appendChild(unsavedBar);

    if (snapshot && snapshot.locked) {
      const gate = el("div", { className: "admin-locked-gate" });
      gate.appendChild(el("span", { className: "sev-pill sev-Critical" }, "SETTINGS STORE LOCKED"));
      gate.appendChild(el("strong", { style: { fontSize: "15px", color: "var(--text-bright)" } },
        "Encrypted profile store is currently locked"));
      gate.appendChild(el("div", { style: { maxWidth: "520px", color: "var(--text-muted)" } },
        "Hydrated secrets have been zeroed from memory via POST /api/settings/lock. Enter your passphrase to unlock."));
      const row = el("div", { style: { display: "flex", gap: "8px", alignItems: "center" } });
      const passInp = el("input", {
        id: "settingsUnlockPassInp",
        type: "password",
        className: "input",
        style: { width: "240px" },
        placeholder: "Settings store passphrase...",
        autocomplete: "off",
      });
      const unlockBtn = el("button", { type: "button", className: "btn btn-primary" }, "Unlock Store");
      unlockBtn.addEventListener("click", function () { unlockStore(passInp.value); });
      passInp.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") unlockStore(passInp.value);
      });
      row.appendChild(passInp);
      row.appendChild(unlockBtn);
      gate.appendChild(row);
      container.appendChild(gate);
      return;
    }

    if (showUnlockPrompt) {
      const bar = el("div", { className: "es-context-card", style: { display: "flex", gap: "8px", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap" } });
      bar.appendChild(el("span", { style: { color: "var(--text)" } }, "Enter passphrase to unlock encrypted settings:"));
      const ctrl = el("div", { style: { display: "flex", gap: "6px" } });
      const inp = el("input", { type: "password", className: "input", style: { width: "220px" }, placeholder: "Passphrase..." });
      const goBtn = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Unlock");
      const cancelBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Cancel");
      goBtn.addEventListener("click", function () { unlockStore(inp.value); });
      cancelBtn.addEventListener("click", function () { showUnlockPrompt = false; renderMain(); });
      ctrl.appendChild(inp);
      ctrl.appendChild(goBtn);
      ctrl.appendChild(cancelBtn);
      bar.appendChild(ctrl);
      container.appendChild(bar);
    }

    if (!searchQuery && activeCat === "user_credentials") {
      renderUserProfileAndCredentialsPanel(container);
      return;
    }

    if (!searchQuery && activeCat === "appearance") {
      renderAppearancePanel(container);
      return;
    }

    if (!searchQuery && activeCat === "ai_policy") {
      renderAiPolicyPanel(container);
      return;
    }

    if (!searchQuery && activeCat === "sentinelone") {
      const banner = el("div", { className: "guardrail-s1-banner" });
      const top = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } });
      top.appendChild(el("strong", { style: { color: "var(--danger-bright)" } },
        "Hard Architectural Policy: S1 Endpoint Agent Control Disabled"));
      top.appendChild(el("span", { className: "sev-pill sev-Critical" }, "NON-OVERRIDABLE"));
      banner.appendChild(top);
      banner.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        "SOCLens Web UI strictly permits read-only telemetry/DV queries and Case Closeout updates (analystVerdict, incidentStatus, threats/notes). Endpoint agent control actions cannot be enabled."));
      container.appendChild(banner);
    } else if (!searchQuery && activeCat === "splunk") {
      const banner = el("div", { className: "es-context-card" });
      const top = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" } });
      top.appendChild(el("strong", { style: { color: "var(--warn-bright)" } },
        "Splunk ES Custom Closing Status Discovery (conf-reviewstatuses + conf-log_review + MC v2)"));
      const syncBtn = el("button", { type: "button", className: "btn btn-xs btn-warn" }, "Re-Sync ES Schema");
      syncBtn.addEventListener("click", syncEsSchemaNow);
      top.appendChild(syncBtn);
      banner.appendChild(top);
      banner.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        lastEsSchemaNote || "Click Re-Sync ES Schema to fetch live Splunk ES closing statuses & dispositions."));
      container.appendChild(banner);
    } else if (!searchQuery && activeCat === "ai") {
      const effProv = getEffectiveAiProvider();
      const banner = el("div", { className: "es-context-card" });
      const top = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
      top.appendChild(el("strong", { style: { color: "var(--warn-bright)" } },
        "AI Provider & Model Discovery (GET /api/ai/models)"));
      const btns = el("div", { style: { display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" } });
      const refreshBtn = el("button", {
        id: "settingsRefreshAiModelsBtn",
        type: "button",
        className: "btn btn-xs btn-cyan",
        disabled: aiModelsLoading,
      }, aiModelsLoading ? "Probing..." : ("Refresh Models" + (effProv ? " (" + effProv + ")" : "")));
      refreshBtn.addEventListener("click", function () {
        loadAiModels({ probe: true, provider: getEffectiveAiProvider(), userTriggered: true });
      });
      const probeAllBtn = el("button", {
        id: "settingsProbeAllAiModelsBtn",
        type: "button",
        className: "btn btn-xs btn-ghost",
        disabled: aiModelsLoading,
      }, "Probe All Providers");
      probeAllBtn.addEventListener("click", function () {
        loadAiModels({ probe: true, provider: "", userTriggered: true });
      });
      btns.appendChild(refreshBtn);
      btns.appendChild(probeAllBtn);
      top.appendChild(btns);
      banner.appendChild(top);

      const statusBox = el("div", {
        id: "settingsAiModelsStatus",
        style: { display: "flex", flexWrap: "wrap", gap: "6px", alignItems: "center", fontSize: "11px" },
      });
      if (aiModelsLoading) {
        statusBox.appendChild(el("span", { className: "status-pill ff-model-status-warn" }, "Probing provider endpoints..."));
      } else if (aiModelsLastError) {
        statusBox.appendChild(el("span", { className: "sev-pill sev-Critical" }, "PROBE ERROR"));
        statusBox.appendChild(el("span", { style: { color: "var(--danger-bright)" } }, aiModelsLastError));
      } else if (aiDiscoveredByProvider.size === 0) {
        statusBox.appendChild(el("span", { style: { color: "var(--text-muted)" } },
          "Click Refresh Models to discover live models for Gemini, Ollama, OpenAI-compatible, or Copilot."));
      } else {
        for (const [provName, entry] of aiDiscoveredByProvider.entries()) {
          const ok = Boolean(entry && entry.ok);
          const cnt = Array.isArray(entry && entry.models) ? entry.models.length : 0;
          const label = ok
            ? (provName + ": " + cnt + " model(s)")
            : (provName + ": " + String((entry && entry.error) || "unavailable"));
          statusBox.appendChild(el("span", {
            className: ok ? "readonly-badge" : "sev-pill sev-Critical",
            title: (entry && entry.base_url) ? String(entry.base_url) : label,
          }, label));
        }
      }
      banner.appendChild(statusBox);
      container.appendChild(banner);
    } else if (!searchQuery && activeCat === "database") {
      const banner = el("div", {
        style: { display: "flex", justifyContent: "space-between", alignItems: "center", padding: "8px 11px", background: "var(--bg-surface)", border: "1px solid var(--border)", borderRadius: "5px", gap: "8px", flexWrap: "wrap" },
      });
      const left = el("div");
      left.appendChild(el("strong", { style: { color: "var(--text-bright)" } },
        "Database Engine Live Check (POST /api/settings/test-db)"));
      left.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        lastDbTestResult
          ? (lastDbTestResult.ok
              ? ("PASS: " + (lastDbTestResult.dialect || "db") + (lastDbTestResult.version ? " • " + lastDbTestResult.version : ""))
              : ("FAIL: " + (lastDbTestResult.error || "Connection error")))
          : "Verify connectivity with current form values without persisting."));
      const testDbBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Test DB Connection");
      testDbBtn.addEventListener("click", testDatabaseFromForm);
      banner.appendChild(left);
      banner.appendChild(testDbBtn);
      container.appendChild(banner);
    }

    const settingsList = (snapshot && Array.isArray(snapshot.settings)) ? snapshot.settings : [];
    const q = searchQuery.trim().toLowerCase();
    const rows = settingsList.filter(function (s) {
      if (!q) return s.category === activeCat;
      const envStr = Array.isArray(s.env_vars) ? s.env_vars.join(" ") : "";
      const hay = [s.key, envStr, s.label, s.description, s.category].join(" ").toLowerCase();
      return hay.includes(q);
    });

    if (!rows.length) {
      const empty = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
      empty.appendChild(el("span", { style: { color: "var(--text-muted)" } }, "No settings match this filter."));
      container.appendChild(empty);
      return;
    }

    function createCollapsibleDropdown(opts) {
      const open = isDropdownOpen(opts.id, opts.defaultOpen);
      const wrap = el("div", {
        className: "settings-dropdown" + (opts.activeClass ? (" " + opts.activeClass) : ""),
      });
      const header = el("button", {
        type: "button",
        className: "settings-dropdown-header",
        "aria-expanded": open ? "true" : "false",
      });
      const leftGrp = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap", minWidth: "0" } });
      const chev = el("span", { className: "settings-dropdown-chevron" }, open ? "\u25BE" : "\u25B8");
      leftGrp.appendChild(chev);
      leftGrp.appendChild(el("span", { style: { color: "var(--text-bright)" } }, opts.title));
      if (opts.subtitle) {
        leftGrp.appendChild(el("span", { style: { fontSize: "10.5px", color: "var(--text-muted)", fontWeight: "400" } }, opts.subtitle));
      }
      if (Array.isArray(opts.badges)) {
        for (const b of opts.badges) {
          leftGrp.appendChild(el("span", { className: b.cls || "admin-pill-badge" }, b.text));
        }
      }
      header.appendChild(leftGrp);
      if (opts.rightText) {
        header.appendChild(el("span", { style: { fontSize: "10.5px", color: "var(--text-dim)", fontWeight: "400" } }, opts.rightText));
      }

      const body = el("div", { className: "settings-dropdown-body" + (open ? "" : " sl-hidden") });
      if (typeof opts.buildBody === "function") {
        opts.buildBody(body);
      }
      if (typeof opts.onResetSection === "function") {
        const foot = el("div", { className: "settings-dropdown-footer" });
        const secResetBtn = el("button", {
          type: "button",
          className: "btn btn-xs btn-ghost",
          disabled: Boolean(opts.resetSectionDisabled),
          title: opts.resetSectionTitle || "Reset configured settings in this section back to defaults/unset",
        }, opts.resetSectionLabel || "Reset Section");
        secResetBtn.addEventListener("click", function (ev) {
          ev.stopPropagation();
          opts.onResetSection();
        });
        foot.appendChild(secResetBtn);
        body.appendChild(foot);
      }

      header.addEventListener("click", function () {
        const nextOpen = body.classList.contains("sl-hidden");
        dropdownState.set(opts.id, nextOpen);
        body.classList.toggle("sl-hidden", !nextOpen);
        chev.textContent = nextOpen ? "\u25BE" : "\u25B8";
        header.setAttribute("aria-expanded", nextOpen ? "true" : "false");
      });

      wrap.appendChild(header);
      wrap.appendChild(body);
      return wrap;
    }

    function createSslVerifyControl(rawVal, inheritLabel, onChange) {
      const wrap = el("div", { style: { display: "flex", flexDirection: "column", gap: "4px" } });
      const norm = String(rawVal == null ? "" : rawVal).trim();
      const lower = norm.toLowerCase();
      const isTrue = lower === "true" || lower === "1" || lower === "yes" || lower === "on";
      const isFalse = lower === "false" || lower === "0" || lower === "no" || lower === "off";
      const isCustom = Boolean(norm && !isTrue && !isFalse);
      const selVal = isCustom ? "__CUSTOM_CA__" : (isTrue ? "true" : (isFalse ? "false" : ""));

      const sel = el("select", { className: "select" });
      if (inheritLabel !== null) {
        sel.appendChild(el("option", { value: "", selected: selVal === "" }, inheritLabel));
      }
      sel.appendChild(el("option", { value: "true", selected: selVal === "true" }, "Verify SSL (true)"));
      sel.appendChild(el("option", { value: "false", selected: selVal === "false" }, "Insecure / Skip Verify (false)"));
      sel.appendChild(el("option", { value: "__CUSTOM_CA__", selected: selVal === "__CUSTOM_CA__" }, "Custom CA Bundle Path..."));

      const caInp = el("input", {
        type: "text",
        className: "input" + (isCustom ? "" : " sl-hidden"),
        style: { fontFamily: "var(--font-mono)" },
        value: isCustom ? norm : "",
        placeholder: "/path/to/ca-bundle.pem",
        autocomplete: "off",
      });
      sel.addEventListener("change", function () {
        if (sel.value === "__CUSTOM_CA__") {
          caInp.classList.remove("sl-hidden");
          onChange(caInp.value.trim());
          caInp.focus();
        } else {
          caInp.classList.add("sl-hidden");
          caInp.value = "";
          onChange(sel.value);
        }
      });
      caInp.addEventListener("input", function () {
        onChange(caInp.value.trim());
      });
      wrap.appendChild(sel);
      wrap.appendChild(caInp);
      return wrap;
    }

    function createChoicesWithCustomControl(rawVal, options, customLabel, customPlaceholder, onChange) {
      const wrap = el("div", { style: { display: "flex", flexDirection: "column", gap: "4px" } });
      const norm = String(rawVal == null ? "" : rawVal).trim();
      const known = new Set(options.map(function (o) { return o.value; }));
      const isCustom = Boolean(norm && !known.has(norm));
      const sel = el("select", { className: "select" });
      for (const opt of options) {
        sel.appendChild(el("option", { value: opt.value, selected: !isCustom && norm === opt.value }, opt.label));
      }
      if (customLabel) {
        sel.appendChild(el("option", { value: "__CUSTOM__", selected: isCustom }, customLabel));
      }
      const custInp = el("input", {
        type: "text",
        className: "input" + (isCustom ? "" : " sl-hidden"),
        style: { fontFamily: "var(--font-mono)" },
        value: isCustom ? norm : "",
        placeholder: customPlaceholder || "",
        autocomplete: "off",
      });
      sel.addEventListener("change", function () {
        if (sel.value === "__CUSTOM__") {
          custInp.classList.remove("sl-hidden");
          onChange(custInp.value.trim());
          custInp.focus();
        } else {
          custInp.classList.add("sl-hidden");
          custInp.value = "";
          onChange(sel.value);
        }
      });
      custInp.addEventListener("input", function () {
        onChange(custInp.value.trim());
      });
      wrap.appendChild(sel);
      if (customLabel) wrap.appendChild(custInp);
      return wrap;
    }

    function createSettingRowNode(s) {
      const isModified = dirtyEdits.has(s.key);
      const row = el("div", {
        className: "setting-row-card" + (isModified ? " modified" : ""),
        title: "Right-click or click ⋯ to copy key, ENV export, or reset",
      });

      const left = el("div");
      const titleRow = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" } });
      titleRow.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "12px" } }, s.label || s.key));
      if (s.secret) {
        titleRow.appendChild(el("span", { className: "admin-pill-badge" },
          s.configured ? "SECRET CONFIGURED" : "SECRET UNSET"));
      }
      if (s.env_override) {
        titleRow.appendChild(el("span", { className: "unbound-badge" }, "ENV OVERRIDE"));
      }
      left.appendChild(titleRow);

      const metaRow = el("div", { style: { display: "flex", gap: "8px", marginTop: "2px", flexWrap: "wrap" } });
      metaRow.appendChild(el("span", { className: "setting-key-mono" }, s.key));
      const envLabel = Array.isArray(s.env_vars) && s.env_vars.length ? s.env_vars.join(", ") : "";
      if (envLabel) {
        metaRow.appendChild(el("span", { className: "setting-env-mono" }, "ENV: " + envLabel));
      }
      left.appendChild(metaRow);
      if (s.description) {
        left.appendChild(el("div", { style: { fontSize: "10.8px", color: "var(--text-muted)", marginTop: "2px" } }, s.description));
      }

      const mid = el("div");
      const curVal = getSettingCurrentValue(s);
      const choices = Array.isArray(s.choices) ? s.choices : [];

      if (s.key === "rf_llm_model") {
        const effProv = getEffectiveAiProvider();
        const curVal = normalizeModelName(getSettingCurrentValue(s));
        const pickerWrap = el("div", { className: "ai-model-picker-wrap" });
        const pickerRow = el("div", { className: "ai-model-picker-row" });

        const provEntry = effProv ? aiDiscoveredByProvider.get(effProv) : null;
        const provDefault = normalizeModelName(
          (aiModelsMeta.provider_defaults && aiModelsMeta.provider_defaults[effProv])
          || (effProv === String(aiModelsMeta.default_provider || "").toLowerCase() ? aiModelsMeta.default_model : "")
        );

        const optionsList = [];
        const seenModelVals = new Set();
        if (effProv && provEntry && Array.isArray(provEntry.models)) {
          for (const rawM of provEntry.models) {
            const m = normalizeModelName(rawM);
            if (!m || seenModelVals.has(m)) continue;
            seenModelVals.add(m);
            optionsList.push({ value: m, label: m });
          }
        } else if (!effProv) {
          for (const [pName, entry] of aiDiscoveredByProvider.entries()) {
            if (!entry || !Array.isArray(entry.models)) continue;
            for (const rawM of entry.models) {
              const m = normalizeModelName(rawM);
              if (!m || seenModelVals.has(m)) continue;
              seenModelVals.add(m);
              optionsList.push({ value: m, label: "[" + pName + "] " + m });
            }
          }
        }
        const inDiscovered = Boolean(curVal && seenModelVals.has(curVal));
        const useManual = aiManualModelMode || (Boolean(curVal) && !inDiscovered);
        const selVal = useManual ? MANUAL_MODEL_VALUE : (curVal || "");

        const sel = el("select", { id: "setRfLlmModelSelect", className: "select", style: { flex: "1 1 auto" } });
        sel.appendChild(el("option", { value: "", selected: selVal === "" },
          "Auto (" + (provDefault || "Provider Default") + ")"));
        for (const item of optionsList) {
          sel.appendChild(el("option", { value: item.value, selected: selVal === item.value }, item.label));
        }
        sel.appendChild(el("option", { value: MANUAL_MODEL_VALUE, selected: selVal === MANUAL_MODEL_VALUE },
          "(Custom / Manual Model Name)"));

        const rowRefreshBtn = el("button", {
          id: "settingsRowRefreshAiModelsBtn",
          type: "button",
          className: "btn btn-xs btn-cyan",
          disabled: aiModelsLoading,
          title: "Probe available models for " + (effProv || "all providers"),
        }, aiModelsLoading ? "..." : "Refresh Models");
        rowRefreshBtn.addEventListener("click", function () {
          loadAiModels({ probe: true, provider: getEffectiveAiProvider(), userTriggered: true });
        });

        pickerRow.appendChild(sel);
        pickerRow.appendChild(rowRefreshBtn);
        pickerWrap.appendChild(pickerRow);

        const manInp = el("input", {
          id: "setRfLlmModelInput",
          type: "text",
          className: "input" + (useManual ? "" : " sl-hidden"),
          style: { fontFamily: "var(--font-mono)" },
          value: curVal,
          placeholder: "Enter exact model ID (e.g. gemini-2.5-flash, qwen2.5-coder:14b)...",
          autocomplete: "off",
        });
        manInp.addEventListener("input", function () {
          const cleaned = normalizeModelName(manInp.value);
          dirtyEdits.set(s.key, cleaned);
          updateDirtyBadges();
          row.classList.add("modified");
        });
        pickerWrap.appendChild(manInp);

        sel.addEventListener("change", function () {
          if (sel.value === MANUAL_MODEL_VALUE) {
            aiManualModelMode = true;
            manInp.classList.remove("sl-hidden");
            const cleaned = normalizeModelName(manInp.value);
            dirtyEdits.set(s.key, cleaned);
            manInp.focus();
          } else {
            aiManualModelMode = false;
            manInp.classList.add("sl-hidden");
            const cleaned = normalizeModelName(sel.value);
            manInp.value = cleaned;
            dirtyEdits.set(s.key, cleaned);
          }
          updateDirtyBadges();
          row.classList.add("modified");
        });

        let statusText = "Click Refresh Models to probe available models for " + (effProv || "active provider") + ".";
        let statusCls = "ai-discovery-note";
        if (aiModelsLoading) {
          statusText = "Probing " + (effProv || "AI providers") + "...";
        } else if (provEntry) {
          if (provEntry.ok === false && provEntry.error) {
            statusText = effProv + " probe error: " + String(provEntry.error);
            statusCls = "ai-discovery-note err";
          } else {
            const cnt = Array.isArray(provEntry.models) ? provEntry.models.length : 0;
            statusText = effProv + ": " + cnt + " model(s) discovered" + (provEntry.base_url ? (" (" + provEntry.base_url + ")") : "");
            statusCls = cnt > 0 ? "ai-discovery-note ok" : "ai-discovery-note";
          }
        }
        pickerWrap.appendChild(el("div", { id: "settingsRowAiModelStatus", className: statusCls }, statusText));
        mid.appendChild(pickerWrap);
      } else if (s.key === "soclens_timezone") {
        const tzChoices = (shell && shell.getState().status && Array.isArray(shell.getState().status.timezone_choices))
          ? shell.getState().status.timezone_choices
          : [
              { value: "America/New_York", label: "US Eastern (America/New_York)" },
              { value: "UTC", label: "UTC (Coordinated Universal Time)" },
              { value: "local", label: "System Local Timezone" },
            ];
        const knownVals = new Set(tzChoices.map(function (c) { return c.value; }));
        const isCustomVal = Boolean(curVal && !knownVals.has(curVal));
        const tzWrap = el("div", { style: { display: "flex", flexDirection: "column", gap: "4px" } });
        const sel = el("select", { id: "settingsTimezoneSelect", className: "select" });
        for (const ch of tzChoices) {
          sel.appendChild(el("option", { value: ch.value, selected: !isCustomVal && curVal === ch.value }, ch.label));
        }
        sel.appendChild(el("option", { value: "__CUSTOM__", selected: isCustomVal }, "(Custom IANA Zone / UTC Offset)"));
        const customInp = el("input", {
          id: "settingsTimezoneCustomInput",
          type: "text",
          className: "input" + (isCustomVal ? "" : " sl-hidden"),
          style: { fontFamily: "var(--font-mono)" },
          value: isCustomVal ? curVal : "",
          placeholder: "e.g. America/Chicago, Europe/London, UTC-05:00",
          autocomplete: "off",
        });
        sel.addEventListener("change", function () {
          if (sel.value === "__CUSTOM__") {
            customInp.classList.remove("sl-hidden");
            dirtyEdits.set(s.key, customInp.value.trim() || "America/New_York");
            customInp.focus();
          } else {
            customInp.classList.add("sl-hidden");
            customInp.value = "";
            dirtyEdits.set(s.key, sel.value);
          }
          updateDirtyBadges();
          row.classList.add("modified");
        });
        customInp.addEventListener("input", function () {
          dirtyEdits.set(s.key, customInp.value.trim());
          updateDirtyBadges();
          row.classList.add("modified");
        });
        tzWrap.appendChild(sel);
        tzWrap.appendChild(customInp);
        mid.appendChild(tzWrap);
      } else if (s.value_type === "ssl_verify") {
        const inheritLbl = s.default ? ("Default (" + s.default + ")") : "Inherit Global RF SSL";
        mid.appendChild(createSslVerifyControl(curVal, inheritLbl, function (val) {
          dirtyEdits.set(s.key, val);
          updateDirtyBadges();
          row.classList.add("modified");
        }));
      } else if (s.key === "splunk_app") {
        mid.appendChild(createChoicesWithCustomControl(curVal, [
          { value: "SplunkEnterpriseSecuritySuite", label: "SplunkEnterpriseSecuritySuite (Splunk ES)" },
          { value: "search", label: "search (Splunk Core)" },
        ], "(Custom Splunk App...)", "e.g. my_custom_app", function (val) {
          dirtyEdits.set(s.key, val);
          updateDirtyBadges();
          row.classList.add("modified");
        }));
      } else if (choices.length > 0) {
        const sel = buildChoicesSelect(choices, curVal, {
          onChange: function (val) {
            dirtyEdits.set(s.key, val);
            updateDirtyBadges();
            row.classList.add("modified");
            if (s.key === "rf_llm_provider") {
              aiManualModelMode = false;
              for (const dKey of Array.from(dropdownState.keys())) {
                if (dKey.startsWith("ai_llm_")) dropdownState.delete(dKey);
              }
              const nextProv = String(val || "").trim().toLowerCase();
              if (nextProv && !aiDiscoveredByProvider.has(nextProv)) {
                loadAiModels({ probe: true, provider: nextProv, userTriggered: false });
              } else {
                renderMain();
              }
            } else if (s.key === "secret_provider") {
              for (const dKey of Array.from(dropdownState.keys())) {
                if (dKey.startsWith("sm_")) dropdownState.delete(dKey);
              }
              secretsCatalogData = null;
              secretsFieldsList = [];
              secretsSelectedItemId = "";
              secretsSelectedRef = "";
              secretsTestResult = null;
              renderMain();
            } else if (
              s.key === "tss_auth_mode" ||
              s.key === "vault_auth_mode" ||
              s.key === "akeyless_auth_mode" ||
              s.key === "ms_copilot_auth_mode"
            ) {
              renderMain();
            }
          },
        });
        mid.appendChild(sel);
      } else if (s.value_type === "bool") {
        const boolOn = isTruthyStr(curVal);
        const lbl = el("label", { style: { display: "inline-flex", alignItems: "center", gap: "7px", cursor: "pointer", fontWeight: "600" } });
        const chk = el("input", { type: "checkbox", checked: boolOn });
        const txt = el("span", null, boolOn ? "Enabled (true)" : "Disabled (false)");
        chk.addEventListener("change", function () {
          const next = chk.checked ? "true" : "false";
          dirtyEdits.set(s.key, next);
          txt.textContent = chk.checked ? "Enabled (true)" : "Disabled (false)";
          updateDirtyBadges();
          row.classList.add("modified");
        });
        lbl.appendChild(chk);
        lbl.appendChild(txt);
        mid.appendChild(lbl);
      } else if (s.secret) {
        const inpWrap = el("div", { style: { display: "flex", flexDirection: "column", gap: "3px" } });
        const inp = el("input", {
          type: showSecretInputs ? "text" : "password",
          className: "input",
          style: { fontFamily: "var(--font-mono)" },
          value: dirtyEdits.has(s.key) ? dirtyEdits.get(s.key) : "",
          placeholder: s.configured ? "******** (unchanged)" : "Enter secret or hydrate PAM...",
          autocomplete: "off",
        });
        inp.addEventListener("input", function () {
          const val = inp.value;
          if (!val || val === "********") {
            dirtyEdits.delete(s.key);
            row.classList.remove("modified");
          } else {
            dirtyEdits.set(s.key, val);
            row.classList.add("modified");
          }
          updateDirtyBadges();
        });
        inpWrap.appendChild(inp);
        if (showSecretInputs && s.configured && !dirtyEdits.has(s.key)) {
          inpWrap.appendChild(el("span", { style: { fontSize: "10px", fontFamily: "var(--font-mono)", color: "var(--cyan)" } },
            "Masked status: ******** (" + getOriginMeta(s).label + ", plaintext hidden by security policy)"));
        }
        mid.appendChild(inpWrap);
      } else {
        const inp = el("input", {
          type: "text",
          className: "input",
          style: { fontFamily: "var(--font-mono)" },
          value: curVal,
          placeholder: s.default ? ("Default: " + s.default) : "",
        });
        inp.addEventListener("input", function () {
          dirtyEdits.set(s.key, inp.value);
          updateDirtyBadges();
          row.classList.add("modified");
        });
        mid.appendChild(inp);
      }

      const right = el("div", { style: { display: "flex", alignItems: "center", gap: "6px" } });
      const originMeta = isModified ? { label: "MODIFIED", cls: "origin-SESSION" } : getOriginMeta(s);
      right.appendChild(el("span", { className: "origin-badge " + originMeta.cls }, originMeta.label));

      const resetBtn = el("button", {
        type: "button",
        className: "btn btn-xs btn-ghost",
        title: "Discard unsaved edit",
        disabled: !isModified,
      }, "\u21BA");
      resetBtn.addEventListener("click", function () {
        dirtyEdits.delete(s.key);
        if (s.key === "rf_llm_model") {
          aiManualModelMode = false;
        }
        updateDirtyBadges();
        renderMain();
        if (shell) shell.showToast("Discarded unsaved edit for " + s.key);
      });
      right.appendChild(resetBtn);

      const canRowReset = canResetSetting(s);
      right.appendChild(createMiniResetBtn({
        label: s.secret ? "Clear Key" : "Reset",
        title: canRowReset
          ? ("Reset " + s.key + " to default/unset (clears saved, session/PAM, and DB overrides)")
          : (s.env_override ? ("Set via environment variable " + s.env_override) : "Already at default / unset"),
        disabled: !canRowReset,
        resetKey: s.key,
        onClick: function () {
          resetSettingsKeys([s.key], { explicitKeysOnly: true });
        },
      }));

      if (Ctx) {
        right.appendChild(Ctx.createParityButton(function () { return buildSettingRowMenu(s); }));
        Ctx.attachContextTrigger(row, function () { return buildSettingRowMenu(s); });
      }

      row.appendChild(left);
      row.appendChild(mid);
      row.appendChild(right);
      return row;
    }

    function renderInstanceField(grid, labelTxt, inputType, value, placeholder, onChange, resetOpts) {
      const fg = el("div", { className: "field-group" });
      if (resetOpts && (resetOpts.onReset || resetOpts.canReset !== undefined)) {
        const lblRow = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "4px", flexWrap: "wrap" } });
        lblRow.appendChild(el("label", { className: "field-label" }, labelTxt));
        lblRow.appendChild(createMiniResetBtn({
          label: resetOpts.label || "Reset",
          title: resetOpts.title || ("Reset " + labelTxt),
          disabled: resetOpts.disabled !== undefined ? Boolean(resetOpts.disabled) : !resetOpts.canReset,
          resetField: resetOpts.resetField,
          onClick: resetOpts.onReset,
        }));
        fg.appendChild(lblRow);
      } else {
        fg.appendChild(el("label", { className: "field-label" }, labelTxt));
      }
      const inp = el("input", {
        type: inputType,
        className: "input",
        style: { fontFamily: "var(--font-mono)" },
        value: value || "",
        placeholder: placeholder || "",
        autocomplete: "off",
      });
      inp.addEventListener("input", function () { onChange(inp.value); });
      fg.appendChild(inp);
      grid.appendChild(fg);
      return inp;
    }

    function renderCompactFieldGrid(body, specsList) {
      const grid = el("div", { className: "settings-instance-grid" });
      for (const s of specsList) {
        const fg = el("div", {
          className: "field-group",
          title: s.description ? (s.key + " — " + s.description) : s.key,
        });
        const lblRow = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "4px", flexWrap: "wrap" } });
        lblRow.appendChild(el("label", { className: "field-label" }, s.label || s.key));
        const badgesWrap = el("div", { style: { display: "flex", alignItems: "center", gap: "4px" } });
        if (s.secret) {
          if (s.vault_hydrated) {
            badgesWrap.appendChild(el("span", {
              className: "origin-badge origin-HYDRATED",
              style: { fontSize: "9.5px", padding: "1px 5px" },
            }, "HYDRATED"));
          } else {
            badgesWrap.appendChild(el("span", {
              className: s.configured ? "readonly-badge" : "admin-pill-badge",
              style: { fontSize: "9.5px", padding: "1px 5px" },
            }, s.configured ? "SET" : "UNSET"));
          }
        }
        if (s.env_override) {
          badgesWrap.appendChild(el("span", {
            className: "unbound-badge",
            style: { fontSize: "9.5px", padding: "1px 5px" },
          }, "ENV"));
        }
        if (dirtyEdits.has(s.key)) {
          badgesWrap.appendChild(el("span", {
            className: "origin-badge origin-SESSION",
            style: { fontSize: "9.5px", padding: "1px 5px" },
          }, "MODIFIED"));
          const undoMini = el("button", {
            type: "button",
            className: "btn btn-xs btn-ghost setting-mini-btn",
            title: "Discard unsaved edit for " + s.key,
          }, "\u21BA");
          undoMini.addEventListener("click", function (ev) {
            ev.stopPropagation();
            dirtyEdits.delete(s.key);
            if (s.category === "secret_manager") secretsInlineCreds.delete(s.key);
            if (s.key === "rf_llm_model") aiManualModelMode = false;
            updateDirtyBadges();
            renderMain();
            if (shell) shell.showToast("Discarded unsaved edit for " + s.key);
          });
          badgesWrap.appendChild(undoMini);
        }
        const canRstField = canResetSetting(s);
        badgesWrap.appendChild(createMiniResetBtn({
          label: s.secret ? "Clear Key" : "Reset",
          title: canRstField
            ? ("Reset " + (s.label || s.key) + " (" + s.key + ") to default/unset")
            : (s.env_override ? ("Set via environment variable " + s.env_override) : "Already at default / unset"),
          disabled: !canRstField,
          resetKey: s.key,
          onClick: function () {
            resetSettingsKeys([s.key], { explicitKeysOnly: true });
          },
        }));
        lblRow.appendChild(badgesWrap);
        fg.appendChild(lblRow);

        const curVal = getSettingCurrentValue(s);
        const choices = Array.isArray(s.choices) ? s.choices : [];
        if (s.key === "soclens_timezone") {
          const tzChoices = (shell && shell.getState().status && Array.isArray(shell.getState().status.timezone_choices))
            ? shell.getState().status.timezone_choices
            : [
                { value: "America/New_York", label: "US Eastern (America/New_York)" },
                { value: "UTC", label: "UTC (Coordinated Universal Time)" },
                { value: "local", label: "System Local Timezone" },
              ];
          const knownVals = new Set(tzChoices.map(function (c) { return c.value; }));
          const isCustomVal = Boolean(curVal && !knownVals.has(curVal));
          const sel = el("select", { id: "settingsTimezoneSelect", className: "select" });
          for (const ch of tzChoices) {
            sel.appendChild(el("option", { value: ch.value, selected: !isCustomVal && curVal === ch.value }, ch.label));
          }
          sel.appendChild(el("option", { value: "__CUSTOM__", selected: isCustomVal }, "(Custom IANA Zone / UTC Offset)"));
          const customInp = el("input", {
            id: "settingsTimezoneCustomInput",
            type: "text",
            className: "input" + (isCustomVal ? "" : " sl-hidden"),
            style: { fontFamily: "var(--font-mono)", marginTop: "4px" },
            value: isCustomVal ? curVal : "",
            placeholder: "e.g. America/Chicago, Europe/London",
            autocomplete: "off",
          });
          sel.addEventListener("change", function () {
            if (sel.value === "__CUSTOM__") {
              customInp.classList.remove("sl-hidden");
              dirtyEdits.set(s.key, customInp.value.trim() || "America/New_York");
              customInp.focus();
            } else {
              customInp.classList.add("sl-hidden");
              customInp.value = "";
              dirtyEdits.set(s.key, sel.value);
            }
            updateDirtyBadges();
          });
          customInp.addEventListener("input", function () {
            dirtyEdits.set(s.key, customInp.value.trim());
            updateDirtyBadges();
          });
          fg.appendChild(sel);
          fg.appendChild(customInp);
        } else if (s.value_type === "ssl_verify") {
          const inheritLbl = s.default ? ("Default (" + s.default + ")") : "Inherit Global RF SSL";
          fg.appendChild(createSslVerifyControl(curVal, inheritLbl, function (val) {
            dirtyEdits.set(s.key, val);
            updateDirtyBadges();
          }));
        } else if (s.key === "splunk_app") {
          fg.appendChild(createChoicesWithCustomControl(curVal, [
            { value: "SplunkEnterpriseSecuritySuite", label: "SplunkEnterpriseSecuritySuite (Splunk ES)" },
            { value: "search", label: "search (Splunk Core)" },
          ], "(Custom Splunk App...)", "e.g. my_custom_app", function (val) {
            dirtyEdits.set(s.key, val);
            updateDirtyBadges();
          }));
        } else if (choices.length > 0) {
          const sel = buildChoicesSelect(choices, curVal, {
            id: "settingSelect_" + s.key,
            onChange: function (val) {
              dirtyEdits.set(s.key, val);
              if (s.category === "secret_manager") secretsInlineCreds.set(s.key, val);
              updateDirtyBadges();
              if (s.key === "secret_provider") {
                for (const dKey of Array.from(dropdownState.keys())) {
                  if (dKey.startsWith("sm_")) dropdownState.delete(dKey);
                }
                secretsCatalogData = null;
                secretsFieldsList = [];
                secretsSelectedItemId = "";
                secretsSelectedRef = "";
                secretsTestResult = null;
                renderMain();
              } else if (s.key === "tss_auth_mode" || s.key === "vault_auth_mode" || s.key === "akeyless_auth_mode") {
                renderMain();
              }
            },
          });
          fg.appendChild(sel);
        } else if (s.value_type === "bool") {
          const boolOn = isTruthyStr(curVal);
          const lbl = el("label", { style: { display: "inline-flex", alignItems: "center", gap: "6px", cursor: "pointer", fontSize: "11.5px", padding: "5px 0" } });
          const chk = el("input", { type: "checkbox", checked: boolOn });
          const txt = el("span", null, boolOn ? "Enabled (true)" : "Disabled (false)");
          chk.addEventListener("change", function () {
            dirtyEdits.set(s.key, chk.checked ? "true" : "false");
            txt.textContent = chk.checked ? "Enabled (true)" : "Disabled (false)";
            updateDirtyBadges();
          });
          lbl.appendChild(chk);
          lbl.appendChild(txt);
          fg.appendChild(lbl);
        } else if (s.secret) {
          const inp = el("input", {
            id: "settingInput_" + s.key,
            type: showSecretInputs ? "text" : "password",
            className: "input",
            style: { fontFamily: "var(--font-mono)" },
            value: dirtyEdits.has(s.key) ? dirtyEdits.get(s.key) : "",
            placeholder: s.configured ? "******** (unchanged)" : "Enter secret or hydrate PAM...",
            autocomplete: "off",
          });
          inp.addEventListener("input", function () {
            const val = inp.value;
            if (!val || val === "********") {
              dirtyEdits.delete(s.key);
              if (s.category === "secret_manager") secretsInlineCreds.delete(s.key);
            } else {
              dirtyEdits.set(s.key, val);
              if (s.category === "secret_manager") secretsInlineCreds.set(s.key, val);
            }
            updateDirtyBadges();
          });
          fg.appendChild(inp);
        } else {
          const inp = el("input", {
            id: "settingInput_" + s.key,
            type: "text",
            className: "input",
            style: { fontFamily: "var(--font-mono)" },
            value: curVal,
            placeholder: s.default ? ("Default: " + s.default) : "",
            autocomplete: "off",
          });
          inp.addEventListener("input", function () {
            dirtyEdits.set(s.key, inp.value);
            if (s.category === "secret_manager") secretsInlineCreds.set(s.key, inp.value);
            updateDirtyBadges();
          });
          fg.appendChild(inp);
        }

        if (Ctx) {
          Ctx.attachContextTrigger(fg, function () { return buildSettingRowMenu(s); });
        }
        grid.appendChild(fg);
      }
      body.appendChild(grid);
    }

    function renderS1SiteMappingsSection(targetContainer) {
      if (s1MappingsData === null && !s1MappingsLoading && !s1MappingsError) {
        loadS1SiteMappings();
      }
      const canEditMap = Boolean(
        adminMountMode || (shell && (shell.getState().adminEnabled || shell.getState().tier2Enabled))
      );
      const card = el("div", {
        className: "es-context-card",
        style: { display: "flex", flexDirection: "column", gap: "8px", marginTop: "6px" },
      });
      const hdr = el("div", {
        style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" },
      });
      const titleGrp = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
      titleGrp.appendChild(el("strong", { style: { color: "var(--text-bright)" } },
        "SentinelOne Site & Tenant Auto-Mapping"));
      const mappedList = (s1MappingsData && Array.isArray(s1MappingsData.mappings)) ? s1MappingsData.mappings : [];
      const unmappedList = (s1MappingsData && Array.isArray(s1MappingsData.unmapped_sites)) ? s1MappingsData.unmapped_sites : [];
      titleGrp.appendChild(el("span", { className: "readonly-badge" }, mappedList.length + " mapped"));
      titleGrp.appendChild(el("span", {
        className: unmappedList.length > 0 ? "sev-pill sev-High" : "admin-pill-badge",
      }, unmappedList.length + " unmapped"));
      if (!canEditMap) {
        titleGrp.appendChild(el("span", { className: "admin-pill-badge" }, "Edit requires Tier 2 / Admin"));
      }
      hdr.appendChild(titleGrp);

      const actBtns = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap" } });
      const refBtn = el("button", {
        type: "button",
        className: "btn btn-xs btn-ghost",
        disabled: s1MappingsLoading,
      }, s1MappingsLoading ? "Loading..." : "Refresh");
      refBtn.addEventListener("click", function () {
        s1MappingsError = "";
        loadS1SiteMappings();
      });
      actBtns.appendChild(refBtn);

      const autoBtn = el("button", {
        type: "button",
        className: "btn btn-xs btn-cyan",
        disabled: s1MappingsLoading,
      }, s1MappingsLoading ? "Sweeping..." : "Auto-Map Missing Sites");
      autoBtn.addEventListener("click", function () { triggerS1AutoMap(true); });
      actBtns.appendChild(autoBtn);

      if (canEditMap) {
        const addBtn = el("button", { type: "button", className: "btn btn-xs btn-purple" }, "+ Pin Site ID");
        addBtn.addEventListener("click", function () {
          s1MapEditKey = "__new__";
          s1MapForm = {
            instance_id: "primary",
            site_id: "",
            site_name: "",
            tenant_id: "",
            note: "",
            locked: true,
          };
          renderMain();
        });
        actBtns.appendChild(addBtn);
      }
      hdr.appendChild(actBtns);
      card.appendChild(hdr);

      card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        "Automatically maps S1 alerts missing siteName (or showing raw siteId) across DB overrides, S1 alerts/agents/sites API, and correlated Splunk ES findings/assets."));

      if (s1MappingsError) {
        card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--danger-bright)" } }, s1MappingsError));
      } else if (s1AutoMapResult) {
        card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ok-bright)" } },
          "Last sweep scanned " + (s1AutoMapResult.scanned_s1_records || 0) + " S1 record(s): +" +
          (s1AutoMapResult.newly_mapped_count || 0) + " new, " +
          (s1AutoMapResult.updated_mapping_count || 0) + " updated, " +
          (s1AutoMapResult.unmapped_count || 0) + " unmapped remaining."));
      }

      if (s1MapForm && canEditMap) {
        const fBox = el("div", {
          style: {
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))",
            gap: "6px",
            padding: "8px",
            background: "var(--bg-surface)",
            border: "1px solid var(--border)",
            borderRadius: "4px",
          },
        });
        const sidInp = el("input", {
          type: "text",
          className: "input",
          value: s1MapForm.site_id || "",
          placeholder: "S1 Site ID (required)",
          readOnly: s1MapEditKey !== "__new__",
        });
        const instInp = el("input", {
          type: "text",
          className: "input",
          value: s1MapForm.instance_id || "primary",
          placeholder: "Instance (primary)",
          readOnly: s1MapEditKey !== "__new__",
        });
        const snameInp = el("input", {
          type: "text",
          className: "input",
          value: s1MapForm.site_name || "",
          placeholder: "Resolved Site Name",
        });
        const tenInp = el("input", {
          type: "text",
          className: "input",
          value: s1MapForm.tenant_id || "",
          placeholder: "Tenant Code (e.g. ACME)",
        });
        const noteInp = el("input", {
          type: "text",
          className: "input",
          value: s1MapForm.note || "",
          placeholder: "Evidence / Note (optional)",
        });
        const lockLbl = el("label", { style: { display: "flex", alignItems: "center", gap: "5px", fontSize: "11px" } });
        const lockCb = el("input", { type: "checkbox", checked: Boolean(s1MapForm.locked) });
        lockLbl.appendChild(lockCb);
        lockLbl.appendChild(el("span", {}, "Lock override"));

        fBox.appendChild(sidInp);
        fBox.appendChild(instInp);
        fBox.appendChild(snameInp);
        fBox.appendChild(tenInp);
        fBox.appendChild(noteInp);
        fBox.appendChild(lockLbl);

        const fAct = el("div", { style: { display: "flex", gap: "6px", alignItems: "center" } });
        const saveMapBtn = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Save Mapping");
        saveMapBtn.addEventListener("click", function () {
          saveS1SiteMapping({
            site_id: sidInp.value.trim(),
            instance_id: instInp.value.trim() || "primary",
            site_name: snameInp.value.trim(),
            tenant_id: tenInp.value.trim(),
            note: noteInp.value.trim(),
            locked: Boolean(lockCb.checked),
          });
        });
        const cancelMapBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Cancel");
        cancelMapBtn.addEventListener("click", function () {
          s1MapEditKey = "";
          s1MapForm = null;
          renderMain();
        });
        fAct.appendChild(saveMapBtn);
        fAct.appendChild(cancelMapBtn);
        fBox.appendChild(fAct);
        card.appendChild(fBox);
      }

      if (unmappedList.length > 0) {
        const uBox = el("div", { style: { display: "flex", flexDirection: "column", gap: "4px" } });
        uBox.appendChild(el("strong", { style: { fontSize: "11px", color: "var(--warn-bright)" } },
          "Unmapped S1 Site IDs Seen in Alerts"));
        for (const u of unmappedList) {
          const uRow = el("div", {
            style: {
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: "8px",
              padding: "4px 7px",
              background: "var(--bg-surface)",
              borderRadius: "4px",
              fontSize: "11px",
              flexWrap: "wrap",
            },
          });
          const hosts = Array.isArray(u.sample_hosts) && u.sample_hosts.length ? (" • hosts: " + u.sample_hosts.join(", ")) : "";
          const doms = Array.isArray(u.sample_domains) && u.sample_domains.length ? (" • domains: " + u.sample_domains.join(", ")) : "";
          uRow.appendChild(el("span", { style: { fontFamily: "var(--font-mono)" } },
            String(u.site_id || "") + " [" + String(u.instance_id || "primary") + "] (" +
            (u.alert_count || 0) + " alert(s))" + hosts + doms));
          if (canEditMap) {
            const pinBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Map / Pin");
            pinBtn.addEventListener("click", function () {
              s1MapEditKey = String(u.instance_id || "primary") + "::" + String(u.site_id || "");
              s1MapForm = {
                instance_id: String(u.instance_id || "primary"),
                site_id: String(u.site_id || ""),
                site_name: String(u.site_name || ""),
                tenant_id: String(u.tenant_id || ""),
                note: "",
                locked: true,
              };
              renderMain();
            });
            uRow.appendChild(pinBtn);
          }
          uBox.appendChild(uRow);
        }
        card.appendChild(uBox);
      }

      if (mappedList.length === 0 && !s1MappingsLoading) {
        card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--text-dim)" } },
          "No learned or pinned SentinelOne site mappings persisted yet."));
      } else if (mappedList.length > 0) {
        const tblWrap = el("div", { className: "qd-table-scroll", style: { border: "1px solid var(--border)", borderRadius: "var(--radius-sm)" } });
        const tbl = el("table", { className: "qd-mini-table" });
        const thead = el("thead");
        const htr = el("tr");
        for (const hLbl of ["Site ID", "Site Name", "Tenant", "Source", "Conf", "Evidence", ...(canEditMap ? ["Actions"] : [])]) {
          htr.appendChild(el("th", null, hLbl));
        }
        thead.appendChild(htr);
        tbl.appendChild(thead);
        const tbody = el("tbody");
        for (const m of mappedList) {
          const tr = el("tr");
          tr.appendChild(el("td", { style: { fontFamily: "var(--font-mono)" } },
            String(m.site_id || "") + (m.instance_id && m.instance_id !== "primary" ? (" (" + m.instance_id + ")") : "")));
          tr.appendChild(el("td", null, String(m.site_name || "—")));
          tr.appendChild(el("td", { style: { fontWeight: "600" } }, String(m.tenant_id || "—")));
          tr.appendChild(el("td", null,
            String(m.source || "auto") + (m.locked ? " [LOCKED]" : "")));
          tr.appendChild(el("td", null,
            Math.round(Number(m.confidence || 0) * 100) + "%"));
          const evSum = (m.evidence && typeof m.evidence === "object" && m.evidence.summary)
            ? String(m.evidence.summary)
            : "—";
          tr.appendChild(el("td", { style: { color: "var(--text-muted)" }, title: evSum },
            evSum.length > 72 ? (evSum.slice(0, 69) + "...") : evSum));
          if (canEditMap) {
            const actTd = el("td", { style: { whiteSpace: "nowrap" } });
            const eBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost", style: { marginRight: "4px" } }, "Edit");
            eBtn.addEventListener("click", function () {
              s1MapEditKey = String(m.instance_id || "primary") + "::" + String(m.site_id || "");
              s1MapForm = {
                instance_id: String(m.instance_id || "primary"),
                site_id: String(m.site_id || ""),
                site_name: String(m.site_name || ""),
                tenant_id: String(m.tenant_id || ""),
                note: evSum === "—" ? "" : evSum,
                locked: Boolean(m.locked),
              };
              renderMain();
            });
            const dBtn = el("button", { type: "button", className: "btn btn-xs btn-danger" }, "Del");
            dBtn.addEventListener("click", function () {
              deleteS1SiteMapping(String(m.site_id || ""), String(m.instance_id || "primary"));
            });
            actTd.appendChild(eBtn);
            actTd.appendChild(dBtn);
            tr.appendChild(actTd);
          }
          tbody.appendChild(tr);
        }
        tbl.appendChild(tbody);
        tblWrap.appendChild(tbl);
        card.appendChild(tblWrap);
      }
      targetContainer.appendChild(card);
    }

    async function loadS1SiteMappings() {
      if (s1MappingsLoading) return;
      s1MappingsLoading = true;
      s1MappingsError = "";
      try {
        const res = await API.apiFetch("/api/sentinelone/site-mappings");
        s1MappingsData = res;
      } catch (err) {
        s1MappingsError = "Unable to load S1 site mappings: " + (err.message || err);
      } finally {
        s1MappingsLoading = false;
        if (activeCat === "sentinelone" && !searchQuery) renderMain();
      }
    }

    async function triggerS1AutoMap(forceRefresh) {
      if (s1MappingsLoading) return;
      s1MappingsLoading = true;
      s1MappingsError = "";
      if (activeCat === "sentinelone") renderMain();
      try {
        const res = await API.apiFetch("/api/sentinelone/site-mappings/auto-map", {
          method: "POST",
          body: { allow_live_api: true, include_es_assets: true, force_live_refresh: Boolean(forceRefresh) },
        });
        s1AutoMapResult = res;
        s1MappingsData = {
          mappings: Array.isArray(res.mappings) ? res.mappings : [],
          unmapped_sites: Array.isArray(res.unmapped_sites) ? res.unmapped_sites : [],
          total_mappings: Number(res.total_mappings || 0),
          unmapped_count: Number(res.unmapped_count || 0),
        };
        if (shell) {
          shell.showToast(
            "S1 Auto-Map finished: +" + (res.newly_mapped_count || 0) + " new, " +
            (res.unmapped_count || 0) + " unmapped."
          );
        }
      } catch (err) {
        s1MappingsError = "S1 Auto-Map failed: " + (err.message || err);
      } finally {
        s1MappingsLoading = false;
        if (activeCat === "sentinelone" && !searchQuery) renderMain();
      }
    }

    async function saveS1SiteMapping(payload) {
      if (!payload || !payload.site_id) {
        if (shell) shell.showToast("Site ID is required.");
        return;
      }
      try {
        const res = await API.apiFetch("/api/sentinelone/site-mappings", {
          method: "POST",
          body: payload,
        });
        s1MappingsData = {
          mappings: Array.isArray(res.mappings) ? res.mappings : [],
          unmapped_sites: Array.isArray(res.unmapped_sites) ? res.unmapped_sites : [],
          total_mappings: Number(res.total_mappings || 0),
          unmapped_count: Number(res.unmapped_count || 0),
        };
        s1MapEditKey = "";
        s1MapForm = null;
        if (shell) shell.showToast("Saved SentinelOne site mapping for " + payload.site_id + ".");
        if (activeCat === "sentinelone" && !searchQuery) renderMain();
      } catch (err) {
        if (shell) shell.showToast("Save S1 mapping failed: " + (err.message || err));
      }
    }

    async function deleteS1SiteMapping(siteId, instanceId) {
      if (!siteId) return;
      try {
        const q = new URLSearchParams({ site_id: siteId, instance_id: instanceId || "primary" });
        const res = await API.apiFetch("/api/sentinelone/site-mappings?" + q.toString(), {
          method: "DELETE",
        });
        s1MappingsData = {
          mappings: Array.isArray(res.mappings) ? res.mappings : [],
          unmapped_sites: Array.isArray(res.unmapped_sites) ? res.unmapped_sites : [],
          total_mappings: Number(res.total_mappings || 0),
          unmapped_count: Number(res.unmapped_count || 0),
        };
        if (shell) shell.showToast("Removed S1 site mapping for " + siteId + ".");
        if (activeCat === "sentinelone" && !searchQuery) renderMain();
      } catch (err) {
        if (shell) shell.showToast("Delete S1 mapping failed: " + (err.message || err));
      }
    }

    function renderMultiInstanceSection(catId, catRows) {
      const primaryRows = catRows.filter(function (s) { return !MULTI_INSTANCE_KEYS.has(s.key); });
      const primaryTitles = {
        recorded_future: "Primary Recorded Future Token & Endpoints",
        sentinelone: "Primary SentinelOne Console",
        splunk: "Primary Splunk / Splunk ES Instance",
      };
      const multiKey = catId === "recorded_future"
        ? "rf_additional_tokens"
        : (catId === "sentinelone" ? "s1_instances" : "splunk_instances");
      const addBtnLabels = {
        rf_additional_tokens: "+ Add RF Token",
        s1_instances: "+ Add SentinelOne Instance",
        splunk_instances: "+ Add Splunk Instance",
      };
      const sectionTitles = {
        rf_additional_tokens: "Additional Recorded Future Tokens (Synced to Queue)",
        s1_instances: "Additional SentinelOne Instances (Synced to Queue)",
        splunk_instances: "Additional Splunk Instances (Synced to Queue)",
      };

      const primaryConfigured = primaryRows.some(function (s) { return s.secret && s.configured; });
      const primaryHostSpec = primaryRows.find(function (s) {
        return s.key === "s1_console_url" || s.key === "splunk_host" || s.key === "rf_base_url";
      });
      const primarySub = primaryHostSpec
        ? (getSettingCurrentValue(primaryHostSpec) || primaryHostSpec.default || "")
        : (primaryRows.length + " settings");
      const primaryResettable = primaryRows.filter(function (s) {
        return canResetSetting(s) || dirtyEdits.has(s.key);
      });
      container.appendChild(createCollapsibleDropdown({
        id: catId + "_primary",
        title: primaryTitles[catId] || "Primary Settings",
        subtitle: primarySub,
        badges: [
          { text: "PRIMARY", cls: "readonly-badge" },
          {
            text: primaryConfigured ? "SECRET CONFIGURED" : "SECRET UNSET",
            cls: "admin-pill-badge",
          },
        ],
        defaultOpen: true,
        resetSectionLabel: "Reset " + (primaryTitles[catId] || "Primary Settings"),
        resetSectionDisabled: primaryResettable.length === 0,
        onResetSection: function () {
          resetSettingsKeys(
            primaryRows.map(function (s) { return s.key; }),
            { explicitKeysOnly: true, title: "Reset " + (primaryTitles[catId] || "Primary Settings") }
          );
        },
        buildBody: function (body) {
          renderCompactFieldGrid(body, primaryRows);
        },
      }));

      const list = Array.isArray(multiInstancesDraft[multiKey]) ? multiInstancesDraft[multiKey] : [];
      const bar = el("div", { className: "settings-section-bar" });
      bar.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "12px" } },
        sectionTitles[multiKey] + " (" + list.length + ")"));
      const addBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, addBtnLabels[multiKey]);
      addBtn.addEventListener("click", function () {
        const nextIdx = list.length + 2;
        let newInst;
        if (multiKey === "rf_additional_tokens") {
          newInst = {
            id: "rf-" + Date.now().toString(36),
            label: "RF Token " + nextIdx,
            api_token: "",
            base_url: "",
            enabled: true,
            cred_configured: false,
          };
        } else if (multiKey === "s1_instances") {
          newInst = {
            id: "s1-" + Date.now().toString(36),
            label: "SentinelOne " + nextIdx,
            console_url: "",
            api_token: "",
            account_id: "",
            site_id: "",
            verify_ssl: "",
            timeout: "30.0",
            enabled: true,
            cred_configured: false,
          };
        } else {
          newInst = {
            id: "splunk-" + Date.now().toString(36),
            label: "Splunk " + nextIdx,
            host: "",
            token: "",
            username: "",
            password: "",
            app: "SplunkEnterpriseSecuritySuite",
            verify_ssl: "false",
            enabled: true,
            cred_configured: false,
            pass_configured: false,
          };
        }
        multiInstancesDraft[multiKey].push(newInst);
        dropdownState.set(multiKey + "_" + newInst.id, true);
        commitMultiInstancesEdit(multiKey);
        renderMain();
      });
      bar.appendChild(addBtn);
      container.appendChild(bar);

      if (!list.length) {
        const emptyCard = el("div", { className: "setting-row-card", style: { gridTemplateColumns: "1fr" } });
        emptyCard.appendChild(el("span", { style: { color: "var(--text-muted)", fontSize: "11px" } },
          "No additional instances configured yet. Click " + addBtnLabels[multiKey] + " to add one; all enabled instances automatically sync to the Unified Queue."));
        container.appendChild(emptyCard);
        return;
      }

      list.forEach(function (inst, idx) {
        const dropId = multiKey + "_" + (inst.id || idx);
        const isEnabled = inst.enabled !== false;
        const hasCred = Boolean(inst.cred_configured || inst.pass_configured || inst.api_token || inst.token || inst.password);
        const subTxt = inst.console_url || inst.host || inst.base_url || inst.id || "";
        const badges = [
          { text: isEnabled ? "ENABLED" : "DISABLED", cls: isEnabled ? "readonly-badge" : "admin-pill-badge" },
          { text: hasCred ? "SECRET CONFIGURED" : "SECRET UNSET", cls: "admin-pill-badge" },
        ];
        container.appendChild(createCollapsibleDropdown({
          id: dropId,
          title: inst.label || ("Instance #" + (idx + 2)),
          subtitle: subTxt,
          badges: badges,
          defaultOpen: false,
          buildBody: function (body) {
            const topControls = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
            const enLbl = el("label", { style: { display: "inline-flex", alignItems: "center", gap: "6px", cursor: "pointer", fontWeight: "600", fontSize: "11.5px" } });
            const enChk = el("input", { type: "checkbox", checked: isEnabled });
            enChk.addEventListener("change", function () {
              inst.enabled = enChk.checked;
              commitMultiInstancesEdit(multiKey);
              renderMain();
            });
            enLbl.appendChild(enChk);
            enLbl.appendChild(el("span", null, "Sync to Unified Queue (Enabled)"));
            topControls.appendChild(enLbl);

            const miSavedList = (snapshot && snapshot.multi_instances && Array.isArray(snapshot.multi_instances[multiKey]))
              ? snapshot.multi_instances[multiKey]
              : [];
            const savedInst = miSavedList.find(function (x) { return x && x.id === inst.id; }) || null;
            const instDefMap = multiKey === "rf_additional_tokens"
              ? { api_token: "", base_url: "" }
              : (multiKey === "s1_instances"
                ? { console_url: "", api_token: "", account_id: "", site_id: "", verify_ssl: "", timeout: "30.0" }
                : { host: "", token: "", username: "", password: "", app: "SplunkEnterpriseSecuritySuite", verify_ssl: "false" });
            const pfxLabel = multiKey === "rf_additional_tokens" ? "RF Token" : (multiKey === "s1_instances" ? "SentinelOne" : "Splunk");
            const defaultLabel = pfxLabel + " " + (idx + 2);
            function isInstFieldResettable(fld) {
              if (fld === "label") {
                const curL = String(inst.label || "").trim();
                const savL = savedInst ? String(savedInst.label || "").trim() : "";
                return Boolean((curL && curL !== defaultLabel) || (savL && savL !== defaultLabel));
              }
              if (fld === "api_token" || fld === "token") {
                return Boolean((savedInst && savedInst.cred_configured) || inst.cred_configured || inst[fld]);
              }
              if (fld === "password") {
                return Boolean((savedInst && savedInst.pass_configured) || inst.pass_configured || inst.password);
              }
              const defVal = Object.prototype.hasOwnProperty.call(instDefMap, fld) ? String(instDefMap[fld]) : "";
              const curV = inst[fld] != null ? String(inst[fld]).trim() : "";
              const savV = (savedInst && savedInst[fld] != null) ? String(savedInst[fld]).trim() : "";
              return Boolean((curV && curV !== defVal) || (savV && savV !== defVal));
            }
            const instResettableFields = Object.keys(instDefMap);

            const topRightActs = el("div", { style: { display: "flex", alignItems: "center", gap: "6px" } });
            const resetInstBtn = el("button", {
              type: "button",
              className: "btn btn-xs btn-ghost",
              disabled: !instResettableFields.some(isInstFieldResettable),
              title: "Reset credential and connection fields on this instance without removing the slot",
            }, "Reset Fields");
            resetInstBtn.addEventListener("click", function () {
              resetMultiInstanceLocation(multiKey, inst, idx, instResettableFields);
            });
            topRightActs.appendChild(resetInstBtn);

            const remBtn = el("button", { type: "button", className: "btn btn-xs btn-danger" }, "Remove");
            remBtn.addEventListener("click", function () {
              multiInstancesDraft[multiKey].splice(idx, 1);
              dropdownState.delete(dropId);
              commitMultiInstancesEdit(multiKey);
              renderMain();
            });
            topRightActs.appendChild(remBtn);
            topControls.appendChild(topRightActs);
            body.appendChild(topControls);

            const grid = el("div", { className: "settings-instance-grid" });
            renderInstanceField(grid, "Instance Label", "text", inst.label, "e.g. Prod / MSSP Client", function (val) {
              inst.label = val;
              commitMultiInstancesEdit(multiKey);
            }, {
              resetField: "label",
              canReset: isInstFieldResettable("label"),
              onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["label"]); },
            });

            if (multiKey === "rf_additional_tokens") {
              renderInstanceField(
                grid,
                "RF Core API Token",
                showSecretInputs ? "text" : "password",
                inst.api_token || "",
                inst.cred_configured ? "******** (unchanged)" : "Enter X-RFToken...",
                function (val) {
                  inst.api_token = val;
                  commitMultiInstancesEdit(multiKey);
                },
                {
                  label: "Clear",
                  resetField: "api_token",
                  canReset: isInstFieldResettable("api_token"),
                  onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["api_token"]); },
                }
              );
              renderInstanceField(grid, "RF Core Base URL", "text", inst.base_url, "api.recordedfuture.com (optional)", function (val) {
                inst.base_url = val;
                commitMultiInstancesEdit(multiKey);
              }, {
                resetField: "base_url",
                canReset: isInstFieldResettable("base_url"),
                onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["base_url"]); },
              });
            } else if (multiKey === "s1_instances") {
              renderInstanceField(grid, "Console URL", "text", inst.console_url, "tenant.sentinelone.net", function (val) {
                inst.console_url = val;
                commitMultiInstancesEdit(multiKey);
              }, {
                resetField: "console_url",
                canReset: isInstFieldResettable("console_url"),
                onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["console_url"]); },
              });
              renderInstanceField(
                grid,
                "API Token",
                showSecretInputs ? "text" : "password",
                inst.api_token || "",
                inst.cred_configured ? "******** (unchanged)" : "Enter S1 API token...",
                function (val) {
                  inst.api_token = val;
                  commitMultiInstancesEdit(multiKey);
                },
                {
                  label: "Clear",
                  resetField: "api_token",
                  canReset: isInstFieldResettable("api_token"),
                  onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["api_token"]); },
                }
              );
              renderInstanceField(grid, "Account ID (Optional)", "text", inst.account_id, "Optional account filter", function (val) {
                inst.account_id = val;
                commitMultiInstancesEdit(multiKey);
              }, {
                resetField: "account_id",
                canReset: isInstFieldResettable("account_id"),
                onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["account_id"]); },
              });
              renderInstanceField(grid, "Site ID (Optional)", "text", inst.site_id, "Optional site filter", function (val) {
                inst.site_id = val;
                commitMultiInstancesEdit(multiKey);
              }, {
                resetField: "site_id",
                canReset: isInstFieldResettable("site_id"),
                onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["site_id"]); },
              });
              const sslFg = el("div", { className: "field-group" });
              const s1SslLblRow = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "4px" } });
              s1SslLblRow.appendChild(el("label", { className: "field-label" }, "SSL Verification"));
              s1SslLblRow.appendChild(createMiniResetBtn({
                resetField: "verify_ssl",
                disabled: !isInstFieldResettable("verify_ssl"),
                title: "Reset SSL Verification to Inherit Primary S1 SSL",
                onClick: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["verify_ssl"]); },
              }));
              sslFg.appendChild(s1SslLblRow);
              sslFg.appendChild(createSslVerifyControl(inst.verify_ssl, "Inherit Primary S1 SSL", function (val) {
                inst.verify_ssl = val;
                commitMultiInstancesEdit(multiKey);
              }));
              grid.appendChild(sslFg);
              renderInstanceField(grid, "Timeout (sec)", "text", inst.timeout, "30.0", function (val) {
                inst.timeout = val;
                commitMultiInstancesEdit(multiKey);
              }, {
                resetField: "timeout",
                canReset: isInstFieldResettable("timeout"),
                onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["timeout"]); },
              });
            } else {
              renderInstanceField(grid, "Splunk Management Host", "text", inst.host, "splunk.example.com:8089", function (val) {
                inst.host = val;
                commitMultiInstancesEdit(multiKey);
              }, {
                resetField: "host",
                canReset: isInstFieldResettable("host"),
                onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["host"]); },
              });
              renderInstanceField(
                grid,
                "Bearer Token",
                showSecretInputs ? "text" : "password",
                inst.token || "",
                inst.cred_configured ? "******** (unchanged)" : "Preferred Splunk token...",
                function (val) {
                  inst.token = val;
                  commitMultiInstancesEdit(multiKey);
                },
                {
                  label: "Clear",
                  resetField: "token",
                  canReset: isInstFieldResettable("token"),
                  onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["token"]); },
                }
              );
              renderInstanceField(grid, "Username (Optional)", "text", inst.username, "Used if no Bearer token", function (val) {
                inst.username = val;
                commitMultiInstancesEdit(multiKey);
              }, {
                resetField: "username",
                canReset: isInstFieldResettable("username"),
                onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["username"]); },
              });
              renderInstanceField(
                grid,
                "Password (Optional)",
                showSecretInputs ? "text" : "password",
                inst.password || "",
                inst.pass_configured ? "******** (unchanged)" : "Splunk password...",
                function (val) {
                  inst.password = val;
                  commitMultiInstancesEdit(multiKey);
                },
                {
                  label: "Clear",
                  resetField: "password",
                  canReset: isInstFieldResettable("password"),
                  onReset: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["password"]); },
                }
              );
              const appFg = el("div", { className: "field-group" });
              const appLblRow = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "4px" } });
              appLblRow.appendChild(el("label", { className: "field-label" }, "Splunk App Namespace"));
              appLblRow.appendChild(createMiniResetBtn({
                resetField: "app",
                disabled: !isInstFieldResettable("app"),
                title: "Reset Splunk App Namespace to SplunkEnterpriseSecuritySuite",
                onClick: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["app"]); },
              }));
              appFg.appendChild(appLblRow);
              appFg.appendChild(createChoicesWithCustomControl(inst.app || "SplunkEnterpriseSecuritySuite", [
                { value: "SplunkEnterpriseSecuritySuite", label: "SplunkEnterpriseSecuritySuite (Splunk ES)" },
                { value: "search", label: "search (Splunk Core)" },
              ], "(Custom Splunk App...)", "e.g. my_custom_app", function (val) {
                inst.app = val;
                commitMultiInstancesEdit(multiKey);
              }));
              grid.appendChild(appFg);
              const spSslFg = el("div", { className: "field-group" });
              const spSslLblRow = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "4px" } });
              spSslLblRow.appendChild(el("label", { className: "field-label" }, "SSL Verification"));
              spSslLblRow.appendChild(createMiniResetBtn({
                resetField: "verify_ssl",
                disabled: !isInstFieldResettable("verify_ssl"),
                title: "Reset SSL Verification to Default (false)",
                onClick: function () { resetMultiInstanceLocation(multiKey, inst, idx, ["verify_ssl"]); },
              }));
              spSslFg.appendChild(spSslLblRow);
              spSslFg.appendChild(createSslVerifyControl(inst.verify_ssl || "false", "Default (false)", function (val) {
                inst.verify_ssl = val;
                commitMultiInstancesEdit(multiKey);
              }));
              grid.appendChild(spSslFg);
            }
            body.appendChild(grid);
          },
        }));
      });
    }

    function renderMsAuthControlsBar(body, provId, byKey) {
      if (!API.microsoftAuth || !API.microsoftAuth.isMicrosoftProvider(provId)) return;
      const isAdmin = Boolean(snapshot && snapshot.admin_mode);
      const box = el("div", {
        style: {
          display: "flex",
          flexDirection: "column",
          gap: "8px",
          padding: "10px 12px",
          marginBottom: "10px",
          borderRadius: "6px",
          border: "1px solid var(--border-subtle)",
          background: "var(--bg-panel)",
        },
      });
      const topRow = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", flexWrap: "wrap" } });
      const infoSpan = el("span", { style: { fontSize: "12px", fontWeight: "600", color: "var(--text-bright)" } }, "Microsoft Entra ID Session");
      const statusBadge = el("span", { className: "status-pill" }, "Checking auth...");
      topRow.appendChild(infoSpan);
      topRow.appendChild(statusBadge);
      box.appendChild(topRow);

      const hint = el("div", { style: { fontSize: "11px", color: "var(--text-muted)" } },
        provId === "copilot_directline"
          ? "Direct Line v3 supports Entra ID v2 OAuthCard SSO ('Authenticate manually') or Token Endpoint without Windows Hello/WAM brokers."
          : (provId === "copilot_studio"
            ? "Direct-to-Engine uses official MSAL Entra ID authentication (Browser PKCE, Device Code, Client Secret/PEM Cert, or pac CLI; no Windows Hello broker)."
            : (provId === "m365_copilot"
              ? "M365 Copilot Chat requires delegated MSAL Entra ID user sign-in (Browser PKCE, Device Code, or az CLI; no app-only client credentials or Windows Hello)."
              : "Sign in with Microsoft Entra ID via official MSAL (PKCE, Device Code, Client Secret/PEM Cert, or az CLI; persistent encrypted token cache).")));
      box.appendChild(hint);

      const metaRow = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center", fontSize: "11px" } });
      box.appendChild(metaRow);

      const setupDetails = el("details", { style: { fontSize: "11px", color: "var(--text-muted)" } });
      box.appendChild(setupDetails);

      function collectAuthOverrides() {
        const ovr = {};
        const readVal = function (k) {
          if (dirtyEdits.has(k)) return dirtyEdits.get(k);
          const sp = byKey.get(k);
          return sp ? getSettingCurrentValue(sp) : "";
        };
        const acctVal = readVal("ms_copilot_account");
        if (acctVal) ovr.ms_copilot_account = acctVal;
        if (!isAdmin) return ovr;
        const keys = [
          "ms_copilot_auth_mode",
          "ms_copilot_tenant_id",
          "ms_copilot_client_id",
          "ms_copilot_client_secret",
          "ms_copilot_client_cert_path",
          "ms_copilot_oauth_scope",
          "ms_copilot_authority_host",
        ];
        for (const k of keys) {
          const cur = readVal(k);
          if (cur) ovr[k] = cur;
        }
        return ovr;
      }

      function applyStatusBadge(st) {
        metaRow.innerHTML = "";
        setupDetails.innerHTML = "";
        if (!st) {
          statusBadge.className = "status-pill";
          statusBadge.textContent = "Status unavailable";
          return;
        }
        if (st.signed_in) {
          statusBadge.className = "readonly-badge";
          statusBadge.textContent = "SIGNED IN: " + API.microsoftAuth.formatExpiresSummary(st);
        } else if (st.cli_ready) {
          statusBadge.className = "admin-pill-badge";
          statusBadge.textContent = "CLI READY (" + (st.auth_mode || "cli") + ")";
        } else {
          statusBadge.className = "sev-pill sev-Medium";
          statusBadge.textContent = "NOT SIGNED IN (" + (st.auth_mode || "token") + ")";
        }

        if (st.auth_library) {
          metaRow.appendChild(el("span", { className: "kbd" },
            "MSAL " + (st.msal_version || "") + (st.persistent_cache ? " · Encrypted Cache" : "")));
        }
        if (st.has_client_cert) {
          metaRow.appendChild(el("span", { className: "admin-pill-badge" }, "X.509 Cert Configured"));
        }
        if (Array.isArray(st.accounts) && st.accounts.length > 0) {
          st.accounts.forEach(function (acct) {
            const uname = String((acct && acct.username) || "").trim();
            if (!uname) return;
            const isActive = st.upn && uname.toLowerCase() === String(st.upn).toLowerCase();
            const chip = el("span", {
              className: isActive ? "readonly-badge" : "status-pill",
              style: { display: "inline-flex", alignItems: "center", gap: "4px", fontSize: "10.5px" },
            });
            chip.appendChild(el("span", null, uname));
            const rmBtn = el("button", {
              type: "button",
              className: "btn btn-xs btn-ghost",
              title: "Remove cached account " + uname,
              style: { padding: "0 4px", lineHeight: "1.2", fontSize: "10px" },
            }, "×");
            rmBtn.addEventListener("click", async function (ev) {
              ev.stopPropagation();
              try {
                await API.microsoftAuth.logout(provId, uname);
                refreshLocalStatus();
                if (shell) shell.showToast("Removed cached Entra account " + uname);
              } catch (err) {
                if (shell) shell.showToast("Account removal failed: " + (err ? err.message : "Error"));
              }
            });
            chip.appendChild(rmBtn);
            metaRow.appendChild(chip);
          });
        }

        if (st.entra_setup && Array.isArray(st.entra_setup.required_scopes) && st.entra_setup.required_scopes.length > 0) {
          setupDetails.appendChild(el("summary", { style: { cursor: "pointer", fontWeight: "600", color: "var(--text-secondary)" } },
            "Entra App Registration & Required Scopes (" + st.entra_setup.required_scopes.length + ")"));
          const setupInner = el("div", { style: { marginTop: "6px", display: "flex", flexDirection: "column", gap: "4px" } });
          setupInner.appendChild(el("div", null,
            "Platform: " + (st.entra_setup.platform_type || "Public client/native") +
            " · Redirect URI: " + (st.entra_setup.redirect_uri || "localhost") +
            " · OS Broker: Disabled (Entra-only)"));
          const scopeList = el("div", { style: { display: "flex", gap: "4px", flexWrap: "wrap" } });
          st.entra_setup.required_scopes.forEach(function (sc) {
            scopeList.appendChild(el("code", { className: "kbd", style: { fontSize: "10px" } }, sc));
          });
          setupInner.appendChild(scopeList);
          setupDetails.appendChild(setupInner);
        }
      }

      function refreshLocalStatus() {
        API.microsoftAuth.fetchStatus(provId)
          .then(applyStatusBadge)
          .catch(function () { applyStatusBadge(null); });
      }

      const actionsRow = el("div", { style: { display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" } });
      const signInBtn = el("button", { type: "button", className: "btn btn-xs btn-primary" }, "Sign in with Microsoft...");
      signInBtn.addEventListener("click", function () {
        API.microsoftAuth.openSignInModal({
          provider: provId,
          overrides: collectAuthOverrides(),
          shell: shell,
          onAuthenticated: function () {
            refreshLocalStatus();
            loadAiModels({ probe: true, provider: provId, userTriggered: false });
          },
        });
      });

      const testAcqBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Acquire / Verify Token");
      testAcqBtn.addEventListener("click", async function () {
        testAcqBtn.disabled = true;
        try {
          const st = await API.microsoftAuth.acquireToken(provId, collectAuthOverrides());
          applyStatusBadge(st);
          if (shell) shell.showToast("Microsoft token verified for " + provId);
          loadAiModels({ probe: true, provider: provId, userTriggered: false });
        } catch (err) {
          if (shell) shell.showToast("Microsoft auth check: " + (err ? err.message : "Failed"));
        } finally {
          testAcqBtn.disabled = false;
        }
      });

      const signOutBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Sign Out");
      signOutBtn.addEventListener("click", async function () {
        try {
          await API.microsoftAuth.logout(provId);
          refreshLocalStatus();
          if (shell) shell.showToast("Cleared cached Microsoft Entra ID tokens.");
        } catch (err) {
          if (shell) shell.showToast("Sign out failed: " + (err ? err.message : "Error"));
        }
      });

      actionsRow.appendChild(signInBtn);
      actionsRow.appendChild(testAcqBtn);
      actionsRow.appendChild(signOutBtn);
      box.appendChild(actionsRow);
      body.appendChild(box);
      refreshLocalStatus();
    }

    function renderAiCategorySection(aiRows) {
      const byKey = new Map(aiRows.map(function (s) { return [s.key, s]; }));
      const effProv = getEffectiveAiProvider() || "ollama";
      const mappedActive = effProv;

      for (const gk of AI_GENERAL_KEYS) {
        const spec = byKey.get(gk);
        if (spec) container.appendChild(createSettingRowNode(spec));
      }

      const hdr = el("div", { className: "settings-section-bar" });
      hdr.appendChild(el("strong", { style: { color: "var(--text-bright)", fontSize: "12px" } },
        "Per-LLM Provider Settings (Click a provider to expand)"));
      container.appendChild(hdr);

      for (const grp of AI_PROVIDER_DROPDOWNS) {
        const grpRows = grp.keys
          .map(function (k) { return byKey.get(k); })
          .filter(Boolean);
        if (!grpRows.length) continue;
        const isActive = grp.id === mappedActive;
        const badges = isActive
          ? [{ text: "ACTIVE PROVIDER", cls: "readonly-badge" }]
          : [{ text: grpRows.length + " settings", cls: "admin-pill-badge" }];
        const grpResettable = grpRows.filter(function (s) {
          return canResetSetting(s) || dirtyEdits.has(s.key);
        });
        container.appendChild(createCollapsibleDropdown({
          id: "ai_llm_" + grp.id,
          title: grp.label,
          subtitle: grp.desc,
          badges: badges,
          activeClass: isActive ? "active-llm" : "",
          defaultOpen: isActive,
          resetSectionLabel: "Reset " + grp.label,
          resetSectionDisabled: grpResettable.length === 0,
          onResetSection: function () {
            resetSettingsKeys(
              grpRows.map(function (s) { return s.key; }),
              { explicitKeysOnly: true, title: "Reset " + grp.label }
            );
          },
          buildBody: function (body) {
            renderMsAuthControlsBar(body, grp.id, byKey);
            renderCompactFieldGrid(body, grpRows);
          },
        }));
      }
    }

    function renderGroupedCategorySection(catId, catRows) {
      const byKey = new Map(catRows.map(function (s) { return [s.key, s]; }));
      const GROUPS_BY_CAT = {
        network: [
          { id: "net_ssl", title: "SSL / TLS Verification", desc: "Certificate validation & custom CA bundle", keys: ["rf_verify_ssl", "rf_ca_bundle"], defaultOpen: true },
          { id: "net_proxy", title: "Corporate HTTP / HTTPS Proxy", desc: "Outbound proxy URLs and bypass rules", keys: ["https_proxy", "http_proxy", "no_proxy"], defaultOpen: false },
        ],
        workspace: [
          { id: "ws_general", title: "General Workspace & Display", desc: "Timezone, workspace directory, and CLI execution defaults", keys: ["soclens_timezone", "soclens_home", "soclens_cli_allow_non_interactive"], defaultOpen: true },
          { id: "ws_sigma", title: "Sigma & Splunk Conversion Defaults", desc: "Default table, suppress, and tenant fields", keys: ["soclens_default_table_fields", "soclens_default_suppress_fields", "soclens_tenant_field"], defaultOpen: false },
          { id: "ws_brand_files", title: "Brand Logo & Ignored Hash Files", desc: "Local file paths for overrides and ignored hashes", keys: ["rf_logo_overrides_file", "rf_ignored_hashes_file"], defaultOpen: false },
        ],
        secret_manager: [
          { id: "sm_general", title: "Active Secret Manager & Mapping", desc: "Select PAM / Vault provider, SSL/timeout, and JSON maps", keys: ["secret_provider", "secret_store_verify_ssl", "secret_store_timeout", "vault_secret_map", "user_secret_map"], defaultOpen: true },
          { id: "sm_secret_server", provider: "secret_server", title: "Delinea / Thycotic Secret Server", desc: "Secret Server URL, OAuth/password, and folder scope", keys: ["tss_base_url", "tss_auth_mode", "tss_username", "tss_password", "tss_domain", "tss_client_id", "tss_client_secret", "tss_access_token", "tss_platform_url", "tss_folder_id"] },
          { id: "sm_hashicorp_vault", provider: "hashicorp_vault", title: "HashiCorp Vault / OpenBao", desc: "Vault address, token/AppRole, and KV v2 mount", keys: ["vault_addr", "vault_auth_mode", "vault_token", "vault_role_id", "vault_secret_id", "vault_auth_mount", "vault_kv_mount", "vault_namespace", "vault_prefix"] },
          { id: "sm_onepassword_connect", provider: "onepassword_connect", title: "1Password Connect", desc: "Connect server URL, token, and vault UUID", keys: ["op_connect_url", "op_connect_token", "op_vault_id"] },
          { id: "sm_bitwarden", provider: "bitwarden", title: "Bitwarden (bw serve)", desc: "Local bw serve URL and vault scope", keys: ["bw_serve_url", "bw_master_password", "bw_folder_id", "bw_collection_id", "bw_organization_id"] },
          { id: "sm_akeyless", provider: "akeyless", title: "Akeyless Vault", desc: "Akeyless gateway URL, access key, and path prefix", keys: ["akeyless_api_url", "akeyless_auth_mode", "akeyless_access_id", "akeyless_access_key", "akeyless_token", "akeyless_prefix"] },
        ],
        osint: [
          { id: "osint_general", title: "General OSINT Enrichment", desc: "Enable passive feeds & per-source timeout", keys: ["osint_enabled", "osint_timeout"], defaultOpen: true },
          { id: "osint_keys", title: "Optional Free-Tier API Keys", desc: "VirusTotal, AbuseIPDB, abuse.ch, OTX, URLScan, GreyNoise", keys: ["osint_vt_api_key", "osint_abuseipdb_api_key", "osint_abusech_api_key", "osint_otx_api_key", "osint_urlscan_api_key", "osint_greynoise_api_key"], defaultOpen: true },
        ],
        database: [
          { id: "db_conn", title: "Database Engine & Connection", desc: "SQLite, PostgreSQL, MySQL, or custom DSN", keys: ["db_backend", "db_sqlite_path", "db_dsn", "db_host", "db_port", "db_name", "db_user", "db_password"], defaultOpen: true },
          { id: "db_tls", title: "TLS / Mutual TLS Certificates", desc: "SSL mode, CA bundle, client cert & key", keys: ["db_ssl_mode", "db_ssl_ca", "db_ssl_cert", "db_ssl_key"], defaultOpen: false },
          { id: "db_pool", title: "Pool, Retention & Analyst Identity", desc: "Connection pool sizing, history retention, workstation & analyst ID", keys: ["db_pool_size", "db_max_overflow", "db_retention_days", "workstation_id", "analyst_id"], defaultOpen: false },
        ],
      };

      if (catId === "secret_manager") {
        renderSecretManagerWorkbench(container, { surface: "admin" });
      }

      const groups = GROUPS_BY_CAT[catId];
      if (!groups) {
        renderCompactFieldGrid(container, catRows);
        return;
      }

      const activeSecretProv = catId === "secret_manager" && byKey.has("secret_provider")
        ? String(getSettingCurrentValue(byKey.get("secret_provider")) || "none").trim().toLowerCase()
        : "";

      const usedKeys = new Set();
      for (const grp of groups) {
        const grpRows = grp.keys.map(function (k) { usedKeys.add(k); return byKey.get(k); }).filter(Boolean);
        if (!grpRows.length) continue;
        const isProvActive = Boolean(grp.provider && grp.provider === activeSecretProv);
        const defOpen = grp.provider ? isProvActive : Boolean(grp.defaultOpen);
        const badges = isProvActive
          ? [{ text: "ACTIVE PROVIDER", cls: "readonly-badge" }]
          : [{ text: grpRows.length + " settings", cls: "admin-pill-badge" }];
        const grpResettable = grpRows.filter(function (s) {
          return canResetSetting(s) || dirtyEdits.has(s.key);
        });
        container.appendChild(createCollapsibleDropdown({
          id: grp.id,
          title: grp.title,
          subtitle: grp.desc,
          badges: badges,
          activeClass: isProvActive ? "active-llm" : "",
          defaultOpen: defOpen,
          resetSectionLabel: "Reset " + grp.title,
          resetSectionDisabled: grpResettable.length === 0,
          onResetSection: function () {
            resetSettingsKeys(
              grpRows.map(function (s) { return s.key; }),
              { explicitKeysOnly: true, title: "Reset " + grp.title }
            );
          },
          buildBody: function (body) {
            renderCompactFieldGrid(body, grpRows);
          },
        }));
      }

      const leftover = catRows.filter(function (s) { return !usedKeys.has(s.key); });
      if (leftover.length) {
        renderCompactFieldGrid(container, leftover);
      }
    }

    if (!q && (activeCat === "recorded_future" || activeCat === "sentinelone" || activeCat === "splunk")) {
      renderMultiInstanceSection(activeCat, rows);
      if (activeCat === "sentinelone") {
        renderS1SiteMappingsSection(container);
      }
      if (activeCat === "recorded_future") {
        renderRfUserMappingsSection(container);
      }
    } else if (!q && activeCat === "ai") {
      renderAiCategorySection(rows);
    } else if (!q && (activeCat === "network" || activeCat === "workspace" || activeCat === "secret_manager" || activeCat === "osint" || activeCat === "database")) {
      renderGroupedCategorySection(activeCat, rows);
    } else {
      for (const s of rows) {
        container.appendChild(createSettingRowNode(s));
      }
    }
  }

  function render() {
    const root = mountTargetEl || document.getElementById("view-settings");
    if (!root) return;

    const locked = Boolean(snapshot && snapshot.locked);
    const activeProfile = (snapshot && snapshot.active_profile) || (shell ? shell.getState().profileName : "default");
    const profiles = (snapshot && Array.isArray(snapshot.profiles) && snapshot.profiles.length)
      ? snapshot.profiles
      : [activeProfile];

    root.innerHTML = "";
    const wrap = el("div", { className: "settings-shell" });

    // Topbar
    const topbar = el("div", { className: "settings-topbar" });
    const leftGrp = el("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } });
    leftGrp.appendChild(el("strong", { style: { fontSize: "13.2px", color: "var(--text-bright)" } },
      adminMountMode ? "Admin Settings & DB Source-of-Record Sync" : "User Settings"));
    if (adminMountMode) {
      const pushAllBtn = el("button", { type: "button", className: "btn btn-xs btn-primary" }, "Push All Local Settings -> DB");
      pushAllBtn.addEventListener("click", async function () {
        try {
          const res = await API.apiFetch("/api/admin/controlled-settings", {
            method: "POST",
            body: { action: "push_all_local" },
          });
          if (shell) shell.showToast("Pushed " + (res.pushed_count || 0) + " setting(s) to DB & rehydrated.");
          loadAllData({ probeHealth: false });
        } catch (err) {
          if (shell) shell.showToast("Push failed: " + err.message);
        }
      });
      const rehydBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Rehydrate from DB");
      rehydBtn.addEventListener("click", async function () {
        try {
          const res = await API.apiFetch("/api/admin/controlled-settings", {
            method: "POST",
            body: { action: "rehydrate" },
          });
          if (shell) shell.showToast("Rehydrated " + (res.rehydrated_count || 0) + " setting(s) from DB.");
          loadAllData({ probeHealth: false });
        } catch (err) {
          if (shell) shell.showToast("Rehydrate failed: " + err.message);
        }
      });
      leftGrp.appendChild(pushAllBtn);
      leftGrp.appendChild(rehydBtn);
    }
    leftGrp.appendChild(el("span", {
      id: "storeLockBadge",
      className: locked ? "sev-pill sev-Critical" : "readonly-badge",
    }, locked ? "STORE LOCKED" : "STORE UNLOCKED"));

    const profWrap = el("div", { style: { display: "flex", alignItems: "center", gap: "5px" } });
    profWrap.appendChild(el("span", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "Profile:"));
    const profSel = el("select", { id: "profileSelect", className: "select", style: { width: "160px", padding: "3px 7px" } });
    for (const pName of profiles) {
      profSel.appendChild(el("option", { value: pName, selected: pName === activeProfile },
        pName === activeProfile ? (pName + " (Active)") : pName));
    }
    profSel.addEventListener("change", function () { switchProfile(profSel.value, false); });
    profWrap.appendChild(profSel);

    const isAdminUser = Boolean(adminMountMode || (shell && shell.getState().adminEnabled));
    if (isAdminUser) {
      const newProfBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "+ Profile");
      newProfBtn.addEventListener("click", function () {
        showCreateProfile = !showCreateProfile;
        render();
      });
      const clearProfBtn = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Clear");
      clearProfBtn.addEventListener("click", clearActiveProfile);
      const delProfBtn = el("button", {
        type: "button",
        className: "btn btn-xs btn-danger",
        disabled: activeProfile === "default",
      }, "Delete");
      delProfBtn.addEventListener("click", deleteActiveProfile);
      profWrap.appendChild(newProfBtn);
      profWrap.appendChild(clearProfBtn);
      profWrap.appendChild(delProfBtn);
    }
    leftGrp.appendChild(profWrap);

    const searchInp = el("input", {
      id: "settingsSearch",
      type: "search",
      className: "input",
      style: { width: "220px", padding: "3.5px 8px" },
      placeholder: "Search 119 setting keys / ENV vars...",
      value: searchQuery,
      autocomplete: "off",
    });
    searchInp.addEventListener("input", function () {
      searchQuery = searchInp.value;
      renderSidebar();
      renderMain();
    });
    leftGrp.appendChild(searchInp);

    const rightGrp = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" } });
    const maskBtn = el("button", { id: "btnMaskSecrets", type: "button", className: "btn btn-xs btn-ghost" },
      "Show Masked Refs: " + (showSecretInputs ? "ON" : "OFF"));
    maskBtn.addEventListener("click", function () {
      showSecretInputs = !showSecretInputs;
      maskBtn.textContent = "Show Masked Refs: " + (showSecretInputs ? "ON" : "OFF");
      renderMain();
    });
    const hydrateBtn = el("button", { type: "button", className: "btn btn-xs btn-purple" }, "Hydrate PAM / Vault");
    hydrateBtn.addEventListener("click", hydrateVaultSecrets);

    const testConnBtn = el("button", { type: "button", className: "btn btn-xs btn-cyan" }, "Test All Connections");
    testConnBtn.addEventListener("click", runTestAllConnections);

    const lockBtn = el("button", { id: "btnLockStore", type: "button", className: "btn btn-xs btn-ghost" },
      locked ? "Unlock Store" : "Lock Store");
    lockBtn.addEventListener("click", function () {
      if (locked) {
        showUnlockPrompt = true;
        renderMain();
      } else {
        lockStore();
      }
    });

    const clearUnsavedBtn = el("button", {
      id: "btnClearUnsavedSettings",
      type: "button",
      className: "btn btn-xs btn-danger",
      disabled: (dirtyEdits.size + (policyDirty ? 1 : 0)) === 0,
      title: "Discard all unsaved edits in this session",
    }, "Clear Unsaved");
    clearUnsavedBtn.addEventListener("click", clearUnsavedSettings);

    const sessBtn = el("button", { type: "button", className: "btn btn-xs btn-accent-outline" }, "Apply Session Override");
    sessBtn.addEventListener("click", function () { applySettingsChanges("SESSION"); });

    const totalDirtyNow = dirtyEdits.size + (policyDirty ? 1 : 0);
    const saveBtn = el("button", {
      id: "btnSaveSettingsProfile",
      type: "button",
      className: "btn btn-sm btn-ok" + (totalDirtyNow > 0 ? " btn-save-prominent" : ""),
      style: { fontWeight: "700", padding: "4px 12px" },
    }, totalDirtyNow > 0 ? ("Save Settings (" + totalDirtyNow + ")*") : "Save Settings");
    saveBtn.addEventListener("click", function () { applySettingsChanges("PROFILE"); });

    rightGrp.appendChild(maskBtn);
    rightGrp.appendChild(hydrateBtn);
    rightGrp.appendChild(testConnBtn);
    rightGrp.appendChild(lockBtn);
    rightGrp.appendChild(clearUnsavedBtn);
    rightGrp.appendChild(sessBtn);
    rightGrp.appendChild(saveBtn);

    topbar.appendChild(leftGrp);
    topbar.appendChild(rightGrp);
    wrap.appendChild(topbar);

    if (showCreateProfile) {
      const createBar = el("div", {
        id: "newProfileDrawer",
        className: "know-drawer open",
        style: { flexDirection: "row", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap" },
      });
      createBar.appendChild(el("strong", { style: { color: "var(--accent-soft)" } }, "Create & Activate Settings Profile:"));
      const ctrl = el("div", { style: { display: "flex", gap: "6px", alignItems: "center" } });
      const pInp = el("input", { id: "newProfileNameInp", className: "input", style: { width: "220px" }, placeholder: "e.g. soc-prod-east" });
      const createGo = el("button", { type: "button", className: "btn btn-xs btn-ok" }, "Create & Switch");
      const createCancel = el("button", { type: "button", className: "btn btn-xs btn-ghost" }, "Cancel");
      createGo.addEventListener("click", function () {
        const val = pInp.value.trim();
        if (!val) {
          if (shell) shell.showToast("Enter a profile name.");
          return;
        }
        switchProfile(val, true);
      });
      createCancel.addEventListener("click", function () {
        showCreateProfile = false;
        render();
      });
      pInp.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" && pInp.value.trim()) switchProfile(pInp.value.trim(), true);
      });
      ctrl.appendChild(pInp);
      ctrl.appendChild(createGo);
      ctrl.appendChild(createCancel);
      createBar.appendChild(ctrl);
      wrap.appendChild(createBar);
    }

    // 6-Service Health Strip
    wrap.appendChild(el("div", { id: "connHealthStrip", className: "conn-health-strip" }));

    // Body: Left nav + Right main
    const body = el("div", { className: "settings-body" });
    body.appendChild(el("aside", { id: "settingsCategoryNav", className: "settings-nav" }));

    const main = el("div", { className: "settings-main" });
    const paneHeader = el("div", { className: "pane-header" });
    paneHeader.appendChild(el("div", { id: "settingsActiveCatTitle", className: "pane-title" }, "Settings"));
    const headerRight = el("div", { style: { display: "flex", alignItems: "center", gap: "7px" } });
    const resetCatBtn = el("button", {
      id: "btnResetSettingsCategory",
      type: "button",
      className: "btn btn-xs btn-ghost sl-hidden",
      title: "Reset all configured settings in this category to defaults/unset",
    }, "Reset Category");
    resetCatBtn.addEventListener("click", function () {
      if (resetCatBtn.disabled) return;
      const cats = (snapshot && Array.isArray(snapshot.categories)) ? snapshot.categories : [];
      const catObj = cats.find(function (c) { return c.id === activeCat; });
      if (catObj) {
        resetCategoryLocation(catObj.id, catObj.label);
      }
    });
    headerRight.appendChild(resetCatBtn);
    headerRight.appendChild(el("span", {
      style: { fontFamily: "var(--font-mono)", fontSize: "10.5px", color: "var(--text-muted)" },
    }, "GET / POST /api/settings"));
    headerRight.appendChild(el("span", { id: "settingsDirtyBadge", className: "count-badge" }, "0 Unsaved Edits"));
    paneHeader.appendChild(headerRight);
    main.appendChild(paneHeader);
    main.appendChild(el("div", { id: "settingsContentScroll", className: "settings-content-scroll" }));

    body.appendChild(main);
    wrap.appendChild(body);
    root.appendChild(wrap);

    renderHealthStrip();
    renderSidebar();
    renderMain();
  }

  Views.register("settings", {
    title: "Settings",
    init: function (shellApi) {
      if (initialized) return;
      initialized = true;
      shell = shellApi;
      render();
      loadAllData({ probeHealth: false });
      window.addEventListener("soclens:user_unlocked", function (ev) {
        const d = ev && ev.detail ? ev.detail : null;
        if (d && d.profile && typeof d.profile === "object") {
          const prevUnlocked = Boolean(userProfileData && userProfileData.user_unlocked);
          const nextUnlocked = Boolean(d.profile.user_unlocked);
          if (prevUnlocked !== nextUnlocked || !userProfileData) {
            userProfileData = d.profile;
            if (activeCat === "user_credentials") renderMain();
          }
        }
      });
    },
    onShow: function (payload) {
      if (mountTargetEl && mountTargetEl.id !== "view-settings") {
        if (mountTargetEl.classList && typeof mountTargetEl.classList.remove === "function") {
          mountTargetEl.classList.remove("admin-body-settings");
        }
        mountTargetEl.innerHTML = "";
      }
      mountTargetEl = null;
      adminMountMode = false;
      const pending = shell ? shell.consumePendingPivot("settings") : null;
      const pivot = payload || pending;
      if (pivot && pivot.category) {
        activeCat = String(pivot.category);
        searchQuery = "";
      } else if (activeCat === "recorded_future" && snapshot && Array.isArray(snapshot.categories) && !snapshot.categories.some(function (c) { return c.id === activeCat; })) {
        activeCat = "user_credentials";
      }
      if (snapshot) render();
      loadAllData({ probeHealth: false });
      if (activeCat === "ai" && !aiModelsLoaded) {
        loadAiModels({ probe: false });
      }
    },
    onStatus: function () {
      if (!initialized) return;
      const lockBadge = document.getElementById("storeLockBadge");
      if (lockBadge && snapshot) {
        lockBadge.textContent = snapshot.locked ? "STORE LOCKED" : "STORE UNLOCKED";
      }
    },
    onStreamEvent: function (eventType, data) {
      if (!initialized) return;
      if (eventType === "ai_policy_updated") {
        if (data && policyDraft && !policyDirty) {
          if (typeof data.ai_kill_switch_active === "boolean") {
            policyDraft.ai_kill_switch_active = data.ai_kill_switch_active;
          }
          if (data.learning_mode) {
            policyDraft.learning_mode = data.learning_mode;
          }
          if (typeof data.auto_env_discovery_enabled === "boolean") {
            policyDraft.auto_env_discovery_enabled = data.auto_env_discovery_enabled;
          }
          if (typeof data.auto_splunk_learning_enabled === "boolean") {
            policyDraft.auto_splunk_learning_enabled = data.auto_splunk_learning_enabled;
          }
          if (typeof data.auto_s1_learning_enabled === "boolean") {
            policyDraft.auto_s1_learning_enabled = data.auto_s1_learning_enabled;
          }
          if (Array.isArray(data.env_tenant_fields)) {
            policyDraft.env_tenant_fields = data.env_tenant_fields.slice();
          }
        }
        if (isActiveSettingsSurface()) {
          loadAllData({ probeHealth: false });
        }
      } else if (eventType === "broadcast" && data && data.kind === "settings_updated") {
        if (isActiveSettingsSurface()) {
          aiDiscoveredByProvider.clear();
          loadAllData({ probeHealth: false });
        }
      } else if (eventType === "broadcast" && data && data.kind === "knowledge_updated") {
        if (isActiveSettingsSurface()) {
          API.apiFetch("/api/knowledge?status=pending&limit=50").then(function (res) {
            pendingKnowledge = Array.isArray(res.entries) ? res.entries : [];
            if (activeCat === "ai_policy") renderMain();
          }).catch(function () {});
        }
      }
    },
    onCtrlEnter: function () {
      if (activeCat === "ai_policy" && policyDirty) {
        saveAiPolicy();
      } else if (dirtyEdits.size > 0) {
        applySettingsChanges("PROFILE");
      }
    },
    onRefresh: async function (opts) {
      const force = !opts || opts.force !== false;
      aiDiscoveredByProvider.clear();
      await loadAllData({ probeHealth: force });
      if (activeCat === "ai") {
        await loadAiModels({ probe: force });
      }
    },
    onEscape: function () {
      if (showCreateProfile) {
        showCreateProfile = false;
        render();
        return;
      }
      if (searchQuery) {
        searchQuery = "";
        const inp = document.getElementById("settingsSearch");
        if (inp) inp.value = "";
        renderSidebar();
        renderMain();
      }
    },
  });

  window.SOCLensSettingsRenderer = {
    mount: function (targetEl, opts) {
      if (!targetEl) return;
      const userView = document.getElementById("view-settings");
      if (userView && userView !== targetEl) userView.innerHTML = "";
      mountTargetEl = targetEl;
      adminMountMode = Boolean(opts && opts.isAdminView);
      if (targetEl.classList) {
        if (adminMountMode && typeof targetEl.classList.add === "function") {
          targetEl.classList.add("admin-body-settings");
        } else if (!adminMountMode && typeof targetEl.classList.remove === "function") {
          targetEl.classList.remove("admin-body-settings");
        }
      }
      if (adminMountMode && (activeCat === "appearance" || activeCat === "user_credentials" || activeCat === "ai_policy")) {
        activeCat = "recorded_future";
      } else if (adminMountMode && snapshot && Array.isArray(snapshot.categories) && snapshot.categories.length && !snapshot.categories.some(function (c) { return c.id === activeCat; })) {
        activeCat = snapshot.categories[0].id;
      }
      if (opts && opts.shellApi) shell = opts.shellApi;
      initialized = true;
      render();
      loadAllData({ probeHealth: false });
    },
    isMounted: function (targetEl) {
      return Boolean(initialized && targetEl && mountTargetEl === targetEl && typeof targetEl.querySelector === "function" && targetEl.querySelector(".settings-shell"));
    },
    refresh: function (opts) {
      if (!initialized) return Promise.resolve();
      return loadAllData({ probeHealth: Boolean(opts && opts.probeHealth) });
    },
  };
})();
