(function () {
  "use strict";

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

  const MANUAL_MODEL_VALUE = "__manual__";
  const MODEL_SENTINELS = new Set(["", "default", "models/default", "auto", "none", "null"]);
  const AI_CACHE_KEY_PREFIXES = [
    "rf_llm_",
    "gemini_api_key",
    "anthropic_api_key",
    "llm_visible_providers",
    "ms_copilot_",
    "ms_security_copilot_",
  ];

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
          { key: "tss_client_secret", label: "Platform Client Secret", type: "password", placeholder: "Client secret" },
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
        default: [{ key: "op_connect_token", label: "Connect API Token", type: "password", placeholder: "eyJ..." }],
      },
    },
    bitwarden: {
      label: "Bitwarden (bw serve)",
      urlKey: "bw_serve_url",
      urlLabel: "Bitwarden bw serve URL",
      urlPlaceholder: "127.0.0.1:8087",
      authFields: {
        default: [{ key: "bw_master_password", label: "Bitwarden Master Password", type: "password", placeholder: "Master password (optional)" }],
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
      id: "anthropic",
      label: "Anthropic Claude",
      desc: "Native Anthropic Messages API (/v1/messages) key and optional custom gateway URL.",
      keys: ["anthropic_api_key", "rf_llm_base_url"],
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
      desc: "Direct-to-Engine Power Platform SSE API — natively supports 'Authenticate with Microsoft' via MSAL Entra ID.",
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

  function isTruthyStr(val) {
    const s = String(val == null ? "" : val).trim().toLowerCase();
    return s === "true" || s === "1" || s === "yes" || s === "on";
  }

  window.SOCLensSettingsSchemas = {
    TOOL_GROUPS: TOOL_GROUPS,
    MANUAL_MODEL_VALUE: MANUAL_MODEL_VALUE,
    MODEL_SENTINELS: MODEL_SENTINELS,
    AI_CACHE_KEY_PREFIXES: AI_CACHE_KEY_PREFIXES,
    SECRET_PROVIDER_QUICK_SPECS: SECRET_PROVIDER_QUICK_SPECS,
    MULTI_INSTANCE_KEYS: MULTI_INSTANCE_KEYS,
    AI_GENERAL_KEYS: AI_GENERAL_KEYS,
    AI_PROVIDER_DROPDOWNS: AI_PROVIDER_DROPDOWNS,
    normalizeModelName: normalizeModelName,
    isAiRelatedKey: isAiRelatedKey,
    el: el,
    getOriginMeta: getOriginMeta,
    canResetSetting: canResetSetting,
    createMiniResetBtn: createMiniResetBtn,
    isTruthyStr: isTruthyStr,
  };
})();
