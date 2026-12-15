use super::*;

#[test]
fn splunk_and_all_verify_ssl_specs_default_to_true() {
    let spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "splunk_verify_ssl")
        .expect("splunk_verify_ssl spec");
    assert_eq!(spec.default_val, "true");

    for s in SETTING_SPECS.iter().filter(|s| {
        s.value_type == "bool" && (s.key == "verify_ssl" || s.key.ends_with("_verify_ssl"))
    }) {
        assert_eq!(s.default_val, "true", "verify_ssl spec must default true");
        assert_eq!(
            s.choices,
            &["true", "false"],
            "verify_ssl spec must expose bool choices"
        );
    }

    let llm_ssl = SETTING_SPECS
        .iter()
        .find(|s| s.key == "rf_llm_verify_ssl")
        .expect("rf_llm_verify_ssl spec");
    assert_eq!(llm_ssl.choices, &["", "true"]);

    for rejected in ["no", "off", "f", "disabled", "invalid", "yes", "2"] {
        assert!(
            validate_verify_ssl_setting_value("verify_ssl", rejected).is_err(),
            "malformed verify_ssl value '{rejected}' must fail closed"
        );
        assert!(
            validate_verify_ssl_setting_value("s1_verify_ssl", rejected).is_err(),
            "malformed s1_verify_ssl value '{rejected}' must fail closed"
        );
        assert!(
            validate_verify_ssl_setting_value("rf_llm_verify_ssl", rejected).is_err(),
            "malformed rf_llm_verify_ssl value '{rejected}' must fail closed"
        );
    }
    for allowed in ["true", "TRUE", "false", "FALSE", "1", "0", "", "  "] {
        assert!(
            validate_verify_ssl_setting_value("splunk_verify_ssl", allowed).is_ok(),
            "boolean verify_ssl value '{allowed}' must be accepted"
        );
        assert!(
            validate_verify_ssl_setting_value("rf_llm_verify_ssl", allowed).is_ok(),
            "boolean rf_llm_verify_ssl value '{allowed}' must be accepted"
        );
    }
    assert!(validate_verify_ssl_setting_value("splunk_app", "false").is_ok());
    assert!(validate_verify_ssl_setting_value("splunk_app", "no").is_ok());

    let sanitized = sanitize_profile_settings(&HashMap::new());
    let item = sanitized
        .into_iter()
        .find(|i| i.key == "splunk_verify_ssl")
        .expect("sanitized splunk_verify_ssl");
    assert_eq!(item.value, "true");
    assert_eq!(item.source, "default");
}

#[test]
fn broadened_secret_key_detection_catches_sensitive_keys_without_false_positives() {
    for (idx, sensitive) in [
        "session_cookie",
        "proxy_auth",
        "custom_auth_header",
        "oauth_payload",
        "service_credential",
        "tls_private_key",
        "custom_bearer",
        "vendor_apikey",
        "vendor_api_key",
        "redis_dsn",
        "db_dsn",
        "pg_connection_string",
        "rf_api_token",
        "vault_password",
        "master_passphrase",
        "client_secret",
        "abusech_auth_key",
        "xmatters_flow_trigger_url",
        "slack_webhook_url",
        "tenable_access_key",
        "proofpoint_tap_secret",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            is_secret_setting_key(sensitive),
            "expected sensitive key at index {idx} to be classified as secret"
        );
    }

    for (idx, non_sensitive) in [
        "ms_copilot_auth_mode",
        "servicenow_auth_mode",
        "xmatters_auth_mode",
        "cortex_xdr_auth_mode",
        "cortex_xdr_api_key_id",
        "wiz_auth_url",
        "proofpoint_tap_principal",
        "checkpoint_email_client_id",
        "knowbe4_enabled",
        "splunk_host",
        "splunk_verify_ssl",
        "soclens_timezone",
        "rule_author",
        "certificate_authority",
        "SECRET_PROVIDER",
        "MS_COPILOT_AUTH_MODE",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !is_secret_setting_key(non_sensitive),
            "expected non-sensitive key at index {idx} NOT to be classified as secret"
        );
    }

    for (idx, upper_secret) in [
        "SLACK_WEBHOOK_URL",
        "XMATTERS_FLOW_TRIGGER_URL",
        "TENABLE_ACCESS_KEY",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            is_secret_setting_key(upper_secret),
            "expected uppercase spec at index {idx} to be classified as secret"
        );
    }
    assert_eq!(setting_category_for_key("SPLUNK_HOST"), "splunk");
}

#[test]
fn sanitize_redacts_proxy_and_url_userinfo_credentials() {
    let profile = HashMap::from([
        (
            "https_proxy".to_string(),
            "http://alice:SuperSecretProxy123@proxy.example.com:8080/egress".to_string(),
        ),
        (
            "splunk_host".to_string(),
            "https://svc:p@ss:word99@splunk.example.com:8089".to_string(),
        ),
        (
            "rf_base_url".to_string(),
            "https://api.recordedfuture.com".to_string(),
        ),
        (
            "xmatters_flow_trigger_url".to_string(),
            "https://xm.example.com/api/integration/1/functions/trigger-uuid/triggers".to_string(),
        ),
        (
            "slack_webhook_url".to_string(),
            "https://hooks.example.com/services/T000/B000/placeholder_hook_tok".to_string(),
        ),
    ]);
    let sanitized = sanitize_profile_settings(&profile);
    let by_key: HashMap<String, SanitizedSettingItem> = sanitized
        .into_iter()
        .map(|item| (item.key.clone(), item))
        .collect();

    let proxy = &by_key["https_proxy"].value;
    assert_eq!(proxy, "http://[REDACTED]@proxy.example.com:8080/egress");
    assert!(!proxy.contains("SuperSecretProxy123"));
    assert!(!proxy.contains("alice"));

    let splunk = &by_key["splunk_host"].value;
    assert_eq!(splunk, "https://[REDACTED]@splunk.example.com:8089");
    assert!(!splunk.contains("p@ss:word99"));

    assert_eq!(by_key["xmatters_flow_trigger_url"].value, "********");
    assert_eq!(by_key["slack_webhook_url"].value, "********");
    assert_eq!(
        by_key["rf_base_url"].value,
        "https://api.recordedfuture.com"
    );
    assert_eq!(
        redact_url_userinfo("user:secret@proxy.example.com:3128"),
        "[REDACTED]@proxy.example.com:3128"
    );
    assert_eq!(
        redact_url_userinfo("https://only_token_here@proxy.example.com:8443"),
        "https://[REDACTED]@proxy.example.com:8443"
    );
}

#[test]
fn akeyless_setting_specs_have_official_default_url_and_dual_credential_help() {
    let url_spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "akeyless_url")
        .expect("akeyless_url spec");
    assert_eq!(url_spec.default_val, "https://api.akeyless.io");
    assert!(url_spec.description.contains("https://api.akeyless.io"));

    let tok_spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "akeyless_token")
        .expect("akeyless_token spec");
    assert!(tok_spec.secret);
    assert!(tok_spec.description.contains("p-...:<key>"));
    assert!(tok_spec.description.contains("t-..."));
}

#[test]
fn grafana_setting_specs_enforce_tls_and_secret_classification() {
    let ssl_spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "grafana_verify_ssl")
        .expect("grafana_verify_ssl spec");
    assert_eq!(ssl_spec.category, "grafana");
    assert_eq!(ssl_spec.default_val, "true");
    assert_eq!(ssl_spec.choices, &["true", "false"]);
    assert!(validate_verify_ssl_setting_value("grafana_verify_ssl", "true").is_ok());
    assert!(validate_verify_ssl_setting_value("grafana_verify_ssl", "false").is_ok());
    for rejected in ["no", "off", "invalid"] {
        assert!(
            validate_verify_ssl_setting_value("grafana_verify_ssl", rejected).is_err(),
            "grafana_verify_ssl must reject '{rejected}'"
        );
    }

    let auth_mode_spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "grafana_auth_mode")
        .expect("grafana_auth_mode spec");
    assert_eq!(auth_mode_spec.default_val, "bearer");
    assert_eq!(auth_mode_spec.choices, &["bearer", "basic"]);

    for (idx, secret_key) in [
        "grafana_api_token",
        "grafana_password",
        "grafana_instance_prod_api_token",
        "grafana_instance_prod_password",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            is_secret_setting_key(secret_key),
            "expected grafana secret key at index {idx} to be classified as secret"
        );
    }

    for (idx, non_secret_key) in [
        "grafana_base_url",
        "grafana_auth_mode",
        "grafana_username",
        "grafana_org_id",
        "grafana_default_loki_uid",
        "grafana_default_prom_uid",
        "grafana_loki_direct_url",
        "grafana_instances_json",
        "grafana_verify_ssl",
        "grafana_enabled",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !is_secret_setting_key(non_secret_key),
            "expected grafana non-secret key at index {idx} NOT to be classified as secret"
        );
        assert_eq!(
            setting_category_for_key(non_secret_key),
            "grafana",
            "expected grafana non-secret key at index {idx} to belong to 'grafana' category"
        );
    }
}

#[test]
fn salesforce_specs_enforce_tls_secret_classification_and_auto_learning() {
    let ssl_spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "salesforce_verify_ssl")
        .expect("salesforce_verify_ssl spec");
    assert_eq!(ssl_spec.default_val, "true");
    assert_eq!(ssl_spec.choices, &["true", "false"]);
    assert!(validate_verify_ssl_setting_value("salesforce_verify_ssl", "false").is_ok());
    assert!(validate_verify_ssl_setting_value("salesforce_verify_ssl", "no").is_err());

    for (idx, secret_key) in [
        "salesforce_client_secret",
        "salesforce_password",
        "salesforce_security_token",
        "salesforce_refresh_token",
        "salesforce_access_token",
        "salesforce_instance_emea_client_secret",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            is_secret_setting_key(secret_key),
            "expected salesforce secret key at index {idx} to be classified as secret"
        );
    }

    for (idx, non_secret_key) in [
        "salesforce_api_url",
        "salesforce_login_url",
        "salesforce_web_base_url",
        "salesforce_api_version",
        "salesforce_auth_mode",
        "salesforce_client_id",
        "salesforce_username",
        "salesforce_instances_json",
        "salesforce_sync_interval_mins",
        "salesforce_verify_ssl",
        "salesforce_enabled",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !is_secret_setting_key(non_secret_key),
            "expected salesforce non-secret key at index {idx} NOT to be classified as secret"
        );
        assert_eq!(setting_category_for_key(non_secret_key), "salesforce");
    }
}

#[test]
fn containment_allowlist_and_duration_specs_are_workspace_non_secret_with_defaults() {
    for (idx, (key, expected_default)) in [
        ("protected_blocklist_cidrs", ""),
        ("protected_email_domains", ""),
        ("max_ip_block_duration_days", "30"),
    ]
    .into_iter()
    .enumerate()
    {
        let spec = SETTING_SPECS
            .iter()
            .find(|s| s.key == key)
            .unwrap_or_else(|| panic!("missing containment setting spec at index {idx}"));
        assert_eq!(spec.category, "workspace");
        assert!(!spec.secret);
        assert!(!is_secret_setting_key(key));
        assert_eq!(spec.default_val, expected_default);
    }
    let sanitized = sanitize_profile_settings(&HashMap::new());
    let max_days = sanitized
        .into_iter()
        .find(|i| i.key == "max_ip_block_duration_days")
        .expect("max_ip_block_duration_days item");
    assert_eq!(max_days.value, "30");
    assert_eq!(max_days.source, "default");

    let email_dom_spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "protected_email_domains")
        .expect("protected_email_domains spec");
    assert!(
        email_dom_spec.description.contains("xn--")
            && email_dom_spec
                .description
                .to_ascii_lowercase()
                .contains("punycode"),
        "protected_email_domains spec must document ASCII punycode requirement for IDNs"
    );
}

#[test]
fn all_setting_specs_have_valid_scopes_and_privileged_keys_are_admin_scoped() {
    let personal_keys = [
        "soclens_analyst_id",
        "soclens_timezone",
        "splunk_es_user",
        "soclens_default_table_fields",
        "soclens_default_suppress_fields",
        "rf_api_token",
        "splunk_token",
        "s1_api_token",
        "db_backend",
        "db_dsn",
        "token_expiry_warning_days",
    ];
    let workspace_keys = ["rf_llm_provider", "rf_llm_model", "rf_llm_reasoning_effort"];

    let mut seen_personal = HashSet::new();
    let mut seen_workspace = HashSet::new();

    for (idx, spec) in SETTING_SPECS.iter().enumerate() {
        assert!(
            matches!(
                spec.scope,
                SETTING_SCOPE_PERSONAL | SETTING_SCOPE_WORKSPACE | SETTING_SCOPE_ADMIN
            ),
            "Invalid scope on SETTING_SPECS[{idx}]"
        );
        if is_privileged_setting_key(spec.key) {
            assert_eq!(
                spec.scope, SETTING_SCOPE_ADMIN,
                "Privileged SETTING_SPECS[{idx}] must have admin scope"
            );
        }
        if spec.scope == SETTING_SCOPE_PERSONAL {
            assert!(
                personal_keys.contains(&spec.key),
                "Unexpected personal-scoped SETTING_SPECS[{idx}]"
            );
            seen_personal.insert(spec.key);
        } else if spec.scope == SETTING_SCOPE_WORKSPACE {
            assert!(
                workspace_keys.contains(&spec.key),
                "Unexpected workspace-scoped SETTING_SPECS[{idx}]"
            );
            seen_workspace.insert(spec.key);
        }
    }

    assert_eq!(seen_personal.len(), personal_keys.len());
    assert_eq!(seen_workspace.len(), workspace_keys.len());
}

#[test]
fn setting_scope_and_privilege_classification_covers_specs_non_specs_and_sanitization() {
    let sanitized = sanitize_profile_settings(&HashMap::new());
    let by_key: HashMap<String, SanitizedSettingItem> = sanitized
        .into_iter()
        .map(|item| (item.key.clone(), item))
        .collect();
    assert_eq!(by_key.len(), SETTING_SPECS.len());

    for (idx, key) in [
        "soclens_analyst_id",
        "soclens_timezone",
        "splunk_es_user",
        "soclens_default_table_fields",
        "soclens_default_suppress_fields",
        "rf_api_token",
        "splunk_token",
        "s1_api_token",
    ]
    .into_iter()
    .enumerate()
    {
        let item = &by_key[key];
        assert_eq!(
            item.scope, SETTING_SCOPE_PERSONAL,
            "personal key at index {idx}"
        );
        assert!(
            !item.privileged,
            "personal key at index {idx} must not be privileged"
        );
        assert_eq!(setting_scope_for_key(key), SETTING_SCOPE_PERSONAL);
    }

    for (idx, key) in ["rf_llm_provider", "rf_llm_model", "rf_llm_reasoning_effort"]
        .into_iter()
        .enumerate()
    {
        let item = &by_key[key];
        assert_eq!(
            item.scope, SETTING_SCOPE_WORKSPACE,
            "workspace key at index {idx}"
        );
        assert!(
            !item.privileged,
            "workspace key at index {idx} must not be privileged"
        );
        assert_eq!(setting_scope_for_key(key), SETTING_SCOPE_WORKSPACE);
    }

    for (idx, key) in ["db_backend", "db_dsn"].into_iter().enumerate() {
        let item = &by_key[key];
        assert_eq!(
            item.scope, SETTING_SCOPE_PERSONAL,
            "personal DB key at index {idx}"
        );
        assert!(
            !item.privileged,
            "personal DB key at index {idx} must not be privileged"
        );
        assert_eq!(setting_scope_for_key(key), SETTING_SCOPE_PERSONAL);
    }

    for (idx, key) in [
        "allow_insecure_certs",
        "verify_ssl",
        "splunk_verify_ssl",
        "idle_auto_lock_minutes",
        "splunk_es_tenant_field",
        "splunk_es_tenant_aliases",
        "soclens_tenant_field",
    ]
    .into_iter()
    .enumerate()
    {
        let item = &by_key[key];
        assert_eq!(item.scope, SETTING_SCOPE_ADMIN, "admin key at index {idx}");
        assert!(
            item.privileged,
            "admin key at index {idx} must be privileged"
        );
        assert_eq!(setting_scope_for_key(key), SETTING_SCOPE_ADMIN);
    }
    // Verify no auto_*_learning_enabled specs remain while retired keys stay fail-closed privileged.
    assert!(!SETTING_SPECS
        .iter()
        .any(|s| s.key.starts_with("auto_") && s.key.ends_with("_learning_enabled")));
    assert!(is_privileged_setting_key("auto_slack_learning_enabled"));

    for (idx, key) in [
        "ca_bundle",
        "https_proxy",
        "secret_provider",
        "vault_url",
        "vault_secret_map",
        "splunk_host",
        "servicenow_instance_url",
        "crowdstrike_base_url",
    ]
    .into_iter()
    .enumerate()
    {
        let item = &by_key[key];
        assert_eq!(
            item.scope, SETTING_SCOPE_ADMIN,
            "non-privileged admin key at index {idx}"
        );
        assert!(
            !item.privileged,
            "non-privileged admin key at index {idx} should not be flagged privileged"
        );
        assert_eq!(setting_scope_for_key(key), SETTING_SCOPE_ADMIN);
    }

    for key in [
        "rf_user_account",
        "display_name",
        "analyst_email",
        "note_signature",
        "dfir_iris_user",
        "opencti_user",
        "elastic_user",
        "misp_user",
        "s1_user",
        "grafana_user",
        "token_expiry_warning_days",
        "s1_token",
        "rf_token",
        "  RF_USER_ACCOUNT  ",
        "profile_user_wazuh",
        "profile_user_jira_cloud",
        "profile_user_servicenow",
        "  PROFILE_USER_CROWDSTRIKE  ",
    ] {
        assert!(
            is_personal_profile_mapping_key(key),
            "expected {key:?} to be personal profile mapping key"
        );
        assert_eq!(setting_scope_for_key(key), SETTING_SCOPE_PERSONAL);
    }
    for bad_key in [
        "profile_user_",
        "profile_user_unknown_tool",
        "profile_user_splunk_admin",
        "profile_user_../etc",
        "profile_user_wazuh\u{200B}",
    ] {
        assert!(
            !is_personal_profile_mapping_key(bad_key),
            "expected {bad_key:?} to fail closed"
        );
        assert_eq!(setting_scope_for_key(bad_key), SETTING_SCOPE_ADMIN);
    }
    assert_eq!(
        setting_scope_for_key("  RF_LLM_MODEL  "),
        SETTING_SCOPE_WORKSPACE
    );
    assert_eq!(
        setting_scope_for_key("SOCLENS_TIMEZONE"),
        SETTING_SCOPE_PERSONAL
    );
    for key in [
        "soclens_admin_analysts",
        "kill_switch_engaged",
        "auto_custom_learning_enabled",
        "unknown_setting_key_fail_closed",
        "soclens\u{200B}_timezone",
        "",
    ] {
        assert_eq!(setting_scope_for_key(key), SETTING_SCOPE_ADMIN);
    }

    for (idx, priv_key) in [
        "idle_auto_lock_minutes",
        "db_host",
        "db_port",
        "db_name",
        "db_user",
        "db_password",
        "splunk_es_tenant_field",
        "splunk_es_tenant_aliases",
        "soclens_tenant_field",
        "SOCLENS_ADMIN_ANALYSTS",
        "soclens_tier2_analysts",
        "ai_task_routing",
        "ai_task_routing_json",
        "swarm_max_concurrent_workers",
        "learning_mode",
        "max_tool_steps",
        "kill_switch_engaged",
        "ai_kill_switch_active",
        "disabled_tools",
        "AUTO_CUSTOM_LEARNING_ENABLED",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            is_privileged_setting_key(priv_key),
            "expected key at index {idx} to be privileged"
        );
        assert_eq!(setting_scope_for_key(priv_key), SETTING_SCOPE_ADMIN);
    }
    for (idx, non_priv) in [
        "soclens_timezone",
        "rf_llm_model",
        "auto_learning",
        "learning_enabled",
        "splunk_host",
        "db_backend",
        "db_dsn",
        "postgres_url",
        "db_backend_extra",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !is_privileged_setting_key(non_priv),
            "expected key at index {idx} NOT to be privileged"
        );
    }
}

#[test]
fn minimal_json_deserialization_fails_closed_for_setting_and_bootstrap_metadata() {
    let minimal_item: SanitizedSettingItem = serde_json::from_value(serde_json::json!({
        "key": "splunk_host",
        "category": "splunk",
        "label": "Splunk Host",
        "secret": false,
        "value_type": "url",
        "value": "",
        "configured": false,
        "source": "unset",
        "description": "desc",
        "choices": []
    }))
    .expect("deserialize minimal SanitizedSettingItem");
    assert_eq!(minimal_item.scope, SETTING_SCOPE_ADMIN);
    assert!(!minimal_item.privileged);

    let minimal_bootstrap: crate::BootstrapState = serde_json::from_value(serde_json::json!({
        "workspaces": [],
        "active_workspace": {
            "id": "ws_default",
            "name": "Default",
            "slug": "default",
            "backend": "sqlite",
            "postgres_url": null,
            "description": "",
            "created_at": "2026-01-01T00:00:00Z"
        },
        "channels": [],
        "queue_items": [],
        "identity": {
            "analyst_id": "alice",
            "display_name": "Alice",
            "source": "manual"
        },
        "policy": crate::AIPolicyConfig::default(),
        "preferences": crate::AppPreferences::default(),
        "branding": crate::UiBranding::default(),
        "settings": crate::ConnectorSettings::default(),
        "active_runs": []
    }))
    .expect("deserialize minimal BootstrapState");
    assert!(!minimal_bootstrap.is_admin);
    assert_eq!(minimal_bootstrap.caller_role, "analyst");
}

#[test]
fn sanitize_effective_settings_handles_mixed_case_keys_uniformly() {
    let eff = HashMap::from([
        (
            "SPLUNK_HOST".to_string(),
            "https://splunk.example.test:8089".to_string(),
        ),
        (
            "Https_Proxy".to_string(),
            "http://u:secret99@proxy.example.test:8080".to_string(),
        ),
        ("S1_API_TOKEN".to_string(), "demo-s1-secret".to_string()),
    ]);
    let src = HashMap::from([
        ("SPLUNK_HOST".to_string(), "db_admin".to_string()),
        ("S1_API_TOKEN".to_string(), "db_admin".to_string()),
    ]);
    let locked = HashSet::from(["SPLUNK_HOST".to_string(), "S1_API_TOKEN".to_string()]);
    let db_ctrl = HashSet::from(["SPLUNK_HOST".to_string(), "S1_API_TOKEN".to_string()]);
    let updated_by = HashMap::from([("SPLUNK_HOST".to_string(), "admin-alice".to_string())]);

    let by_key: HashMap<String, SanitizedSettingItem> =
        sanitize_effective_settings(&eff, &src, &locked, &db_ctrl, &updated_by)
            .into_iter()
            .map(|item| (item.key.clone(), item))
            .collect();

    let host = &by_key["splunk_host"];
    assert_eq!(host.value, "https://splunk.example.test:8089");
    assert_eq!(host.source, "db_admin");
    assert!(host.locked);
    assert!(host.db_controlled);
    assert_eq!(host.updated_by.as_deref(), Some("admin-alice"));

    let proxy = &by_key["https_proxy"];
    assert_eq!(proxy.value, "http://[REDACTED]@proxy.example.test:8080");
    assert!(proxy.configured);

    let tok = &by_key["s1_api_token"];
    assert_eq!(tok.value, "********");
    assert_eq!(tok.source, "db_admin");
    assert!(tok.locked);
    assert!(tok.db_controlled);
}

#[test]
fn ai_task_routing_and_tier2_analysts_specs_exist_with_admin_scope() {
    for (key, category, label) in [
        ("ai_task_routing", "ai", "AI Task & Swarm Role Routing"),
        ("soclens_tier2_analysts", "ai", "Tier-2 Swarm Operators"),
    ] {
        let spec = SETTING_SPECS
            .iter()
            .find(|s| s.key == key)
            .unwrap_or_else(|| panic!("missing SettingSpec for {key}"));
        assert_eq!(spec.category, category);
        assert_eq!(spec.label, label);
        assert_eq!(spec.value_type, "str");
        assert_eq!(spec.default_val, "");
        assert_eq!(spec.scope, SETTING_SCOPE_ADMIN);
        assert!(is_privileged_setting_key(key));
    }
    assert!(is_privileged_setting_key("ai_task_routing_json"));

    let expiry_spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "token_expiry_warning_days")
        .expect("missing SettingSpec for token_expiry_warning_days");
    assert_eq!(expiry_spec.category, "workspace");
    assert_eq!(expiry_spec.label, "Token Expiration Warning (Days)");
    assert_eq!(expiry_spec.default_val, "14");
    assert_eq!(expiry_spec.scope, SETTING_SCOPE_PERSONAL);
}

#[test]
fn allow_insecure_certs_spec_and_connector_settings_effective_verify_ssl() {
    let spec = SETTING_SPECS
        .iter()
        .find(|s| s.key == "allow_insecure_certs")
        .expect("allow_insecure_certs spec");
    assert_eq!(spec.category, "network");
    assert_eq!(spec.value_type, "bool");
    assert_eq!(spec.default_val, "false");
    assert_eq!(spec.choices, &["true", "false"]);
    assert_eq!(spec.scope, SETTING_SCOPE_ADMIN);

    assert!(is_allow_insecure_certs_key("allow_insecure_certs"));
    assert!(is_allow_insecure_certs_key(" ALLOW_INSECURE_CERTS "));
    assert!(!is_allow_insecure_certs_key("verify_ssl"));
    assert!(is_privileged_setting_key("allow_insecure_certs"));
    assert!(is_privileged_setting_key("verify_ssl"));
    assert!(is_privileged_setting_key("splunk_verify_ssl"));

    for allowed in ["", "true", "TRUE", "false", "FALSE", "1", "0"] {
        assert!(validate_allow_insecure_certs_value("allow_insecure_certs", allowed).is_ok());
    }
    for rejected in ["yes", "no", "on", "off", "invalid"] {
        assert!(validate_allow_insecure_certs_value("allow_insecure_certs", rejected).is_err());
    }
    assert!(validate_allow_insecure_certs_value("other_key", "invalid").is_ok());

    let mut cfg = crate::models::ConnectorSettings::default();
    assert!(!cfg.allow_insecure_certs);
    assert!(!cfg.allow_insecure_certs_enabled());
    assert!(cfg.effective_verify_ssl());

    cfg.custom_fields
        .insert("verify_ssl".to_string(), "false".to_string());
    assert!(cfg.allow_insecure_certs_enabled());
    assert!(!cfg.effective_verify_ssl());

    cfg.custom_fields
        .insert("allow_insecure_certs".to_string(), "false".to_string());
    assert!(!cfg.allow_insecure_certs_enabled());
    assert!(cfg.effective_verify_ssl());

    cfg.custom_fields
        .insert("allow_insecure_certs".to_string(), "1".to_string());
    assert!(cfg.allow_insecure_certs_enabled());
    assert!(!cfg.effective_verify_ssl());

    cfg.custom_fields.clear();
    cfg.allow_insecure_certs = true;
    assert!(cfg.allow_insecure_certs_enabled());
    assert!(!cfg.effective_verify_ssl());
}
