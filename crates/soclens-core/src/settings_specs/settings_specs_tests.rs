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
        assert_eq!(s.choices, &["true"], "verify_ssl spec must not offer false");
    }

    let llm_ssl = SETTING_SPECS
        .iter()
        .find(|s| s.key == "rf_llm_verify_ssl")
        .expect("rf_llm_verify_ssl spec");
    assert_eq!(llm_ssl.choices, &["", "true"]);
    assert!(!llm_ssl.choices.contains(&"false"));

    for rejected in [
        "false", "0", "FALSE", "no", "off", "f", "disabled", "invalid",
    ] {
        assert!(
            validate_verify_ssl_setting_value("verify_ssl", rejected).is_err(),
            "non-allowlisted verify_ssl value must fail closed"
        );
        assert!(
            validate_verify_ssl_setting_value("s1_verify_ssl", rejected).is_err(),
            "non-allowlisted s1_verify_ssl value must fail closed"
        );
        assert!(
            validate_verify_ssl_setting_value("rf_llm_verify_ssl", rejected).is_err(),
            "non-allowlisted rf_llm_verify_ssl value must fail closed"
        );
    }
    for allowed in ["true", "TRUE", "1", "", "  "] {
        assert!(
            validate_verify_ssl_setting_value("splunk_verify_ssl", allowed).is_ok(),
            "allowlisted verify_ssl value must be accepted"
        );
        assert!(
            validate_verify_ssl_setting_value("rf_llm_verify_ssl", allowed).is_ok(),
            "allowlisted rf_llm_verify_ssl value must be accepted"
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
    for sensitive in [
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
    ] {
        assert!(
            is_secret_setting_key(sensitive),
            "expected '{sensitive}' to be classified as secret"
        );
    }

    for non_sensitive in [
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
    ] {
        assert!(
            !is_secret_setting_key(non_sensitive),
            "expected '{non_sensitive}' NOT to be classified as secret"
        );
    }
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
    assert_eq!(ssl_spec.choices, &["true"]);
    assert!(validate_verify_ssl_setting_value("grafana_verify_ssl", "true").is_ok());
    for rejected in ["false", "0", "FALSE", "no", "off"] {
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

    for secret_key in [
        "grafana_api_token",
        "grafana_password",
        "grafana_instance_prod_api_token",
        "grafana_instance_prod_password",
    ] {
        assert!(
            is_secret_setting_key(secret_key),
            "expected '{secret_key}' to be classified as secret"
        );
    }

    for non_secret_key in [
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
        "auto_grafana_learning_enabled",
    ] {
        assert!(
            !is_secret_setting_key(non_secret_key),
            "expected '{non_secret_key}' NOT to be classified as secret"
        );
        assert_eq!(
            setting_category_for_key(non_secret_key),
            "grafana",
            "expected '{non_secret_key}' to belong to 'grafana' category"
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
    assert_eq!(ssl_spec.choices, &["true"]);
    assert!(validate_verify_ssl_setting_value("salesforce_verify_ssl", "false").is_err());

    for secret_key in [
        "salesforce_client_secret",
        "salesforce_password",
        "salesforce_security_token",
        "salesforce_refresh_token",
        "salesforce_access_token",
        "salesforce_instance_emea_client_secret",
    ] {
        assert!(
            is_secret_setting_key(secret_key),
            "expected '{secret_key}' to be classified as secret"
        );
    }

    for non_secret_key in [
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
        "auto_salesforce_learning_enabled",
    ] {
        assert!(
            !is_secret_setting_key(non_secret_key),
            "expected '{non_secret_key}' NOT to be classified as secret"
        );
        assert_eq!(setting_category_for_key(non_secret_key), "salesforce");
    }
}

#[test]
fn containment_allowlist_and_duration_specs_are_workspace_non_secret_with_defaults() {
    for (key, expected_default) in [
        ("protected_blocklist_cidrs", ""),
        ("protected_email_domains", ""),
        ("max_ip_block_duration_days", "30"),
    ] {
        let spec = SETTING_SPECS
            .iter()
            .find(|s| s.key == key)
            .unwrap_or_else(|| panic!("missing setting spec '{key}'"));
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
