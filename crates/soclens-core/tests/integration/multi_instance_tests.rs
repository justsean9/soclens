use soclens_core::integrations::{integration_meta, is_integration_enabled, INTEGRATION_REGISTRY};
use soclens_core::multi_instance::{
    alert_instance_id, canonicalize_integration_instances_json, instances_json_setting_key,
    integration_instance_secret_key, is_multi_instance_integration,
    parse_integration_instance_secret_key, pick_integration_instance_for_alert,
    resolve_integration_instances, stamp_alert_instance_provenance, validate_instance_slug,
    validate_integration_instances_json, DEFAULT_INSTANCE_ID, MAX_INSTANCES_JSON_BYTES,
    MAX_INTEGRATION_INSTANCES, MULTI_INSTANCE_INTEGRATIONS,
};
use soclens_core::settings_specs::{
    is_secret_setting_key, setting_category_for_key, SETTING_SCOPE_ADMIN, SETTING_SPECS,
};
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
use std::collections::{HashMap, HashSet};

#[test]
fn all_24_generic_integrations_have_specs_and_secret_round_trip() {
    assert_eq!(MULTI_INSTANCE_INTEGRATIONS.len(), 24);
    let set: HashSet<&str> = MULTI_INSTANCE_INTEGRATIONS.iter().copied().collect();
    assert_eq!(set.len(), 24);

    for excluded in [
        "osint",
        "grafana",
        "salesforce",
        "webhooks",
        "slack",
        "teams",
    ] {
        assert!(!is_multi_instance_integration(excluded));
        assert!(instances_json_setting_key(excluded).is_none());
    }

    let registry_ids: HashSet<&str> = INTEGRATION_REGISTRY.iter().map(|m| m.id).collect();
    for &integ in MULTI_INSTANCE_INTEGRATIONS {
        assert!(registry_ids.contains(integ), "missing {integ} in registry");
        assert!(is_multi_instance_integration(integ));

        let key = instances_json_setting_key(integ).expect("instances_json key");
        assert_eq!(key, format!("{integ}_instances_json"));

        let spec = SETTING_SPECS
            .iter()
            .find(|s| s.key == key)
            .unwrap_or_else(|| panic!("missing SETTING_SPECS entry for {key}"));
        assert_eq!(spec.category, integ);
        assert!(!spec.secret);
        assert_eq!(spec.value_type, "str");
        assert_eq!(spec.default_val, "");
        assert_eq!(spec.scope, SETTING_SCOPE_ADMIN);
        assert!(!is_secret_setting_key(&key));

        // Every secret spec in this category must round-trip cleanly (including slugs with `_`).
        for sec in SETTING_SPECS
            .iter()
            .filter(|s| s.category == integ && s.secret)
        {
            assert_eq!(
                integration_instance_secret_key(integ, DEFAULT_INSTANCE_ID, sec.key),
                sec.key
            );
            assert_eq!(integration_instance_secret_key(integ, "", sec.key), sec.key);

            for slug in ["prod-1", "mssp_eu"] {
                let dyn_key = integration_instance_secret_key(integ, slug, sec.key);
                assert_eq!(dyn_key, format!("{integ}_instance_{slug}_{}", sec.key));
                assert_eq!(
                    parse_integration_instance_secret_key(&dyn_key),
                    Some((integ.to_string(), slug.to_string(), sec.key.to_string())),
                    "failed to parse dynamic instance secret key for {integ}/{slug}"
                );
                assert!(
                    is_secret_setting_key(&dyn_key),
                    "dynamic instance secret key for {integ}/{slug} must be classified as secret"
                );
                assert_eq!(setting_category_for_key(&dyn_key), integ);
            }
        }
    }

    // Negative parse checks: cross-category, reserved slug, non-secret, excluded integration, traversal.
    for bad in [
        "sentinelone_instance_default_s1_api_token",
        "sentinelone_instance_all_s1_api_token",
        "sentinelone_instance_primary_s1_api_token",
        "sentinelone_instance_mssp_splunk_token",
        "sentinelone_instance_mssp_s1_console_url",
        "grafana_instance_prod_grafana_api_token",
        "sentinelone_instance_../evil_s1_api_token",
        "sentinelone_instance_bad:slug_s1_api_token",
        "unknown_instance_prod_api_token",
    ] {
        assert!(
            parse_integration_instance_secret_key(bad).is_none(),
            "expected parse_integration_instance_secret_key({bad:?}) to be None"
        );
    }
}

#[test]
fn test_instance_slug_rejects_traversal_and_reserved_names() {
    for good in [
        "a",
        "0",
        "mssp-eu",
        "prod_tier_1",
        "01234567890123456789012345678901",
    ] {
        assert_eq!(validate_instance_slug(good).as_deref(), Ok(good));
    }

    for bad in [
        "",
        "   ",
        "default",
        "DEFAULT",
        "all",
        "primary",
        "../etc",
        "foo/bar",
        "foo\\bar",
        "foo:bar",
        "foo.bar",
        "-leading-dash",
        "_leading_underscore",
        "UpperCase",
        "has space",
        "012345678901234567890123456789012", // 33 chars
        "mssp\n",
        "mssp\0null",
        "mssp\u{200B}zwsp",
        "mssp\u{202E}bidi",
    ] {
        assert!(
            validate_instance_slug(bad).is_err(),
            "slug {bad:?} must be rejected (T-06)"
        );
    }
}

#[test]
fn test_instances_json_rejects_inline_secrets_and_unknown_keys() {
    // Rejects unknown top-level field (deny_unknown_fields)
    let err = validate_integration_instances_json(
        "sentinelone",
        r#"[{"id":"mssp","name":"MSSP","enabled":true,"extra":"nope","settings":{}}]"#,
    )
    .unwrap_err();
    assert!(!err.is_empty());

    // Rejects secret SETTING_SPECS keys inside settings (including non-"token" secret keys)
    for (integ, key) in [
        ("sentinelone", "s1_api_token"),
        ("splunk", "splunk_token"),
        ("xmatters", "xmatters_flow_trigger_url"),
        ("tenable_vm", "tenable_access_key"),
    ] {
        let raw = format!(
            r#"[{{"id":"mssp","name":"MSSP","enabled":true,"settings":{{"{key}":"plain-val"}}}}]"#
        );
        assert!(
            validate_integration_instances_json(integ, &raw).is_err(),
            "secret spec key {key} must be rejected in {integ}_instances_json (T-03)"
        );
    }

    // Rejects forbidden secret JSON keys and inline secret values (redact_secrets / prefixes / URL userinfo)
    let synth_pat = format!("{}{}", "ghp_", "a1b2c3d4e5f6".repeat(3));
    let synth_jwt = format!(
        "Bearer {}.{}.{}",
        "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ0ZXN0In0", "sig1234567890"
    );
    let synth_glsa = format!("{}{}", "glsa_", "0123456789abcdef");
    let inline_cases = [
        r#"[{"id":"mssp","name":"MSSP","settings":{"password":"x"}}]"#.to_string(),
        format!(r#"[{{"id":"mssp","name":"{synth_jwt}","settings":{{}}}}]"#),
        format!(r#"[{{"id":"mssp","name":"{synth_pat}","settings":{{}}}}]"#),
        format!(r#"[{{"id":"mssp","name":"{synth_glsa}","settings":{{}}}}]"#),
        r#"[{"id":"mssp","name":"MSSP","settings":{"s1_console_url":"https://user:pass@eu.s1.example.com"}}]"#
            .to_string(),
    ];
    for raw in &inline_cases {
        assert!(
            validate_integration_instances_json("sentinelone", raw).is_err(),
            "inline secret payload must be rejected (T-03): {raw}"
        );
    }

    // Rejects unknown and cross-category setting keys, enabled_key, and nested *_instances_json
    for raw in [
        r#"[{"id":"mssp","settings":{"unknown_key":"x"}}]"#,
        r#"[{"id":"mssp","settings":{"splunk_host":"https://splunk.example.com:8089"}}]"#,
        r#"[{"id":"mssp","settings":{"sentinelone_enabled":"true"}}]"#,
        r#"[{"id":"mssp","settings":{"sentinelone_instances_json":"[]"}}]"#,
        r#"[{"id":"mssp","settings":{"s1_verify_ssl":"invalid"}}]"#,
        r#"[{"id":"mssp","settings":{"s1_console_url":"http://remote.s1.example.com"}}]"#,
        r#"[{"id":"mssp","settings":{"s1_console_url":"file:///etc/passwd"}}]"#,
        r#"[{"id":"mssp","settings":{"s1_console_url":"https://169.254.169.254"}}]"#,
        r#"[{"id":"mssp","settings":{"s1_console_url":"https://metadata.google.internal"}}]"#,
        r#"[{"id":"mssp","settings":{"s1_console_url":"https://eu.s1.example.com?foo=bar"}}]"#,
        r#"[{"id":"mssp","settings":{"s1_console_url":"https://a.example"}},{"id":"mssp","settings":{"s1_console_url":"https://b.example"}}]"#,
        r#"[{"id":"default","settings":{"s1_console_url":"https://a.example"}}]"#,
        r#"{"id":"mssp"}"#,
    ] {
        assert!(
            validate_integration_instances_json("sentinelone", raw).is_err(),
            "invalid instances payload must be rejected: {raw}"
        );
    }

    // Rejects > 16 instances
    let many: Vec<String> = (0..=MAX_INTEGRATION_INSTANCES)
        .map(|i| format!(r#"{{"id":"inst-{i}","name":"Inst {i}","enabled":true,"settings":{{}}}}"#))
        .collect();
    assert!(
        validate_integration_instances_json("sentinelone", &format!("[{}]", many.join(",")))
            .is_err()
    );

    // Rejects > 64 KiB
    let huge = format!(
        r#"[{{"id":"mssp","name":"{}","settings":{{}}}}]"#,
        "a".repeat(MAX_INSTANCES_JSON_BYTES + 1)
    );
    assert!(validate_integration_instances_json("sentinelone", &huge).is_err());

    // Rejects depth > 16
    let deep = format!("{}1{}", "[".repeat(20), "]".repeat(20));
    assert!(validate_integration_instances_json("sentinelone", &deep).is_err());

    // Rejects non-generic integrations
    assert!(validate_integration_instances_json("grafana", "[]").is_err());
    assert!(validate_integration_instances_json("osint", "[]").is_err());

    // Accepts valid non-secret settings (including cortex_xdr_api_key_id & wiz_auth_url & loopback http)
    let ok_s1 = canonicalize_integration_instances_json(
        "sentinelone",
        r#"[{"id":"mssp-eu","name":"  MSSP EU  ","enabled":true,"settings":{"S1_CONSOLE_URL":"https://eu.s1.example.com/","s1_verify_ssl":"true"}}]"#,
    )
    .expect("valid S1 instances JSON");
    assert!(ok_s1.contains(r#""s1_console_url":"https://eu.s1.example.com""#));
    assert_eq!(
        canonicalize_integration_instances_json("sentinelone", "[]").unwrap(),
        ""
    );

    let ok_cortex = validate_integration_instances_json(
        "cortex_xdr",
        r#"[{"id":"eu","name":"Cortex EU","settings":{"cortex_xdr_base_url":"https://api-eu.xdr.example.com","cortex_xdr_api_key_id":"42","cortex_xdr_auth_mode":"advanced"}}]"#,
    )
    .expect("cortex_xdr_api_key_id must not false-positive as secret");
    assert_eq!(ok_cortex[0].settings["cortex_xdr_api_key_id"], "42");

    let ok_wiz = validate_integration_instances_json(
        "wiz",
        r#"[{"id":"eu","name":"Wiz EU","settings":{"wiz_auth_url":"https://auth.wiz.example.com/oauth/token","wiz_api_url":"https://api.eu1.wiz.example.com/graphql"}}]"#,
    )
    .expect("wiz_auth_url must not false-positive as secret");
    assert_eq!(
        ok_wiz[0].settings["wiz_auth_url"],
        "https://auth.wiz.example.com/oauth/token"
    );

    let ok_loopback = validate_integration_instances_json(
        "splunk",
        r#"[{"id":"local_mock","name":"Local Mock","settings":{"splunk_host":"http://127.0.0.1:8089"}}]"#,
    )
    .expect("loopback http allowed for wiremock/local testing");
    assert_eq!(
        ok_loopback[0].settings["splunk_host"],
        "http://127.0.0.1:8089"
    );
}

#[test]
fn test_resolved_instance_strips_other_instance_secrets() {
    let mut settings = ConnectorSettings {
        s1_base_url: "https://prod.s1.example.com".into(),
        splunk_base_url: "https://prod-splunk.example.com:8089".into(),
        ..Default::default()
    };
    settings.custom_fields.insert(
        "s1_console_url".into(),
        "https://prod.s1.example.com".into(),
    );
    settings.custom_fields.insert(
        "sentinelone_instances_json".into(),
        r#"[
            {"id":"mssp-eu","name":"SentinelOne MSSP EU","enabled":true,"settings":{"s1_console_url":"https://eu.s1.example.com"}},
            {"id":"lab","name":"SentinelOne Lab","enabled":true,"settings":{"s1_console_url":"https://lab.s1.example.com"}}
        ]"#
        .into(),
    );
    settings
        .custom_fields
        .insert("splunk_username".into(), "prod_svc".into());
    settings.custom_fields.insert(
        "splunk_instances_json".into(),
        r#"[{"id":"mssp","name":"Splunk MSSP","enabled":true,"settings":{"splunk_host":"https://mssp-splunk.example.com:8089"}}]"#
            .into(),
    );

    let mut secrets = HashMap::new();
    secrets.insert("s1_token".into(), "prod-s1-secret".into());
    secrets.insert("s1_api_token".into(), "prod-s1-secret".into());
    secrets.insert(
        "sentinelone_instance_mssp-eu_s1_api_token".into(),
        "eu-s1-secret".into(),
    );
    secrets.insert("splunk_token".into(), "prod-splunk-secret".into());
    secrets.insert(
        "splunk_instance_mssp_splunk_token".into(),
        "mssp-splunk-secret".into(),
    );
    secrets.insert("rf_llm_api_key".into(), "global-llm-key".into());

    let s1_instances = resolve_integration_instances("sentinelone", &settings, &secrets);
    assert_eq!(s1_instances.len(), 3);

    // Primary "default" keeps only primary secret + non-S1 globals, strips all sentinelone_instance_* keys
    let primary = &s1_instances[0];
    assert_eq!(primary.instance_id, "default");
    assert_eq!(primary.settings.s1_base_url, "https://prod.s1.example.com");
    assert_eq!(
        primary.secrets.get("s1_api_token").map(String::as_str),
        Some("prod-s1-secret")
    );
    assert!(!primary
        .secrets
        .keys()
        .any(|k| k.starts_with("sentinelone_instance_")));
    assert!(!primary.secrets.values().any(|v| v == "eu-s1-secret"));
    assert_eq!(
        primary.secrets.get("rf_llm_api_key").map(String::as_str),
        Some("global-llm-key")
    );

    // "mssp-eu" gets ONLY eu-s1-secret remapped to canonical keys; NO prod-s1-secret!
    let eu = &s1_instances[1];
    assert_eq!(eu.instance_id, "mssp-eu");
    assert_eq!(eu.settings.s1_base_url, "https://eu.s1.example.com");
    assert_eq!(
        eu.settings
            .custom_fields
            .get("s1_console_url")
            .map(String::as_str),
        Some("https://eu.s1.example.com")
    );
    assert!(!eu
        .settings
        .custom_fields
        .contains_key("sentinelone_instances_json"));
    assert_eq!(
        eu.secrets.get("s1_api_token").map(String::as_str),
        Some("eu-s1-secret")
    );
    assert_eq!(
        eu.secrets.get("s1_token").map(String::as_str),
        Some("eu-s1-secret")
    );
    assert!(!eu.secrets.values().any(|v| v == "prod-s1-secret"));
    assert!(!eu
        .secrets
        .keys()
        .any(|k| k.starts_with("sentinelone_instance_")));

    // "lab" has NO secret configured -> MUST NOT inherit prod-s1-secret or eu-s1-secret (T-02)!
    let lab = &s1_instances[2];
    assert_eq!(lab.instance_id, "lab");
    assert_eq!(lab.settings.s1_base_url, "https://lab.s1.example.com");
    assert!(!lab.secrets.contains_key("s1_api_token"));
    assert!(!lab.secrets.contains_key("s1_token"));
    assert!(!lab
        .secrets
        .values()
        .any(|v| v == "prod-s1-secret" || v == "eu-s1-secret"));

    // Splunk named instance clears primary splunk_username and remaps splunk_token + splunk_base_url
    let splunk_instances = resolve_integration_instances("splunk", &settings, &secrets);
    assert_eq!(splunk_instances.len(), 2);
    let mssp_splunk = &splunk_instances[1];
    assert_eq!(
        mssp_splunk.settings.splunk_base_url,
        "https://mssp-splunk.example.com:8089"
    );
    assert!(!mssp_splunk
        .settings
        .custom_fields
        .contains_key("splunk_username"));
    assert_eq!(
        mssp_splunk.secrets.get("splunk_token").map(String::as_str),
        Some("mssp-splunk-secret")
    );
    assert!(!mssp_splunk
        .secrets
        .values()
        .any(|v| v == "prod-splunk-secret"));
}

#[test]
fn test_writeback_rejects_disabled_or_missing_instance_without_fallback() {
    let mut settings = ConnectorSettings {
        s1_base_url: "https://prod.s1.example.com".into(),
        ..Default::default()
    };
    settings.custom_fields.insert(
        "sentinelone_instances_json".into(),
        r#"[
            {"id":"s1-mssp","name":"S1 MSSP","enabled":true,"settings":{"s1_console_url":"https://mssp.s1.example.com"}},
            {"id":"s1-disabled","name":"S1 Disabled","enabled":false,"settings":{"s1_console_url":"https://off.s1.example.com"}}
        ]"#
        .into(),
    );
    let mut secrets = HashMap::new();
    secrets.insert("s1_api_token".into(), "prod-tok".into());
    secrets.insert(
        "sentinelone_instance_s1-mssp_s1_api_token".into(),
        "mssp-tok".into(),
    );
    secrets.insert(
        "sentinelone_instance_s1-disabled_s1_api_token".into(),
        "disabled-tok".into(),
    );

    // Exact match on enabled named instance works
    let alert_mssp = AlertQueueItem {
        id: "s1_s1-mssp_9001".into(),
        source: AlertSource::SentinelOne,
        external_id: "9001".into(),
        instance_id: "s1-mssp".into(),
        ..AlertQueueItem::default()
    };
    let picked =
        pick_integration_instance_for_alert("sentinelone", &settings, &secrets, &alert_mssp)
            .expect("exact match should succeed");
    assert_eq!(picked.instance_id, "s1-mssp");
    assert_eq!(
        picked.secrets.get("s1_api_token").map(String::as_str),
        Some("mssp-tok")
    );

    // T-01: Disabled instance MUST fail closed, NEVER fall back to "default"
    let alert_disabled = AlertQueueItem {
        instance_id: "s1-disabled".into(),
        ..alert_mssp.clone()
    };
    assert!(pick_integration_instance_for_alert(
        "sentinelone",
        &settings,
        &secrets,
        &alert_disabled
    )
    .is_err());

    // T-01: Missing/deleted instance MUST fail closed, NEVER fall back to "default"
    let alert_missing = AlertQueueItem {
        instance_id: "s1-deleted".into(),
        ..alert_mssp.clone()
    };
    assert!(pick_integration_instance_for_alert(
        "sentinelone",
        &settings,
        &secrets,
        &alert_missing
    )
    .is_err());

    // raw_json["soclens_instance_id"] & raw_json["instance_id"] fallback extraction works & fails closed
    let alert_raw_ok = AlertQueueItem {
        raw_json: serde_json::json!({"soclens_instance_id": "s1-mssp"}),
        ..AlertQueueItem::default()
    };
    assert_eq!(alert_instance_id(&alert_raw_ok).as_deref(), Some("s1-mssp"));
    assert_eq!(
        pick_integration_instance_for_alert("sentinelone", &settings, &secrets, &alert_raw_ok)
            .unwrap()
            .instance_id,
        "s1-mssp"
    );
    let alert_raw_disabled = AlertQueueItem {
        raw_json: serde_json::json!({"instance_id": "s1-disabled"}),
        ..AlertQueueItem::default()
    };
    assert!(pick_integration_instance_for_alert(
        "sentinelone",
        &settings,
        &secrets,
        &alert_raw_disabled
    )
    .is_err());

    // Unscoped alert (no instance_id, even with unrelated AWS ec2_instance_id) routes to "default"
    let unscoped_alert = AlertQueueItem {
        raw_json: serde_json::json!({"ec2_instance_id": "i-0123456789abcdef0"}),
        ..AlertQueueItem::default()
    };
    assert_eq!(alert_instance_id(&unscoped_alert), None);
    let picked_unscoped =
        pick_integration_instance_for_alert("sentinelone", &settings, &secrets, &unscoped_alert)
            .expect("unscoped alert routes to default when enabled");
    assert_eq!(picked_unscoped.instance_id, "default");

    // T-01: Unscoped alert with NO default and 2+ enabled named instances MUST fail closed on ambiguity
    let mut no_default_settings = ConnectorSettings::default();
    no_default_settings.custom_fields.insert(
        "sentinelone_instances_json".into(),
        r#"[
            {"id":"eu","name":"EU","enabled":true,"settings":{"s1_console_url":"https://eu.s1.example.com"}},
            {"id":"us","name":"US","enabled":true,"settings":{"s1_console_url":"https://us.s1.example.com"}}
        ]"#
        .into(),
    );
    assert!(pick_integration_instance_for_alert(
        "sentinelone",
        &no_default_settings,
        &HashMap::new(),
        &unscoped_alert
    )
    .is_err());

    // Unscoped alert with NO default and SOLE enabled named instance routes to that sole instance
    let mut sole_settings = ConnectorSettings::default();
    sole_settings.custom_fields.insert(
        "servicenow_instances_json".into(),
        r#"[{"id":"corp","name":"Corp SNOW","enabled":true,"settings":{"servicenow_instance_url":"https://corp.service-now.example.com"}}]"#
            .into(),
    );
    let picked_sole = pick_integration_instance_for_alert(
        "servicenow",
        &sole_settings,
        &HashMap::new(),
        &unscoped_alert,
    )
    .expect("sole enabled named instance resolves unscoped alert");
    assert_eq!(picked_sole.instance_id, "corp");

    // Explicit "default" alert MUST NOT route to "corp" when primary default is unconfigured
    let explicit_default_alert = AlertQueueItem {
        instance_id: "default".into(),
        ..AlertQueueItem::default()
    };
    assert!(pick_integration_instance_for_alert(
        "servicenow",
        &sole_settings,
        &HashMap::new(),
        &explicit_default_alert
    )
    .is_err());

    // Top-level integration disable overrides all instances
    settings
        .custom_fields
        .insert("sentinelone_enabled".into(), "false".into());
    assert!(
        pick_integration_instance_for_alert("sentinelone", &settings, &secrets, &alert_mssp)
            .is_err()
    );
}

#[test]
fn stamp_provenance_and_enablement_detection_work_consistently() {
    // Primary alert keeps existing id and external_id
    let mut primary_alert = AlertQueueItem {
        id: "s1_42".into(),
        source: AlertSource::SentinelOne,
        external_id: "42".into(),
        raw_json: serde_json::json!({"threat": "mimikatz"}),
        ..AlertQueueItem::default()
    };
    stamp_alert_instance_provenance(&mut primary_alert, "sentinelone", "default", "Primary");
    assert_eq!(primary_alert.id, "s1_42");
    assert_eq!(primary_alert.external_id, "42");
    assert_eq!(primary_alert.instance_id, "default");
    assert_eq!(primary_alert.instance_name, "Primary");
    assert_eq!(primary_alert.source_label, "SentinelOne");
    assert_eq!(primary_alert.raw_json["soclens_instance_id"], "default");
    assert_eq!(primary_alert.raw_json["soclens_instance_name"], "Primary");

    // Named instance alert namespaces id, preserves external_id, enriches source_label, and is idempotent
    let mut named_alert = AlertQueueItem {
        id: "s1_42".into(),
        source: AlertSource::SentinelOne,
        external_id: "42".into(),
        raw_json: serde_json::Value::Null,
        ..AlertQueueItem::default()
    };
    stamp_alert_instance_provenance(&mut named_alert, "sentinelone", "mssp-eu", "MSSP EU");
    stamp_alert_instance_provenance(&mut named_alert, "sentinelone", "mssp-eu", "MSSP EU");
    assert_eq!(named_alert.id, "s1_mssp-eu_42");
    assert_eq!(named_alert.external_id, "42");
    assert_eq!(named_alert.instance_id, "mssp-eu");
    assert_eq!(named_alert.instance_name, "MSSP EU");
    assert_eq!(named_alert.source_label, "SentinelOne · MSSP EU");
    assert_eq!(named_alert.raw_json["soclens_instance_id"], "mssp-eu");
    assert_eq!(named_alert.raw_json["soclens_instance_name"], "MSSP EU");

    // Enablement detection via *_instances_json
    let mut settings = ConnectorSettings::default();
    assert!(!is_integration_enabled("sentinelone", &settings, None));
    settings
        .custom_fields
        .insert("sentinelone_instances_json".into(), "[]".into());
    assert!(!is_integration_enabled("sentinelone", &settings, None));
    settings.custom_fields.insert(
        "sentinelone_instances_json".into(),
        r#"[{"id":"mssp","name":"MSSP","enabled":false,"settings":{"s1_console_url":"https://mssp.s1.example.com"}}]"#
            .into(),
    );
    assert!(!is_integration_enabled("sentinelone", &settings, None));
    settings.custom_fields.insert(
        "sentinelone_instances_json".into(),
        r#"[{"id":"mssp","name":"MSSP","enabled":true,"settings":{"s1_console_url":"https://mssp.s1.example.com"}}]"#
            .into(),
    );
    assert!(is_integration_enabled("sentinelone", &settings, None));
    settings
        .custom_fields
        .insert("sentinelone_enabled".into(), "false".into());
    assert!(!is_integration_enabled("sentinelone", &settings, None));
    assert!(integration_meta("sentinelone").is_some());
}
