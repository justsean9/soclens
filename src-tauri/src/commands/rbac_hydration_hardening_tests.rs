//! Negative regression tests for Round 4 adversarial findings:
//! - Non-admin `save_settings_inner` cannot wipe locked `is_sensitive` custom fields or leave pre-lock state
//! - `pam_secrets` is scrubbed across aliases on lock transitions and blocked from locked overrides
//! - `apply_effective_to_runtime` scrubs locked-empty `ConnectorSettings`/`AppPreferences` when `eff.values` is empty
//! - `import_settings_from_path_inner` validates `grafana_instances_json` and case-variant `postgres_url`

use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::rbac::CallerRole;
use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
use crate::commands::settings_store::import_settings_from_path_inner;
use crate::commands::top25_contract_tests::TempDirGuard;
use crate::hydration::{apply_effective_to_runtime, rehydrate_state_from_storage};
use crate::state::AppState;
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings};
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use std::collections::HashMap;
use zeroize::Zeroizing;

#[tokio::test]
async fn non_admin_save_settings_cannot_wipe_locked_sensitive_custom_field_or_retain_prelock_state()
{
    let dir = TempDirGuard::new("wipe_sens_cf");
    let state = AppState::new_for_test(dir.0.clone()).await;

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "https_proxy".into(),
        "https://proxy.example:8443".into(),
        Some("network".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_host".into(),
        "https://locked-splunk.example".into(),
        Some("splunk".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    // Simulate stale pre-lock runtime state on a non-admin session.
    {
        let mut s = state.settings.lock().unwrap();
        s.splunk_base_url = "https://stale-splunk.example".into();
        s.custom_fields
            .insert("https_proxy".into(), "https://proxy.example:8443".into());
    }
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let base_policy = state.policy.lock().unwrap().clone();
    let base_prefs = state.preferences.lock().unwrap().clone();
    let base_branding = state.branding.lock().unwrap().clone();

    // 1. Omitting locked sensitive `https_proxy`, sending `""`, or changing it must be denied.
    for custom_fields in [
        HashMap::new(),
        HashMap::from([("https_proxy".into(), String::new())]),
        HashMap::from([("https_proxy".into(), "https://attacker.example:3128".into())]),
    ] {
        let mut settings = state.settings.lock().unwrap().clone();
        settings.custom_fields = custom_fields;
        let err = save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings,
                policy: base_policy.clone(),
                preferences: base_prefs.clone(),
                branding: base_branding.clone(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("locked by administrator policy"),
            "expected lock denial on sensitive custom_fields tamper/wipe, got: {err}"
        );
    }

    // 2. Masked `https_proxy` roundtrip succeeds and re-applies DB locks over stale pre-lock fields.
    let mut masked_settings = state.settings.lock().unwrap().clone();
    masked_settings
        .custom_fields
        .insert("https_proxy".into(), "********".into());
    save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: masked_settings,
            policy: base_policy,
            preferences: base_prefs,
            branding: base_branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();

    let s = state.settings.lock().unwrap();
    assert_eq!(s.splunk_base_url, "https://locked-splunk.example");
    assert_eq!(
        s.custom_fields.get("https_proxy").map(String::as_str),
        Some("https://proxy.example:8443")
    );
}

#[tokio::test]
async fn pam_secrets_scrubbed_on_lock_transitions_and_blocked_for_non_admin_locked_overrides() {
    let dir = TempDirGuard::new("pam_scrub_locks");
    let mut state = AppState::new_for_test(dir.0.clone()).await;

    // Seed unlocked PAM secrets into memory across bidirectional/mixed-case aliases.
    let applied = state
        .apply_pam_secrets_in_memory(HashMap::from([
            ("splunk_token".into(), "pam-splunk-old".into()),
            ("llm_api_key".into(), "pam-llm-old".into()),
            ("S1_TOKEN".into(), "pam-s1-old".into()),
        ]))
        .unwrap();
    assert_eq!(applied, 3);
    assert_eq!(
        state
            .effective_secrets_snapshot()
            .unwrap()
            .get("rf_llm_api_key")
            .map(String::as_str),
        Some("pam-llm-old")
    );

    // Admin transitions `splunk_token` to locked literal, `llm_api_key` to locked empty,
    // and `s1_token` to locked sealed sensitive (which becomes undecryptable when key is removed).
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "db-locked-splunk".into(),
        Some("splunk".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "llm_api_key".into(),
        String::new(),
        Some("ai".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "s1_token".into(),
        "db-locked-s1".into(),
        Some("sentinelone".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    // Phase 1: With admin key present, locked literal DB secret replaces stale PAM,
    // and locked empty row scrubs stale PAM aliases (`llm_api_key` + `rf_llm_api_key`).
    rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
        .await
        .unwrap();

    let eff_snap = state.effective_secrets_snapshot().unwrap();
    assert_eq!(
        eff_snap.get("splunk_token").map(String::as_str),
        Some("db-locked-splunk")
    );
    assert!(!eff_snap.contains_key("llm_api_key") && !eff_snap.contains_key("rf_llm_api_key"));

    // Locked keys cannot be shadowed via `apply_pam_secrets_in_memory` even via uppercase/aliases.
    let blocked_count = state
        .apply_pam_secrets_in_memory(HashMap::from([
            ("SPLUNK_TOKEN".into(), "pam-override-splunk".into()),
            ("RF_LLM_API_KEY".into(), "pam-override-llm".into()),
            ("s1_api_token".into(), "pam-override-s1".into()),
        ]))
        .unwrap();
    assert_eq!(blocked_count, 0);
    let post_snap = state.effective_secrets_snapshot().unwrap();
    assert_eq!(
        post_snap.get("splunk_token").map(String::as_str),
        Some("db-locked-splunk")
    );
    assert!(!post_snap.contains_key("rf_llm_api_key") && !post_snap.contains_key("s1_api_token"));

    // Phase 2: When admin key is unavailable so sealed rows become undecryptable (`""`),
    // rehydration must scrub any lingering stale PAM aliases too.
    state
        .pam_secrets
        .lock()
        .unwrap()
        .insert("s1_api_token".into(), Zeroizing::new("stale-pam-s1".into()));
    state.admin_settings_key = None;
    rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
        .await
        .unwrap();

    let undef_snap = state.effective_secrets_snapshot().unwrap();
    assert!(!undef_snap.contains_key("splunk_token"));
    assert!(!undef_snap.contains_key("s1_token") && !undef_snap.contains_key("s1_api_token"));

    // Verify case-insensitive `remove_pam_secret_key` scrubs mixed-case & alias PAM entries.
    let _ = state
        .apply_pam_secrets_in_memory(HashMap::from([(
            "Virustotal_Api_Key".into(),
            "vt-pam".into(),
        )]))
        .unwrap();
    state.remove_pam_secret_key("VIRUSTOTAL_API_KEY");
    assert!(!state
        .effective_secrets_snapshot()
        .unwrap()
        .contains_key("virustotal_api_key"));
}

#[tokio::test]
async fn apply_effective_scrubs_empty_locked_settings_and_import_validates_grafana_and_postgres_url(
) {
    // 1. With only locked-empty DB rows (`eff.values` empty), stale settings & prefs are scrubbed.
    let mut settings = ConnectorSettings {
        splunk_base_url: "https://stale-splunk.example".into(),
        custom_fields: HashMap::from([
            ("https_proxy".into(), "https://stale-proxy.example".into()),
            ("custom_locked".into(), "stale-val".into()),
        ]),
        ..ConnectorSettings::default()
    };
    let mut secrets = HashMap::new();
    let mut sources = HashMap::new();
    let mut prefs = AppPreferences {
        timezone: "UTC".into(),
        manual_analyst_id: Some("stale.analyst".into()),
        ..AppPreferences::default()
    };
    let mut policy = AIPolicyConfig::default();

    let rows = [
        "splunk_host",
        "https_proxy",
        "custom_locked",
        "soclens_timezone",
        "soclens_analyst_id",
    ]
    .into_iter()
    .map(|k| AdminControlledSettingRow {
        profile_name: "default".into(),
        key: k.into(),
        category: "workspace".into(),
        value_text: String::new(),
        is_sensitive: false,
        locked_for_analysts: true,
        updated_by: "admin".into(),
        updated_at: 1.0,
    })
    .collect::<Vec<_>>();

    apply_effective_to_runtime(
        &HashMap::new(),
        &rows,
        &[],
        &mut settings,
        &mut secrets,
        &mut sources,
        &mut prefs,
        &mut policy,
    );
    assert!(settings.splunk_base_url.is_empty());
    assert!(!settings.custom_fields.contains_key("https_proxy"));
    assert!(!settings.custom_fields.contains_key("custom_locked"));
    assert_eq!(prefs.timezone, "America/New_York");
    assert!(prefs.manual_analyst_id.is_none());

    // 2. Import rejects malformed `grafana_instances_json` and case-variant insecure `postgres_url`.
    let dir = TempDirGuard::new("imp_graf_pg");
    let state = AppState::new_for_test(dir.0.clone()).await;

    let bad_graf = dir.0.join("bad_graf.json");
    std::fs::write(
        &bad_graf,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"grafana_instances_json":"[{\"id\":\"bad slug!\",\"name\":\"G\",\"base_url\":\"https://g.example\"}]"}}}"#,
    )
    .unwrap();
    let g_err = import_settings_from_path_inner(&state, bad_graf.to_string_lossy().into(), false)
        .await
        .unwrap_err();
    assert!(g_err.contains("Validation error"), "got: {g_err}");

    let bad_pg = dir.0.join("bad_pg_case.json");
    std::fs::write(
        &bad_pg,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{"postgres_url":"POSTGRES://u:p@db.example/app?sslmode=disable"}}}"#,
    )
    .unwrap();
    let p_err = import_settings_from_path_inner(&state, bad_pg.to_string_lossy().into(), false)
        .await
        .unwrap_err();
    assert!(
        p_err.contains("TLS") || p_err.contains("sslmode"),
        "got: {p_err}"
    );
}
