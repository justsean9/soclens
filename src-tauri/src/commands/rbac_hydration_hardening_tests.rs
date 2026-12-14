//! Negative regression tests for Round 4 & Round 5 adversarial findings:
//! - Non-admin `save_settings_inner` cannot wipe locked `is_sensitive` custom fields or leave pre-lock state
//! - Non-admin `save_settings_inner` cannot shadow locked sensitive `ca_bundle`/dedicated fields via `custom_fields`
//! - `pam_secrets` is scrubbed across aliases on lock transitions, blocked from locked overrides,
//!   and `hydrate_pam_secrets_inner` refreshes `db_admin_rows` before `validate_saved_pam_origin`
//! - `apply_effective_to_runtime` scrubs locked-empty settings/policy/custom_fields when `eff.values` is empty
//! - `import_settings_from_path_inner` validates `grafana_instances_json` and case-variant `postgres_url`

use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::rbac::CallerRole;
use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
use crate::commands::settings_store::import_settings_from_path_inner;
use crate::commands::studios::hydrate_pam_secrets_inner;
use crate::commands::top25_contract_tests::TempDirGuard;
use crate::hydration::{apply_effective_to_runtime, rehydrate_state_from_storage};
use crate::state::AppState;
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings};
use soclens_secrets::pam::PamProviderKind;
use soclens_storage::admin_settings_repo::{
    upsert_admin_controlled_setting, AdminControlledSettingRow,
};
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
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.splunk_base_url = "https://stale-splunk.example".into();
            s.custom_fields
                .insert("https_proxy".into(), "https://proxy.example:8443".into());
        })
        .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let base_policy = state.snapshot().unwrap().policy.clone();
    let base_prefs = state.snapshot().unwrap().preferences.clone();
    let base_branding = state.snapshot().unwrap().branding.clone();

    // 1. Omitting locked sensitive `https_proxy`, sending `""`, or changing it must be denied.
    for custom_fields in [
        HashMap::new(),
        HashMap::from([("https_proxy".into(), String::new())]),
        HashMap::from([("https_proxy".into(), "https://attacker.example:3128".into())]),
    ] {
        let mut settings = state.snapshot().unwrap().settings.clone();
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
    let mut masked_settings = state.snapshot().unwrap().settings.clone();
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

    let _snap_s = state.snapshot().unwrap();
    let s = &_snap_s.settings;
    assert_eq!(s.splunk_base_url, "https://locked-splunk.example");
    assert_eq!(
        s.custom_fields.get("https_proxy").map(String::as_str),
        Some("https://proxy.example:8443")
    );
}

#[tokio::test]
async fn pam_secrets_scrubbed_on_lock_transitions_and_blocked_for_non_admin_locked_overrides() {
    let dir = TempDirGuard::new("pam_scrub_locks");
    let state = AppState::new_for_test(dir.0.clone()).await;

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
    rehydrate_state_from_storage(&state, &state.storage(), Some("default"), false)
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
        .update_snapshot(|snap| {
            snap.pam_secrets
                .insert("s1_api_token".into(), Zeroizing::new("stale-pam-s1".into()));
        })
        .unwrap();
    state.set_admin_settings_key_in_memory(None);
    rehydrate_state_from_storage(&state, &state.storage(), Some("default"), false)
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

#[tokio::test]
async fn non_admin_cannot_smuggle_locked_sensitive_ca_bundle_via_custom_fields_and_runtime_strips_shadows(
) {
    let dir = TempDirGuard::new("ca_bundle_shadow");
    let state = AppState::new_for_test(dir.0.clone()).await;

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "ca_bundle".into(),
        "/etc/ssl/corp-ca.pem".into(),
        Some("network".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let mut payload_settings = state.snapshot().unwrap().settings.clone();
    let policy = state.snapshot().unwrap().policy.clone();
    let preferences = state.snapshot().unwrap().preferences.clone();
    let branding = state.snapshot().unwrap().branding.clone();
    assert_eq!(payload_settings.splunk_ca_bundle, "/etc/ssl/corp-ca.pem");
    // 1a. Exact-value oracle probe on locked sensitive dedicated struct field fails closed.
    let oracle_err = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: payload_settings.clone(),
            policy: policy.clone(),
            preferences: preferences.clone(),
            branding: branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        oracle_err.contains("locked by administrator policy"),
        "expected zero-oracle denial on exact ca_bundle match, got: {oracle_err}"
    );

    // 1b. With masked struct field (`"********"`), smuggling `CA_BUNDLE` in `custom_fields` still fails.
    payload_settings.splunk_ca_bundle = "********".into();
    payload_settings
        .custom_fields
        .insert("CA_BUNDLE".into(), "/tmp/rogue-ca.pem".into());

    let err = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: payload_settings,
            policy,
            preferences,
            branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("locked by administrator policy"),
        "expected lock denial for CA_BUNDLE shadow smuggling, got: {err}"
    );

    {
        let _snap_s = state.snapshot().unwrap();
        let s = &_snap_s.settings;
        assert_eq!(s.splunk_ca_bundle, "/etc/ssl/corp-ca.pem");
        assert!(!s.custom_fields.contains_key("ca_bundle"));
        assert!(!s.custom_fields.contains_key("CA_BUNDLE"));
    }

    // Even for admins, `save_settings_inner` must strip dedicated struct keys from `custom_fields`
    // so stale/shadow `ca_bundle` entries never shadow `splunk_ca_bundle` or pollute KV.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let mut admin_settings = state.snapshot().unwrap().settings.clone();
    let admin_policy = state.snapshot().unwrap().policy.clone();
    let admin_prefs = state.snapshot().unwrap().preferences.clone();
    let admin_branding = state.snapshot().unwrap().branding.clone();
    admin_settings
        .custom_fields
        .insert("ca_bundle".into(), "/tmp/stale-shadow.pem".into());
    admin_settings
        .custom_fields
        .insert("db_backend".into(), "sqlite".into());
    save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: admin_settings,
            policy: admin_policy,
            preferences: admin_prefs,
            branding: admin_branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();

    let _snap_s = state.snapshot().unwrap();
    let s = &_snap_s.settings;
    assert!(!s.custom_fields.contains_key("ca_bundle"));
    assert_eq!(
        s.custom_fields.get("db_backend").map(String::as_str),
        Some("sqlite")
    );
}

#[tokio::test]
async fn hydrate_pam_secrets_refreshes_stale_db_admin_rows_before_origin_check() {
    let dir = TempDirGuard::new("pam_stale_origin");
    let state = AppState::new_for_test(dir.0.clone()).await;

    state
        .update_snapshot(|snap| {
            snap.secrets.insert(
                "vault_token".into(),
                zeroize::Zeroizing::new("mock-vault-pam-tok".into()),
            );
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            snap.settings.pam_provider = "hashicorp_vault".into();
        })
        .unwrap();

    // Seed stale `db_admin_rows` cache allowing `https://stale-vault.example:8200`.
    state
        .update_snapshot(|snap| {
            snap.db_admin_rows.push(AdminControlledSettingRow {
                profile_name: "default".into(),
                key: "vault_url".into(),
                category: "secret_manager".into(),
                value_text: "https://stale-vault.example:8200".into(),
                is_sensitive: false,
                locked_for_analysts: true,
                updated_by: "admin".into(),
                updated_at: 1.0,
            });
        })
        .unwrap();

    // Meanwhile in DB, admin has locked `vault_url` empty (revoking the old endpoint).
    upsert_admin_controlled_setting(
        &state.pool(),
        Some("default"),
        "vault_url",
        "",
        Some("secret_manager"),
        Some(false),
        Some(true),
        "admin",
    )
    .await
    .unwrap();

    // Must refresh `db_admin_rows` before `validate_saved_pam_origin` and reject before any HTTP request.
    let err = hydrate_pam_secrets_inner(
        &state,
        PamProviderKind::HashicorpVault,
        "https://stale-vault.example:8200".into(),
        String::new(),
        "secret/data/soclens".into(),
        Some(true),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("unconfigured origin"),
        "expected origin revocation rejection after fresh DB refresh, got: {err}"
    );
    let refreshed_url = state
        .snapshot()
        .unwrap()
        .db_admin_rows
        .iter()
        .find(|r| r.key == "vault_url")
        .map(|r| r.value_text.clone());
    assert_eq!(refreshed_url.as_deref(), Some(""));
}
