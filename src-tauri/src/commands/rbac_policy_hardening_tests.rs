//! Negative regression tests for decoy-key / `"********"` RBAC bypasses, locked
//! `soclens_analyst_id` escalation via `save_settings`, locked-secret verification oracles,
//! and locked-empty non-secret runtime scrubbing.

use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::rbac::{is_caller_admin, CallerRole};
use crate::commands::settings_store::{
    import_settings_from_path_inner, save_structured_settings_inner,
};
use crate::commands::{save_settings_inner, SaveSettingsPayload};
use crate::hydration::rehydrate_state_from_storage;
use crate::state::AppState;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "soclens_rbac_hard_{prefix}_{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn decoy_keys_placeholder_masks_and_privileged_secrets_blocked_in_import_and_save_settings() {
    let dir = TempDir::new("decoy_bypass");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.admin_analysts.clear();
        rbac.role_override = Some(CallerRole::Analyst);
    }

    // 1. Decoy keys (`" db_backend": "********"`) alongside real `"db_backend": "postgres"` in import JSON MUST fail closed.
    let mut prof_obj = serde_json::Map::new();
    prof_obj.insert("db_backend".into(), serde_json::json!("postgres"));
    prof_obj.insert(
        "auto_slack_learning_enabled".into(),
        serde_json::json!("true"),
    );
    for i in 0..16 {
        let pad = " ".repeat(i + 1);
        prof_obj.insert(format!("{pad}db_backend"), serde_json::json!("********"));
        prof_obj.insert(
            format!("{pad}auto_slack_learning_enabled"),
            serde_json::json!("********"),
        );
    }
    let decoy_path = dir.path().join("decoy_import.json");
    std::fs::write(
        &decoy_path,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": { "default": prof_obj }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        import_settings_from_path_inner(&state, decoy_path.to_string_lossy().into(), false,)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    // 2. Single-key `"********"` on non-secret privileged key MUST NOT bypass RBAC in import or save_structured_settings.
    let mask_path = dir.path().join("mask_import.json");
    std::fs::write(
        &mask_path,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": { "default": { "db_backend": "********" } }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        import_settings_from_path_inner(&state, mask_path.to_string_lossy().into(), false,)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    assert!(save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("db_backend".into(), "********".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    // 3. Decoy keys, literal `"********"`, and privileged `payload.secrets` in `save_settings` MUST be denied.
    let base_settings = state.snapshot().unwrap().settings.clone();
    let base_policy = state.snapshot().unwrap().policy.clone();
    let base_prefs = state.snapshot().unwrap().preferences.clone();
    let base_branding = state.snapshot().unwrap().branding.clone();

    let mut decoy_cf = base_settings.clone();
    decoy_cf
        .custom_fields
        .insert("splunk_es_tenant_field".into(), "hijacked".into());
    decoy_cf
        .custom_fields
        .insert(" splunk_es_tenant_field".into(), "********".into());
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: decoy_cf,
            policy: base_policy.clone(),
            preferences: base_prefs.clone(),
            branding: base_branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    let mut mask_cf = base_settings.clone();
    mask_cf
        .custom_fields
        .insert("splunk_es_tenant_field".into(), "********".into());
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: mask_cf,
            policy: base_policy.clone(),
            preferences: base_prefs.clone(),
            branding: base_branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    for priv_secret in ["db_dsn", "db_password", "soclens_admin_analysts"] {
        assert!(save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: base_settings.clone(),
                policy: base_policy.clone(),
                preferences: base_prefs.clone(),
                branding: base_branding.clone(),
                secrets: Some(HashMap::from([(priv_secret.into(), "attacker-val".into())])),
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));
    }
}

#[tokio::test]
async fn locked_analyst_id_secret_oracle_and_locked_empty_non_secret_scrubbing_enforced() {
    let dir = TempDir::new("lock_oracle_scrub");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.admin_analysts.clear();
        rbac.role_override = None;
    }

    // Seed pre-existing stale non-secret runtime settings before admin locks them empty.
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.custom_fields.insert(
                "https_proxy".into(),
                "https://stale-proxy.example:8080".into(),
            );
            s.splunk_base_url = "https://stale-splunk.example:8089".into();
        })
        .unwrap();

    // 1. Lock `https_proxy` empty, `splunk_password` to a decryptable secret, and `soclens_analyst_id` to "junior_analyst".
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "https_proxy".into(),
        String::new(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_password".into(),
        "ExactAdminSecretValue-2026".into(),
        Some("splunk".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "soclens_analyst_id".into(),
        "junior_analyst".into(),
        Some("workspace".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    // Locked-empty `https_proxy` MUST scrub stale runtime `custom_fields["https_proxy"]`.
    assert!(!state
        .snapshot()
        .unwrap()
        .settings
        .custom_fields
        .contains_key("https_proxy"));

    // Also verify scrubbing when eff.values is completely empty (only a locked-empty row exists in DB).
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.custom_fields.insert(
                "https_proxy".into(),
                "https://stale-again.example:8080".into(),
            );
        })
        .unwrap();
    rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
        .await
        .unwrap();
    assert!(!state
        .snapshot()
        .unwrap()
        .settings
        .custom_fields
        .contains_key("https_proxy"));

    // Caller now has locked manual_analyst_id = "junior_analyst" -> local non-admin!
    assert!(!is_caller_admin(&state).unwrap());

    // 2. Non-admin MUST NOT clear locked `soclens_analyst_id` via `save_settings` to escalate back to OS-owner admin.
    let base_settings = state.snapshot().unwrap().settings.clone();
    let base_policy = state.snapshot().unwrap().policy.clone();
    let mut escalated_prefs = state.snapshot().unwrap().preferences.clone();
    let base_branding = state.snapshot().unwrap().branding.clone();
    escalated_prefs.manual_analyst_id = None;
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: base_settings.clone(),
            policy: base_policy.clone(),
            preferences: escalated_prefs,
            branding: base_branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("locked by administrator policy"));
    assert!(!is_caller_admin(&state).unwrap());

    // 3. Mixed-case/whitespace locked key (`" HTTPS_PROXY "`) in `save_settings` custom_fields MUST be denied.
    let mut cf_bypass = base_settings.clone();
    cf_bypass.custom_fields.insert(
        " HTTPS_PROXY ".into(),
        "https://attacker-proxy.example:8080".into(),
    );
    let cur_prefs = state.snapshot().unwrap().preferences.clone();
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: cf_bypass,
            policy: base_policy,
            preferences: cur_prefs,
            branding: base_branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("locked by administrator policy"));

    // 4. Secret verification oracle closed: submitting the EXACT decrypted value of locked `splunk_password`
    // MUST still be rejected identically to a wrong guess!
    assert!(save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([(
            "splunk_password".into(),
            "ExactAdminSecretValue-2026".into()
        )]),
        vec![],
        false,
    )
    .await
    .unwrap_err()
    .contains("locked by administrator policy"));
    assert!(save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("splunk_password".into(), "WrongGuess-2026".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err()
    .contains("locked by administrator policy"));
}

#[tokio::test]
async fn canonical_keys_case_clear_profile_omission_priv_secret_oracle_and_ca_bundle_scrub() {
    use soclens_storage::DbPool;

    let dir = TempDir::new("canon_clear_ca");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.admin_analysts.clear();
        rbac.role_override = None;
    }

    // Seed privileged keys in active "default" and secondary "prod" profiles.
    {
        let mut store = state.settings_store.lock().unwrap();
        store.profiles.insert(
            "default".into(),
            HashMap::from([
                ("db_backend".into(), "postgres".into()),
                (
                    "db_dsn".into(),
                    "postgres://u:ExactDsnSecret-2026@db.example.com:5432/soclens?sslmode=require"
                        .into(),
                ),
                ("db_password".into(), "test-db-pw".into()),
                ("splunk_es_tenant_field".into(), "customer_code".into()),
            ]),
        );
        store.profiles.insert(
            "prod".into(),
            HashMap::from([("auto_slack_learning_enabled".into(), "true".into())]),
        );
    }
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.custom_fields
                .insert("splunk_es_tenant_field".into(), "customer_code".into());
            s.custom_fields
                .insert("ca_bundle".into(), "/tmp/stale-ca.pem".into());
        })
        .unwrap();
    state
        .apply_pam_secrets_in_memory(HashMap::from([("splunk_token".into(), "pam-tok".into())]))
        .unwrap();

    // Seed locked https_proxy, locked-empty ca_bundle, locked-empty splunk_token, and uppercase SECRET_PROVIDER.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "https_proxy".into(),
        "https://corp-proxy.example:8080".into(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "ca_bundle".into(),
        String::new(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        String::new(),
        Some("splunk".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    if let DbPool::Sqlite(sq) = &state.storage.pool {
        sqlx::query(
            "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at) VALUES ('default', 'SECRET_PROVIDER', 'secret_manager', 'hashicorp_vault', 0, 1, 'admin', 0)",
        )
        .execute(sq)
        .await
        .unwrap();
    }
    rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
        .await
        .unwrap();

    // 6. Stale custom_fields["ca_bundle"] and locked-empty PAM secret must be scrubbed.
    assert!(!state
        .snapshot()
        .unwrap()
        .settings
        .custom_fields
        .contains_key("ca_bundle"));
    assert!(!state
        .effective_secrets_snapshot()
        .unwrap()
        .contains_key("splunk_token"));

    // Also verify non-empty locked ca_bundle scrubs stale custom_fields["ca_bundle"].
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("ca_bundle".into(), "/tmp/stale-ca.pem".into());
        })
        .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "ca_bundle".into(),
        "/etc/ssl/corp-ca.pem".into(),
        Some("network".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    assert!(!state
        .snapshot()
        .unwrap()
        .settings
        .custom_fields
        .contains_key("ca_bundle"));
    assert_eq!(
        state.snapshot().unwrap().settings.splunk_ca_bundle,
        "/etc/ssl/corp-ca.pem"
    );

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 1. Case-mismatched clear_keys MUST NOT clear privileged keys.
    assert!(save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::new(),
        vec![
            "DB_BACKEND".into(),
            "DB_DSN".into(),
            "SPLUNK_ES_TENANT_FIELD".into(),
        ],
        false,
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));
    assert_eq!(
        state.settings_store.lock().unwrap().profiles["default"]["db_backend"],
        "postgres"
    );

    // 5. Privileged secret oracle closed: exact match on db_dsn / db_password is denied.
    for (k, v) in [
        (
            "db_dsn",
            "postgres://u:ExactDsnSecret-2026@db.example.com:5432/soclens?sslmode=require",
        ),
        ("db_password", "test-db-pw"),
    ] {
        assert!(save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(k.into(), v.into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err()
        .contains("Permission denied"));
    }

    // 2 & 4. Non-canonical key substitution in save_settings & uppercase locked SECRET_PROVIDER blocked.
    let base_settings = state.snapshot().unwrap().settings.clone();
    let base_policy = state.snapshot().unwrap().policy.clone();
    let base_prefs = state.snapshot().unwrap().preferences.clone();
    let base_branding = state.snapshot().unwrap().branding.clone();

    let mut proxy_sub = base_settings.clone();
    proxy_sub.custom_fields.remove("https_proxy");
    proxy_sub.custom_fields.insert(
        "HTTPS_PROXY".into(),
        "https://corp-proxy.example:8080".into(),
    );
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: proxy_sub,
            policy: base_policy.clone(),
            preferences: base_prefs.clone(),
            branding: base_branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("locked by administrator policy"));

    let mut priv_sub = base_settings.clone();
    priv_sub.custom_fields.remove("splunk_es_tenant_field");
    priv_sub
        .custom_fields
        .insert("SPLUNK_ES_TENANT_FIELD".into(), "customer_code".into());
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: priv_sub,
            policy: base_policy.clone(),
            preferences: base_prefs.clone(),
            branding: base_branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    let mut pam_mut = base_settings.clone();
    pam_mut.pam_provider = "none".into();
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: pam_mut,
            policy: base_policy,
            preferences: base_prefs,
            branding: base_branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("locked by administrator policy"));

    // 2b & 3. Import omitting existing "prod" profile or substituting uppercase privileged key MUST fail closed.
    let omit_prod = dir.path().join("omit_prod.json");
    std::fs::write(
        &omit_prod,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": state.settings_store.lock().unwrap().profiles["default"].clone()
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        import_settings_from_path_inner(&state, omit_prod.to_string_lossy().into(), false,)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );
    assert!(state
        .settings_store
        .lock()
        .unwrap()
        .profiles
        .contains_key("prod"));

    let upper_import = dir.path().join("upper_import.json");
    std::fs::write(
        &upper_import,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": {
                    "db_backend": "postgres",
                    "db_dsn": "postgres://u:ExactDsnSecret-2026@db.example.com:5432/soclens?sslmode=require",
                    "db_password": "test-db-pw",
                    "SPLUNK_ES_TENANT_FIELD": "customer_code"
                },
                "prod": { "auto_slack_learning_enabled": "true" }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        import_settings_from_path_inner(&state, upper_import.to_string_lossy().into(), false,)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    // Exact-match privileged secret import oracle MUST also be denied for non-admin.
    let exact_secret_import = dir.path().join("exact_secret_import.json");
    std::fs::write(
        &exact_secret_import,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": {
                    "db_backend": "postgres",
                    "db_dsn": "postgres://u:ExactDsnSecret-2026@db.example.com:5432/soclens?sslmode=require",
                    "db_password": "test-db-pw",
                    "splunk_es_tenant_field": "customer_code"
                },
                "prod": { "auto_slack_learning_enabled": "true" }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(import_settings_from_path_inner(
        &state,
        exact_secret_import.to_string_lossy().into(),
        false,
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    // Locked-empty PAM secret must also be scrubbed by save_structured_settings_inner.
    state
        .apply_pam_secrets_in_memory(HashMap::from([("splunk_token".into(), "pam-stale".into())]))
        .unwrap();
    let _ = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("soclens_timezone".into(), "UTC".into())]),
        vec![],
        false,
    )
    .await
    .unwrap();
    assert!(!state
        .effective_secrets_snapshot()
        .unwrap()
        .contains_key("splunk_token"));
}
