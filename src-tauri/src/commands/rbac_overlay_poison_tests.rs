//! Negative regression tests for cross-profile runtime isolation, `save_settings`
//! locked-row overlay, poisoned-mutex error propagation, and case-insensitive DSN stripping.

use crate::commands::admin_settings::{
    delete_admin_controlled_setting_inner, rehydrate_settings_inner,
    upsert_admin_controlled_setting_inner,
};
use crate::commands::settings_store::{
    import_settings_from_path_inner, save_structured_settings_inner, switch_or_create_profile_inner,
};
use crate::commands::{get_bootstrap_state_inner, save_settings_inner, SaveSettingsPayload};
use crate::hydration::rehydrate_state_from_storage;
use crate::state::AppState;
use soclens_storage::{audit_repo, DbPool};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "soclens_overlay_pois_{prefix}_{}",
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

fn clear_rbac_overrides(state: &AppState) {
    let mut rbac = state.rbac.lock().unwrap();
    rbac.admin_analysts.clear();
    rbac.role_override = None;
}

#[tokio::test]
async fn cross_profile_isolation_and_save_settings_locked_overlay_enforced() {
    let dir = TempDir::new("profile_overlay");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_host".into(),
        "https://default.example.test:8089".into(),
        None,
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "pam:///org/splunk#tok".into(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    state
        .apply_pam_secrets_in_memory_scoped(
            HashMap::from([("splunk_token".into(), "pam-def".into())]),
            true,
        )
        .unwrap();

    // 1. Upsert & delete on non-active "other_profile" must NOT clobber active "default" runtime state.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("other_profile".into()),
        "splunk_host".into(),
        "https://other.example.test:8089".into(),
        None,
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("other_profile".into()),
        "splunk_app".into(),
        "other_soc_app".into(),
        None,
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    assert_eq!(
        state.settings.lock().unwrap().splunk_base_url,
        "https://default.example.test:8089"
    );
    assert_eq!(state.db_admin_rows.lock().unwrap().len(), 2);
    assert_eq!(
        state
            .effective_secrets_snapshot()
            .unwrap()
            .get("splunk_token")
            .map(String::as_str),
        Some("pam-def")
    );
    delete_admin_controlled_setting_inner(
        &state,
        Some("other_profile".into()),
        "splunk_app".into(),
    )
    .await
    .unwrap();
    assert_eq!(
        state.settings.lock().unwrap().splunk_base_url,
        "https://default.example.test:8089"
    );

    // 2. rehydrate_settings(Some("other_profile")) updates store.active_profile consistently.
    let rehyd = rehydrate_settings_inner(&state, Some("other_profile".into()))
        .await
        .unwrap();
    assert_eq!(
        state.settings_store.lock().unwrap().active_profile,
        "other_profile"
    );
    assert_eq!(
        rehyd.settings.splunk_base_url,
        "https://other.example.test:8089"
    );
    let bs_after = get_bootstrap_state_inner(&state).await.unwrap();
    assert_eq!(
        bs_after.settings.splunk_base_url,
        "https://other.example.test:8089"
    );

    // 3. save_settings_inner overlays locked DB rows onto runtime, scrubs PAM, and persists effective KV.
    rehydrate_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    let mut stale_settings = state.settings.lock().unwrap().clone();
    stale_settings.custom_fields.insert(
        "https_proxy".into(),
        "https://stale-proxy.example.test:8080".into(),
    );
    let stale_policy = state.policy.lock().unwrap().clone();
    let stale_prefs = state.preferences.lock().unwrap().clone();
    let stale_branding = state.branding.lock().unwrap().clone();

    state
        .apply_pam_secrets_in_memory(HashMap::from([("s1_token".into(), "pam-stale-s1".into())]))
        .unwrap();
    if let DbPool::Sqlite(sq) = &state.storage.pool {
        sqlx::query(
            "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at)
             VALUES ('default', 'https_proxy', 'network', '', 0, 1, 'admin', 2.0),
                    ('default', 's1_api_token', 'sentinelone', '', 1, 1, 'admin', 2.0),
                    ('default', 'soclens_timezone', 'workspace', 'Asia/Tokyo', 0, 1, 'admin', 2.0),
                    ('default', 'splunk_es_tenant_field', 'splunk', 'locked_tenant', 0, 1, 'admin', 2.0)",
        )
        .execute(sq)
        .await
        .unwrap();
    }

    let saved = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: stale_settings,
            policy: stale_policy,
            preferences: stale_prefs,
            branding: stale_branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();
    assert!(!saved.settings.custom_fields.contains_key("https_proxy"));
    assert_eq!(saved.preferences.timezone, "Asia/Tokyo");
    assert!(saved
        .policy
        .env_tenant_fields
        .iter()
        .any(|f| f == "locked_tenant"));
    assert!(!state
        .effective_secrets_snapshot()
        .unwrap()
        .contains_key("s1_token"));
    let kv_settings = audit_repo::get_kv_setting(&state.storage.pool, "connector_settings")
        .await
        .unwrap()
        .unwrap();
    assert!(!kv_settings.contains("stale-proxy.example.test"));
}

#[tokio::test]
async fn poisoned_mutex_fails_closed_and_dsn_stripped_case_insensitively() {
    // 1. Poisoning settings mutex propagates error across rehydrate, save_structured_settings, and save_settings.
    let dir1 = TempDir::new("poison_settings");
    let state1 = AppState::new_for_test(dir1.path().to_path_buf()).await;
    clear_rbac_overrides(&state1);
    let settings_arc = state1.settings.clone();
    let _ = std::thread::spawn(move || {
        let _g = settings_arc.lock().unwrap();
        panic!("intentional poison");
    })
    .join();

    assert!(
        rehydrate_state_from_storage(&state1, &state1.storage, Some("default"), false)
            .await
            .is_err()
    );
    assert!(save_structured_settings_inner(
        &state1,
        "default".into(),
        HashMap::from([("soclens_timezone".into(), "UTC".into())]),
        vec![],
        false,
    )
    .await
    .is_err());
    assert!(save_settings_inner(
        &state1,
        SaveSettingsPayload {
            settings: Default::default(),
            policy: Default::default(),
            preferences: Default::default(),
            branding: Default::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .is_err());

    // 2. Poisoning pam_secrets mutex propagates error during locked-secret scrub instead of returning Ok.
    let dir2 = TempDir::new("poison_pam");
    let state2 = AppState::new_for_test(dir2.path().to_path_buf()).await;
    clear_rbac_overrides(&state2);
    upsert_admin_controlled_setting_inner(
        &state2,
        Some("default".into()),
        "s1_api_token".into(),
        String::new(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    let pam_arc = state2.pam_secrets.clone();
    let _ = std::thread::spawn(move || {
        let _g = pam_arc.lock().unwrap();
        panic!("intentional pam poison");
    })
    .join();
    assert!(
        rehydrate_state_from_storage(&state2, &state2.storage, Some("default"), false)
            .await
            .is_err()
    );

    // 3. Mixed-case DB_DSN / POSTGRES_URL stripped in save_settings_inner and get_bootstrap_state_inner.
    let dir3 = TempDir::new("dsn_strip_ci");
    let state3 = AppState::new_for_test(dir3.path().to_path_buf()).await;
    clear_rbac_overrides(&state3);
    let mut dirty_settings = state3.settings.lock().unwrap().clone();
    dirty_settings.custom_fields.insert(
        "DB_DSN".into(),
        "postgres://u:secret@db.example.com:5432/soclens".into(),
    );
    dirty_settings.custom_fields.insert(
        "POSTGRES_URL".into(),
        "postgres://u:secret2@db.example.com:5432/soclens".into(),
    );
    dirty_settings.custom_fields.insert(
        " Db_Dsn ".into(),
        "postgres://u:secret3@db.example.com:5432/soclens".into(),
    );

    let policy3 = state3.policy.lock().unwrap().clone();
    let prefs3 = state3.preferences.lock().unwrap().clone();
    let branding3 = state3.branding.lock().unwrap().clone();
    let saved = save_settings_inner(
        &state3,
        SaveSettingsPayload {
            settings: dirty_settings,
            policy: policy3,
            preferences: prefs3,
            branding: branding3,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();
    assert!(saved.settings.custom_fields.is_empty());
    assert!(state3.settings.lock().unwrap().custom_fields.is_empty());

    state3.settings.lock().unwrap().custom_fields.insert(
        "DB_DSN".into(),
        "postgres://u:leak@db.example.com:5432/soclens".into(),
    );
    state3.settings.lock().unwrap().custom_fields.insert(
        "POSTGRES_URL".into(),
        "postgres://u:leak2@db.example.com:5432/soclens".into(),
    );
    let bs = get_bootstrap_state_inner(&state3).await.unwrap();
    assert!(bs.settings.custom_fields.is_empty());
}

#[tokio::test]
async fn medium1_poisoned_mutex_fails_closed_without_partial_mutations() {
    let dir = TempDir::new("med1_poison");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    let import_path = dir.path().join("import_valid.json");
    std::fs::write(
        &import_path,
        r#"{"active_profile":"default","profiles":{"default":{"soclens_timezone":"Europe/Berlin"}}}"#,
    )
    .unwrap();

    let pam_arc = state.pam_secrets.clone();
    let _ = std::thread::spawn(move || {
        let _g = pam_arc.lock().unwrap();
        panic!("intentional pam_secrets poison");
    })
    .join();

    // save_structured_settings_inner must fail before mutating KV or settings_store.
    assert!(save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("soclens_timezone".into(), "Asia/Tokyo".into())]),
        vec![],
        false,
    )
    .await
    .is_err());
    assert!(state
        .settings_store
        .lock()
        .unwrap()
        .profiles
        .get("default")
        .and_then(|m| m.get("soclens_timezone"))
        .is_none());
    assert!(
        audit_repo::get_kv_setting(&state.storage.pool, "connector_settings")
            .await
            .unwrap()
            .is_none()
    );

    // switch_or_create_profile_inner must fail before switching active_profile.
    assert!(
        switch_or_create_profile_inner(&state, "other_p".into(), false)
            .await
            .is_err()
    );
    assert_eq!(
        state.settings_store.lock().unwrap().active_profile,
        "default"
    );

    // import_settings_from_path_inner must fail before updating settings_store or preferences.
    assert!(import_settings_from_path_inner(
        &state,
        import_path.to_string_lossy().into_owned(),
        false,
    )
    .await
    .is_err());
    assert!(state
        .settings_store
        .lock()
        .unwrap()
        .profiles
        .get("default")
        .and_then(|m| m.get("soclens_timezone"))
        .is_none());

    // save_settings_inner must fail before writing vault.enc.json or local_preferences.json.
    let mut dirty = state.settings.lock().unwrap().clone();
    dirty.splunk_base_url = "https://should-not-save.example.test:8089".into();
    let policy = state.policy.lock().unwrap().clone();
    let preferences = state.preferences.lock().unwrap().clone();
    let branding = state.branding.lock().unwrap().clone();
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: dirty,
            policy,
            preferences,
            branding,
            secrets: Some(HashMap::from([(
                "virustotal_api_key".into(),
                "should-not-write".into(),
            )])),
            vault_passphrase: None,
        },
    )
    .await
    .is_err());
    assert!(!dir.path().join("vault.enc.json").exists());
    assert!(!dir.path().join("local_preferences.json").exists());
    assert!(state.settings.lock().unwrap().splunk_base_url.is_empty());
}
