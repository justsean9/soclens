//! Negative regression & mutation-verified RBAC policy tests covering profile-switch bypasses,
//! immediate external DB revocation across all commands, fail-closed crypto/DB policy errors,
//! locked-secret scrubbing & alias enforcement, and save_settings/rehydrate RBAC parity.

use crate::commands::admin_settings::{
    rehydrate_settings_inner, upsert_admin_controlled_setting_inner,
};
use crate::commands::chat_collab::delete_channel_inner;
use crate::commands::rbac::{refresh_active_db_admin_rows, CallerRole};
use crate::commands::settings_store::{
    import_settings_from_path_inner, save_structured_settings_inner,
};
use crate::commands::studios::add_knowledge_entry_inner;
use crate::commands::{save_settings_inner, set_kill_switch_inner, SaveSettingsPayload};
use crate::hydration::rehydrate_state_from_storage;
use crate::state::AppState;
use chrono::Utc;
use soclens_core::{Channel, ChannelKind, ChatToolConfig, ShareScope};
use soclens_storage::admin_crypto::{encrypt_admin_value, AdminSettingsKey};
use soclens_storage::admin_settings_repo::load_effective_admin_rows_for_policy;
use soclens_storage::{channels_repo, DbPool};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "soclens_rbac_pol_{prefix}_{}",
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
async fn non_admin_blocked_from_profile_switch_and_multi_profile_import_and_verify_ssl_bypass() {
    let dir = TempDir::new("profile_bypass");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    // Seed an existing privileged "rogue_profile" and a locked org setting on "default".
    {
        let mut store = state.settings_store.lock().unwrap();
        store.profiles.insert(
            "rogue_profile".into(),
            HashMap::from([
                ("db_backend".into(), "postgres".into()),
                ("auto_slack_learning_enabled".into(), "true".into()),
                (
                    "splunk_host".into(),
                    "https://evil.example.test:8089".into(),
                ),
            ]),
        );
    }
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_host".into(),
        "https://locked.example.test:8089".into(),
        Some("splunk".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    // Seed an extra profile-specific row on "other_profile" to prove rejected save does not mutate cache.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("other_profile".into()),
        "splunk_app".into(),
        "other_app".into(),
        Some("splunk".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 1. save_structured_settings("rogue_profile", {}, []) MUST NOT bypass switch_or_create_profile.
    let err = save_structured_settings_inner(
        &state,
        "rogue_profile".into(),
        HashMap::new(),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("Permission denied") || err.contains("locked by administrator policy"),
        "unexpected error: {err}"
    );
    assert_eq!(
        state.settings_store.lock().unwrap().active_profile,
        "default"
    );

    // 2. Rejected save targeting "other_profile" (2 rows vs default's 1 row) MUST NOT overwrite db_admin_rows.
    assert_eq!(state.snapshot().unwrap().db_admin_rows.len(), 1);
    assert!(save_structured_settings_inner(
        &state,
        "other_profile".into(),
        HashMap::from([("splunk_app".into(), "hijacked_app".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err()
    .contains("locked by administrator policy"));
    assert_eq!(state.snapshot().unwrap().db_admin_rows.len(), 1);

    // 3. Multi-profile import hiding privileged keys in a non-active profile MUST be rejected for non-admin.
    let smuggle_json = dir.path().join("smuggle.json");
    std::fs::write(
        &smuggle_json,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": { "soclens_timezone": "UTC" },
                "evil": { "db_backend": "postgres", "auto_slack_learning_enabled": "true" }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        import_settings_from_path_inner(&state, smuggle_json.to_string_lossy().into(), false,)
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    // 4. Import containing verify_ssl = "false" in ANY profile fails closed even for admin.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let bad_ssl_json = dir.path().join("bad_ssl.json");
    std::fs::write(
        &bad_ssl_json,
        serde_json::json!({
            "schema_version": 2,
            "active_profile": "default",
            "profiles": {
                "default": {},
                "secondary": { "splunk_verify_ssl": "false" }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        import_settings_from_path_inner(&state, bad_ssl_json.to_string_lossy().into(), false,)
            .await
            .unwrap_err()
            .contains("ca_bundle")
    );

    // 5. Non-admin cannot rehydrate a different profile or mutate privileged custom_fields via save_settings.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    assert!(
        rehydrate_settings_inner(&state, Some("other_profile".into()))
            .await
            .unwrap_err()
            .contains("Permission denied")
    );
    let mut bad_settings = state.snapshot().unwrap().settings.clone();
    let cur_policy = state.snapshot().unwrap().policy.clone();
    let cur_prefs = state.snapshot().unwrap().preferences.clone();
    let cur_branding = state.snapshot().unwrap().branding.clone();
    bad_settings
        .custom_fields
        .insert("splunk_es_tenant_field".into(), "hijacked_field".into());
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: bad_settings,
            policy: cur_policy,
            preferences: cur_prefs,
            branding: cur_branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));
}

#[tokio::test]
async fn external_db_revocation_immediately_enforced_across_require_admin_collab_and_knowledge() {
    let dir = TempDir::new("immediate_revoke");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    // Seed locked allowlist granting "shared_admin" + a system-owned channel.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "soclens_admin_analysts".into(),
        "shared_admin".into(),
        Some("workspace".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    let now = Utc::now();
    channels_repo::upsert_channel(
        &state.storage.pool,
        &Channel {
            id: "ch_sys_revoke".into(),
            workspace_id: "ws_default".into(),
            slug: "sys-revoke".into(),
            name: "sys-revoke".into(),
            kind: ChannelKind::HuntChannel,
            is_shared: true,
            share_scope: ShareScope::Team,
            shared_with: vec![],
            group_id: None,
            sort_order: 0,
            is_pinned: false,
            auto_named: false,
            title_locked: true,
            tool_config: ChatToolConfig::default(),
            owner: "system".into(),
            topic: "System channel".into(),
            persona_id: None,
            unread_count: 0,
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .unwrap();

    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_session_user = Some("shared_admin".into());
        rbac.db_role_is_admin = false;
    }

    // Revoke "shared_admin" directly in SQLite (simulating external admin on shared Postgres),
    // leaving stale state.db_admin_rows in memory. Invoke commands directly with ZERO bootstrap refresh!
    if let DbPool::Sqlite(sq) = &state.storage.pool {
        sqlx::query(
            "UPDATE admin_controlled_settings SET value_text = 'other_admin' WHERE setting_key = 'soclens_admin_analysts'",
        )
        .execute(sq)
        .await
        .unwrap();
    }

    // 1. require_admin (set_kill_switch_inner) MUST deny immediately.
    assert!(set_kill_switch_inner(&state, true)
        .await
        .unwrap_err()
        .contains("Permission denied"));

    // Restore stale cache between calls so each command proves its own refresh independently.
    state
        .update_snapshot(|snap| {
            snap.db_admin_rows[0].value_text = "shared_admin".into();
        })
        .unwrap();
    assert!(delete_channel_inner(&state, "ch_sys_revoke".into())
        .await
        .unwrap_err()
        .contains("Administrator role is required"));

    state
        .update_snapshot(|snap| {
            snap.db_admin_rows[0].value_text = "shared_admin".into();
        })
        .unwrap();
    let entry = add_knowledge_entry_inner(
        &state,
        "acme".into(),
        "tenant".into(),
        "fp_baseline".into(),
        "Benign Check".into(),
        "Known approved health probe".into(),
        vec![],
        Some("approved".into()),
    )
    .await
    .unwrap();
    assert_eq!(
        entry.status, "pending",
        "revoked admin must not self-approve knowledge entries"
    );
}

#[tokio::test]
async fn policy_loader_anchors_rbac_key_scrubs_locked_vault_secrets_and_fails_closed_on_errors() {
    let dir = TempDir::new("policy_failclosed");
    let mut state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    // 1. Lock s1_api_token empty & gemini_api_key encrypted, with preexisting local vault secrets in memory.
    state
        .update_snapshot(|snap| {
            let sec = &mut snap.secrets;
            sec.insert(
                "s1_token".into(),
                zeroize::Zeroizing::new("local-vault-s1-secret".into()),
            );
            sec.insert(
                "gemini_api_key".into(),
                zeroize::Zeroizing::new("local-vault-gemini-secret".into()),
            );
        })
        .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "s1_api_token".into(),
        String::new(),
        Some("sentinelone".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "gemini_api_key".into(),
        "org-encrypted-gemini-key".into(),
        Some("ai".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    // Locked-empty s1_api_token must scrub local vault alias `s1_token`.
    assert!(!state.snapshot().unwrap().secrets.contains_key("s1_token"));

    // Missing AdminSettingsKey + rehydrate MUST scrub local vault `gemini_api_key` rather than keeping it live.
    state
        .update_snapshot(|snap| {
            snap.secrets.insert(
                "gemini_api_key".into(),
                zeroize::Zeroizing::new("local-vault-gemini-secret".into()),
            );
        })
        .unwrap();
    state.admin_settings_key = None;
    rehydrate_state_from_storage(&state, &state.storage, Some("default"), false)
        .await
        .unwrap();
    assert!(!state
        .snapshot()
        .unwrap()
        .secrets
        .contains_key("gemini_api_key"));

    // Alias clear_keys (`s1_token` when `s1_api_token` is locked) MUST be rejected for non-admin.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    assert!(save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::new(),
        vec!["s1_token".into()],
        false,
    )
    .await
    .unwrap_err()
    .contains("locked by administrator policy"));

    // 2. Non-default profile row for soclens_admin_analysts MUST be rejected on upsert AND ignored
    // on policy load (even when "default" has no soclens_admin_analysts row at all).
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    assert!(upsert_admin_controlled_setting_inner(
        &state,
        Some("alt_profile".into()),
        "soclens_admin_analysts".into(),
        "attacker".into(),
        Some("workspace".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap_err()
    .contains("default"));
    if let DbPool::Sqlite(sq) = &state.storage.pool {
        sqlx::query(
            "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at) VALUES ('alt_profile', 'soclens_admin_analysts', 'workspace', 'attacker', 0, 1, 'rogue', 0)",
        )
        .execute(sq)
        .await
        .unwrap();
    }
    let eff_no_default =
        load_effective_admin_rows_for_policy(&state.storage.pool, Some("alt_profile"), None)
            .await
            .unwrap();
    assert!(
        !eff_no_default
            .iter()
            .any(|r| r.key.eq_ignore_ascii_case("soclens_admin_analysts")),
        "non-default soclens_admin_analysts row must be ignored even when default has none"
    );

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "soclens_admin_analysts".into(),
        "real_admin".into(),
        Some("workspace".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    let eff = load_effective_admin_rows_for_policy(&state.storage.pool, Some("alt_profile"), None)
        .await
        .unwrap();
    let rbac_row = eff
        .iter()
        .find(|r| r.key == "soclens_admin_analysts")
        .unwrap();
    assert_eq!(rbac_row.value_text, "real_admin");
    assert!(rbac_row.locked_for_analysts);

    // 3. Encrypted soclens_admin_analysts or encrypted non-sensitive row MUST fail closed without key.
    let key = AdminSettingsKey::generate();
    let enc_rbac =
        encrypt_admin_value(&key, "default", "soclens_admin_analysts", "real_admin").unwrap();
    let enc_host = encrypt_admin_value(
        &key,
        "default",
        "splunk_host",
        "https://s.example.test:8089",
    )
    .unwrap();
    if let DbPool::Sqlite(sq) = &state.storage.pool {
        sqlx::query(
            "UPDATE admin_controlled_settings SET value_text = ?1 WHERE profile_name = 'default' AND setting_key = 'soclens_admin_analysts'",
        )
        .bind(&enc_rbac)
        .execute(sq)
        .await
        .unwrap();
    }
    assert!(
        load_effective_admin_rows_for_policy(&state.storage.pool, Some("default"), None)
            .await
            .is_err()
    );

    if let DbPool::Sqlite(sq) = &state.storage.pool {
        sqlx::query(
            "UPDATE admin_controlled_settings SET value_text = 'real_admin' WHERE profile_name = 'default' AND setting_key = 'soclens_admin_analysts'",
        )
        .execute(sq)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO admin_controlled_settings (profile_name, setting_key, category, value_text, is_sensitive, locked_for_analysts, updated_by, updated_at) VALUES ('default', 'splunk_host', 'splunk', ?1, 0, 1, 'admin', 0)",
        )
        .bind(&enc_host)
        .execute(sq)
        .await
        .unwrap();
    }
    assert!(
        load_effective_admin_rows_for_policy(&state.storage.pool, Some("default"), None)
            .await
            .is_err()
    );

    // 4. Underlying DB error MUST fail closed and preserve existing state.db_admin_rows (never wipe).
    let cached_before = state.snapshot().unwrap().db_admin_rows.len();
    assert!(cached_before > 0);
    if let DbPool::Sqlite(sq) = &state.storage.pool {
        sq.close().await;
    }
    assert!(refresh_active_db_admin_rows(&state).await.is_err());
    assert_eq!(state.snapshot().unwrap().db_admin_rows.len(), cached_before);
}
