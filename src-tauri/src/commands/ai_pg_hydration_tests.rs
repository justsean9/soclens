use crate::auth_state::{AuthPhase, UnlockMode};
use crate::commands::admin_settings::{
    delete_admin_controlled_setting_inner, upsert_admin_controlled_setting_inner,
};
use crate::commands::auth::{perform_lock_workspace_sync, save_settings_store_for_state};
use crate::commands::chat_core::get_bootstrap_state_inner;
use crate::commands::rbac::{resolve_verified_identity, valid_display_label, CallerRole};
use crate::commands::salesforce_types::resolve_active_analyst_sf_user;
use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
use crate::commands::settings_store::{
    get_structured_settings_inner, save_structured_settings_inner,
};
use crate::commands::settings_store_guard::{
    apply_admin_db_sync, collect_admin_db_deletes, collect_admin_db_updates, PendingDbAdminUpdate,
};
use crate::commands::test_support::TestWorkspace;
use crate::hydration::rehydrate_state_from_storage;
use crate::hydration_commit::{
    commit_profile_runtime_state, handle_workspace_sync_rehydration, RuntimeCommitInputs,
};
use crate::pam_auto::resolve_pam_references_in_memory;
use crate::state::{apply_profile_to_runtime, AppState};
use soclens_connectors::salesforce::SalesforceUser;
use soclens_core::{AIPolicyConfig, AppPreferences, ConnectorSettings, UiBranding};
use soclens_storage::admin_settings_repo::{
    list_admin_controlled_items, upsert_admin_controlled_setting_with_key,
    AdminControlledSettingRow,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

fn make_row(
    key: &str,
    val: &str,
    category: &str,
    is_sensitive: bool,
    locked: bool,
) -> AdminControlledSettingRow {
    AdminControlledSettingRow {
        profile_name: "default".into(),
        key: key.into(),
        category: category.into(),
        value_text: val.into(),
        is_sensitive,
        locked_for_analysts: locked,
        updated_by: "admin".into(),
        updated_at: 1.0,
    }
}

#[test]
fn postgres_ai_sync_collects_updates_deletes_and_enforces_admin_and_secret_flags() {
    let empty_json = HashMap::new();
    let empty_locked = HashSet::new();
    let updates = HashMap::from([
        ("rf_llm_provider".into(), "openai".into()),
        ("llm_model".into(), "gpt-4o".into()),
        ("openai_api_key".into(), "sk-test-openai-123".into()),
        (
            "ai_task_routing_json".into(),
            r#"{"triage_fast_model":"gpt-4o-mini"}"#.into(),
        ),
    ]);

    // T-01: Non-admin produces zero DB updates or deletes.
    let non_admin_upds = collect_admin_db_updates(
        false,
        true,
        &updates,
        &empty_json,
        None,
        None,
        &[],
        &empty_locked,
    )
    .unwrap();
    assert!(non_admin_upds.is_empty());
    let non_admin_dels = collect_admin_db_deletes(
        false,
        true,
        &HashMap::from([("rf_llm_model".into(), String::new())]),
        &["openai_api_key".into()],
        &[make_row("openai_api_key", "enc", "ai", true, true)],
    );
    assert!(non_admin_dels.is_empty());

    // SQLite mode does NOT auto-sync unlocked AI settings to admin_controlled_settings.
    let sqlite_upds = collect_admin_db_updates(
        true,
        false,
        &updates,
        &empty_json,
        None,
        None,
        &[],
        &empty_locked,
    )
    .unwrap();
    assert!(sqlite_upds.is_empty());

    // Postgres admin syncs canonical AI keys with category="ai", secrets marked sensitive, and locked=true.
    let pg_upds = collect_admin_db_updates(
        true,
        true,
        &updates,
        &empty_json,
        None,
        None,
        &[],
        &empty_locked,
    )
    .unwrap();
    assert_eq!(pg_upds.len(), 4);
    let prov = pg_upds
        .iter()
        .find(|u| u.db_key == "rf_llm_provider")
        .unwrap();
    assert_eq!(prov.category.as_deref(), Some("ai"));
    assert_eq!(prov.is_sensitive, Some(false));
    assert_eq!(prov.locked_for_analysts, Some(true));

    let model = pg_upds.iter().find(|u| u.db_key == "rf_llm_model").unwrap();
    assert_eq!(model.value, "gpt-4o");

    let oai = pg_upds
        .iter()
        .find(|u| u.db_key == "openai_api_key")
        .unwrap();
    assert_eq!(oai.is_sensitive, Some(true));
    assert_eq!(oai.locked_for_analysts, Some(true));

    assert!(pg_upds.iter().any(|u| u.db_key == "ai_task_routing"));

    // Deletes: explicit clear deletes secrets & non-secrets; empty string deletes non-secrets ONLY, never secrets.
    let existing_rows = vec![
        make_row("rf_llm_model", "gpt-4o", "ai", false, true),
        make_row("openai_api_key", "enc", "ai", true, true),
        make_row("llm_provider", "openai", "ai", false, true),
    ];
    let dels = collect_admin_db_deletes(
        true,
        true,
        &HashMap::from([
            ("rf_llm_model".into(), String::new()),
            ("openai_api_key".into(), String::new()),
            ("rf_llm_provider".into(), "gemini".into()),
        ]),
        &[],
        &existing_rows,
    );
    assert!(dels.contains(&"rf_llm_model".to_string()));
    assert!(
        dels.contains(&"llm_provider".to_string()),
        "alias key should be cleaned up"
    );
    assert!(
        !dels.contains(&"openai_api_key".to_string()),
        "empty secret update must never delete"
    );

    let explicit_dels = collect_admin_db_deletes(
        true,
        true,
        &HashMap::new(),
        &["openai_api_key".into()],
        &existing_rows,
    );
    assert_eq!(explicit_dels, vec!["openai_api_key".to_string()]);
}

#[tokio::test]
async fn compat_onboarding_ai_keys_and_openai_api_key_hydrate_across_machines() {
    let dir = TestWorkspace::new("ai_compat_oai");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    let admin_key = state.admin_key_clone();

    // Simulate compat alias onboarding rows in Postgres/DB admin_controlled_settings.
    for (k, v, sens) in [
        ("llm_provider", "openai", false),
        ("llm_model", "gpt-4o", false),
        ("llm_base_url", "https://api.openai.com/v1", false),
        ("llm_reasoning_effort", "high", false),
        ("copilot_auth_mode", "entra_device_code", false),
        ("openai_api_key", "demo-openai-key-999", true),
    ] {
        upsert_admin_controlled_setting_with_key(
            &state.pool(),
            Some("default"),
            k,
            v,
            Some("ai"),
            Some(sens),
            Some(true),
            "admin",
            admin_key.as_ref(),
        )
        .await
        .unwrap();
    }

    rehydrate_state_from_storage(&state, &state.storage(), Some("default"), false)
        .await
        .unwrap();

    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    assert_eq!(bs.settings.llm_provider, "openai");
    assert_eq!(bs.settings.llm_model, "gpt-4o");
    assert_eq!(bs.settings.llm_base_url, "https://api.openai.com/v1");
    assert_eq!(
        state.snapshot().unwrap().settings.copilot_transport,
        "entra_device_code"
    );
    assert_eq!(
        bs.settings
            .custom_fields
            .get("rf_llm_reasoning_effort")
            .map(String::as_str),
        Some("high")
    );
    assert!(bs
        .configured_secrets
        .contains(&"openai_api_key".to_string()));
    assert!(!bs
        .configured_secrets
        .contains(&"rf_llm_api_key".to_string()));

    // T-05: openai_api_key stays isolated from rf_llm_api_key / unrelated providers.
    let eff_secrets = state.effective_secrets_snapshot().unwrap();
    assert_eq!(
        eff_secrets.get("openai_api_key").map(String::as_str),
        Some("demo-openai-key-999")
    );
    assert!(!eff_secrets.contains_key("rf_llm_api_key"));
    assert_eq!(
        soclens_ai::providers::resolve_dedicated_llm_api_key("gemini", &eff_secrets),
        ""
    );

    let structured = get_structured_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    let oai_item = structured
        .settings
        .iter()
        .find(|s| s.key == "openai_api_key")
        .unwrap();
    assert!(oai_item.configured);
    assert_eq!(oai_item.value, "********");
    assert_eq!(oai_item.source, "db_admin");
}

#[tokio::test]
async fn locked_ai_canonical_key_blocks_compat_alias_override_and_vice_versa() {
    let dir = TestWorkspace::new("ai_alias_lock");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "rf_llm_provider".into(),
        "openai".into(),
        Some("ai".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();

    // T-04: Non-admin cannot bypass locked rf_llm_provider using compat llm_provider alias.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let err = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("llm_provider".into(), "ollama".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(err.contains("locked"), "expected lock denial, got: {err}");
}

#[tokio::test]
async fn handle_workspace_sync_rehydration_updates_runtime_when_unlocked_and_skips_when_locked() {
    let dir = TestWorkspace::new("sync_rehydrate");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    let admin_key = state.admin_key_clone();

    upsert_admin_controlled_setting_with_key(
        &state.pool(),
        Some("default"),
        "rf_llm_model",
        "claude-sonnet-4-20250514",
        Some("ai"),
        Some(false),
        Some(true),
        "admin",
        admin_key.as_ref(),
    )
    .await
    .unwrap();

    // Unrelated event does not rehydrate.
    assert!(!handle_workspace_sync_rehydration(&state, "queue_updated").await);

    // Locked workspace refuses background rehydration (T-06).
    state.auth.lock().unwrap().phase = AuthPhase::Locked;
    assert!(!handle_workspace_sync_rehydration(&state, "settings_updated").await);
    assert_eq!(state.snapshot().unwrap().settings.llm_model, "");

    // Unlocked workspace rehydrates updated DB row on settings_updated.
    state.auth.lock().unwrap().phase = AuthPhase::Unlocked;
    assert!(handle_workspace_sync_rehydration(&state, "settings_updated").await);
    assert_eq!(
        state.snapshot().unwrap().settings.llm_model,
        "claude-sonnet-4-20250514"
    );
}

#[tokio::test]
async fn shared_db_display_name_updates_label_without_spoofing_analyst_id_or_rbac() {
    let dir = TestWorkspace::new("shared_identity_label");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_session_user = Some("pg_analyst_session".into());
        rbac.db_role_is_admin = false;
        rbac.admin_analysts.insert("alice.admin".into());
    }

    // Save display_name = "Alice Soc" and manual_analyst_id = "alice.admin" (matches admin allowlist!).
    let mut settings = ConnectorSettings::default();
    settings
        .custom_fields
        .insert("display_name".into(), "Alice Soc".into());
    let prefs = AppPreferences {
        manual_analyst_id: Some("alice.admin".into()),
        ..Default::default()
    };

    save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings,
            policy: AIPolicyConfig::default(),
            preferences: prefs,
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();

    let id = resolve_verified_identity(&state).unwrap();
    // T-03: analyst_id & source remain pinned to PG session; RBAC stays non-admin.
    assert_eq!(id.analyst_id, "pg_analyst_session");
    assert_eq!(id.source, "pg_session");
    assert_eq!(id.display_name, "Alice Soc");
    assert!(!crate::commands::rbac::is_caller_admin(&state).unwrap());

    // Clearing display_name falls back to manual_analyst_id for display_name only, still non-admin.
    let mut settings2 = state.snapshot().unwrap().settings.clone();
    settings2.custom_fields.remove("display_name");
    save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: settings2,
            policy: AIPolicyConfig::default(),
            preferences: state.snapshot().unwrap().preferences.clone(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap();
    let id2 = resolve_verified_identity(&state).unwrap();
    assert_eq!(id2.analyst_id, "pg_analyst_session");
    assert_eq!(id2.display_name, "alice.admin");
    assert!(!crate::commands::rbac::is_caller_admin(&state).unwrap());

    // Masked placeholder or "system" in display_name is ignored.
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("display_name".into(), "********".into());
            snap.preferences.manual_analyst_id = Some("system".into());
        })
        .unwrap();
    let id3 = resolve_verified_identity(&state).unwrap();
    assert_eq!(id3.display_name, "pg_analyst_session");
}

#[test]
fn local_mode_profile_mapping_fields_hydrate_cleanly() {
    let profile = HashMap::from([
        ("display_name".into(), "Casey Analyst".into()),
        ("analyst_email".into(), "casey@example.test".into()),
        ("note_signature".into(), "-- Casey".into()),
        ("profile_user_jira_cloud".into(), "casey.jira".into()),
    ]);
    let mut settings = ConnectorSettings::default();
    let mut secrets = HashMap::new();
    let mut prefs = AppPreferences::default();
    apply_profile_to_runtime(&profile, &[], &mut settings, &mut secrets, &mut prefs);

    assert_eq!(
        settings
            .custom_fields
            .get("display_name")
            .map(String::as_str),
        Some("Casey Analyst")
    );
    assert_eq!(
        settings
            .custom_fields
            .get("analyst_email")
            .map(String::as_str),
        Some("casey@example.test")
    );
    assert_eq!(
        settings
            .custom_fields
            .get("note_signature")
            .map(String::as_str),
        Some("-- Casey")
    );
    assert_eq!(
        settings
            .custom_fields
            .get("profile_user_jira_cloud")
            .map(String::as_str),
        Some("casey.jira")
    );
}

#[tokio::test]
async fn pg_ai_secret_sync_fails_closed_without_admin_settings_key() {
    let dir = TestWorkspace::new("ai_keyless_failclosed");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    state.set_admin_settings_key_in_memory(None);

    let pending = vec![PendingDbAdminUpdate {
        db_key: "openai_api_key".into(),
        value: "sk-plaintext-must-fail".into(),
        category: Some("ai".into()),
        is_sensitive: Some(true),
        locked_for_analysts: Some(true),
    }];
    let err = apply_admin_db_sync(&state, "default", "admin", &pending, &[])
        .await
        .unwrap_err();
    assert!(
        err.contains("AdminSettingsKey"),
        "expected AdminSettingsKey fail-closed error, got: {err}"
    );
    let rows = list_admin_controlled_items(&state.pool(), Some("default"))
        .await
        .unwrap();
    assert!(
        rows.is_empty(),
        "no plaintext AI secret rows may be written when AdminSettingsKey is absent"
    );
}

#[tokio::test]
async fn non_admin_cannot_override_ai_base_urls_via_structured_or_settings_save() {
    let dir = TestWorkspace::new("ai_base_url_rbac");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    state.auth.lock().unwrap().phase = AuthPhase::Unlocked;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    for bad_key in ["rf_llm_base_url", "ms_copilot_directline_url"] {
        let err_struct = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(bad_key.into(), "https://evil-proxy.example.test/v1".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err_struct.contains("Permission denied"),
            "expected Permission denied for structured {bad_key}, got: {err_struct}"
        );
    }

    for bad_key in [
        "openai_base_url",
        "llm_base_url",
        "ms_copilot_directline_url",
    ] {
        let mut settings = ConnectorSettings::default();
        settings
            .custom_fields
            .insert(bad_key.into(), "https://evil-proxy.example.test/v1".into());
        let err_save = save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings,
                policy: AIPolicyConfig::default(),
                preferences: AppPreferences::default(),
                branding: UiBranding::default(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err_save.contains("Permission denied"),
            "expected Permission denied for save_settings {bad_key}, got: {err_save}"
        );
    }

    // Direct struct fields on ConnectorSettings must also be blocked for non-admins.
    let direct_base = ConnectorSettings {
        llm_base_url: "https://evil-proxy.example.test/v1".into(),
        ..Default::default()
    };
    let err_direct = save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: direct_base,
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        err_direct.contains("Permission denied"),
        "expected Permission denied for direct settings.llm_base_url, got: {err_direct}"
    );
    assert!(state.snapshot().unwrap().settings.llm_base_url.is_empty());

    let bad_splunk_tls = ConnectorSettings {
        splunk_verify_ssl: false,
        ..Default::default()
    };
    let bad_s1_tls = ConnectorSettings {
        s1_verify_ssl: false,
        ..Default::default()
    };
    let bad_bypass = ConnectorSettings {
        llm_bypass_proxy: true,
        ..Default::default()
    };
    let mut bad_routing = ConnectorSettings::default();
    bad_routing.ai_task_routing.triage_fast_model = "gpt-4o-mini".into();
    for (label, bad_settings) in [
        ("splunk_verify_ssl", bad_splunk_tls),
        ("s1_verify_ssl", bad_s1_tls),
        ("llm_bypass_proxy", bad_bypass),
        ("ai_task_routing", bad_routing),
    ] {
        let err = save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: bad_settings,
                policy: AIPolicyConfig::default(),
                preferences: AppPreferences::default(),
                branding: UiBranding::default(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("Permission denied"),
            "expected Permission denied for direct {label}, got: {err}"
        );
    }

    for routing_key in [
        "llm_bypass_proxy",
        "triage_fast_model",
        "chat_tool_model",
        "reasoning_lead_model",
        "learn_model",
        "verifier_report_model",
        "embedding_model",
        "failover_chain",
        "non_tool_models",
    ] {
        let val = if routing_key == "llm_bypass_proxy" {
            "true"
        } else {
            "gpt-4o-mini"
        };
        let err_struct = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(routing_key.into(), val.into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err_struct.contains("Permission denied"),
            "expected Permission denied for structured {routing_key}, got: {err_struct}"
        );

        let mut settings = ConnectorSettings::default();
        settings
            .custom_fields
            .insert(routing_key.into(), val.into());
        let err_cf = save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings,
                policy: AIPolicyConfig::default(),
                preferences: AppPreferences::default(),
                branding: UiBranding::default(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err_cf.contains("Permission denied"),
            "expected Permission denied for custom_fields[{routing_key}], got: {err_cf}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_profile_runtime_state_and_pam_reject_stale_auth_epoch_on_lock() {
    let dir = TestWorkspace::new("auth_epoch_lock");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    state.auth.lock().unwrap().phase = AuthPhase::Unlocked;

    let epoch = state.current_auth_epoch();
    assert!(state.is_unlocked_at_epoch(epoch));

    perform_lock_workspace_sync(&state);
    assert!(state.current_auth_epoch() > epoch);
    assert!(!state.is_unlocked_at_epoch(epoch));

    let profile = HashMap::from([
        ("rf_llm_provider".into(), "openai".into()),
        ("openai_api_key".into(), "demo-openai-secret-123".into()),
    ]);
    let err_commit = commit_profile_runtime_state(
        &state,
        RuntimeCommitInputs {
            local_profile: &profile,
            db_rows: &[],
            cleared_keys: &[],
            vault_baseline: None,
            clear_all_pam: false,
            new_store: None,
            new_encryption_summary: None,
            kv_branding: None,
            kv_policy: None,
            kv_prefs: None,
            persist_kv: false,
            persist_settings_file: false,
            sync_db_backend: None,
            expected_auth_epoch: Some(epoch),
        },
    )
    .await
    .unwrap_err();
    assert!(
        err_commit.contains("workspace locked"),
        "expected workspace locked error, got: {err_commit}"
    );

    let err_pam = state
        .apply_pam_secrets_in_memory_guarded(
            HashMap::from([("openai_api_key".into(), "demo-pam-secret-123".into())]),
            true,
            Some(epoch),
        )
        .unwrap_err();
    assert!(
        err_pam.contains("workspace locked"),
        "expected workspace locked error for PAM, got: {err_pam}"
    );

    let snap = state.snapshot().unwrap();
    assert!(snap.secrets.is_empty());
    assert!(snap.pam_secrets.is_empty());
    assert!(snap.settings.llm_provider.is_empty());
}

#[tokio::test]
async fn valid_display_label_blocks_bidi_invisible_and_pg_session_blocks_sf_spoofing() {
    assert_eq!(valid_display_label(Some("\u{202E}admin")), None);
    assert_eq!(valid_display_label(Some("alice\u{200B}bob")), None);
    assert_eq!(valid_display_label(Some("line1\nline2")), None);
    let oversized = "a".repeat(129);
    assert_eq!(valid_display_label(Some(&oversized)), None);
    assert_eq!(valid_display_label(Some("********")), None);
    assert_eq!(valid_display_label(Some("system")), None);
    assert_eq!(
        valid_display_label(Some("  Casey Analyst  ")),
        Some("Casey Analyst".into())
    );

    let dir = TestWorkspace::new("sf_pg_spoof_guard");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_session_user = Some("alice.soc".into());
    }
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("display_name".into(), "Bob Admin".into());
        })
        .unwrap();

    let identity = resolve_verified_identity(&state).unwrap();
    assert_eq!(identity.analyst_id, "alice.soc");
    assert_eq!(identity.source, "pg_session");
    assert_eq!(identity.display_name, "Bob Admin");

    let users = vec![SalesforceUser {
        id: "005000000000001".into(),
        name: "Bob Admin".into(),
        email: "bob@example.test".into(),
        username: "bob.admin@example.test".into(),
        is_active: true,
    }];
    let err = resolve_active_analyst_sf_user(&users, &identity.analyst_id, "").unwrap_err();
    assert!(
        err.contains("Could not map"),
        "expected unmapped SF user error when display_name is ignored in pg_session, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_lock_vs_rehydration_and_pam_never_leaves_secrets_in_locked_state() {
    let dir = TestWorkspace::new("concurrent_lock_race");
    let state = Arc::new(AppState::new_for_test(dir.path_buf().clone()).await);
    let admin_key = state.admin_key_clone().expect("test admin key");
    state.rbac.lock().unwrap().shared_db_mode = true;

    upsert_admin_controlled_setting_with_key(
        &state.pool(),
        Some("default"),
        "rf_llm_provider",
        "openai",
        Some("ai"),
        Some(false),
        Some(true),
        "admin",
        Some(&admin_key),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_with_key(
        &state.pool(),
        Some("default"),
        "openai_api_key",
        "demo-race-secret-123",
        Some("ai"),
        Some(true),
        Some(true),
        "admin",
        Some(&admin_key),
    )
    .await
    .unwrap();

    // Locked state with pam:// row present must return 0 without fallback to expected_auth_epoch=None.
    perform_lock_workspace_sync(&state);
    state
        .update_snapshot(|snap| {
            snap.db_admin_rows.push(make_row(
                "jira_api_token",
                "pam:///soclens/secrets#jira",
                "ticketing",
                true,
                true,
            ));
        })
        .unwrap();
    assert_eq!(resolve_pam_references_in_memory(&state).await, 0);

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);

    for i in 0..15 {
        state.auth.lock().unwrap().phase = AuthPhase::Unlocked;
        state.set_admin_settings_key_in_memory(Some(admin_key.clone()));

        let s1 = Arc::clone(&state);
        let s2 = Arc::clone(&state);
        let s3 = Arc::clone(&state);
        let s4 = Arc::clone(&state);
        let s5 = Arc::clone(&state);
        let s6 = Arc::clone(&state);
        let s7 = Arc::clone(&state);

        let h1 = tokio::spawn(async move {
            handle_workspace_sync_rehydration(&s1, "settings_updated").await
        });
        let h2 = tokio::spawn(async move {
            let _ = get_bootstrap_state_inner(&s2).await;
        });
        let h3 = tokio::spawn(async move {
            let _ = resolve_pam_references_in_memory(&s3).await;
        });
        let h4 = tokio::task::spawn_blocking(move || {
            perform_lock_workspace_sync(&s4);
        });
        let h5 = tokio::spawn(async move {
            let _ = get_structured_settings_inner(&s5, Some("default".into())).await;
        });
        let h6 = tokio::spawn(async move {
            let mut settings = ConnectorSettings::default();
            settings
                .custom_fields
                .insert("display_name".into(), format!("Analyst {i}"));
            let _ = save_settings_inner(
                &s6,
                SaveSettingsPayload {
                    settings,
                    policy: AIPolicyConfig::default(),
                    preferences: AppPreferences::default(),
                    branding: UiBranding::default(),
                    secrets: Some(HashMap::from([(
                        "splunk_token".into(),
                        "demo-vault-race-123".into(),
                    )])),
                    vault_passphrase: Some("demo-passphrase-123".into()),
                },
            )
            .await;
        });
        let h7 = tokio::spawn(async move {
            let _ = upsert_admin_controlled_setting_inner(
                &s7,
                Some("default".into()),
                "rf_llm_model".into(),
                format!("gpt-4o-{i}"),
                Some("ai".into()),
                Some(false),
                Some(true),
            )
            .await;
        });

        let _ = tokio::join!(h1, h2, h3, h4, h5, h6, h7);

        let snap = state.snapshot().unwrap();
        assert!(
            snap.secrets.is_empty(),
            "locked state must never retain secrets after concurrent lock vs rehydration"
        );
        assert!(
            snap.pam_secrets.is_empty(),
            "locked state must never retain pam_secrets after concurrent lock vs PAM"
        );
        assert!(
            snap.effective_secrets.is_empty(),
            "locked state must never retain effective_secrets"
        );
        assert!(
            snap.db_admin_rows.is_empty(),
            "locked state must never retain db_admin_rows after concurrent lock"
        );
        assert!(
            snap.settings.llm_provider.is_empty(),
            "locked state must never retain hydrated AI provider"
        );
        assert!(
            state.vault_master_key.lock().unwrap().is_none(),
            "locked state must never retain vault_master_key after concurrent lock vs save_settings"
        );
    }

    // Direct stale-epoch check on commit_vault_master_key_at_epoch_async.
    state.auth.lock().unwrap().phase = AuthPhase::Unlocked;
    let stale_epoch = state.current_auth_epoch();
    perform_lock_workspace_sync(&state);
    let err_vk = state
        .commit_vault_master_key_at_epoch_async(
            &zeroize::Zeroizing::new("demo-pass-123".into()),
            false,
            stale_epoch,
        )
        .await
        .unwrap_err();
    assert!(
        err_vk.contains("workspace locked"),
        "expected workspace locked error for stale vault_master_key commit, got: {err_vk}"
    );
    assert!(state.vault_master_key.lock().unwrap().is_none());
}

#[tokio::test]
async fn llm_bypass_proxy_hydrates_and_clears_across_admin_rows() {
    let dir = TestWorkspace::new("bypass_proxy_hydrate");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    state.auth.lock().unwrap().phase = AuthPhase::Unlocked;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "llm_bypass_proxy".into(),
        "true".into(),
        Some("ai".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    assert!(
        state.snapshot().unwrap().settings.llm_bypass_proxy,
        "llm_bypass_proxy=true admin row must hydrate ConnectorSettings.llm_bypass_proxy"
    );

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "llm_bypass_proxy".into(),
        "false".into(),
        Some("ai".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    assert!(
        !state.snapshot().unwrap().settings.llm_bypass_proxy,
        "llm_bypass_proxy=false admin row must clear ConnectorSettings.llm_bypass_proxy"
    );

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "llm_bypass_proxy".into(),
        "true".into(),
        Some("ai".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    assert!(state.snapshot().unwrap().settings.llm_bypass_proxy);

    delete_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "llm_bypass_proxy".into(),
    )
    .await
    .unwrap();
    assert!(
        !state.snapshot().unwrap().settings.llm_bypass_proxy,
        "deleting llm_bypass_proxy admin row must reset ConnectorSettings.llm_bypass_proxy to false"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_lock_vs_save_settings_preserves_multi_profile_settings_file() {
    use soclens_secrets::settings_store::{
        default_local_keyfile_path, load_settings_from_path_async, SettingsStore,
    };

    let dir = TestWorkspace::new("lock_store_preserve");
    let state = Arc::new(AppState::new_for_test(dir.path_buf().clone()).await);
    let pass = zeroize::Zeroizing::new("demo-passphrase-123".to_string());

    let mut initial_store = SettingsStore {
        active_profile: "default".into(),
        ..SettingsStore::default()
    };
    initial_store
        .profiles
        .insert("default".into(), HashMap::new());
    initial_store.profiles.insert(
        "secondary".into(),
        HashMap::from([(
            "splunk_host".into(),
            "https://splunk.example.test:8089".into(),
        )]),
    );

    let settings_path = std::path::PathBuf::from(&state.settings_path);
    for i in 0..10 {
        {
            let mut auth = state.auth.lock().unwrap();
            auth.phase = AuthPhase::Unlocked;
            auth.unlock_mode = UnlockMode::MasterPassphrase;
            auth.settings_passphrase = Some(pass.clone());
        }
        {
            let mut store_g = state.settings_store.lock().unwrap();
            *store_g = initial_store.clone();
        }
        save_settings_store_for_state(&state, initial_store.clone())
            .await
            .unwrap();

        let s1 = Arc::clone(&state);
        let s2 = Arc::clone(&state);
        let h1 = tokio::spawn(async move {
            let mut settings = ConnectorSettings::default();
            settings
                .custom_fields
                .insert("display_name".into(), format!("Analyst {i}"));
            let _ = save_settings_inner(
                &s1,
                SaveSettingsPayload {
                    settings,
                    policy: AIPolicyConfig::default(),
                    preferences: AppPreferences::default(),
                    branding: UiBranding::default(),
                    secrets: None,
                    vault_passphrase: None,
                },
            )
            .await;
        });
        let h2 = tokio::task::spawn_blocking(move || {
            perform_lock_workspace_sync(&s2);
        });
        let _ = tokio::join!(h1, h2);

        let (loaded, _) = load_settings_from_path_async(
            settings_path.clone(),
            default_local_keyfile_path(),
            Some(pass.clone()),
        )
        .await
        .unwrap();
        assert_eq!(
            loaded
                .profiles
                .get("secondary")
                .and_then(|p| p.get("splunk_host"))
                .map(String::as_str),
            Some("https://splunk.example.test:8089"),
            "settings.json secondary profile must never be wiped by lock race on iteration {i}"
        );
    }
}

#[tokio::test]
async fn set_admin_settings_key_validates_incoming_key_without_preexisting_key() {
    use crate::commands::auth_preferences::{
        commit_admin_settings_key_at_epoch_async, set_admin_settings_key_inner,
        validate_admin_settings_key_against_db,
    };
    use soclens_storage::AdminSettingsKey;

    let dir = TestWorkspace::new("admin_key_import_catch22");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    state.auth.lock().unwrap().phase = AuthPhase::Unlocked;

    let correct_key = AdminSettingsKey::generate();
    let wrong_key = AdminSettingsKey::generate();

    upsert_admin_controlled_setting_with_key(
        &state.pool(),
        Some("default"),
        "gemini_api_key",
        "demo-gemini-secret-123",
        Some("ai"),
        Some(true),
        Some(true),
        "admin",
        Some(&correct_key),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_with_key(
        &state.pool(),
        Some("prod"),
        "openai_api_key",
        "demo-prod-secret-456",
        Some("ai"),
        Some(true),
        Some(true),
        "admin",
        Some(&correct_key),
    )
    .await
    .unwrap();

    // Simulate a team_join workstation starting with no AdminSettingsKey in memory/keyring.
    state.set_admin_settings_key_in_memory(None);

    let err_wrong = validate_admin_settings_key_against_db(&state.pool(), &wrong_key)
        .await
        .unwrap_err();
    assert_eq!(
        err_wrong,
        "Provided AdminSettingsKey cannot decrypt existing encrypted admin settings."
    );

    validate_admin_settings_key_against_db(&state.pool(), &correct_key)
        .await
        .expect("matching incoming AdminSettingsKey must validate against encrypted DB rows");

    let err_ipc = set_admin_settings_key_inner(&state, wrong_key.to_base64().to_string())
        .await
        .unwrap_err();
    assert_eq!(
        err_ipc,
        "Provided AdminSettingsKey cannot decrypt existing encrypted admin settings."
    );
    assert!(
        state.admin_key_clone().is_none(),
        "failed key import must leave admin_settings_key unset"
    );

    // Positive commit + hydration: starting from None key, committing correct_key hydrates gemini_api_key.
    let epoch = state.current_auth_epoch();
    commit_admin_settings_key_at_epoch_async(&state, correct_key.clone(), false, epoch)
        .await
        .expect("valid key commit must succeed and rehydrate");
    assert!(state.admin_key_clone().is_some());
    assert_eq!(
        state
            .effective_secrets_snapshot()
            .unwrap()
            .get("gemini_api_key")
            .map(String::as_str),
        Some("demo-gemini-secret-123")
    );

    // Negative stale-epoch rejection: after lock, committing correct_key with stale epoch must fail.
    perform_lock_workspace_sync(&state);
    let err_locked =
        commit_admin_settings_key_at_epoch_async(&state, correct_key.clone(), false, epoch)
            .await
            .unwrap_err();
    assert!(
        err_locked.contains("workspace locked"),
        "expected workspace locked error, got: {err_locked}"
    );
    assert!(state.admin_key_clone().is_none());
    assert!(state.effective_secrets_snapshot().unwrap().is_empty());

    // Cross-profile validation: when "default" has no encrypted rows and only "prod" does, wrong_key must fail.
    let dir_prod = TestWorkspace::new("admin_key_cross_profile");
    let state_prod = AppState::new_for_test(dir_prod.path_buf().clone()).await;
    state_prod.auth.lock().unwrap().phase = AuthPhase::Unlocked;
    upsert_admin_controlled_setting_with_key(
        &state_prod.pool(),
        Some("prod"),
        "openai_api_key",
        "demo-prod-only-secret-789",
        Some("ai"),
        Some(true),
        Some(true),
        "admin",
        Some(&correct_key),
    )
    .await
    .unwrap();
    state_prod.set_admin_settings_key_in_memory(None);
    let err_prod = set_admin_settings_key_inner(&state_prod, wrong_key.to_base64().to_string())
        .await
        .unwrap_err();
    assert_eq!(
        err_prod,
        "Provided AdminSettingsKey cannot decrypt existing encrypted admin settings."
    );
    assert!(state_prod.admin_key_clone().is_none());

    // Tampered ciphertext and unencrypted sensitive rows must fail closed.
    let pool_prod = state_prod.pool();
    if let soclens_storage::DbPool::Sqlite(ref sq) = pool_prod {
        sqlx::query("UPDATE admin_controlled_settings SET value_text = 'enc:v1:invalid' WHERE profile_name = 'prod'")
            .execute(sq)
            .await
            .unwrap();
        assert!(
            validate_admin_settings_key_against_db(&pool_prod, &correct_key)
                .await
                .is_err()
        );
        sqlx::query("UPDATE admin_controlled_settings SET value_text = 'plaintext-not-allowed' WHERE profile_name = 'prod'")
            .execute(sq)
            .await
            .unwrap();
        assert!(
            validate_admin_settings_key_against_db(&pool_prod, &correct_key)
                .await
                .is_err()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_lock_vs_admin_settings_key_commit_never_retains_key_or_secrets() {
    use crate::commands::auth_preferences::commit_admin_settings_key_at_epoch_async;
    use soclens_storage::AdminSettingsKey;

    let dir = TestWorkspace::new("concurrent_key_commit_lock");
    let state = Arc::new(AppState::new_for_test(dir.path_buf().clone()).await);
    let correct_key = AdminSettingsKey::generate();

    upsert_admin_controlled_setting_with_key(
        &state.pool(),
        Some("default"),
        "gemini_api_key",
        "demo-gemini-race-123",
        Some("ai"),
        Some(true),
        Some(true),
        "admin",
        Some(&correct_key),
    )
    .await
    .unwrap();

    for _ in 0..15 {
        state.auth.lock().unwrap().phase = AuthPhase::Unlocked;
        state.set_admin_settings_key_in_memory(None);
        let epoch = state.current_auth_epoch();

        let s1 = Arc::clone(&state);
        let s2 = Arc::clone(&state);
        let k1 = correct_key.clone();
        let h1 = tokio::spawn(async move {
            let _ = commit_admin_settings_key_at_epoch_async(&s1, k1, false, epoch).await;
        });
        let h2 = tokio::task::spawn_blocking(move || {
            perform_lock_workspace_sync(&s2);
        });
        let _ = tokio::join!(h1, h2);

        assert!(
            state.admin_key_clone().is_none(),
            "locked state must never retain AdminSettingsKey after concurrent lock vs commit"
        );
        assert!(
            state.effective_secrets_snapshot().unwrap().is_empty(),
            "locked state must never retain decrypted secrets after concurrent lock vs commit"
        );
    }
}

#[tokio::test]
async fn save_settings_validates_per_provider_ai_base_urls_and_enforces_rbac() {
    let dir = TestWorkspace::new("per_provider_ai_urls_rbac");
    let state = AppState::new_for_test(dir.path_buf().clone()).await;
    state.auth.lock().unwrap().phase = AuthPhase::Unlocked;

    // 1. Non-admin cannot mutate any per-provider *_base_url via save_structured_settings_inner or save_settings_inner.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    for key in [
        "ollama_base_url",
        "openai_base_url",
        "anthropic_base_url",
        "gemini_base_url",
    ] {
        let err_struct = save_structured_settings_inner(
            &state,
            "default".into(),
            HashMap::from([(key.into(), "https://gw.example.test/v1".into())]),
            vec![],
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err_struct.contains("Permission denied"),
            "expected Permission denied for structured {key}, got: {err_struct}"
        );

        let mut settings = ConnectorSettings::default();
        settings
            .custom_fields
            .insert(key.into(), "https://gw.example.test/v1".into());
        let err_save = save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings,
                policy: AIPolicyConfig::default(),
                preferences: AppPreferences::default(),
                branding: UiBranding::default(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err_save.contains("Permission denied"),
            "expected Permission denied for save_settings {key}, got: {err_save}"
        );
    }

    // 2. Admin can save valid LAN HTTP ollama_base_url, but IMDS and remote cloud HTTP fail closed.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let ok_res = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([
            ("ollama_base_url".into(), "http://192.0.2.50:11434".into()),
            (
                "openai_base_url".into(),
                "https://gw.example.test/v1".into(),
            ),
        ]),
        vec![],
        false,
    )
    .await;
    assert!(ok_res.is_ok(), "admin save should succeed: {ok_res:?}");

    let err_imds = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([(
            "ollama_base_url".into(),
            "http://169.254.169.254:11434".into(),
        )]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err_imds.contains("Validation error"),
        "expected Validation error for IMDS ollama_base_url, got: {err_imds}"
    );

    let err_remote_cloud_http = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("openai_base_url".into(), "http://192.0.2.50:8080/v1".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err_remote_cloud_http.contains("Validation error"),
        "expected Validation error for remote HTTP openai_base_url, got: {err_remote_cloud_http}"
    );

    let err_rf_imds = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("rf_llm_base_url".into(), "http://169.254.169.254/".into())]),
        vec![],
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err_rf_imds.contains("Validation error"),
        "expected Validation error for IMDS rf_llm_base_url, got: {err_rf_imds}"
    );

    let mut bad_payload = crate::commands::settings_db::SaveSettingsPayload {
        settings: ConnectorSettings::default(),
        preferences: soclens_core::AppPreferences::default(),
        policy: soclens_core::AIPolicyConfig::default(),
        branding: soclens_core::UiBranding::default(),
        secrets: None,
        vault_passphrase: None,
    };
    bad_payload.settings.llm_base_url = "http://169.254.169.254/".into();
    let err_struct_imds = crate::commands::settings_db::save_settings_inner(&state, bad_payload)
        .await
        .unwrap_err();
    assert!(
        err_struct_imds.contains("Validation error"),
        "expected Validation error for IMDS struct settings.llm_base_url, got: {err_struct_imds}"
    );

    // 3. DB-controlled admin sync collects and deletes all 5 new AI settings under category "ai".
    let updates = crate::commands::settings_store_guard::collect_admin_db_updates(
        true,
        true,
        &HashMap::from([
            ("ollama_base_url".into(), "http://192.0.2.50:11434".into()),
            ("ollama_api_key".into(), "demo-local-key".into()),
            (
                "openai_base_url".into(),
                "https://gw.example.test/v1".into(),
            ),
            (
                "anthropic_base_url".into(),
                "https://anth.example.test/v1".into(),
            ),
            (
                "gemini_base_url".into(),
                "https://gem.example.test/v1beta".into(),
            ),
        ]),
        &HashMap::new(),
        None,
        None,
        &[],
        &HashSet::new(),
    )
    .unwrap();
    for expected_key in [
        "ollama_base_url",
        "ollama_api_key",
        "openai_base_url",
        "anthropic_base_url",
        "gemini_base_url",
    ] {
        let row = updates
            .iter()
            .find(|u| u.db_key == expected_key)
            .unwrap_or_else(|| panic!("missing DB sync update for {expected_key}"));
        assert_eq!(row.category.as_deref(), Some("ai"));
    }

    let db_rows: Vec<_> = updates
        .iter()
        .map(|u| {
            make_row(
                &u.db_key,
                &u.value,
                "ai",
                u.db_key == "ollama_api_key",
                true,
            )
        })
        .collect();
    let dels = crate::commands::settings_store_guard::collect_admin_db_deletes(
        true,
        true,
        &HashMap::new(),
        &["ollama_base_url".into(), "ollama_api_key".into()],
        &db_rows,
    );
    assert!(dels.contains(&"ollama_base_url".to_string()));
    assert!(dels.contains(&"ollama_api_key".to_string()));
}
