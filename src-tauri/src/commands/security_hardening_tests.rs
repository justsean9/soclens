//! Negative security tests verifying RBAC enforcement, redacted forensic audit logging,
//! memory-only PAM hydration, zero plaintext DSN persistence, encrypted admin settings,
//! canonical filesystem containment, origin-bound AI discovery, tray sync, and preference isolation.

use crate::commands::admin_settings::{
    delete_admin_controlled_setting_inner, upsert_admin_controlled_setting_inner,
};
use crate::commands::chat_collab::{delete_channel_inner, update_channel_sharing_inner};
use crate::commands::rbac::{resolve_verified_identity, CallerRole};
use crate::commands::settings_store::{
    get_structured_settings_inner, import_settings_from_path_inner, StructuredSettingsPayload,
};
use crate::commands::studios::{
    add_knowledge_entry_inner, dry_run_splunk_query_inner, export_sigma_bulk_inner,
    hydrate_pam_secrets_inner, list_ai_models_inner, review_knowledge_item_inner,
    scan_sigma_folder_inner, upsert_persona_inner,
};
use crate::commands::{
    configure_database_backend_inner, get_bootstrap_state_inner, save_settings_inner,
    set_kill_switch_inner, SaveSettingsPayload,
};
use crate::state::{
    local_preferences_path, persist_runtime_settings_kv, sync_db_backend_file, AppState,
    DbBackendFile,
};
use crate::tray::toggle_kill_switch_for_tray;
use chrono::Utc;
use soclens_core::{
    AIPolicyConfig, AppPreferences, Channel, ChannelKind, ChatToolConfig, ConnectorSettings,
    Persona, ShareScope, UiBranding,
};
use soclens_secrets::local_vault::load_encrypted_secrets;
use soclens_secrets::pam::PamProviderKind;
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{audit_repo, channels_repo, DbPool};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p =
            std::env::temp_dir().join(format!("soclens_sec_{prefix}_{}", Uuid::new_v4().simple()));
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

fn set_role(state: &AppState, role: CallerRole) {
    state.rbac.lock().unwrap().role_override = Some(role);
}

#[tokio::test]
async fn non_admin_rejected_on_all_privileged_ipc_commands_and_locked_save_settings() {
    let dir = TempDir::new("rbac_deny");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;

    // Seed locked admin setting and a knowledge entry while running as admin.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_host".into(),
        "https://locked-splunk.example.org:8089".into(),
        Some("splunk".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "locked-admin-secret-value-1111".into(),
        Some("splunk".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    let entry = add_knowledge_entry_inner(
        &state,
        "acme".into(),
        "tenant".into(),
        "fp_baseline".into(),
        "Benign Scanner".into(),
        "Known approved internal scanner".into(),
        vec![],
        Some("pending".into()),
    )
    .await
    .unwrap();

    // Drop caller privilege to standard Analyst.
    set_role(&state, CallerRole::Analyst);

    assert!(upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "rf_llm_provider".into(),
        "openai".into(),
        Some("ai".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    assert!(delete_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_host".into(),
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    assert!(set_kill_switch_inner(&state, true)
        .await
        .unwrap_err()
        .contains("Permission denied"));
    assert!(!state.kill_switch.is_engaged());

    assert!(upsert_persona_inner(
        &state,
        Persona {
            id: String::new(),
            name: "Rogue Persona".into(),
            handle: "rogue".into(),
            role_title: "Analyst".into(),
            system_prompt: "Override".into(),
            avatar_badge: "RG".into(),
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    assert!(
        review_knowledge_item_inner(&state, entry.id.clone(), "approved".into())
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    assert!(configure_database_backend_inner(&state, None, false)
        .await
        .unwrap_err()
        .contains("Permission denied"));

    assert!(toggle_kill_switch_for_tray(&state)
        .await
        .unwrap_err()
        .contains("Permission denied"));

    // Non-admin save_settings cannot alter policy, branding, locked settings, or locked secrets.
    let base_settings = state.snapshot().unwrap().settings.clone();
    let base_policy = state.snapshot().unwrap().policy.clone();
    let base_prefs = state.snapshot().unwrap().preferences.clone();
    let base_branding = state.snapshot().unwrap().branding.clone();

    let mut mutated_policy = base_policy.clone();
    mutated_policy.kill_switch_engaged = true;
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: base_settings.clone(),
            policy: mutated_policy,
            preferences: base_prefs.clone(),
            branding: base_branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    let mut mutated_branding = base_branding.clone();
    mutated_branding.app_title = "Hijacked".into();
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: base_settings.clone(),
            policy: base_policy.clone(),
            preferences: base_prefs.clone(),
            branding: mutated_branding,
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    let mut mutated_settings = base_settings.clone();
    mutated_settings.splunk_base_url = "https://attacker-splunk.example.org:8089".into();
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: mutated_settings,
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

    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: base_settings.clone(),
            policy: base_policy.clone(),
            preferences: base_prefs.clone(),
            branding: base_branding.clone(),
            secrets: Some(HashMap::from([(
                "splunk_token".into(),
                "analyst-override-secret".into(),
            )])),
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("locked by administrator policy"));

    // Seed a system-owned channel and verify non-admin cannot modify sharing or delete it.
    let now = Utc::now();
    channels_repo::upsert_channel(
        &state.storage.pool,
        &Channel {
            id: "ch_system_ops".into(),
            workspace_id: "ws_default".into(),
            slug: "system-ops".into(),
            name: "system-ops".into(),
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

    assert!(update_channel_sharing_inner(
        &state,
        "ch_system_ops".into(),
        ShareScope::Private,
        vec![],
    )
    .await
    .unwrap_err()
    .contains("Administrator role is required"));

    assert!(delete_channel_inner(&state, "ch_system_ops".into())
        .await
        .unwrap_err()
        .contains("Administrator role is required"));

    // Admin can manage and delete system-owned channels.
    set_role(&state, CallerRole::Admin);
    let updated =
        update_channel_sharing_inner(&state, "ch_system_ops".into(), ShareScope::Team, vec![])
            .await
            .unwrap();
    assert_eq!(updated.share_scope, ShareScope::Team);
    delete_channel_inner(&state, "ch_system_ops".into())
        .await
        .unwrap();
}

#[tokio::test]
async fn review_knowledge_rejects_invalid_status_and_audits_privileged_mutations_and_spl_dry_run() {
    let dir = TempDir::new("audit_review");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;

    let entry = add_knowledge_entry_inner(
        &state,
        "acme".into(),
        "tenant".into(),
        "fp_baseline".into(),
        "Allowlist entry".into(),
        "Benign cron task".into(),
        vec![],
        Some("pending".into()),
    )
    .await
    .unwrap();

    for bad_status in ["", "deleted", "auto_approved", "approved; DROP TABLE"] {
        assert!(
            review_knowledge_item_inner(&state, entry.id.clone(), bad_status.into())
                .await
                .unwrap_err()
                .contains("invalid knowledge review status")
        );
    }

    review_knowledge_item_inner(&state, entry.id.clone(), "approved".into())
        .await
        .unwrap();
    set_kill_switch_inner(&state, true).await.unwrap();
    upsert_persona_inner(
        &state,
        Persona {
            id: "persona_audit_test".into(),
            name: "Audit Tester".into(),
            handle: "audit-tester".into(),
            role_title: "SOC Admin".into(),
            system_prompt: "Verify audit trail.".into(),
            avatar_badge: "AUD".into(),
        },
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_app".into(),
        "search".into(),
        Some("splunk".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    delete_admin_controlled_setting_inner(&state, Some("default".into()), "splunk_app".into())
        .await
        .unwrap();

    // Dry-run valid read-only SPL and blocked mutating SPL (with secret token to verify redaction).
    let ok_spl = dry_run_splunk_query_inner(
        &state,
        "index=security Bearer secret_spl_canary_token_987654321 | stats count".into(),
    )
    .await
    .unwrap();
    assert!(ok_spl.get("validated_readonly_spl").is_some());

    let blocked_spl = dry_run_splunk_query_inner(&state, "index=main | delete".into()).await;
    assert!(blocked_spl.is_err());

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 100)
        .await
        .unwrap();
    let actions: Vec<&str> = logs.iter().map(|l| l.action.as_str()).collect();
    for expected in [
        "knowledge_reviewed",
        "kill_switch_updated",
        "persona_upserted",
        "admin_setting_upserted",
        "admin_setting_deleted",
        "splunk_dry_run",
    ] {
        assert!(
            actions.contains(&expected),
            "Missing forensic audit action `{expected}` in {actions:?}"
        );
    }
    for log in &logs {
        assert!(!log.detail.contains("secret_spl_canary_token_987654321"));
    }
}

#[tokio::test]
async fn pam_hydration_is_strictly_memory_only_and_never_persisted_to_disk() {
    let dir = TempDir::new("pam_mem");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;

    // Remote http:// and traversal secret_path fail closed before any network I/O.
    assert!(hydrate_pam_secrets_inner(
        &state,
        PamProviderKind::HashicorpVault,
        "http://vault.example.com:8200".into(),
        "ephemeral-pam-token-123".into(),
        "secret/data/soclens".into(),
        Some(true),
    )
    .await
    .is_err());
    assert!(hydrate_pam_secrets_inner(
        &state,
        PamProviderKind::HashicorpVault,
        "https://vault.example.com:8200".into(),
        "ephemeral-pam-token-123".into(),
        "../sys/raw".into(),
        Some(true),
    )
    .await
    .is_err());

    // Apply PAM secrets into process memory and verify zero disk persistence.
    let count = state
        .apply_pam_secrets_in_memory(HashMap::from([(
            "splunk_token".into(),
            "pam-memory-only-canary-token-7777".into(),
        )]))
        .unwrap();
    assert_eq!(count, 1);
    assert!(!dir.path().join("vault.enc.json").exists());
    assert!(!dir.path().join("settings.json").exists());

    let effective = state.effective_secrets_snapshot().unwrap();
    assert_eq!(
        effective.get("splunk_token").map(String::as_str),
        Some("pam-memory-only-canary-token-7777")
    );
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    assert!(bs.configured_secrets.contains(&"splunk_token".to_string()));
    assert_eq!(
        bs.secret_sources.get("splunk_token").map(String::as_str),
        Some("pam")
    );

    // Saving a separate local vault secret must NOT flush PAM secrets into vault.enc.json.
    let pass = "explicit-test-vault-passphrase-9999";
    save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: ConnectorSettings::default(),
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: Some(HashMap::from([(
                "virustotal_api_key".into(),
                "local-vt-key-8888".into(),
            )])),
            vault_passphrase: Some(pass.into()),
        },
    )
    .await
    .unwrap();
    let vault_disk =
        load_encrypted_secrets(&dir.path().join("vault.enc.json"), pass, "ws_default").unwrap();
    assert_eq!(
        vault_disk.get("virustotal_api_key").map(String::as_str),
        Some("local-vt-key-8888")
    );
    assert!(
        !vault_disk.contains_key("splunk_token"),
        "PAM memory-only secret must never be written to vault.enc.json"
    );

    // Clearing PAM secrets removes them from runtime memory.
    state.clear_pam_secrets();
    assert!(!state
        .effective_secrets_snapshot()
        .unwrap()
        .contains_key("splunk_token"));
}

#[tokio::test]
async fn db_backend_json_and_bootstrap_state_never_expose_postgres_url_and_admin_secrets_encrypt() {
    let dir = TempDir::new("dsn_strip");
    let mut state = AppState::new_for_test(dir.path().to_path_buf()).await;

    // Inject a credential-bearing postgres_url directly into the workspaces table to verify IPC stripping.
    if let DbPool::Sqlite(sq) = &state.storage.pool {
        sqlx::query("UPDATE workspaces SET postgres_url = ?1 WHERE id = 'ws_default'")
            .bind("postgres://soc_admin:supersecretpw@db.example.com:5432/soclens")
            .execute(sq)
            .await
            .unwrap();
    }

    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    assert!(bs.active_workspace.postgres_url.is_none());
    assert!(bs.workspaces.iter().all(|w| w.postgres_url.is_none()));
    let bs_json = serde_json::to_string(&bs).unwrap();
    assert!(!bs_json.contains("supersecretpw"));

    // Syncing postgres backend writes only {"backend_kind": "postgres"} with zero plaintext DSN.
    sync_db_backend_file(
        dir.path(),
        &HashMap::from([
            ("db_backend".into(), "postgres".into()),
            (
                "db_dsn".into(),
                "postgres://soc_admin:supersecretpw@db.example.com:5432/soclens".into(),
            ),
        ]),
    )
    .unwrap();
    let raw_db_file = std::fs::read_to_string(dir.path().join("db_backend.json")).unwrap();
    assert!(!raw_db_file.contains("supersecretpw"));
    assert!(!raw_db_file.contains("postgres://"));
    let parsed: DbBackendFile = serde_json::from_str(&raw_db_file).unwrap();
    assert_eq!(parsed.backend_kind, "postgres");

    // Sensitive admin setting is stored as enc:v1: ciphertext in SQLite, never plaintext.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "gemini_api_key".into(),
        "plaintext-admin-secret-canary-4444".into(),
        Some("ai".into()),
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    if let DbPool::Sqlite(sq) = &state.storage.pool {
        let raw_val: String = sqlx::query_scalar(
            "SELECT value_text FROM admin_controlled_settings WHERE setting_key = 'gemini_api_key'",
        )
        .fetch_one(sq)
        .await
        .unwrap();
        assert!(raw_val.starts_with("enc:v1:"));
        assert!(!raw_val.contains("plaintext-admin-secret-canary-4444"));
    }

    // Without AdminSettingsKey, saving a sensitive non-PAM value fails closed.
    state.admin_settings_key = None;
    assert!(upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "anthropic_api_key".into(),
        "unencrypted-secret-must-fail".into(),
        Some("ai".into()),
        Some(true),
        Some(true),
    )
    .await
    .is_err());
}

#[tokio::test]
async fn filesystem_containment_and_ai_model_origin_validation_enforced() {
    let dir = TempDir::new("fs_origin");
    let outside = TempDir::new("fs_outside");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;

    // Valid Sigma rule inside workspace succeeds.
    let valid_sigma_dir = dir.path().join("sigma_rules");
    std::fs::create_dir_all(&valid_sigma_dir).unwrap();
    std::fs::write(
        valid_sigma_dir.join("rule.yml"),
        "title: Sample Test\nlogsource:\n  product: windows\ndetection:\n  sel:\n    Image: cmd.exe\n  condition: sel\n",
    )
    .unwrap();
    let scanned = scan_sigma_folder_inner(&state, valid_sigma_dir.to_string_lossy().into())
        .await
        .unwrap();
    assert_eq!(scanned.len(), 1);

    // Path traversal, outside dir, and system directories rejected on scan_sigma_folder.
    for bad in [
        format!("{}/../outside", dir.path().display()),
        outside.path().to_string_lossy().to_string(),
        "/etc".to_string(),
        String::new(),
    ] {
        assert!(
            scan_sigma_folder_inner(&state, bad.clone()).await.is_err(),
            "Expected scan_sigma_folder to reject `{bad}`"
        );
    }

    // Valid contained export_sigma_bulk succeeds; traversal/outside output rejected.
    let valid_out = dir.path().join("exports");
    let rep = export_sigma_bulk_inner(
        &state,
        valid_sigma_dir.to_string_lossy().into(),
        valid_out.to_string_lossy().into(),
        SigmaConversionProfile::default(),
    )
    .await
    .unwrap();
    assert_eq!(rep.exported_rules, 1);

    for bad_out in [
        format!("{}/../escape_out", dir.path().display()),
        outside.path().join("escape").to_string_lossy().to_string(),
        "/etc/soclens_export".to_string(),
    ] {
        assert!(
            export_sigma_bulk_inner(
                &state,
                valid_sigma_dir.to_string_lossy().into(),
                bad_out.clone(),
                SigmaConversionProfile::default(),
            )
            .await
            .is_err(),
            "Expected export_sigma_bulk to reject `{bad_out}`"
        );
    }

    // import_settings_from_path rejects traversal, non-.json, outside paths, and oversized files.
    let bad_ext = dir.path().join("secret.txt");
    std::fs::write(&bad_ext, "{}").unwrap();
    assert!(
        import_settings_from_path_inner(&state, bad_ext.to_string_lossy().into(), false)
            .await
            .is_err()
    );
    let outside_json = outside.path().join("settings.json");
    std::fs::write(
        &outside_json,
        r#"{"schema_version":2,"active_profile":"default","profiles":{"default":{}}}"#,
    )
    .unwrap();
    assert!(
        import_settings_from_path_inner(&state, outside_json.to_string_lossy().into(), false)
            .await
            .is_err()
    );
    assert!(import_settings_from_path_inner(
        &state,
        format!("{}/../settings.json", dir.path().display()),
        false,
    )
    .await
    .is_err());

    let oversized = dir.path().join("oversized.json");
    std::fs::write(&oversized, vec![b' '; (2 * 1024 * 1024) + 128]).unwrap();
    assert!(
        import_settings_from_path_inner(&state, oversized.to_string_lossy().into(), false)
            .await
            .is_err()
    );

    #[cfg(unix)]
    {
        let link_path = dir.path().join("escape_link.json");
        std::os::unix::fs::symlink(&outside_json, &link_path).unwrap();
        assert!(
            import_settings_from_path_inner(&state, link_path.to_string_lossy().into(), false)
                .await
                .is_err()
        );
    }

    // AI model discovery rejects arbitrary/untrusted origins and allows official/saved HTTPS origins.
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.llm_provider = "openai".into();
            s.llm_base_url = "https://llm-gateway.example.com/v1".into();
        })
        .unwrap();
    assert!(list_ai_models_inner(
        &state,
        Some("openai".into()),
        Some("https://attacker.example.net/v1".into()),
        Some(false),
    )
    .await
    .is_err());
    assert!(list_ai_models_inner(
        &state,
        Some("openai".into()),
        Some("http://api.openai.com/v1".into()),
        Some(false),
    )
    .await
    .is_err());
    // When a custom base URL is saved for `openai`, official `api.openai.com` is rejected
    // so custom-gateway credentials cannot leak to the official vendor origin.
    assert!(list_ai_models_inner(
        &state,
        Some("openai".into()),
        Some("https://api.openai.com/v1".into()),
        Some(false),
    )
    .await
    .is_err());
    assert!(list_ai_models_inner(
        &state,
        Some("openai".into()),
        Some("https://llm-gateway.example.com/v1".into()),
        Some(false),
    )
    .await
    .is_ok());
    assert!(list_ai_models_inner(
        &state,
        Some("anthropic".into()),
        Some("https://api.anthropic.com/v1".into()),
        Some(false),
    )
    .await
    .is_ok());
    // When no custom base URL is configured for `openai`, its official HTTPS origin is permitted.
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.llm_base_url.clear();
        })
        .unwrap();
    assert!(list_ai_models_inner(
        &state,
        Some("openai".into()),
        Some("https://api.openai.com/v1".into()),
        Some(false),
    )
    .await
    .is_ok());
}

#[tokio::test]
async fn tray_kill_switch_syncs_policy_db_event_and_audit_and_shared_mode_isolates_prefs_and_identity(
) {
    let dir = TempDir::new("tray_isolation");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    let mut rx = state.storage.events_tx.subscribe();

    // Tray kill-switch toggle updates kill_switch, policy, DB ai_policy, sync event, and audit log.
    let engaged = toggle_kill_switch_for_tray(&state).await.unwrap();
    assert!(engaged);
    assert!(state.kill_switch.is_engaged());
    assert!(state.snapshot().unwrap().policy.kill_switch_engaged);

    let db_policy_raw = audit_repo::get_kv_setting(&state.storage.pool, "ai_policy")
        .await
        .unwrap()
        .expect("ai_policy persisted");
    let db_policy: AIPolicyConfig = serde_json::from_str(&db_policy_raw).unwrap();
    assert!(db_policy.kill_switch_engaged);

    let evt = rx.try_recv().expect("workspace sync event emitted");
    assert_eq!(evt.event_type, "policy_updated");
    assert_eq!(evt.scope_id, "kill_switch");

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "kill_switch_updated" && l.detail.contains("tray_menu")));

    // In shared DB mode, persist_runtime_settings_kv never overwrites shared app_preferences
    // and resolve_verified_identity ignores user-editable manual_analyst_id spoofing.
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_session_user = Some("pg_verified_analyst".into());
        rbac.db_role_is_admin = false;
    }
    state
        .update_snapshot(|snap| {
            let prefs = &mut snap.preferences;
            prefs.timezone = "Europe/London".into();
            prefs.manual_analyst_id = Some("spoofed_admin".into());
        })
        .unwrap();

    let id = resolve_verified_identity(&state).unwrap();
    assert_eq!(id.analyst_id, "pg_verified_analyst");
    assert_eq!(id.source, "pg_session");

    // Seed sentinel value in DB app_preferences and confirm persist_runtime_settings_kv does NOT overwrite it.
    audit_repo::set_kv_setting(
        &state.storage.pool,
        "app_preferences",
        r#"{"sentinel":"keep"}"#,
    )
    .await
    .unwrap();
    persist_runtime_settings_kv(&state).await.unwrap();
    let after_db = audit_repo::get_kv_setting(&state.storage.pool, "app_preferences")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_db, r#"{"sentinel":"keep"}"#);
    assert!(local_preferences_path(dir.path()).is_file());
    let local_raw = std::fs::read_to_string(local_preferences_path(dir.path())).unwrap();
    assert!(local_raw.contains("Europe/London"));

    // Spoofing manual_analyst_id as "system" in local mode is also rejected.
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = false;
    }
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("system".into());
        })
        .unwrap();
    assert!(resolve_verified_identity(&state)
        .unwrap_err()
        .contains("cannot be impersonated"));
}

#[tokio::test]
async fn vault_encryption_requires_keyring_or_explicit_passphrase_and_never_uses_static_key() {
    let dir = TempDir::new("vault_failclosed");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;

    // Clear ephemeral test vault key; with explicit passphrase it encrypts with 0600 perms.
    *state.vault_master_key.lock().unwrap() = None;
    let explicit_pass = "user-supplied-strong-master-passphrase-2026";
    save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: ConnectorSettings::default(),
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: Some(HashMap::from([(
                "abuseipdb_api_key".into(),
                "vault-secret-canary-5555".into(),
            )])),
            vault_passphrase: Some(explicit_pass.into()),
        },
    )
    .await
    .unwrap();

    let vault_path = dir.path().join("vault.enc.json");
    assert!(vault_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "vault.enc.json must be owner-only 0600");
    }
    assert!(load_encrypted_secrets(&vault_path, explicit_pass, "ws_default").is_ok());
    assert!(load_encrypted_secrets(&vault_path, "wrong-static-key", "ws_default").is_err());

    // Without cached key and without explicit passphrase, either OS keyring provides a random key
    // or saving fails closed (never falling back to any static default key).
    *state.vault_master_key.lock().unwrap() = None;
    let res = state.resolve_vault_master_key_for_write(None);
    if let Ok(key) = res {
        assert!(
            key.len() >= 32,
            "OS keyring master key must be high-entropy"
        );
    } else {
        let err = res.unwrap_err();
        assert!(err.contains("explicit master passphrase"));
    }
}

#[tokio::test]
async fn bootstrap_state_reports_fail_closed_is_admin_hint_matching_rbac() {
    let dir = TempDir::new("bootstrap_rbac_hint");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;

    set_role(&state, CallerRole::Admin);
    let admin_bs = get_bootstrap_state_inner(&state).await.unwrap();
    assert!(
        admin_bs.is_admin,
        "admin caller should receive is_admin=true in BootstrapState"
    );

    set_role(&state, CallerRole::Analyst);
    let analyst_bs = get_bootstrap_state_inner(&state).await.unwrap();
    assert!(
        !analyst_bs.is_admin,
        "non-admin analyst must receive is_admin=false in BootstrapState"
    );

    // Shared DB mode with non-admin DB role and no role_override must also fail closed.
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.role_override = None;
        rbac.shared_db_mode = true;
        rbac.db_role_is_admin = false;
        rbac.admin_analysts.clear();
    }
    let shared_non_admin_bs = get_bootstrap_state_inner(&state).await.unwrap();
    assert!(
        !shared_non_admin_bs.is_admin,
        "shared DB non-admin session without override must fail closed to is_admin=false"
    );

    // Omitting `is_admin` from serialized BootstrapState must deserialize fail-closed as false.
    let mut val = serde_json::to_value(&admin_bs).unwrap();
    val.as_object_mut().unwrap().remove("is_admin");
    let parsed: soclens_core::BootstrapState = serde_json::from_value(val).unwrap();
    assert!(
        !parsed.is_admin,
        "missing is_admin field must default fail-closed to false"
    );
}

#[tokio::test]
async fn rbac_role_metadata_matches_backend_across_local_shared_and_db_allowlist_modes() {
    let dir = TempDir::new("rbac_role_meta");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    let os_owner = {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.admin_analysts.clear();
        rbac.role_override = None;
        rbac.shared_db_mode = false;
        rbac.db_session_user = None;
        rbac.db_role_is_admin = false;
        rbac.os_identity.analyst_id.clone()
    };

    // 1. Local SQLite OS owner -> (true, "admin").
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    let structured = get_structured_settings_inner(&state, None).await.unwrap();
    assert_eq!((bs.is_admin, bs.caller_role.as_str()), (true, "admin"));
    assert_eq!(
        (structured.is_admin, structured.caller_role.as_str()),
        (true, "admin")
    );

    // 2. Local SQLite manual non-owner -> (false, "analyst") and privileged write denied.
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("other_analyst".into());
        })
        .unwrap();
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    let structured = get_structured_settings_inner(&state, None).await.unwrap();
    assert_eq!((bs.is_admin, bs.caller_role.as_str()), (false, "analyst"));
    assert_eq!(
        (structured.is_admin, structured.caller_role.as_str()),
        (false, "analyst")
    );
    assert!(set_kill_switch_inner(&state, true)
        .await
        .unwrap_err()
        .contains("Permission denied"));

    // 3. Shared PostgreSQL soclens_admin -> (true, "admin").
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_session_user = Some("pg_admin".into());
        rbac.db_role_is_admin = true;
    }
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    let structured = get_structured_settings_inner(&state, None).await.unwrap();
    assert_eq!((bs.is_admin, bs.caller_role.as_str()), (true, "admin"));
    assert_eq!(
        (structured.is_admin, structured.caller_role.as_str()),
        (true, "admin")
    );

    // 4. Shared PostgreSQL analyst role (even when manual_analyst_id attempts OS-owner spoofing) -> (false, "analyst").
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = true;
        rbac.db_session_user = Some("pg_analyst".into());
        rbac.db_role_is_admin = false;
    }
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some(os_owner.clone());
        })
        .unwrap();
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    let structured = get_structured_settings_inner(&state, None).await.unwrap();
    assert_eq!((bs.is_admin, bs.caller_role.as_str()), (false, "analyst"));
    assert_eq!(
        (structured.is_admin, structured.caller_role.as_str()),
        (false, "analyst")
    );
    assert!(set_kill_switch_inner(&state, true)
        .await
        .unwrap_err()
        .contains("Permission denied"));

    // 5. Locked `soclens_admin_analysts` DB row restricts/grants admin in shared & local modes.
    set_role(&state, CallerRole::Admin);
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "soclens_admin_analysts".into(),
        "pg_allowlisted_admin".into(),
        Some("workspace".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = None;

    // 5a. Shared mode: unlisted pg_analyst remains non-admin.
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    let structured = get_structured_settings_inner(&state, None).await.unwrap();
    assert_eq!((bs.is_admin, bs.caller_role.as_str()), (false, "analyst"));
    assert_eq!(
        (structured.is_admin, structured.caller_role.as_str()),
        (false, "analyst")
    );

    // 5b. Shared mode: allowlisted pg_allowlisted_admin is granted admin, even after clearing
    // cached db_admin_rows and calling get_bootstrap_state_inner FIRST (no stale cache).
    state.rbac.lock().unwrap().db_session_user = Some("pg_allowlisted_admin".into());
    state
        .update_snapshot(|snap| {
            snap.db_admin_rows.clear();
        })
        .unwrap();
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    assert_eq!((bs.is_admin, bs.caller_role.as_str()), (true, "admin"));
    state
        .update_snapshot(|snap| {
            snap.db_admin_rows.clear();
        })
        .unwrap();
    let structured = get_structured_settings_inner(&state, None).await.unwrap();
    assert_eq!(
        (structured.is_admin, structured.caller_role.as_str()),
        (true, "admin")
    );

    // 5c. Local SQLite mode: locked allowlist excludes OS owner -> (false, "analyst"), then adding OS owner restores admin.
    {
        let mut rbac = state.rbac.lock().unwrap();
        rbac.shared_db_mode = false;
        rbac.db_session_user = None;
        rbac.db_role_is_admin = false;
    }
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = None;
        })
        .unwrap();
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    let structured = get_structured_settings_inner(&state, None).await.unwrap();
    assert_eq!((bs.is_admin, bs.caller_role.as_str()), (false, "analyst"));
    assert_eq!(
        (structured.is_admin, structured.caller_role.as_str()),
        (false, "analyst")
    );
    assert!(upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "soclens_admin_analysts".into(),
        os_owner.clone(),
        Some("workspace".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    set_role(&state, CallerRole::Admin);
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "soclens_admin_analysts".into(),
        format!("pg_allowlisted_admin,{os_owner}"),
        Some("workspace".into()),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = None;
    let bs = get_bootstrap_state_inner(&state).await.unwrap();
    let structured = get_structured_settings_inner(&state, None).await.unwrap();
    assert_eq!((bs.is_admin, bs.caller_role.as_str()), (true, "admin"));
    assert_eq!(
        (structured.is_admin, structured.caller_role.as_str()),
        (true, "admin")
    );

    // 6. Minimal StructuredSettingsPayload JSON omitting role fields fails closed to (false, "analyst").
    let minimal_structured: StructuredSettingsPayload = serde_json::from_value(serde_json::json!({
        "categories": [],
        "settings": [],
        "active_profile": "default",
        "target_profile": "default",
        "profiles": ["default"],
        "settings_path": "settings.json",
        "encryption_summary": "test",
        "db_controlled_count": 0,
        "db_backend": "sqlite",
        "user_credentials": []
    }))
    .expect("deserialize minimal StructuredSettingsPayload");
    assert!(!minimal_structured.is_admin);
    assert_eq!(minimal_structured.caller_role, "analyst");
}
