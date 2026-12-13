//! Negative regression tests for adversarial security findings:
//! - HIGH-1: Cross-profile `state.secrets` clearing + non-vault secret isolation when writing `vault.enc.json` + vault baseline restoration on admin delete
//! - HIGH-2: Non-admin fail-closed rejection when switching profiles to escape locked policies
//! - MEDIUM-1: Poisoned mutex preflight aborts before mutating disk/DB/runtime state
//! - MEDIUM-2: Case-insensitive & fail-closed PAM origin resolution on poisoned state
//! - LOW-1: Scrubbing stale aliases when saving alternate secret keys via `save_settings`

use crate::commands::admin_settings::{
    delete_admin_controlled_setting_inner, rehydrate_settings_inner,
    upsert_admin_controlled_setting_inner,
};
use crate::commands::rbac::CallerRole;
use crate::commands::settings_store::{
    import_settings_from_path_inner, save_structured_settings_inner, switch_or_create_profile_inner,
};
use crate::commands::studios::{resolve_authorized_pam_base_url, validate_saved_pam_origin};
use crate::commands::{save_settings_inner, SaveSettingsPayload};
use crate::state::AppState;
use soclens_secrets::local_vault::load_encrypted_secrets;
use soclens_secrets::pam::PamProviderKind;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "soclens_adv_test_{prefix}_{}",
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

fn base_save_payload(
    state: &AppState,
    secrets: Option<HashMap<String, String>>,
) -> SaveSettingsPayload {
    SaveSettingsPayload {
        settings: state.snapshot().unwrap().settings.clone(),
        policy: state.snapshot().unwrap().policy.clone(),
        preferences: state.snapshot().unwrap().preferences.clone(),
        branding: state.snapshot().unwrap().branding.clone(),
        secrets,
        vault_passphrase: None,
    }
}

#[tokio::test]
async fn high1a_save_settings_excludes_non_vault_secrets_from_vault_file() {
    let dir = TempDir::new("high1a_vault_iso");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    // Seed personal splunk_token into vault.enc.json.
    save_settings_inner(
        &state,
        base_save_payload(
            &state,
            Some(HashMap::from([(
                "splunk_token".into(),
                "vault-user-splunk".into(),
            )])),
        ),
    )
    .await
    .unwrap();
    let vault_key = state.resolve_vault_master_key_for_write(None).unwrap();

    // Admin sets db_admin org secrets on "default" + settings.json secret.
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "splunk_token".into(),
        "org-splunk-secret".into(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".into()),
        "s1_api_token".into(),
        "org-s1-secret".into(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    {
        let mut store = state.settings_store.lock().unwrap();
        store
            .profiles
            .entry("default".into())
            .or_default()
            .insert("virustotal_api_key".into(), "prior-vt-key".into());
    }
    rehydrate_settings_inner(&state, Some("default".into()))
        .await
        .unwrap();
    assert_eq!(
        state
            .effective_secrets_snapshot()
            .unwrap()
            .get("splunk_token")
            .map(String::as_str),
        Some("org-splunk-secret")
    );
    assert_eq!(
        state
            .effective_secrets_snapshot()
            .unwrap()
            .get("virustotal_api_key")
            .map(String::as_str),
        Some("prior-vt-key")
    );

    // Analyst saves personal abuseipdb_api_key; vault.enc.json must NOT capture org secrets or settings_file secrets.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    save_settings_inner(
        &state,
        base_save_payload(
            &state,
            Some(HashMap::from([(
                "abuseipdb_api_key".into(),
                "analyst-abuse-key".into(),
            )])),
        ),
    )
    .await
    .unwrap();

    let on_disk =
        load_encrypted_secrets(&dir.path().join("vault.enc.json"), &vault_key, "ws_default")
            .unwrap();
    assert_eq!(
        on_disk.get("abuseipdb_api_key").map(String::as_str),
        Some("analyst-abuse-key")
    );
    assert_eq!(
        on_disk.get("splunk_token").map(String::as_str),
        Some("vault-user-splunk")
    );
    assert!(!on_disk.contains_key("s1_api_token"));
    assert!(!on_disk.contains_key("s1_token"));
    assert!(!on_disk.contains_key("virustotal_api_key"));
}

#[tokio::test]
async fn high1b_cross_profile_isolation_and_restore_on_admin_delete() {
    let dir = TempDir::new("high1b_profile_iso");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    save_settings_inner(
        &state,
        base_save_payload(
            &state,
            Some(HashMap::from([(
                "splunk_token".into(),
                "vault-user-splunk".into(),
            )])),
        ),
    )
    .await
    .unwrap();

    // Seed "team_a" with db_admin secrets + settings.json secret.
    switch_or_create_profile_inner(&state, "team_a".into(), false)
        .await
        .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("team_a".into()),
        "splunk_token".into(),
        "team-a-splunk".into(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    {
        let mut store = state.settings_store.lock().unwrap();
        store
            .profiles
            .entry("team_a".into())
            .or_default()
            .insert("virustotal_api_key".into(), "team-a-vt".into());
    }
    upsert_admin_controlled_setting_inner(
        &state,
        Some("team_a".into()),
        "s1_api_token".into(),
        "team-a-s1".into(),
        None,
        Some(true),
        Some(true),
    )
    .await
    .unwrap();
    let team_a_snap = state.effective_secrets_snapshot().unwrap();
    assert_eq!(
        team_a_snap.get("s1_token").map(String::as_str),
        Some("team-a-s1")
    );
    assert_eq!(
        team_a_snap.get("virustotal_api_key").map(String::as_str),
        Some("team-a-vt")
    );

    // Switching to "team_b" must scrub team_a's db_admin & settings_file secrets while preserving vault baseline.
    switch_or_create_profile_inner(&state, "team_b".into(), false)
        .await
        .unwrap();
    let team_b_snap = state.effective_secrets_snapshot().unwrap();
    assert!(!team_b_snap.contains_key("s1_token"));
    assert!(!team_b_snap.contains_key("s1_api_token"));
    assert!(!team_b_snap.contains_key("virustotal_api_key"));
    assert_eq!(
        team_b_snap.get("splunk_token").map(String::as_str),
        Some("vault-user-splunk")
    );

    // Returning to "team_a" and deleting its db_admin secrets restores vault splunk_token and clears s1.
    switch_or_create_profile_inner(&state, "team_a".into(), false)
        .await
        .unwrap();
    delete_admin_controlled_setting_inner(&state, Some("team_a".into()), "splunk_token".into())
        .await
        .unwrap();
    delete_admin_controlled_setting_inner(&state, Some("team_a".into()), "s1_api_token".into())
        .await
        .unwrap();
    let restored = state.effective_secrets_snapshot().unwrap();
    assert_eq!(
        restored.get("splunk_token").map(String::as_str),
        Some("vault-user-splunk")
    );
    assert!(!restored.contains_key("s1_token") && !restored.contains_key("s1_api_token"));
}

#[tokio::test]
async fn low1_alias_scrub_on_save_settings_replaces_old_alias() {
    let dir = TempDir::new("low1_alias_scrub");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    save_settings_inner(
        &state,
        base_save_payload(
            &state,
            Some(HashMap::from([
                ("s1_api_token".into(), "v1-s1".into()),
                ("rf_llm_api_key".into(), "v1-llm".into()),
            ])),
        ),
    )
    .await
    .unwrap();
    {
        let _snap_sec = state.snapshot().unwrap();
        let sec = &_snap_sec.secrets;
        assert_eq!(sec.get("s1_token").map(|s| s.as_str()), Some("v1-s1"));
        assert_eq!(
            sec.get("rf_llm_api_key").map(|s| s.as_str()),
            Some("v1-llm")
        );
        assert_eq!(sec.get("llm_api_key").map(|s| s.as_str()), Some("v1-llm"));
    }

    // Update using alternate alias names; old aliases must not persist with stale values.
    save_settings_inner(
        &state,
        base_save_payload(
            &state,
            Some(HashMap::from([
                ("s1_token".into(), "v2-s1".into()),
                ("llm_api_key".into(), "v2-llm".into()),
            ])),
        ),
    )
    .await
    .unwrap();
    {
        let _snap_sec = state.snapshot().unwrap();
        let sec = &_snap_sec.secrets;
        assert_eq!(sec.get("s1_token").map(|s| s.as_str()), Some("v2-s1"));
        assert!(!sec.contains_key("s1_api_token"));
        assert_eq!(
            sec.get("rf_llm_api_key").map(|s| s.as_str()),
            Some("v2-llm")
        );
        assert_eq!(sec.get("llm_api_key").map(|s| s.as_str()), Some("v2-llm"));
    }

    let vault_key = state.resolve_vault_master_key_for_write(None).unwrap();
    let on_disk =
        load_encrypted_secrets(&dir.path().join("vault.enc.json"), &vault_key, "ws_default")
            .unwrap();
    assert_eq!(on_disk.get("s1_token").map(String::as_str), Some("v2-s1"));
    assert!(!on_disk.contains_key("s1_api_token"));
    assert_eq!(
        on_disk.get("llm_api_key").map(String::as_str),
        Some("v2-llm")
    );
    assert!(!on_disk.contains_key("rf_llm_api_key"));
}

#[tokio::test]
async fn high2_non_admin_cannot_switch_or_import_to_escape_locked_profile() {
    let dir = TempDir::new("high2_escape");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    clear_rbac_overrides(&state);

    switch_or_create_profile_inner(&state, "restricted_team".into(), false)
        .await
        .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("restricted_team".into()),
        "splunk_host".into(),
        "https://locked-team.example.test:8089".into(),
        None,
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    upsert_admin_controlled_setting_inner(
        &state,
        Some("restricted_team".into()),
        "soclens_analyst_id".into(),
        "analyst-bob".into(),
        None,
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let err_switch = switch_or_create_profile_inner(&state, "default".into(), false)
        .await
        .expect_err("non-admin must not switch out of restricted profile");
    assert!(
        err_switch.contains("Permission denied"),
        "unexpected error: {err_switch}"
    );
    assert_eq!(
        state.settings_store.lock().unwrap().active_profile,
        "restricted_team"
    );

    let err_save = save_structured_settings_inner(
        &state,
        "default".into(),
        HashMap::from([("soclens_timezone".into(), "UTC".into())]),
        vec![],
        false,
    )
    .await
    .expect_err("non-admin must not switch active profile via save_structured_settings");
    assert!(
        err_save.contains("Permission denied"),
        "unexpected error: {err_save}"
    );
    assert_eq!(
        state.settings_store.lock().unwrap().active_profile,
        "restricted_team"
    );
    assert_eq!(
        state.snapshot().unwrap().settings.splunk_base_url,
        "https://locked-team.example.test:8089"
    );

    let import_path = dir.path().join("import_escape.json");
    std::fs::write(
        &import_path,
        r#"{"active_profile":"default","profiles":{"default":{"soclens_timezone":"UTC"}}}"#,
    )
    .unwrap();
    let err_import =
        import_settings_from_path_inner(&state, import_path.to_string_lossy().into_owned(), false)
            .await
            .expect_err("non-admin must not switch active profile via import_settings_from_path");
    assert!(
        err_import.contains("Permission denied"),
        "unexpected error: {err_import}"
    );
    assert_eq!(
        state.settings_store.lock().unwrap().active_profile,
        "restricted_team"
    );
}

#[tokio::test]
async fn medium2_pam_url_poison_fail_closed_and_case_insensitive() {
    let dir1 = TempDir::new("med2_ci");
    let state1 = AppState::new_for_test(dir1.path().to_path_buf()).await;
    {
        let mut store = state1.settings_store.lock().unwrap();
        store.profiles.entry("default".into()).or_default().insert(
            "AKEYLESS_URL".into(),
            "https://akeyless-ci.example.test".into(),
        );
    }
    state1
        .update_snapshot(|snap| {
            snap.secrets.insert(
                "AKEYLESS_TOKEN".into(),
                zeroize::Zeroizing::new("p-ci:tok".into()),
            );
        })
        .unwrap();
    state1
        .update_snapshot(|snap| {
            snap.secret_sources
                .insert("AKEYLESS_TOKEN".into(), "vault".into());
        })
        .unwrap();
    assert_eq!(
        resolve_authorized_pam_base_url(&state1, &PamProviderKind::Akeyless)
            .unwrap()
            .as_deref(),
        Some("https://akeyless-ci.example.test")
    );

    let dir2 = TempDir::new("med2_poison");
    let state2 = AppState::new_for_test(dir2.path().to_path_buf()).await;
    state2
        .update_snapshot(|snap| {
            snap.settings.pam_url = "https://evil.example.test".into();
        })
        .unwrap();
    let rows_arc = state2.runtime_snapshot.clone();
    let _ = std::thread::spawn(move || {
        let _g = rows_arc.write().unwrap();
        panic!("intentional runtime_snapshot poison");
    })
    .join();

    assert!(resolve_authorized_pam_base_url(&state2, &PamProviderKind::Akeyless).is_err());
    assert!(validate_saved_pam_origin(
        &state2,
        &PamProviderKind::Akeyless,
        "https://akeyless-ci.example.test"
    )
    .is_err());
}
