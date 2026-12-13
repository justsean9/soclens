use crate::commands::admin_settings::upsert_admin_controlled_setting_inner;
use crate::commands::field_mappings::{
    delete_provider_field_mapping_inner, list_provider_field_mappings_inner,
    upsert_provider_field_mapping_inner, LOCK_PROVIDER_FIELD_MAPPINGS_KEY,
};
use crate::commands::rbac::CallerRole;
use crate::state::AppState;
use soclens_core::UpsertProviderFieldMappingInput;
use soclens_storage::audit_repo;
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "soclens_fm_cmd_{prefix}_{}",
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

fn set_role(state: &AppState, role: CallerRole) {
    let mut rbac = state.rbac.lock().unwrap();
    rbac.role_override = Some(role);
}

#[tokio::test]
async fn analyst_can_manage_unlocked_mappings_but_cannot_lock_or_edit_locked() {
    let dir = TempDir::new("rbac_locks");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    set_role(&state, CallerRole::Analyst);

    // Analyst creates an unlocked mapping
    let created = upsert_provider_field_mapping_inner(
        &state,
        UpsertProviderFieldMappingInput {
            id: None,
            provider_id: "splunk_es".into(),
            field_path: "Tenant_Code".into(),
            display_label: "Customer FI".into(),
            target_section: "overview".into(),
            semantic_type: "tenant".into(),
            description: "Tenant code".into(),
            locked_for_analysts: false,
        },
    )
    .await
    .expect("analyst should create unlocked mapping");
    assert_eq!(created.display_label, "Customer FI");
    assert!(!created.locked_for_analysts);

    // Analyst CANNOT create a locked mapping (fail-closed)
    let err = upsert_provider_field_mapping_inner(
        &state,
        UpsertProviderFieldMappingInput {
            id: None,
            provider_id: "splunk_es".into(),
            field_path: "custom_secret".into(),
            display_label: "Locked Try".into(),
            target_section: "overview".into(),
            semantic_type: "plain".into(),
            description: String::new(),
            locked_for_analysts: true,
        },
    )
    .await
    .unwrap_err();
    assert!(err.contains("Permission denied"), "got {err}");

    // Admin locks a mapping
    set_role(&state, CallerRole::Admin);
    let admin_locked = upsert_provider_field_mapping_inner(
        &state,
        UpsertProviderFieldMappingInput {
            id: Some(created.id.clone()),
            provider_id: "splunk_es".into(),
            field_path: "Tenant_Code".into(),
            display_label: "Admin Locked FI".into(),
            target_section: "overview".into(),
            semantic_type: "tenant".into(),
            description: String::new(),
            locked_for_analysts: true,
        },
    )
    .await
    .expect("admin should lock mapping");
    assert!(admin_locked.locked_for_analysts);

    // Analyst CANNOT overwrite or delete the admin-locked mapping
    set_role(&state, CallerRole::Analyst);
    let overwrite_err = upsert_provider_field_mapping_inner(
        &state,
        UpsertProviderFieldMappingInput {
            id: None,
            provider_id: "splunk_es".into(),
            field_path: "tenant_code".into(),
            display_label: "Bypassed".into(),
            target_section: "overview".into(),
            semantic_type: "plain".into(),
            description: String::new(),
            locked_for_analysts: false,
        },
    )
    .await
    .unwrap_err();
    assert!(overwrite_err.contains("Permission denied"));

    let del_err = delete_provider_field_mapping_inner(&state, &admin_locked.id)
        .await
        .unwrap_err();
    assert!(del_err.contains("Permission denied"));

    // Verify forensic audit log recorded denied attempts
    let logs = audit_repo::list_audit_logs(&state.storage.pool, 50)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "field_mapping.upsert" && l.status == "denied"));
    assert!(logs
        .iter()
        .any(|l| l.action == "field_mapping.delete" && l.status == "denied"));
}

#[tokio::test]
async fn global_admin_lock_blocks_analysts_and_redacts_secrets() {
    let dir = TempDir::new("global_lock");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    set_role(&state, CallerRole::Admin);

    upsert_admin_controlled_setting_inner(
        &state,
        Some("default".to_string()),
        LOCK_PROVIDER_FIELD_MAPPINGS_KEY.to_string(),
        "true".to_string(),
        Some("workspace".to_string()),
        Some(false),
        Some(false),
    )
    .await
    .unwrap();

    // Analyst is blocked even when global lock row has locked_for_analysts=false
    set_role(&state, CallerRole::Analyst);
    let err = upsert_provider_field_mapping_inner(
        &state,
        UpsertProviderFieldMappingInput {
            id: None,
            provider_id: "*".into(),
            field_path: "custom.tag".into(),
            display_label: "Tag".into(),
            target_section: "overview".into(),
            semantic_type: "badge".into(),
            description: String::new(),
            locked_for_analysts: false,
        },
    )
    .await
    .unwrap_err();
    assert!(err.contains("Permission denied"));

    // Admin can still create & list, and secret canary is redacted
    set_role(&state, CallerRole::Admin);
    let canary_secret = format!("{}_{}", "ghp", "1234567890abcdefghijklmnop");
    let saved = upsert_provider_field_mapping_inner(
        &state,
        UpsertProviderFieldMappingInput {
            id: None,
            provider_id: "elastic_security".into(),
            field_path: "custom.token_note".into(),
            display_label: "Bearer canary_secret_tok_9876543210".into(),
            target_section: "custom_pinned".into(),
            semantic_type: "plain".into(),
            description: format!("Authorization: Bearer {canary_secret}"),
            locked_for_analysts: false,
        },
    )
    .await
    .unwrap();
    assert!(!saved.display_label.contains("canary_secret_tok_9876543210"));
    assert!(!saved.description.contains(&canary_secret));

    let listed = list_provider_field_mappings_inner(&state, Some("elastic_security".into()))
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
}

#[tokio::test]
async fn analyst_cannot_retarget_unlocked_mapping_onto_locked_key() {
    let dir = TempDir::new("retarget_locked");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;
    set_role(&state, CallerRole::Admin);

    let locked = upsert_provider_field_mapping_inner(
        &state,
        UpsertProviderFieldMappingInput {
            id: None,
            provider_id: "splunk_es".into(),
            field_path: "Tenant_Code".into(),
            display_label: "Locked FI".into(),
            target_section: "overview".into(),
            semantic_type: "tenant".into(),
            description: String::new(),
            locked_for_analysts: true,
        },
    )
    .await
    .unwrap();

    set_role(&state, CallerRole::Analyst);
    let unlocked = upsert_provider_field_mapping_inner(
        &state,
        UpsertProviderFieldMappingInput {
            id: None,
            provider_id: "splunk_es".into(),
            field_path: "custom_other".into(),
            display_label: "Other".into(),
            target_section: "overview".into(),
            semantic_type: "plain".into(),
            description: String::new(),
            locked_for_analysts: false,
        },
    )
    .await
    .unwrap();

    let err = upsert_provider_field_mapping_inner(
        &state,
        UpsertProviderFieldMappingInput {
            id: Some(unlocked.id.clone()),
            provider_id: "splunk_es".into(),
            field_path: locked.field_path.clone(),
            display_label: "Hijacked".into(),
            target_section: "overview".into(),
            semantic_type: "plain".into(),
            description: String::new(),
            locked_for_analysts: false,
        },
    )
    .await
    .unwrap_err();
    assert!(err.contains("Permission denied"), "got {err}");
}
