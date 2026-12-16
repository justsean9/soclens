//! Negative security tests and runtime IPC tests for Saved Commands.

use crate::auth_state::AuthPhase;
use crate::commands::rbac::CallerRole;
use crate::commands::saved_commands::{
    delete_saved_command_inner, list_saved_commands_inner, record_saved_command_use_inner,
    save_saved_command_inner,
};
use crate::commands::test_support::{
    build_mock_tauri_app, invoke_ipc, set_analyst, set_role, TestWorkspace,
};
use crate::state::AppState;
use serde_json::json;
use soclens_core::{SaveSavedCommandInput, SavedCommandScope};
use soclens_storage::audit_repo;

fn personal_input(title: &str, template: &str) -> SaveSavedCommandInput {
    SaveSavedCommandInput {
        id: None,
        title: title.to_string(),
        description: "Routine threat hunt".to_string(),
        prompt_template: template.to_string(),
        category: "hunt".to_string(),
        scope: SavedCommandScope::Personal,
        default_persona_id: Some("deep_threat_hunter".to_string()),
        default_lookback: Some("-24h".to_string()),
        sort_order: None,
    }
}

async fn setup_state(name: &str, analyst: &str, role: CallerRole) -> (TestWorkspace, AppState) {
    let ws = TestWorkspace::new(name);
    let state = ws.state().await;
    set_analyst(&state, analyst);
    set_role(&state, role);
    (ws, state)
}

#[tokio::test]
async fn saved_commands_lock_gate_denies_all_four_commands_when_locked() {
    let (_ws, state) = setup_state("sc_lock", "alice", CallerRole::Admin).await;
    state.auth.lock().unwrap().phase = AuthPhase::Locked;

    let list_err = list_saved_commands_inner(&state).await.unwrap_err();
    assert!(list_err.to_ascii_lowercase().contains("locked"));

    let save_err = save_saved_command_inner(&state, personal_input("Hunt", "Check {{host}}"))
        .await
        .unwrap_err();
    assert!(save_err.to_ascii_lowercase().contains("locked"));

    let del_err = delete_saved_command_inner(&state, "cmd_builtin_triage_high".into())
        .await
        .unwrap_err();
    assert!(del_err.to_ascii_lowercase().contains("locked"));

    let use_err = record_saved_command_use_inner(&state, "cmd_builtin_triage_high".into())
        .await
        .unwrap_err();
    assert!(use_err.to_ascii_lowercase().contains("locked"));
}

#[tokio::test]
async fn saved_commands_blocks_cross_analyst_personal_idor_and_writes_denied_audit() {
    let (_ws, state) = setup_state("sc_idor", "alice", CallerRole::Analyst).await;

    let alice_cmd = save_saved_command_inner(
        &state,
        personal_input("Alice Hunt", "Pivot on {{host}} in Splunk"),
    )
    .await
    .expect("alice saves personal command");
    assert_eq!(alice_cmd.owner, "alice");
    assert_eq!(alice_cmd.scope, SavedCommandScope::Personal);

    // Switch identity to bob (non-admin analyst)
    set_analyst(&state, "bob");
    let bob_list = list_saved_commands_inner(&state).await.unwrap();
    assert!(
        !bob_list.iter().any(|c| c.id == alice_cmd.id),
        "bob must not see alice's personal command"
    );

    // Bob cannot edit alice's personal command
    let mut tamper = personal_input("Hijacked", "Exfil data");
    tamper.id = Some(alice_cmd.id.clone());
    let edit_err = save_saved_command_inner(&state, tamper).await.unwrap_err();
    assert!(edit_err.contains("Permission denied"));

    // Bob cannot delete alice's personal command
    let del_err = delete_saved_command_inner(&state, alice_cmd.id.clone())
        .await
        .unwrap_err();
    assert!(del_err.contains("Permission denied"));

    // Bob cannot record use on alice's personal command
    let use_err = record_saved_command_use_inner(&state, alice_cmd.id.clone())
        .await
        .unwrap_err();
    assert!(use_err.contains("Permission denied"));

    // Even admin cannot hijack another analyst's personal command via personal scope IDOR
    set_role(&state, CallerRole::Admin);
    let admin_del_err = delete_saved_command_inner(&state, alice_cmd.id.clone())
        .await
        .unwrap_err();
    assert!(admin_del_err.contains("Permission denied"));

    let logs = audit_repo::list_audit_logs(&state.pool(), 20)
        .await
        .unwrap();
    assert!(
        logs.iter()
            .filter(|l| l.status == "denied" && l.target == alice_cmd.id)
            .count()
            >= 2,
        "expected denied forensic audit logs for cross-analyst IDOR"
    );
}

#[tokio::test]
async fn saved_commands_enforces_admin_rbac_for_shared_and_builtin_commands() {
    let (_ws, state) = setup_state("sc_rbac", "analyst.t1", CallerRole::Analyst).await;

    // 1. Non-admin cannot create shared command
    let mut shared = personal_input("Team Playbook", "Run triage on {{tenant}}");
    shared.scope = SavedCommandScope::Shared;
    let create_err = save_saved_command_inner(&state, shared.clone())
        .await
        .unwrap_err();
    assert!(create_err.contains("Permission denied"));

    // 2. Non-admin cannot promote own personal command to shared
    let own = save_saved_command_inner(&state, personal_input("My Hunt", "Search {{host}}"))
        .await
        .unwrap();
    let mut promote = personal_input("My Hunt", "Search {{host}}");
    promote.id = Some(own.id.clone());
    promote.scope = SavedCommandScope::Shared;
    let promote_err = save_saved_command_inner(&state, promote).await.unwrap_err();
    assert!(promote_err.contains("Permission denied"));

    // 3. Non-admin cannot edit or delete built-in seeded command
    let mut edit_builtin = personal_input("Tampered Builtin", "Malicious prompt");
    edit_builtin.id = Some("cmd_builtin_triage_high".into());
    edit_builtin.scope = SavedCommandScope::Shared;
    assert!(save_saved_command_inner(&state, edit_builtin)
        .await
        .unwrap_err()
        .contains("Permission denied"));
    assert!(
        delete_saved_command_inner(&state, "cmd_builtin_triage_high".into())
            .await
            .unwrap_err()
            .contains("Permission denied")
    );

    // 4. Admin can create, edit, and delete shared commands; non-admin still cannot edit/delete them
    set_role(&state, CallerRole::Admin);
    let team_cmd = save_saved_command_inner(&state, shared)
        .await
        .expect("admin creates shared command");
    assert_eq!(team_cmd.scope, SavedCommandScope::Shared);

    set_role(&state, CallerRole::Analyst);
    let mut non_admin_edit = personal_input("Edited Team", "Changed");
    non_admin_edit.id = Some(team_cmd.id.clone());
    non_admin_edit.scope = SavedCommandScope::Shared;
    assert!(save_saved_command_inner(&state, non_admin_edit)
        .await
        .unwrap_err()
        .contains("Permission denied"));
    assert!(delete_saved_command_inner(&state, team_cmd.id.clone())
        .await
        .unwrap_err()
        .contains("Permission denied"));

    // 5. Admin can update and delete shared command; demoting built-in to personal is rejected
    set_role(&state, CallerRole::Admin);
    let mut demote_builtin = personal_input("Triage High", "/triage {{tenant}}");
    demote_builtin.id = Some("cmd_builtin_triage_high".into());
    demote_builtin.scope = SavedCommandScope::Personal;
    assert!(save_saved_command_inner(&state, demote_builtin)
        .await
        .unwrap_err()
        .contains("built-in"));

    delete_saved_command_inner(&state, team_cmd.id.clone())
        .await
        .expect("admin deletes shared command");

    let logs = audit_repo::list_audit_logs(&state.pool(), 50)
        .await
        .unwrap();
    assert!(logs.iter().any(|l| l.status == "denied"));
    assert!(logs.iter().any(|l| l.action == "create_saved_command"
        && l.target == team_cmd.id
        && l.status == "ok"));
    assert!(logs.iter().any(|l| l.action == "delete_saved_command"
        && l.target == team_cmd.id
        && l.status == "ok"));
}

#[tokio::test]
async fn saved_commands_redacts_secrets_and_rejects_invisible_unicode_and_bad_bounds() {
    let (_ws, state) = setup_state("sc_hygiene", "alice", CallerRole::Analyst).await;

    // 1. Secrets in title, description, and prompt_template are redacted before persistence
    let secret_tok = format!("{}_{}", "ghp", "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890");
    let aws_key = format!("{}{}", "AKIA", "1234567890ABCDEF");
    let mut with_secrets = personal_input(
        &format!("Hunt {secret_tok}"),
        &format!("Query logs for {aws_key} and Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abcdefghijklmnopqrstuvwxyz12345"),
    );
    with_secrets.description = format!("Uses token {secret_tok}");

    let saved = save_saved_command_inner(&state, with_secrets)
        .await
        .expect("secret-redacted save succeeds");
    assert!(!saved.title.contains(&secret_tok));
    assert!(!saved.description.contains(&secret_tok));
    assert!(!saved.prompt_template.contains(&aws_key));
    assert!(!saved.prompt_template.contains("eyJhbGciOi"));

    // Verify forensic audit logs also contain zero raw secrets
    let logs = audit_repo::list_audit_logs(&state.pool(), 20)
        .await
        .unwrap();
    for log in &logs {
        assert!(!log.detail.contains(&secret_tok));
        assert!(!log.detail.contains(&aws_key));
    }

    // 2. Invisible Unicode & BiDi override rejection across fields
    for bad_ch in [
        '\u{200B}',
        '\u{200D}',
        '\u{2060}',
        '\u{FEFF}',
        '\u{202E}',
        '\u{2066}',
        '\u{E0001}',
    ] {
        let mut bad_title = personal_input(&format!("Safe{bad_ch}Title"), "Valid prompt");
        assert!(save_saved_command_inner(&state, bad_title.clone())
            .await
            .is_err());

        bad_title.title = "Safe Title".into();
        bad_title.description = format!("Desc{bad_ch}hidden");
        assert!(save_saved_command_inner(&state, bad_title.clone())
            .await
            .is_err());

        bad_title.description = "Clean desc".into();
        bad_title.prompt_template = format!("Prompt{bad_ch}injected");
        assert!(save_saved_command_inner(&state, bad_title.clone())
            .await
            .is_err());

        bad_title.prompt_template = "Clean prompt".into();
        bad_title.category = format!("hunt{bad_ch}");
        assert!(save_saved_command_inner(&state, bad_title).await.is_err());
    }

    // 3. Length & allowlist bounds
    assert!(
        save_saved_command_inner(&state, personal_input("", "valid"))
            .await
            .is_err()
    );
    assert!(
        save_saved_command_inner(&state, personal_input(&"A".repeat(81), "valid"))
            .await
            .is_err()
    );
    let mut long_desc = personal_input("Valid", "valid");
    long_desc.description = "D".repeat(281);
    assert!(save_saved_command_inner(&state, long_desc).await.is_err());
    assert!(
        save_saved_command_inner(&state, personal_input("Valid", ""))
            .await
            .is_err()
    );
    assert!(
        save_saved_command_inner(&state, personal_input("Valid", &"P".repeat(8_193)))
            .await
            .is_err()
    );

    let mut bad_cat = personal_input("Valid", "valid");
    bad_cat.category = "exfil".into();
    assert!(save_saved_command_inner(&state, bad_cat).await.is_err());

    let mut bad_lb = personal_input("Valid", "valid");
    bad_lb.default_lookback = Some("-999d".into());
    assert!(save_saved_command_inner(&state, bad_lb).await.is_err());
}

#[tokio::test]
async fn saved_commands_enforces_count_cap_and_emits_sync_events() {
    let (_ws, state) = setup_state("sc_cap", "alice", CallerRole::Analyst).await;
    let mut rx = state.events_tx.subscribe();

    for i in 0..100 {
        save_saved_command_inner(
            &state,
            personal_input(&format!("Cmd {i}"), &format!("Hunt #{i}")),
        )
        .await
        .expect("within 100 personal cap");
    }

    let evt = rx.try_recv().expect("saved_commands_updated sync event");
    assert_eq!(evt.event_type, "saved_commands_updated");
    assert_eq!(evt.scope_type, "saved_command");

    let over_err = save_saved_command_inner(&state, personal_input("Cmd 101", "Over limit"))
        .await
        .unwrap_err();
    assert!(over_err.contains("100"));
}

#[test]
fn saved_commands_tauri_ipc_runtime_roundtrip() {
    let ws = TestWorkspace::new("sc_ipc_rt");
    let state = tauri::async_runtime::block_on(ws.state());
    set_analyst(&state, "alice.ipc");
    set_role(&state, CallerRole::Admin);

    let (_app, webview) = build_mock_tauri_app(state);

    let listed =
        invoke_ipc(&webview, "list_saved_commands", json!({})).expect("list_saved_commands IPC");
    assert_eq!(listed.as_array().unwrap().len(), 6);

    let created = invoke_ipc(
        &webview,
        "save_saved_command",
        json!({
            "input": {
                "title": "IPC Hunt",
                "description": "Round-trip check",
                "prompt_template": "Search {{host}} for suspicious scheduled tasks",
                "category": "hunt",
                "scope": "personal",
                "default_persona_id": "deep_threat_hunter",
                "default_lookback": "-24h"
            }
        }),
    )
    .expect("save_saved_command IPC");
    let cmd_id = created["id"].as_str().expect("id");

    invoke_ipc(
        &webview,
        "record_saved_command_use",
        json!({ "commandId": cmd_id }),
    )
    .expect("record_saved_command_use IPC");

    let after_use = invoke_ipc(&webview, "list_saved_commands", json!({})).unwrap();
    let found = after_use
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == cmd_id)
        .expect("created command listed");
    assert_eq!(found["use_count"], 1);

    invoke_ipc(
        &webview,
        "delete_saved_command",
        json!({ "commandId": cmd_id }),
    )
    .expect("delete_saved_command IPC");
}
