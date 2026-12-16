use soclens_ai::learning::{detect_unmapped_fields, strip_speculative_recommendations};
use soclens_ai::orchestrator::{execute_dual_chat_turn, ChatTurnParams, KillSwitchController};
use soclens_core::{AIPolicyConfig, ConnectorSettings};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{channels_repo, StorageEngine};
use std::collections::HashMap;
use tempfile::TempDir;

#[tokio::test]
async fn dual_chat_parity_and_kill_switch_work_across_both_scopes() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("ai.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();

    // Channel scope (/sigma slash command)
    let msg1 = execute_dual_chat_turn(
        &engine,
        &ks,
        ChatTurnParams {
            scope_type: "channel".into(),
            scope_id: "ch_general_hunt".into(),
            sub_id: "default".into(),
            analyst: "alice".into(),
            tenant_id: "contoso-prod".into(),
            prompt: "/sigma".into(),
            persona_system_prompt: "You are a SOC analyst".into(),
            settings: ConnectorSettings {
                custom_fields: HashMap::from([("splunk_enabled".into(), "true".into())]),
                ..Default::default()
            },
            secrets: HashMap::new(),
            policy: AIPolicyConfig::default(),
            sigma_profile: SigmaConversionProfile::default(),
            provider_override: None,
            model_override: None,
            reasoning_effort: None,
            enable_tools: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(msg1.sigma_card.is_some());

    // Queue Alert scope
    let msg2 = execute_dual_chat_turn(
        &engine,
        &ks,
        ChatTurnParams {
            scope_type: "queue".into(),
            scope_id: "alert_demo_1".into(),
            sub_id: "thr_primary".into(),
            analyst: "alice".into(),
            tenant_id: "contoso-prod".into(),
            prompt: "/spl index=main | stats count by host".into(),
            persona_system_prompt: "You are a SOC analyst".into(),
            settings: ConnectorSettings {
                custom_fields: HashMap::from([("splunk_enabled".into(), "true".into())]),
                ..Default::default()
            },
            secrets: HashMap::new(),
            policy: AIPolicyConfig::default(),
            sigma_profile: SigmaConversionProfile::default(),
            provider_override: None,
            model_override: None,
            reasoning_effort: None,
            enable_tools: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(msg2.content.contains("PASSED"));

    let ch_msgs =
        channels_repo::list_chat_messages(&engine.pool, "channel", "ch_general_hunt", "default")
            .await
            .unwrap();
    let q_msgs =
        channels_repo::list_chat_messages(&engine.pool, "queue", "alert_demo_1", "thr_primary")
            .await
            .unwrap();
    assert_eq!(ch_msgs.len(), 2);
    assert_eq!(q_msgs.len(), 2);

    // Engage Kill Switch and verify immediate halt
    ks.set_engaged(true);
    let blocked = execute_dual_chat_turn(
        &engine,
        &ks,
        ChatTurnParams {
            scope_type: "channel".into(),
            scope_id: "ch_general_hunt".into(),
            sub_id: "default".into(),
            analyst: "alice".into(),
            tenant_id: "global".into(),
            prompt: "hello".into(),
            persona_system_prompt: String::new(),
            settings: ConnectorSettings::default(),
            secrets: HashMap::new(),
            policy: AIPolicyConfig::default(),
            sigma_profile: SigmaConversionProfile::default(),
            provider_override: None,
            model_override: None,
            reasoning_effort: None,
            enable_tools: true,
            ..Default::default()
        },
    )
    .await;
    assert!(blocked.is_err());

    // Verify learning helpers
    let cleaned =
        strip_speculative_recommendations("Observed Nessus scan.\nVerification Check: check logs");
    assert_eq!(cleaned, "Observed Nessus scan.");
    let unmapped =
        detect_unmapped_fields(&["customer_code".into(), "host".into()], &["tenant".into()]);
    assert_eq!(unmapped, vec!["customer_code".to_string()]);
}
