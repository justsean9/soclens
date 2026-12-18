use chrono::Utc;
use soclens_ai::naming::{generate_chat_title, is_generic_placeholder_title, slugify_title};
use soclens_ai::orchestrator::{
    check_tool_allowed, execute_dual_chat_turn, execute_dual_chat_turn_with_tools,
    resolve_effective_llm_request_with_tools, ChatTurnParams, KillSwitchController,
};
use soclens_ai::AiError;
use soclens_core::{
    AIPolicyConfig, AlertTriageThread, Channel, ChannelKind, ChatToolConfig, ConnectorSettings,
    ShareScope,
};
use soclens_sigma::SigmaConversionProfile;
use soclens_storage::{channels_repo, queue_repo, StorageEngine};
use std::collections::HashMap;
use tempfile::TempDir;

fn base_params(scope_type: &str, scope_id: &str, sub_id: &str, prompt: &str) -> ChatTurnParams {
    ChatTurnParams {
        scope_type: scope_type.into(),
        scope_id: scope_id.into(),
        sub_id: sub_id.into(),
        analyst: "alice".into(),
        tenant_id: "contoso-prod".into(),
        prompt: prompt.into(),
        persona_system_prompt: "You are a Tier-2 SOC Investigator.".into(),
        settings: ConnectorSettings {
            llm_provider: "openai".into(),
            llm_model: "gpt-4o-mini".into(),
            custom_fields: HashMap::from([
                ("osint_enabled".into(), "true".into()),
                ("splunk_enabled".into(), "true".into()),
            ]),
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
    }
}

fn make_channel(id: &str, name: &str, title_locked: bool) -> Channel {
    let now = Utc::now();
    Channel {
        id: id.into(),
        workspace_id: "ws_default".into(),
        slug: slugify_title(name),
        name: name.into(),
        kind: ChannelKind::HuntChannel,
        is_shared: true,
        share_scope: ShareScope::Team,
        shared_with: Vec::new(),
        group_id: None,
        sort_order: 10,
        is_pinned: false,
        auto_named: false,
        title_locked,
        tool_config: ChatToolConfig::default(),
        owner: "alice".into(),
        topic: "Threat hunt".into(),
        persona_id: None,
        unread_count: 0,
        created_at: now,
        updated_at: now,
    }
}

#[test]
fn naming_engine_handles_redaction_commands_iocs_and_placeholders() {
    assert!(is_generic_placeholder_title(""));
    assert!(is_generic_placeholder_title("New Chat"));
    assert!(is_generic_placeholder_title("new hunt"));
    assert!(is_generic_placeholder_title("Untitled"));
    assert!(is_generic_placeholder_title("Hunt Thread #3"));
    assert!(is_generic_placeholder_title("IOC Pivot #12"));
    assert!(is_generic_placeholder_title("Triage Thread #1"));
    assert!(!is_generic_placeholder_title("Contoso PowerShell Hunt"));
    assert!(!is_generic_placeholder_title("general-hunt"));

    // Secret redaction before title derivation
    let synthetic_key = format!("{}{}", "sk-proj-", "abcdefghijklmnop123456");
    let secret_prompt =
        format!("Investigate Bearer super_secret_token_1234567890abcd and {synthetic_key}");
    let secret_title = generate_chat_title(&secret_prompt);
    assert!(!secret_title.contains("super_secret_token_1234567890abcd"));
    assert!(!secret_title.contains(&synthetic_key));
    assert!(secret_title.chars().count() <= 48);

    // Sweep window prefix stripped
    let sweep_title = generate_chat_title(
        "[Sweep Window: last 7d] PowerShell encoded command beacon to 203.0.113.88",
    );
    assert!(!sweep_title.contains("Sweep Window"));
    assert!(sweep_title.contains("203.0.113.88"));
    assert!(sweep_title.starts_with("PowerShell:"));
    assert!(sweep_title.chars().count() <= 48);

    // Slash commands
    let sigma_title = generate_chat_title(
        "/sigma\ntitle: Suspicious LSASS MiniDump\nlogsource:\n  category: process_creation",
    );
    assert_eq!(sigma_title, "Sigma: Suspicious LSASS MiniDump");

    // Multi-byte UTF-8 crossing byte index 6 must not panic
    let utf8_sigma_title =
        generate_chat_title("/sigma\nrule:🔥\ntitle: Suspicious Encoded Command");
    assert_eq!(utf8_sigma_title, "Sigma: Suspicious Encoded Command");

    assert_eq!(generate_chat_title("/sigma"), "Sigma Rule Conversion");
    assert_eq!(
        generate_chat_title("/lookup hxxps://bad[.]example/c2"),
        "OSINT: https://bad.example/c2"
    );
    assert_eq!(
        generate_chat_title("/spl index=security sourcetype=WinEventLog | stats count by host"),
        "SPL: index=security sourcetype=WinEventLog |"
    );
    assert_eq!(
        generate_chat_title("/learn Nessus scanner runs nightly from 198.51.100.10"),
        "Knowledge: Nessus scanner runs nightly from"
    );

    // Natural language fallback + length ceiling
    let nl_title = generate_chat_title(
        "Can you please investigate unusual Kerberoasting activity against domain controllers?",
    );
    assert!(!nl_title.to_lowercase().contains("can you"));
    assert!(nl_title.contains("Kerberoasting"));
    assert!(nl_title.chars().count() <= 48);

    assert_eq!(generate_chat_title("   "), "SOC Investigation");
    assert_eq!(slugify_title("Sigma: LSASS Dump!"), "sigma-lsass-dump");
}

#[tokio::test]
async fn auto_naming_runs_once_on_first_message_and_respects_title_locks() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("ai_naming.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let mut rx = engine.events_tx.subscribe();

    // 1. Unlocked channel gets auto-named on first message
    channels_repo::upsert_channel(
        &engine.pool,
        &make_channel("ch_unlocked", "New Hunt", false),
    )
    .await
    .unwrap();

    execute_dual_chat_turn(
        &engine,
        &ks,
        base_params("channel", "ch_unlocked", "default", "/lookup 203.0.113.88"),
    )
    .await
    .unwrap();

    let ch = channels_repo::get_channel(&engine.pool, "ch_unlocked")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ch.name, "OSINT: 203.0.113.88");
    assert!(ch.auto_named);
    assert!(!ch.title_locked);

    // Verify channel_updated event emitted
    let mut saw_channel_updated = false;
    while let Ok(evt) = rx.try_recv() {
        if evt.event_type == "channel_updated" && evt.scope_id == "ch_unlocked" {
            saw_channel_updated = true;
        }
    }
    assert!(saw_channel_updated);

    // Second message does NOT overwrite auto-named channel
    execute_dual_chat_turn(
        &engine,
        &ks,
        base_params(
            "channel",
            "ch_unlocked",
            "default",
            "/spl index=main | stats count",
        ),
    )
    .await
    .unwrap();
    let ch_after = channels_repo::get_channel(&engine.pool, "ch_unlocked")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ch_after.name, "OSINT: 203.0.113.88");

    // 2. Manually named / locked channel is NEVER auto-named
    channels_repo::upsert_channel(
        &engine.pool,
        &make_channel("ch_locked", "Executive Incident 9", true),
    )
    .await
    .unwrap();
    execute_dual_chat_turn(
        &engine,
        &ks,
        base_params("channel", "ch_locked", "default", "/lookup 198.51.100.5"),
    )
    .await
    .unwrap();
    let locked_after = channels_repo::get_channel(&engine.pool, "ch_locked")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(locked_after.name, "Executive Incident 9");
    assert!(!locked_after.auto_named);

    // 3. System channel is NEVER auto-named
    let mut sys_seed = make_channel("ch_sys_test", "general-hunt", true);
    sys_seed.owner = "system".into();
    channels_repo::upsert_channel(&engine.pool, &sys_seed)
        .await
        .unwrap();
    execute_dual_chat_turn(
        &engine,
        &ks,
        base_params("channel", "ch_sys_test", "default", "/lookup 198.51.100.5"),
    )
    .await
    .unwrap();
    let sys_ch = channels_repo::get_channel(&engine.pool, "ch_sys_test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sys_ch.name, "general-hunt");

    // 4. Queue triage thread: primary is protected, custom unlocked thread gets auto-named
    let defaults = queue_repo::ensure_default_triage_thread(&engine.pool, "alert_demo_1", "alice")
        .await
        .unwrap();
    execute_dual_chat_turn(
        &engine,
        &ks,
        base_params(
            "queue",
            "alert_demo_1",
            &defaults[0].id,
            "/lookup 203.0.113.10",
        ),
    )
    .await
    .unwrap();
    let primary_after = queue_repo::get_triage_thread(&engine.pool, &defaults[0].id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(primary_after.title, "Primary Triage");

    let custom_thr = AlertTriageThread {
        id: "thr_pivot_1".into(),
        alert_id: "alert_demo_1".into(),
        title: "IOC Pivot #1".into(),
        created_by: "alice".into(),
        created_at: Utc::now(),
        auto_named: false,
        title_locked: false,
        tool_config: ChatToolConfig::default(),
    };
    queue_repo::create_triage_thread(&engine.pool, &custom_thr)
        .await
        .unwrap();
    execute_dual_chat_turn(
        &engine,
        &ks,
        base_params(
            "queue",
            "alert_demo_1",
            "thr_pivot_1",
            "Hunt LSASS minidump on dc-eu-01.example.com",
        ),
    )
    .await
    .unwrap();
    let thr_after = queue_repo::get_triage_thread(&engine.pool, "thr_pivot_1")
        .await
        .unwrap()
        .unwrap();
    assert!(thr_after.auto_named);
    assert!(thr_after.title.contains("dc-eu-01.example.com"));

    let mut saw_thread_updated = false;
    while let Ok(evt) = rx.try_recv() {
        if evt.event_type == "thread_updated" && evt.sub_id == "thr_pivot_1" {
            saw_thread_updated = true;
        }
    }
    assert!(saw_thread_updated);
}

#[tokio::test]
async fn per_chat_tool_enforcement_isolation_and_precedence() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("ai_tools.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();

    channels_repo::upsert_channel(&engine.pool, &make_channel("ch_a", "Chat A", true))
        .await
        .unwrap();
    channels_repo::upsert_channel(&engine.pool, &make_channel("ch_b", "Chat B", true))
        .await
        .unwrap();
    let thr = AlertTriageThread {
        id: "thr_tools_1".into(),
        alert_id: "alert_demo_1".into(),
        title: "Triage Tools".into(),
        created_by: "bob".into(),
        created_at: Utc::now(),
        auto_named: false,
        title_locked: true,
        tool_config: ChatToolConfig::default(),
    };
    queue_repo::create_triage_thread(&engine.pool, &thr)
        .await
        .unwrap();

    // Non-admin user bob restricts Chat A to custom [osint_lookup_ioc]
    channels_repo::upsert_chat_tool_config(
        &engine.pool,
        "channel",
        "ch_a",
        "default",
        &ChatToolConfig {
            tools_enabled: true,
            mode: "custom".into(),
            enabled_tools: vec!["osint_lookup_ioc".into()],
            disabled_tools: vec![],
        },
        "bob",
    )
    .await
    .unwrap();

    // Chat A blocks /sigma, while Chat B still allows /sigma
    let ch_a_sigma = execute_dual_chat_turn(
        &engine,
        &ks,
        base_params("channel", "ch_a", "default", "/sigma"),
    )
    .await
    .unwrap();
    assert_eq!(ch_a_sigma.tool_calls[0].status, "blocked");
    assert!(ch_a_sigma.content.contains("custom tool configuration"));

    // Use an invalid/nonexistent CA bundle path so `/lookup suspicious.example` passes
    // tool-gating and public-target checks without making live internet calls to crt.sh.
    let mut lookup_params = base_params("channel", "ch_a", "default", "/lookup suspicious.example");
    lookup_params.settings.custom_fields.insert(
        "ca_bundle".into(),
        "/nonexistent/offline-test-ca.pem".into(),
    );
    let ch_a_lookup = execute_dual_chat_turn(&engine, &ks, lookup_params)
        .await
        .unwrap();
    assert_eq!(ch_a_lookup.tool_calls[0].tool_name, "osint_lookup_ioc");
    assert_eq!(ch_a_lookup.tool_calls[0].status, "error");
    assert!(!ch_a_lookup.content.contains("custom tool configuration"));

    // Non-public RFC 5737 documentation IPs are still blocked by the outbound OSINT target guard.
    let ch_a_private_lookup = execute_dual_chat_turn(
        &engine,
        &ks,
        base_params("channel", "ch_a", "default", "/lookup 203.0.113.88"),
    )
    .await
    .unwrap();
    assert_eq!(ch_a_private_lookup.tool_calls[0].status, "blocked");
    assert!(!ch_a_private_lookup
        .content
        .contains("custom tool configuration"));

    let ch_b_sigma = execute_dual_chat_turn(
        &engine,
        &ks,
        base_params("channel", "ch_b", "default", "/sigma"),
    )
    .await
    .unwrap();
    assert_eq!(ch_b_sigma.tool_calls[0].status, "ok");
    assert!(ch_b_sigma.sigma_card.is_some());

    // Queue thread Ask-Only via per-thread ChatToolConfig (tools_enabled = false)
    channels_repo::upsert_chat_tool_config(
        &engine.pool,
        "queue",
        "alert_demo_1",
        "thr_tools_1",
        &ChatToolConfig {
            tools_enabled: false,
            mode: "all".into(),
            enabled_tools: vec![],
            disabled_tools: vec![],
        },
        "bob",
    )
    .await
    .unwrap();

    let thr_spl = execute_dual_chat_turn(
        &engine,
        &ks,
        base_params(
            "queue",
            "alert_demo_1",
            "thr_tools_1",
            "/spl index=main | stats count",
        ),
    )
    .await
    .unwrap();
    assert_eq!(thr_spl.tool_calls[0].status, "blocked");
    assert!(thr_spl.content.contains("Ask-Only"));

    // Chat B SPL still works AND readonly SPL guard still blocks mutating SPL
    let ch_b_spl_ok = execute_dual_chat_turn(
        &engine,
        &ks,
        base_params(
            "channel",
            "ch_b",
            "default",
            "/spl index=main | stats count",
        ),
    )
    .await
    .unwrap();
    assert_eq!(ch_b_spl_ok.tool_calls[0].status, "ok");

    let ch_b_spl_mut = execute_dual_chat_turn(
        &engine,
        &ks,
        base_params("channel", "ch_b", "default", "/spl index=main | delete"),
    )
    .await
    .unwrap();
    assert_eq!(ch_b_spl_mut.tool_calls[0].status, "blocked");
    assert!(ch_b_spl_mut.content.contains("BLOCKED"));

    // Unrecognized mode in ChatToolConfig override is denied by default!
    let unknown_mode_cfg = ChatToolConfig {
        tools_enabled: true,
        mode: "mystery_mode".into(),
        enabled_tools: vec!["sigma_convert_rule".into()],
        disabled_tools: vec![],
    };
    let denied_unknown = execute_dual_chat_turn_with_tools(
        &engine,
        &ks,
        base_params("channel", "ch_b", "default", "/sigma"),
        Some(unknown_mode_cfg.clone()),
    )
    .await
    .unwrap();
    assert_eq!(denied_unknown.tool_calls[0].status, "blocked");
    assert!(denied_unknown
        .content
        .contains("unrecognized per-chat tool mode"));

    // Exact enforcement precedence in check_tool_allowed:
    // 1. Kill Switch -> 2. Ask-Only -> 3. Admin disabled_tools -> 4. Per-chat config
    let mut p = base_params("channel", "ch_b", "default", "hi");
    p.policy.kill_switch_engaged = true;
    p.enable_tools = false;
    p.policy.disabled_tools = vec!["sigma_convert_rule".into()];
    let err_ks = check_tool_allowed("sigma_convert_rule", &p, &unknown_mode_cfg).unwrap_err();
    assert!(err_ks.contains("Kill Switch"));

    p.policy.kill_switch_engaged = false;
    let err_ask = check_tool_allowed("sigma_convert_rule", &p, &unknown_mode_cfg).unwrap_err();
    assert!(err_ask.contains("Ask-Only"));

    p.enable_tools = true;
    let err_admin =
        check_tool_allowed("sigma_convert_rule", &p, &ChatToolConfig::default()).unwrap_err();
    assert!(err_admin.contains("AI Policy"));

    p.policy.disabled_tools.clear();
    let all_disabled_cfg = ChatToolConfig {
        tools_enabled: true,
        mode: "all".into(),
        enabled_tools: vec![],
        disabled_tools: vec!["sigma_convert_rule".into()],
    };
    let err_chat_all = check_tool_allowed("sigma_convert_rule", &p, &all_disabled_cfg).unwrap_err();
    assert!(err_chat_all.contains("this chat's tool configuration"));
    assert!(check_tool_allowed("osint_lookup_ioc", &p, &all_disabled_cfg).is_ok());

    // System prompt suffix reflects active tools or Ask-Only mode
    let custom_cfg = ChatToolConfig {
        tools_enabled: true,
        mode: "custom".into(),
        enabled_tools: vec!["osint_lookup_ioc".into(), "splunk_search".into()],
        disabled_tools: vec![],
    };
    let req_custom = resolve_effective_llm_request_with_tools(&p, &custom_cfg);
    assert!(req_custom
        .system_prompt
        .contains("Active Per-Chat Tools (2/"));
    assert!(req_custom.system_prompt.contains("osint_lookup_ioc"));
    assert!(!req_custom.system_prompt.contains("sigma_convert_rule"));

    let ask_cfg = ChatToolConfig {
        tools_enabled: false,
        ..Default::default()
    };
    let req_ask = resolve_effective_llm_request_with_tools(&p, &ask_cfg);
    assert!(req_ask.system_prompt.contains("Ask-Only"));

    // Global Kill Switch controller halts execution
    ks.set_engaged(true);
    let halted = execute_dual_chat_turn(
        &engine,
        &ks,
        base_params("channel", "ch_b", "default", "hello"),
    )
    .await
    .unwrap_err();
    assert!(matches!(halted, AiError::KillSwitchEngaged));
}

#[tokio::test]
async fn lookup_slash_command_redacts_secrets_in_thinking_steps() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("ai_lookup_redact.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();

    channels_repo::upsert_channel(&engine.pool, &make_channel("ch_sec_lookup", "Lookup", true))
        .await
        .unwrap();

    let fake_ghp = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz123456");
    let mut lookup_sec_params = base_params(
        "channel",
        "ch_sec_lookup",
        "default",
        &format!("/lookup {fake_ghp}"),
    );
    lookup_sec_params.settings.custom_fields.insert(
        "ca_bundle".into(),
        "/nonexistent/offline-test-ca.pem".into(),
    );
    let msg = execute_dual_chat_turn(&engine, &ks, lookup_sec_params)
        .await
        .unwrap();

    assert!(
        !msg.content.contains(&fake_ghp),
        "Secret leaked in assistant content: {}",
        msg.content
    );
    assert!(
        msg.thinking_steps
            .iter()
            .all(|step| !step.contains(&fake_ghp)),
        "Secret leaked in assistant thinking_steps: {:?}",
        msg.thinking_steps
    );
}

#[tokio::test]
async fn skills_catalog_and_persona_mention_chaining_work() {
    let skills = soclens_ai::skills::list_chat_skills();
    let cmds: Vec<&str> = skills.iter().map(|s| s.command.as_str()).collect();
    for expected in [
        "/ioc", "/sigma", "/spl", "/learn", "/triage", "/hunt", "/report", "/mitre", "/decode",
        "/help",
    ] {
        assert!(cmds.contains(&expected), "Missing skill: {expected}");
    }
    let ioc_def = skills.iter().find(|s| s.command == "/ioc").unwrap();
    assert!(ioc_def.aliases.contains(&"/lookup".to_string()));

    let personas = channels_repo::default_persona_seeds();
    let (p, rest) =
        soclens_ai::skills::parse_persona_mention("@threat-hunter /ioc 203.0.113.42", &personas)
            .expect("persona mention parsed");
    assert_eq!(p.handle, "threat-hunter");
    assert_eq!(rest, "/ioc 203.0.113.42");
    assert_eq!(
        soclens_ai::skills::parse_slash_skill(&rest),
        Some(("/ioc".into(), "203.0.113.42".into()))
    );
    assert_eq!(
        soclens_ai::skills::parse_slash_skill("/lookup 203.0.113.42"),
        Some(("/ioc".into(), "203.0.113.42".into()))
    );

    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("ai_persona_chain.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    channels_repo::upsert_channel(&engine.pool, &make_channel("ch_chain", "Chain", true))
        .await
        .unwrap();

    let msg = execute_dual_chat_turn(
        &engine,
        &ks,
        base_params(
            "channel",
            "ch_chain",
            "default",
            "@threat-hunter /ioc 203.0.113.42",
        ),
    )
    .await
    .unwrap();
    assert_eq!(msg.author, "SOCLens AI • Deep Threat Hunter");
    assert!(msg.content.contains("203.0.113.42"));
    assert_eq!(msg.tool_calls.len(), 1);
    assert_eq!(msg.tool_calls[0].tool_name, "osint_lookup_ioc");
}

#[tokio::test]
async fn slash_learn_proposes_without_writing_db_and_handles_bare_queue_and_json() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("ai_slash_learn.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    channels_repo::upsert_channel(&engine.pool, &make_channel("ch_learn", "Learn", true))
        .await
        .unwrap();

    // 1. /learn <input> returns LearningProposalCard and NEVER writes to soc_learnings before approval
    let mut p_input = base_params(
        "channel",
        "ch_learn",
        "default",
        "/learn Contoso Nessus runs every Sunday 02:00 UTC.",
    );
    p_input.tenant_id = "contoso-prod".into();
    let m1 = execute_dual_chat_turn(&engine, &ks, p_input).await.unwrap();
    assert!(m1.content.contains("### This is what I want to learn"));
    let card1 = m1
        .learning_proposal
        .expect("learning_proposal card must be present");
    assert_eq!(card1.status, "proposed");
    assert_eq!(card1.items[0].tenant_id, "contoso-prod");
    assert!(card1.items[0].lesson.contains("Contoso Nessus"));

    let db_before = soclens_storage::knowledge_repo::query_relevant_learnings(
        &engine.pool,
        Some("contoso-prod"),
        None,
    )
    .await
    .unwrap();
    assert!(
        db_before.is_empty(),
        "/learn must NOT write to soc_learnings prior to approval"
    );

    // 2. Bare /learn synthesizes from prior chat history
    channels_repo::upsert_channel(&engine.pool, &make_channel("ch_bare", "Bare", true))
        .await
        .unwrap();
    let mut p_bare_seed = base_params(
        "channel",
        "ch_bare",
        "default",
        "Investigated scheduled Qualys vulnerability scanner traffic from 198.51.100.77 on fabrikam-eu.",
    );
    p_bare_seed.tenant_id = "fabrikam-eu".into();
    execute_dual_chat_turn(&engine, &ks, p_bare_seed)
        .await
        .unwrap();
    let mut p_bare = base_params("channel", "ch_bare", "default", "/learn");
    p_bare.tenant_id = "fabrikam-eu".into();
    let m_bare = execute_dual_chat_turn(&engine, &ks, p_bare).await.unwrap();
    let card_bare = m_bare
        .learning_proposal
        .expect("bare /learn should synthesize from transcript");
    assert_eq!(card_bare.status, "proposed");
    assert!(!card_bare.items.is_empty());

    // 3. Queue /learn includes alert context & alert tenant
    let defaults = queue_repo::ensure_default_triage_thread(&engine.pool, "alert_demo_1", "alice")
        .await
        .unwrap();
    let mut p_queue = base_params("queue", "alert_demo_1", &defaults[0].id, "/learn");
    p_queue.tenant_id = "global".into();
    let m_queue = execute_dual_chat_turn(&engine, &ks, p_queue).await.unwrap();
    let card_q = m_queue
        .learning_proposal
        .expect("queue /learn should synthesize from alert context");
    assert!(card_q
        .items
        .iter()
        .any(|i| i.tenant_id == "contoso-prod" && i.lesson.contains("ES-NOTABLE-4821")));

    // 4. parse_llm_learning_proposals: fenced JSON, secret redaction, deduplication
    let fake_key = format!("{}{}", "sk-proj-", "abcdefghijklmnop123456");
    let raw_llm = format!(
        "```json\n{{\"summary\":\"2 takeaways\",\"learnings\":[{{\"title\":\"Valid Rule\",\"category\":\"scanner\",\"tenant_scope\":\"tenant\",\"tenant_id\":\"contoso-prod\",\"lesson\":\"Nessus runs Sundays using {fake_key} on port 8834.\",\"rationale\":\"Avoids false positives\",\"tags\":[\"nessus\"]}},{{\"title\":\"Duplicate\",\"category\":\"scanner\",\"tenant_scope\":\"tenant\",\"tenant_id\":\"contoso-prod\",\"lesson\":\"Existing takeaway already stored\",\"rationale\":\"\",\"tags\":[]}}]}}\n```"
    );
    let existing = vec![soclens_core::SocLearningEntry {
        id: "l_ex".into(),
        tenant_id: "contoso-prod".into(),
        tenant_field: "tenant".into(),
        tenant_scope: "tenant".into(),
        category: "scanner".into(),
        title: "Duplicate".into(),
        lesson: "Existing takeaway already stored".into(),
        status: "approved".into(),
        source: "manual".into(),
        tags: vec![],
        created_at: Utc::now(),
        ..soclens_core::SocLearningEntry::default()
    }];
    let (summary, parsed) =
        soclens_ai::learn_skill::parse_llm_learning_proposals(&raw_llm, "contoso-prod", &existing);
    assert_eq!(summary, "2 takeaways");
    assert_eq!(parsed.len(), 1);
    assert!(!parsed[0].lesson.contains(&fake_key));
    assert_eq!(parsed[0].tenant_id, "contoso-prod");
}

#[tokio::test]
async fn slash_decode_and_help_and_naming_with_persona_mentions() {
    let dir = TempDir::new().unwrap();
    let engine = StorageEngine::connect_sqlite(&dir.path().join("ai_decode_help.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    channels_repo::upsert_channel(&engine.pool, &make_channel("ch_dec", "Decode", true))
        .await
        .unwrap();

    // UTF-16LE Base64 for "whoami" ("dwBoAG8AYQBtAGkA")
    let dec_msg = execute_dual_chat_turn(
        &engine,
        &ks,
        base_params("channel", "ch_dec", "default", "/decode dwBoAG8AYQBtAGkA"),
    )
    .await
    .unwrap();
    assert!(dec_msg.content.contains("whoami"));

    let help_msg = execute_dual_chat_turn(
        &engine,
        &ks,
        base_params("channel", "ch_dec", "default", "/help"),
    )
    .await
    .unwrap();
    assert!(help_msg.content.contains("/triage"));
    assert!(help_msg.content.contains("@threat-hunter"));

    assert_eq!(
        generate_chat_title("@threat-hunter /ioc 203.0.113.42"),
        "OSINT: 203.0.113.42"
    );
    assert_eq!(
        generate_chat_title("/triage Suspicious LSASS dump"),
        "Triage: Suspicious LSASS dump"
    );
    assert_eq!(
        generate_chat_title("/hunt Kerberoasting TGS requests"),
        "Hunt: Kerberoasting TGS requests"
    );
    assert_eq!(
        generate_chat_title("/report Contoso phishing incident"),
        "Report: Contoso phishing incident"
    );
    assert_eq!(
        generate_chat_title("/mitre T1003.001 LSASS"),
        "MITRE: T1003.001 LSASS"
    );
    assert_eq!(generate_chat_title("/decode"), "Decode Payload");
}
