use serde_json::Value;
use soclens_connectors::slack::{
    build_rich_slack_notification_blocks, escape_slack_mrkdwn, parse_slack_targets_json,
    SlackConfig, SlackConnector, SlackField, SlackNotificationLink, SlackNotificationRequest,
};
use soclens_connectors::teams::{
    build_teams_adaptive_card, escape_html, escape_teams_text, evaluate_routing_rules,
    parse_routing_rules_json, parse_teams_targets_json, NotificationCooldownTracker,
    RoutingAlertContext, TeamsConfig, TeamsConnector, TeamsDeliveryMode, TeamsFact,
    TeamsNotificationLink, TeamsNotificationRequest,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{HttpMethod, TransportBody, TransportResponse};
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;

fn synth_openai_key() -> String {
    format!("{}0123456789abcdef0123456789", concat!("sk-", "proj-"))
}

fn synth_slack_bot_token() -> String {
    format!(
        "{}-111111111111-222222222222-testtok9999",
        concat!("xox", "b")
    )
}

fn synth_slack_webhook() -> String {
    format!(
        "https://hooks.slack.example.com/{}/T000TEST1/B000TEST2/AbCdEfGh12345678",
        "services"
    )
}

fn synth_teams_workflow_webhook() -> String {
    "https://prod-01.westus.logic.example.com:443/workflows/0123456789abcdef/triggers/manual/paths/invoke?api-version=2016-06-01&sig=SyntheticSigValue9876543210".into()
}

fn synth_teams_legacy_webhook() -> String {
    "https://contoso.webhook.example.com/webhookb2/11111111-2222-3333-4444-555555555555/IncomingWebhook/abcdef1234567890/99999999-8888-7777-6666-555555555555".into()
}

fn synth_vendor_teams_workflow_url() -> String {
    format!(
        "https://prod-01.westus.{}:443/workflows/0123456789abcdef/triggers/manual/paths/invoke?api-version=2016-06-01&sig=SyntheticSigValue9876543210",
        concat!("logic", ".azure", ".com")
    )
}

fn synth_vendor_teams_legacy_url() -> String {
    format!(
        "https://contoso.{}/webhookb2/11111111-2222-3333-4444-555555555555/IncomingWebhook/abcdef1234567890/99999999-8888-7777-6666-555555555555",
        concat!("webhook", ".office", ".com")
    )
}

fn mk_slack_cfg(api_base: &str, bot: &str, webhook: &str, ch: &str) -> SlackConfig {
    let mut c = SlackConfig::default();
    if !api_base.is_empty() {
        c.api_base_url = api_base.into();
    }
    c.bot_token = bot.into();
    c.webhook_url = webhook.into();
    c.default_escalation_channel_id = ch.into();
    c
}

fn mk_teams_webhook_cfg(mode: TeamsDeliveryMode, webhook: &str) -> TeamsConfig {
    let mut c = TeamsConfig::default();
    c.delivery_mode = mode;
    c.webhook_url = webhook.into();
    c
}

fn mk_teams_graph_cfg(base: &str, token: &str, team: &str, channel: &str) -> TeamsConfig {
    let mut c = TeamsConfig::default();
    c.delivery_mode = TeamsDeliveryMode::GraphApi;
    c.graph_base_url = base.into();
    c.graph_access_token = token.into();
    c.team_id = team.into();
    c.channel_id = channel.into();
    c
}

fn body_json(body: &Option<TransportBody>) -> Value {
    match body {
        Some(TransportBody::Json(v)) => v.clone(),
        other => panic!("expected JSON body, got {other:?}"),
    }
}

#[test]
fn slack_rich_block_kit_escaping_redaction_and_deep_links() {
    let leak = synth_openai_key();
    let escaped = escape_slack_mrkdwn("<!channel> <https://evil.example.com|click> A & B");
    assert_eq!(
        escaped,
        "&lt;!channel&gt; &lt;https://evil.example.com|click&gt; A &amp; B"
    );

    let req = SlackNotificationRequest {
        title: format!("Suspicious C2 Beacon {leak} "),
        severity: "critical".into(),
        source: "Splunk ES".into(),
        tenant: "acme-prod".into(),
        status: "triaging".into(),
        verdict: "true_positive".into(),
        summary: format!(
            "<!here> Host contacted 203.0.113.42 with {leak} {}",
            "x".repeat(3200)
        ),
        entities: vec![
            "203.0.113.42".into(),
            "wkstn-sim-01.ad.sim-corp.test".into(),
        ],
        fields: vec![SlackField {
            label: "Rule".into(),
            value: "<https://spoof.example.com|fake>".into(),
        }],
        links: vec![SlackNotificationLink {
            label: "Open in Splunk".into(),
            url: "https://splunk.example.com/en-US/app/search/alert?id=42".into(),
        }],
        ..SlackNotificationRequest::default()
    };

    let (fallback, blocks) = build_rich_slack_notification_blocks(&req).expect("valid blocks");
    let serialized = blocks.to_string();
    assert!(!fallback.contains(&leak), "fallback must redact secrets");
    assert!(!serialized.contains(&leak), "blocks must redact secrets");
    assert!(
        !serialized.contains("<!here>"),
        "must escape Slack broadcast mentions"
    );
    assert!(
        !serialized.contains("<https://spoof.example.com"),
        "must escape spoofed links"
    );
    assert!(serialized.contains("203.0.113.42"));
    assert!(serialized.contains("https://splunk.example.com/en-US/app/search/alert?id=42"));
    assert!(serialized.contains('…'), "long summary must be truncated");

    // Reject non-HTTPS / javascript: deep links.
    let mut bad_link_req = req.clone();
    bad_link_req.links = vec![SlackNotificationLink {
        label: "Bad".into(),
        url: "javascript:alert(1)".into(),
    }];
    assert!(matches!(
        build_rich_slack_notification_blocks(&bad_link_req),
        Err(ConnectorError::GuardBlocked(_))
    ));
}

#[tokio::test]
async fn slack_webhook_and_bot_delivery_rate_limit_and_ssrf_guards() {
    let webhook = synth_slack_webhook();
    let bot_tok = synth_slack_bot_token();
    let conn = SlackConnector::new(mk_slack_cfg(
        "https://slack.example.com/api",
        &bot_tok,
        &webhook,
        "C0123456789",
    ));

    // 1. Incoming Webhook delivery (prefer_webhook = true)
    let mock = MockJsonTransport::new();
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "hooks.slack.example.com/services/"),
        MockResponse::Status(200, "ok".into()),
    );
    let wh_res = conn
        .send_test_notification_with(&mock, None, true)
        .await
        .expect("webhook test ok");
    assert!(wh_res.used_webhook);
    let reqs = mock.recorded_requests();
    assert_eq!(reqs.len(), 1);
    let payload = body_json(&reqs[0].body);
    assert!(payload.get("blocks").and_then(Value::as_array).is_some());

    // 2. Webhook HTTP 429 rate-limit handling + secret scrubbing
    let mut rl_resp = TransportResponse::new(429, format!("rate limited on {webhook}"));
    rl_resp.headers.insert("retry-after".into(), "45".into());
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "hooks.slack.example.com/services/"),
        MockResponse::Response(rl_resp),
    );
    let err = conn
        .send_test_notification_with(&mock, None, true)
        .await
        .unwrap_err();
    assert!(matches!(err, ConnectorError::Upstream { status: 429, .. }));
    let err_s = err.to_string();
    assert!(err_s.contains("45s"));
    assert!(
        !err_s.contains(&webhook),
        "webhook URL must never leak in error"
    );

    // 3. Bot API chat.postMessage delivery
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "chat.postMessage"),
        MockResponse::json(
            200,
            serde_json::json!({"ok": true, "channel": "C0123456789", "ts": "1733500000.000100"}),
        ),
    );
    let bot_res = conn
        .send_test_notification_with(&mock, None, false)
        .await
        .expect("bot post ok");
    assert!(!bot_res.used_webhook);
    assert_eq!(bot_res.ts, "1733500000.000100");

    // 4. SSRF URL validation blocks plaintext HTTP, loopback, RFC 1918, metadata IP, embedded creds
    let creds_url = format!(
        "https://{}:{}@hooks.slack.example.com/services/T1/B1/secret123456",
        "simuser", "simpass"
    );
    for bad_url in [
        "http://hooks.slack.example.com/services/T1/B1/secret123456",
        "https://127.0.0.1/services/T1/B1/secret123456",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/webhook",
        creds_url.as_str(),
    ] {
        let bad_conn = SlackConnector::new(mk_slack_cfg("", "", bad_url, ""));
        let e = bad_conn
            .send_test_notification_with(&mock, None, true)
            .await
            .unwrap_err();
        assert!(
            matches!(e, ConnectorError::GuardBlocked(_)),
            "expected GuardBlocked for '{bad_url}', got {e:?}"
        );
    }
}

#[tokio::test]
async fn teams_adaptive_card_workflow_legacy_and_graph_delivery() {
    let leak = synth_openai_key();
    assert_eq!(
        escape_teams_text("[click](https://evil.example.com) <script>"),
        r"\[click\](https://evil.example.com) &lt;script&gt;"
    );
    assert_eq!(
        escape_html(r#"<b>&'"</b>"#),
        "&lt;b&gt;&amp;&#x27;&quot;&lt;/b&gt;"
    );

    let req = TeamsNotificationRequest {
        title: format!("Ransomware Containment {leak}"),
        severity: "high".into(),
        source: "SentinelOne".into(),
        tenant: "acme-eu".into(),
        status: "contained".into(),
        verdict: "true_positive".into(),
        summary: format!("Isolated host [spoof](https://evil.example.com) with {leak}"),
        entities: vec!["198.51.100.10".into(), "srv-sim-01.ad.sim-corp.test".into()],
        facts: vec![TeamsFact {
            title: "Analyst".into(),
            value: "sim.analyst@sim-corp.test".into(),
        }],
        links: vec![TeamsNotificationLink {
            label: "Open in SentinelOne".into(),
            url: "https://s1.example.com/incidents/inc-99".into(),
        }],
        ..TeamsNotificationRequest::default()
    };

    let card = build_teams_adaptive_card(&req).expect("valid adaptive card");
    assert_eq!(card["type"], "AdaptiveCard");
    assert_eq!(card["version"], "1.4");
    let card_s = card.to_string();
    assert!(!card_s.contains(&leak));
    assert!(card_s.contains("198.51.100.10"));
    assert!(card_s.contains("Action.OpenUrl"));
    assert!(card_s.contains("https://s1.example.com/incidents/inc-99"));

    // 1. Power Automate Workflow Webhook (202 Accepted + x-ms-workflow-run-id)
    let wf_conn = TeamsConnector::new(mk_teams_webhook_cfg(
        TeamsDeliveryMode::WorkflowWebhook,
        &synth_teams_workflow_webhook(),
    ));
    let mock = MockJsonTransport::new();
    let mut wf_resp = TransportResponse::new(202, "");
    wf_resp
        .headers
        .insert("x-ms-workflow-run-id".into(), "run-2026-abc".into());
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "logic.example.com"),
        MockResponse::Response(wf_resp),
    );
    let wf_res = wf_conn
        .send_notification_with(&mock, &req)
        .await
        .expect("workflow webhook ok");
    assert!(wf_res.delivered);
    assert_eq!(wf_res.status_code, 202);
    assert_eq!(wf_res.delivery_mode, "workflow_webhook");
    assert_eq!(wf_res.message_id, "run-2026-abc");
    let wf_body = body_json(&mock.recorded_requests()[0].body);
    assert_eq!(wf_body["type"], "message");
    assert_eq!(
        wf_body["attachments"][0]["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );

    // 2. Legacy O365 Connector (200 "1")
    let leg_conn = TeamsConnector::new(mk_teams_webhook_cfg(
        TeamsDeliveryMode::LegacyConnector,
        &synth_teams_legacy_webhook(),
    ));
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "webhook.example.com/webhookb2/"),
        MockResponse::Status(200, "1".into()),
    );
    let leg_res = leg_conn
        .send_notification_with(&mock, &req)
        .await
        .expect("legacy connector ok");
    assert!(leg_res.delivered);
    assert_eq!(leg_res.delivery_mode, "legacy_connector");
    let leg_body = body_json(&mock.recorded_requests()[1].body);
    assert_eq!(leg_body["@type"], "MessageCard");

    // 3. Microsoft Graph Channel API
    let graph_conn = TeamsConnector::new(mk_teams_graph_cfg(
        "https://graph.microsoft.example.com/v1.0",
        "mock-graph-bearer-token-999999",
        "11111111-2222-3333-4444-555555555555",
        "19:abc123def456@thread.tacv2",
    ));
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/messages"),
        MockResponse::json(201, serde_json::json!({"id": "1733500123456"})),
    );
    let gr_res = graph_conn
        .send_notification_with(&mock, &req)
        .await
        .expect("graph channel message ok");
    assert!(gr_res.delivered);
    assert_eq!(gr_res.status_code, 201);
    assert_eq!(gr_res.message_id, "1733500123456");
    let gr_req = &mock.recorded_requests()[2];
    assert!(gr_req
        .url
        .contains("/teams/11111111-2222-3333-4444-555555555555/channels/"));
    let gr_body = body_json(&gr_req.body);
    assert_eq!(gr_body["body"]["contentType"], "html");
    assert_eq!(
        gr_body["attachments"][0]["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
}

#[tokio::test]
async fn teams_rate_limit_ssrf_errors_and_secret_redaction() {
    let wf_url = synth_teams_workflow_webhook();
    assert_eq!(
        redact_secrets(&synth_vendor_teams_workflow_url()),
        "[REDACTED_TEAMS_WEBHOOK]"
    );
    assert_eq!(
        redact_secrets(&synth_vendor_teams_legacy_url()),
        "[REDACTED_TEAMS_WEBHOOK]"
    );

    let mut cfg = mk_teams_webhook_cfg(TeamsDeliveryMode::WorkflowWebhook, &wf_url);
    cfg.graph_access_token = "mock-graph-secret-1234567890".into();
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("SyntheticSigValue"));
    assert!(!dbg.contains("mock-graph-secret"));

    let conn = TeamsConnector::new(cfg);
    let mock = MockJsonTransport::new();

    // HTTP 429 rate limit
    let mut rl = TransportResponse::new(429, format!("throttled {wf_url}"));
    rl.headers.insert("retry-after".into(), "60".into());
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "logic.example.com"),
        MockResponse::Response(rl),
    );
    let e429 = conn.send_test_notification_with(&mock).await.unwrap_err();
    assert!(matches!(e429, ConnectorError::Upstream { status: 429, .. }));
    assert!(e429.to_string().contains("60s"));
    assert!(!e429.to_string().contains("SyntheticSigValue"));

    // Redirect rejection
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "logic.example.com"),
        MockResponse::Redirect(302, "https://evil.example.com".into()),
    );
    let eredir = conn.send_test_notification_with(&mock).await.unwrap_err();
    assert!(matches!(eredir, ConnectorError::GuardBlocked(_)));

    // Timeout error
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "logic.example.com"),
        MockResponse::Timeout("connect timed out".into()),
    );
    let etimeout = conn.send_test_notification_with(&mock).await.unwrap_err();
    assert!(matches!(etimeout, ConnectorError::Http(_)));

    // SSRF URL guards
    for bad in [
        "http://prod-01.westus.logic.example.com/workflows/1/triggers/manual",
        "https://127.0.0.1/workflows/1",
        "https://169.254.169.254/latest/meta-data/",
        "https://192.168.1.10/webhook",
    ] {
        let c = TeamsConnector::new(mk_teams_webhook_cfg(
            TeamsDeliveryMode::WorkflowWebhook,
            bad,
        ));
        assert!(matches!(
            c.send_test_notification_with(&mock).await,
            Err(ConnectorError::GuardBlocked(_))
        ));
    }

    // Graph path traversal blocked
    let bad_graph = TeamsConnector::new(mk_teams_graph_cfg(
        "https://graph.microsoft.example.com/v1.0",
        "mock-token-123456",
        "../admin",
        "19:chan@thread.tacv2",
    ));
    assert!(matches!(
        bad_graph.send_test_notification_with(&mock).await,
        Err(ConnectorError::GuardBlocked(_))
    ));
}

#[test]
fn multi_target_parsing_rejects_raw_secrets_and_routing_enforces_kill_switch_and_cooldown() {
    let ok_sl = parse_slack_targets_json(
        r#"[{"id":"soc-tier2","name":"SOC Tier 2","delivery_mode":"incoming_webhook","enabled":true}]"#,
    )
    .expect("valid slack targets");
    assert_eq!(ok_sl.len(), 1);
    assert_eq!(ok_sl[0].id, "soc-tier2");

    assert!(parse_slack_targets_json(
        r#"[{"id":"bad","webhook_url":"https://hooks.slack.example.com/services/T1/B1/secret1234"}]"#,
    )
    .is_err());
    assert!(parse_teams_targets_json(
        r#"[{"id":"bad","webhook_url":"https://prod.logic.example.com/workflows/1?sig=abcdef123456"}]"#,
    )
    .is_err());

    let rules = parse_routing_rules_json(
        r#"[
            {"id":"r1","name":"Crit Teams","enabled":true,"platform":"teams","target_id":"soc-exec","sources":["splunk"],"tenants":["acme"],"severities":["critical"],"cooldown_secs":120},
            {"id":"r2","name":"Disabled Slack","enabled":false,"platform":"slack","target_id":"default"}
        ]"#,
    )
    .expect("valid rules");
    let ctx = RoutingAlertContext {
        alert_id: "alert-1".into(),
        fingerprint: "fp-1".into(),
        source: "splunk".into(),
        tenant: "acme".into(),
        severity: "critical".into(),
        verdict: "true_positive".into(),
    };
    let mut tracker = NotificationCooldownTracker::new();

    // Kill switch engaged -> fail closed (0 routes)
    assert!(evaluate_routing_rules(&rules, &ctx, true, &mut tracker, 1000).is_empty());

    // First evaluation fires r1 (r2 is disabled)
    let first = evaluate_routing_rules(&rules, &ctx, false, &mut tracker, 1000);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].rule_id, "r1");
    assert!(!first[0].suppressed_by_cooldown);

    // Within 120s cooldown -> suppressed
    let second = evaluate_routing_rules(&rules, &ctx, false, &mut tracker, 1050);
    assert_eq!(second.len(), 1);
    assert!(second[0].suppressed_by_cooldown);

    // After 120s cooldown -> allowed again
    let third = evaluate_routing_rules(&rules, &ctx, false, &mut tracker, 1125);
    assert_eq!(third.len(), 1);
    assert!(!third[0].suppressed_by_cooldown);
}
