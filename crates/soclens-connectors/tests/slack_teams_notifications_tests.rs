use serde_json::Value;
use soclens_connectors::http_client::{
    build_http_client_with_options, validate_https_proxy_url, validate_outbound_url,
    validate_public_https_url, validate_resolved_addrs, HttpClientOptions,
};
use soclens_connectors::slack::{
    build_rich_slack_notification_blocks, canonicalize_slack_targets_json, escape_slack_mrkdwn,
    parse_slack_targets_json, validate_slack_api_base_url, SlackConfig, SlackConnector, SlackField,
    SlackNotificationLink, SlackNotificationRequest,
};
use soclens_connectors::teams::{
    build_teams_adaptive_card, canonicalize_teams_targets_json, escape_html, escape_teams_text,
    evaluate_routing_rules, parse_routing_rules_json, parse_teams_targets_json,
    validate_teams_graph_base_url, NotificationCooldownTracker, RoutingAlertContext, TeamsConfig,
    TeamsConnector, TeamsDeliveryMode, TeamsFact, TeamsNotificationLink, TeamsNotificationRequest,
};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{HttpMethod, TransportBody, TransportResponse};
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use std::net::SocketAddr;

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
        "https://slack.com/api",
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
        "https://graph.microsoft.com/v1.0",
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
        "https://graph.microsoft.com/v1.0",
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

#[tokio::test]
async fn nt_b2_origin_allowlists_and_ssrf_pinned_webhook_transport_reject_exfil_and_imds() {
    // Official Slack Web API & Microsoft Graph commercial/sovereign origins succeed and normalize.
    assert_eq!(
        validate_slack_api_base_url("").unwrap(),
        "https://slack.com/api"
    );
    assert_eq!(
        validate_slack_api_base_url("https://slack.com./api/").unwrap(),
        "https://slack.com/api"
    );
    assert_eq!(
        validate_slack_api_base_url("https://slack-gov.com/api").unwrap(),
        "https://slack-gov.com/api"
    );
    for (raw, expected) in [
        ("", "https://graph.microsoft.com/v1.0"),
        (
            "https://graph.microsoft.com/v1.0/",
            "https://graph.microsoft.com/v1.0",
        ),
        (
            "https://graph.microsoft.com/beta",
            "https://graph.microsoft.com/beta",
        ),
        (
            "https://graph.microsoft.us/v1.0",
            "https://graph.microsoft.us/v1.0",
        ),
        (
            "https://dod-graph.microsoft.us/v1.0",
            "https://dod-graph.microsoft.us/v1.0",
        ),
        (
            "https://microsoftgraph.chinacloudapi.cn/v1.0",
            "https://microsoftgraph.chinacloudapi.cn/v1.0",
        ),
    ] {
        assert_eq!(validate_teams_graph_base_url(raw).unwrap(), expected);
    }

    // Reject arbitrary public origins, subdomain lookalikes, RFC 1918, loopback, IMDS, obfuscated IPs,
    // non-443 ports, query/fragment smuggling, and unexpected paths (preventing Bearer token theft).
    for bad_slack in [
        "http://slack.com/api",
        "https://evil.example.com/api",
        "https://slack.example.com/api",
        "https://slack.com.evil.example/api",
        "https://10.0.0.1/api",
        "https://192.168.1.5/api",
        "https://127.0.0.1/api",
        "https://localhost/api",
        "https://[::1]/api",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.100.100.200/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://010.0.0.1/api",
        "https://0x7f000001/api",
        "https://slack.com:8443/api",
        "https://slack.com/api?next=https://evil.example.com",
        "https://slack.com/api#frag",
        "https://slack.com/evil",
    ] {
        assert!(
            matches!(
                mk_slack_cfg(bad_slack, "", "", "").validated_api_base_url(),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "Expected SlackConfig::validated_api_base_url to reject '{bad_slack}'"
        );
    }

    for bad_graph in [
        "http://graph.microsoft.com/v1.0",
        "https://evil.example.com/v1.0",
        "https://graph.microsoft.example.com/v1.0",
        "https://graph.microsoft.com.evil.example/v1.0",
        "https://10.0.0.1/v1.0",
        "https://192.168.1.5/v1.0",
        "https://127.0.0.1/v1.0",
        "https://localhost/v1.0",
        "https://[::1]/v1.0",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.100.100.200/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://010.0.0.1/v1.0",
        "https://0x7f000001/v1.0",
        "https://graph.microsoft.com:8443/v1.0",
        "https://graph.microsoft.com/v1.0?steal=1",
        "https://graph.microsoft.com/v1.0#frag",
        "https://graph.microsoft.com/v1.0/me",
    ] {
        assert!(
            matches!(
                mk_teams_graph_cfg(bad_graph, "", "", "").validated_graph_base_url(),
                Err(ConnectorError::GuardBlocked(_))
            ),
            "Expected TeamsConfig::validated_graph_base_url to reject '{bad_graph}'"
        );
    }

    // Target metadata parsing rejects poisoned api_base_url / graph_base_url.
    assert!(parse_slack_targets_json(
        r#"[{"id":"soc","api_base_url":"https://evil.example.com/api","enabled":true}]"#,
    )
    .is_err());
    assert!(parse_teams_targets_json(
        r#"[{"id":"soc","delivery_mode":"graph_api","graph_base_url":"https://10.0.0.5/v1.0","enabled":true}]"#,
    )
    .is_err());

    // Live default-transport path (SsrfPinnedReqwestTransport, NOT mock) rejects IMDS,
    // obfuscated IPv4, loopback, and fragment-smuggling webhook URLs before any socket I/O.
    let bot_tok = synth_slack_bot_token();
    for bad_hook in [
        "https://169.254.169.254/hook",
        "https://[fd00:ec2::254]/hook",
        "https://100.100.100.200/hook",
        "https://010.0.0.1/hook",
        "https://localhost./hook",
        "https://hooks.slack.example.com/services/T1/B1/tok#frag",
    ] {
        let sl = SlackConnector::new(mk_slack_cfg("", "", bad_hook, ""));
        assert!(
            matches!(
                sl.send_test_notification(None, true).await,
                Err(ConnectorError::GuardBlocked(_))
            ),
            "Expected Slack live transport to block webhook '{bad_hook}'"
        );
        let tm = TeamsConnector::new(mk_teams_webhook_cfg(
            TeamsDeliveryMode::WorkflowWebhook,
            bad_hook,
        ));
        assert!(
            matches!(
                tm.send_test_notification().await,
                Err(ConnectorError::GuardBlocked(_))
            ),
            "Expected Teams live transport to block webhook '{bad_hook}'"
        );
    }

    // Live default-transport path rejects poisoned Slack/Graph API base URLs before Bearer auth egress.
    let evil_sl = SlackConnector::new(mk_slack_cfg(
        "https://evil.example.com/api",
        &bot_tok,
        "",
        "C0123",
    ));
    assert!(matches!(
        evil_sl.send_test_notification(None, false).await,
        Err(ConnectorError::GuardBlocked(_))
    ));
    let evil_gr = TeamsConnector::new(mk_teams_graph_cfg(
        "https://evil.example.com/v1.0",
        "mock-graph-token-999999",
        "11111111-2222-3333-4444-555555555555",
        "19:chan@thread.tacv2",
    ));
    assert!(matches!(
        evil_gr.send_test_notification().await,
        Err(ConnectorError::GuardBlocked(_))
    ));

    // DNS pinning guard fails closed on IMDS / private / mixed resolved socket addresses.
    let pub_ip: SocketAddr = "1.1.1.1:443".parse().unwrap();
    for bad_ip in [
        "169.254.169.254:443",
        "[fd00:ec2::254]:443",
        "100.100.100.200:443",
    ] {
        let addr: SocketAddr = bad_ip.parse().unwrap();
        assert!(validate_resolved_addrs("hooks.slack.example.com", &[addr]).is_err());
        assert!(validate_resolved_addrs("hooks.slack.example.com", &[pub_ip, addr]).is_err());
    }
}

#[test]
fn adversarial_target_url_proxy_and_routing_hardening() {
    let sl_tok = synth_slack_bot_token();

    // 1. MEDIUM-1: Reject Unicode-escaped keys/values, unknown fields, Slack workflows, reserved/duplicate IDs, bad IDs/modes.
    let unicode_escaped_key = r#"[{"id":"soc","name":"ops","\u0077ebhook_url":"https://hooks.slack.example.com/services/T1/B1/tok"}]"#;
    assert!(parse_slack_targets_json(unicode_escaped_key).is_err());

    let unicode_escaped_tok = format!(
        r#"[{{"id":"soc","name":"\u0078oxb-{}"}}]"#,
        "111111111111-222222222222-testtok9999"
    );
    assert!(parse_slack_targets_json(&unicode_escaped_tok).is_err());

    let wf_smuggled_sl = format!(
        r#"[{{"id":"soc","name":"https://hooks.slack.example.com/{}/T1/W1/secret1234"}}]"#,
        "workflows"
    );
    assert!(parse_slack_targets_json(&wf_smuggled_sl).is_err());

    for bad_slack in [
        r#"[{"id":"soc","channel_id":"C01","unknown_extra":1}]"#,
        r#"[{"id":"default","channel_id":"C01"}]"#,
        r#"[{"id":"soc","channel_id":"C01"},{"id":"soc","channel_id":"C02"}]"#,
        r#"[{"id":"soc","delivery_mode":"evil_mode","channel_id":"C01"}]"#,
        r#"[{"id":"soc","channel_id":"../admin"}]"#,
    ] {
        assert!(
            parse_slack_targets_json(bad_slack).is_err(),
            "Expected Slack targets guard to reject: {bad_slack}"
        );
    }

    for bad_teams in [
        r#"[{"id":"soc","\u0067raph_access_token":"secret"}]"#,
        r#"[{"id":"soc","extra_field":"x"}]"#,
        r#"[{"id":"default","delivery_mode":"workflow_webhook"}]"#,
        r#"[{"id":"soc"},{"id":"soc"}]"#,
        r#"[{"id":"soc","delivery_mode":"bogus"}]"#,
        r#"[{"id":"soc","delivery_mode":"graph_api","team_id":"../bad"}]"#,
        r#"[{"id":"soc","delivery_mode":"graph_api","channel_id":"ch?q=1"}]"#,
    ] {
        assert!(
            parse_teams_targets_json(bad_teams).is_err(),
            "Expected Teams targets guard to reject: {bad_teams}"
        );
    }

    // Legitimate Slack/Teams targets canonicalize cleanly and preserve unencoded Teams channel_id.
    let sl_canon = canonicalize_slack_targets_json(
        r#" [ { "id" : "SOC-Tier2" , "name" : " SOC Tier 2 " , "delivery_mode" : "webhook" , "channel_id" : "C0123" , "enabled" : true } ] "#,
    )
    .expect("canonical slack targets");
    assert!(sl_canon.contains("\"id\":\"soc-tier2\""));
    assert!(sl_canon.contains("\"delivery_mode\":\"incoming_webhook\""));

    let tm_canon = canonicalize_teams_targets_json(
        r#"[{"id":"soc-ir","name":"SOC IR","delivery_mode":"graph","team_id":"team-guid-1","channel_id":"19:chan@thread.tacv2","enabled":true}]"#,
    )
    .expect("canonical teams targets");
    let parsed_tm = parse_teams_targets_json(&tm_canon).unwrap();
    assert_eq!(parsed_tm[0].channel_id, "19:chan@thread.tacv2");
    assert_eq!(parsed_tm[0].delivery_mode, "graph_api");
    assert!(canonicalize_slack_targets_json("   ").unwrap().is_empty());
    assert!(canonicalize_teams_targets_json("[]").unwrap().is_empty());

    // 2. MEDIUM-2: Trailing-dot numeric IPs and control/whitespace URL smuggling rejected; canonical URL returned.
    for smuggled in [
        "https://010.1.1.1./hook",
        "https://2852039166./hook",
        "https://010\t.1.1.1/hook",
        "https://hooks.slack.example.com/services\n/evil",
    ] {
        assert!(
            validate_public_https_url(smuggled).is_err(),
            "Expected validate_public_https_url to reject '{smuggled}'"
        );
        assert!(
            validate_outbound_url(smuggled).is_err(),
            "Expected validate_outbound_url to reject '{smuggled}'"
        );
    }
    let sl_wh = format!(
        "https://hooks.slack.example.com:443/{}/T1/B1/tok",
        "services"
    );
    let canon_wh = mk_slack_cfg("", &sl_tok, &sl_wh, "C01")
        .validated_webhook_url()
        .unwrap();
    assert!(!canon_wh.contains(":443/"));
    let tm_wh = synth_teams_workflow_webhook();
    let tm_canon_wh = mk_teams_webhook_cfg(TeamsDeliveryMode::WorkflowWebhook, &tm_wh)
        .validated_webhook_url()
        .unwrap();
    assert!(!tm_canon_wh.contains(":443/"));

    // 3. MEDIUM-3: Proxy SSRF validation blocks metadata, link-local, loopback, unspecified, obfuscated IPs.
    for bad_proxy in [
        "http://169.254.169.254:80",
        "http://[fd00:ec2::254]:80",
        "http://100.100.100.200:80",
        "http://[fe80::1]:8080",
        "http://[::ffff:169.254.169.254]:80",
        "http://metadata.google.internal:80",
        "http://localhost:8080",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
        "http://0.0.0.0:8080",
        "http://010.1.1.1.:8080",
        "https://proxy.example.com\t:8080",
        "https://proxy.example.com:8080#frag",
    ] {
        assert!(
            validate_https_proxy_url(bad_proxy).is_err(),
            "Expected validate_https_proxy_url to reject '{bad_proxy}'"
        );
        let opts = HttpClientOptions {
            https_proxy: Some(bad_proxy),
            ..Default::default()
        };
        assert!(
            build_http_client_with_options(&opts).is_err(),
            "Expected client builder to reject proxy '{bad_proxy}'"
        );
    }
    assert!(build_http_client_with_options(&HttpClientOptions {
        https_proxy: Some("https://proxy.example:8443"),
        ..Default::default()
    })
    .is_ok());

    // 4. LOW-1: Routing rule schema, slug, duplicate, target_id, and secret guards.
    for bad_rule in [
        r#"[{"id":"../bad","platform":"teams","target_id":"default"}]"#,
        r#"[{"id":"r1","platform":"teams","target_id":"default"},{"id":"r1","platform":"slack","target_id":"default"}]"#,
        r#"[{"id":"r1","platform":"teams","target_id":"../evil"}]"#,
        r#"[{"id":"r1","platform":"teams","target_id":"default","unknown":1}]"#,
        r#"[{"id":"r1","name":"rule\nforged","platform":"teams","target_id":"default"}]"#,
    ] {
        assert!(
            parse_routing_rules_json(bad_rule).is_err(),
            "Expected parse_routing_rules_json to reject: {bad_rule}"
        );
    }

    // Cooldown cast must clamp rather than wrap negative for > i64::MAX values.
    let mut tracker = NotificationCooldownTracker::new();
    assert!(tracker.check_and_record("overflow-key", u64::MAX, 1_000));
    assert!(!tracker.check_and_record("overflow-key", u64::MAX, 1_050));
    assert!(!tracker.check_and_record("overflow-key", (i64::MAX as u64) + 1, 2_000));
}
