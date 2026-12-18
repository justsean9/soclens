use chrono::Utc;
use serde_json::json;
use soclens_ai::orchestrator::{
    execute_dual_chat_turn, resolve_effective_llm_request_with_tools, ChatTurnParams,
    KillSwitchController,
};
use soclens_ai::providers::directline::{
    probe_directline, stream_directline_with_config, validate_directline_base_url,
    validate_directline_token_endpoint, DirectLinePollConfig, MAX_DIRECTLINE_RESPONSE_BYTES,
};
use soclens_ai::providers::{
    can_attach_provider_key, discover_ai_models, resolve_dedicated_llm_api_key,
    resolve_llm_api_key, resolve_provider_base_url, stream_llm_completion_with_policy,
    LlmStreamRequest, StreamDelta, StreamDeltaTx, ToolLoopPolicy,
};
use soclens_core::{AlertQueueItem, AlertSource, ChatToolConfig, ConnectorSettings};
use soclens_storage::{queue_repo, StorageEngine};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::mpsc;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn fast_poll_cfg() -> DirectLinePollConfig {
    DirectLinePollConfig {
        initial_delay: Duration::from_millis(5),
        poll_interval: Duration::from_millis(10),
        follow_up_delay: Duration::from_millis(5),
        max_wait: Duration::from_secs(5),
        max_polls: 15,
    }
}

fn dl_req(base_url: String, api_key: &str, session_key: Option<&str>) -> LlmStreamRequest {
    LlmStreamRequest {
        provider: "copilot_directline".into(),
        base_url,
        api_key: api_key.into(),
        model: "copilot-directline-agent".into(),
        system_prompt: "[Per-Chat Tool Mode: Ask-Only]\nYou are a SOC assistant.".into(),
        user_prompt: "Summarize alert 198.51.100.42".into(),
        history: Vec::new(),
        reasoning_effort: None,
        response_format: None,
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        tools: vec![],
        session_key: session_key.map(str::to_string),
        directline_token_endpoint: None,
    }
}

fn collect_tokens(mut rx: mpsc::UnboundedReceiver<StreamDelta>) -> String {
    let mut out = String::new();
    while let Ok(delta) = rx.try_recv() {
        if let StreamDelta::Token(tok) = delta {
            out.push_str(&tok);
        }
    }
    out
}

#[tokio::test]
async fn directline_secret_happy_path_watermark_greeting_filter_and_adaptive_cards() {
    let server = MockServer::start().await;
    let secret = format!("dl-{}-01", "test");
    let conv_token = "dl-conv-token-01";

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .and(header("authorization", format!("Bearer {secret}").as_str()))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "conversationId": "conv-abc-123",
            "token": conv_token,
            "expires_in": 1800
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-abc-123/activities"))
        .and(header(
            "authorization",
            format!("Bearer {conv_token}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "conv-abc-123|0001"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let poll_count = Arc::new(AtomicUsize::new(0));
    let poll_count_c = Arc::clone(&poll_count);
    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-abc-123/activities"))
        .and(header(
            "authorization",
            format!("Bearer {conv_token}").as_str(),
        ))
        .respond_with(move |req: &Request| {
            let n = poll_count_c.fetch_add(1, Ordering::SeqCst);
            let has_wm = req.url.query_pairs().any(|(k, v)| k == "watermark" && v == "w1");
            if n == 0 {
                // First poll: proactive greeting BEFORE sent_id, plus echoed user message, no bot reply yet
                ResponseTemplate::new(200).set_body_json(json!({
                    "activities": [
                        {
                            "id": "conv-abc-123|0000",
                            "type": "message",
                            "from": { "id": "bot-1" },
                            "text": "Hello! I am your Copilot Studio greeting."
                        },
                        {
                            "id": "conv-abc-123|0001",
                            "type": "message",
                            "from": { "id": "dl_user" },
                            "text": "Summarize alert 198.51.100.42"
                        }
                    ],
                    "watermark": "w1"
                }))
            } else if n == 1 && has_wm {
                // Second poll with watermark=w1: bot reply + Adaptive Card
                ResponseTemplate::new(200).set_body_json(json!({
                    "activities": [
                        {
                            "id": "conv-abc-123|0002",
                            "type": "message",
                            "replyToId": "conv-abc-123|0001",
                            "from": { "id": "bot-1" },
                            "text": "Primary finding for 198.51.100.42.",
                            "attachments": [{
                                "contentType": "application/vnd.microsoft.card.adaptive",
                                "content": {
                                    "type": "AdaptiveCard",
                                    "body": [
                                        { "type": "TextBlock", "text": "Severity: High" },
                                        { "type": "FactSet", "facts": [{ "title": "Verdict", "value": "Malicious" }] }
                                    ]
                                }
                            }]
                        }
                    ],
                    "watermark": "w2"
                }))
            } else {
                // Follow-up poll with watermark=w2: second bubble
                ResponseTemplate::new(200).set_body_json(json!({
                    "activities": [
                        {
                            "id": "conv-abc-123|0003",
                            "type": "message",
                            "replyToId": "conv-abc-123|0001",
                            "from": { "id": "bot-1" },
                            "text": "Recommended action: isolate host."
                        }
                    ]
                }))
            }
        })
        .mount(&server)
        .await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let req = dl_req(format!("{}/v3/directline", server.uri()), &secret, None);
    let (tx, rx) = mpsc::unbounded_channel();
    stream_directline_with_config(&client, &req, StreamDeltaTx::Unbounded(tx), fast_poll_cfg())
        .await
        .expect("Direct Line turn should succeed");

    let text = collect_tokens(rx);
    assert!(
        !text.contains("Copilot Studio greeting"),
        "proactive greeting must be filtered"
    );
    assert!(text.contains("Primary finding for 198.51.100.42."));
    assert!(text.contains("Severity: High"));
    assert!(text.contains("**Verdict**: Malicious"));
    assert!(text.contains("Recommended action: isolate host."));
}

#[tokio::test]
async fn directline_token_endpoint_fallback_omits_auth_header_and_starts_conversation() {
    let server = MockServer::start().await;
    let ep_token = "ep-dl-token-999";

    Mock::given(method("GET"))
        .and(path("/powervirtualagents/directline/token"))
        .and(query_param("api-version", "2022-03-01-preview"))
        .respond_with(|req: &Request| {
            assert!(
                !req.headers.contains_key("authorization"),
                "token endpoint GET must never send Authorization header"
            );
            ResponseTemplate::new(200).set_body_json(json!({
                "token": "ep-dl-token-999",
                "expires_in": 3600,
                "conversationId": "pre-conv"
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .and(header(
            "authorization",
            format!("Bearer {ep_token}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "conversationId": "conv-ep-1",
            "token": ep_token,
            "expires_in": 3600
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-ep-1/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "conv-ep-1|0" })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-ep-1/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "activities": [{
                "id": "conv-ep-1|1",
                "type": "message",
                "replyToId": "conv-ep-1|0",
                "from": { "id": "bot" },
                "text": "Token endpoint reply ok."
            }],
            "watermark": "1"
        })))
        .mount(&server)
        .await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut req = dl_req(format!("{}/v3/directline", server.uri()), "", None);
    req.directline_token_endpoint = Some(format!(
        "{}/powervirtualagents/directline/token?api-version=2022-03-01-preview",
        server.uri()
    ));

    let (tx, rx) = mpsc::unbounded_channel();
    stream_directline_with_config(&client, &req, StreamDeltaTx::Unbounded(tx), fast_poll_cfg())
        .await
        .expect("Token endpoint fallback should succeed");
    assert_eq!(collect_tokens(rx), "Token endpoint reply ok.");
}

#[tokio::test]
async fn directline_session_cache_reuses_conversation_recovers_on_404_and_evicts_on_end() {
    let server = MockServer::start().await;
    let conv_starts = Arc::new(AtomicUsize::new(0));
    let conv_starts_c = Arc::clone(&conv_starts);

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .respond_with(move |_: &Request| {
            let n = conv_starts_c.fetch_add(1, Ordering::SeqCst) + 1;
            ResponseTemplate::new(201).set_body_json(json!({
                "conversationId": format!("conv-s-{n}"),
                "token": format!("tok-{n}"),
                "expires_in": 1800
            }))
        })
        .mount(&server)
        .await;

    let post_hits = Arc::new(AtomicUsize::new(0));
    let post_hits_c = Arc::clone(&post_hits);
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-s-1/activities"))
        .respond_with(move |_: &Request| {
            let hit = post_hits_c.fetch_add(1, Ordering::SeqCst);
            if hit < 2 {
                ResponseTemplate::new(200).set_body_json(json!({ "id": format!("m-{hit}") }))
            } else {
                // Simulate expired/evicted conversation on turn 3
                ResponseTemplate::new(404).set_body_string("Conversation not found")
            }
        })
        .mount(&server)
        .await;

    let post_hits_r = Arc::clone(&post_hits);
    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-s-1/activities"))
        .respond_with(move |req: &Request| {
            let wm = req
                .url
                .query_pairs()
                .find(|(k, _)| k == "watermark")
                .map(|(_, v)| v.to_string());
            let hits = post_hits_r.load(Ordering::SeqCst);
            match (wm.as_deref(), hits) {
                (None, _) => ResponseTemplate::new(200).set_body_json(json!({
                    "activities": [{
                        "id": "b-0", "type": "message", "replyToId": "m-0",
                        "from": { "id": "bot" }, "text": "Turn 1 reply"
                    }],
                    "watermark": "wm1"
                })),
                (Some("wm1"), h) if h >= 2 => ResponseTemplate::new(200).set_body_json(json!({
                    "activities": [{
                        "id": "b-1", "type": "message", "replyToId": "m-1",
                        "from": { "id": "bot" }, "text": "Turn 2 reply"
                    }],
                    "watermark": "wm2"
                })),
                _ => ResponseTemplate::new(200).set_body_json(json!({ "activities": [] })),
            }
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-s-2/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "m2-0" })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-s-2/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "activities": [
                {
                    "id": "b2-0", "type": "message", "replyToId": "m2-0",
                    "from": { "id": "bot" }, "text": "Turn 3 recovered"
                },
                { "id": "b2-end", "type": "endOfConversation", "from": { "id": "bot" } }
            ],
            "watermark": "wm-end"
        })))
        .mount(&server)
        .await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("{}/v3/directline", server.uri());
    let sk = format!(
        "tenant-a:channel:ch-cache-{}",
        uuid::Uuid::new_v4().simple()
    );

    // Turn 1 starts conv-s-1
    let (tx1, rx1) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(base.clone(), "dl-secret", Some(&sk)),
        StreamDeltaTx::Unbounded(tx1),
        fast_poll_cfg(),
    )
    .await
    .unwrap();
    assert_eq!(collect_tokens(rx1), "Turn 1 reply");
    assert_eq!(conv_starts.load(Ordering::SeqCst), 1);

    // Turn 2 reuses conv-s-1 (still 1 conversation start!)
    let (tx2, rx2) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(base.clone(), "dl-secret", Some(&sk)),
        StreamDeltaTx::Unbounded(tx2),
        fast_poll_cfg(),
    )
    .await
    .unwrap();
    assert_eq!(collect_tokens(rx2), "Turn 2 reply");
    assert_eq!(conv_starts.load(Ordering::SeqCst), 1);

    // Turn 3 gets 404 from conv-s-1, transparently starts conv-s-2, and evicts on endOfConversation
    let (tx3, rx3) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(base.clone(), "dl-secret", Some(&sk)),
        StreamDeltaTx::Unbounded(tx3),
        fast_poll_cfg(),
    )
    .await
    .unwrap();
    assert_eq!(collect_tokens(rx3), "Turn 3 recovered");
    assert_eq!(conv_starts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn directline_rejects_ssrf_insecure_and_smuggled_urls() {
    let cred_url = format!(
        "https://{}:{}@directline.example.test/v3/directline",
        "usr", "pwd"
    );
    for bad in [
        "http://directline.example.test/v3/directline",
        "https://169.254.169.254/v3/directline",
        cred_url.as_str(),
        "https://directline.example.test/v3/directline?evil=1",
        "https://directline.example.test/v3/directline#frag",
        "file:///etc/passwd",
    ] {
        assert!(
            validate_directline_base_url(bad).is_err(),
            "must reject bad Direct Line base URL `{bad}`"
        );
    }

    for bad_ep in [
        "",
        "http://copilot.example.com/token",
        "https://169.254.169.254/token",
        "https://copilot.example.com/token#frag",
    ] {
        assert!(
            validate_directline_token_endpoint(bad_ep).is_err(),
            "must reject bad token endpoint `{bad_ep}`"
        );
    }

    // 302 redirect must fail closed without following
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", "http://169.254.169.254/"),
        )
        .mount(&server)
        .await;

    let req = dl_req(format!("{}/v3/directline", server.uri()), "dl-sec", None);
    let (tx, _rx) = mpsc::unbounded_channel();
    let err = stream_llm_completion_with_policy(&req, tx, None, ToolLoopPolicy::default())
        .await
        .expect_err("302 redirect must fail closed");
    assert!(
        err.to_string().to_lowercase().contains("redirect"),
        "expected redirect error, got: {err}"
    );
}

#[tokio::test]
async fn directline_rejects_malicious_conversation_id_path_traversal() {
    let server = MockServer::start().await;
    for evil_id in ["../../admin", "conv?x=1", "conv#frag"] {
        Mock::given(method("POST"))
            .and(path("/v3/directline/conversations"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "conversationId": evil_id,
                "token": "tok",
                "expires_in": 1800
            })))
            .mount(&server)
            .await;

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let req = dl_req(format!("{}/v3/directline", server.uri()), "dl-sec", None);
        let (tx, _rx) = mpsc::unbounded_channel();
        let err = stream_directline_with_config(
            &client,
            &req,
            StreamDeltaTx::Unbounded(tx),
            fast_poll_cfg(),
        )
        .await
        .expect_err("path-traversal conversationId must be rejected");
        assert!(err
            .to_string()
            .contains("Invalid Direct Line conversationId"));
        server.reset().await;
    }
}

#[tokio::test]
async fn directline_never_leaks_secret_or_token_endpoint_in_errors_or_debug_and_prefers_dl_secret()
{
    let mut secrets = HashMap::new();
    secrets.insert("ms_copilot_client_secret".into(), "entra-client-sec".into());
    secrets.insert("ms_copilot_bearer_token".into(), "m365-bearer-tok".into());
    secrets.insert(
        "ms_copilot_directline_secret".into(),
        "dl-secret-123".into(),
    );
    assert_eq!(
        resolve_dedicated_llm_api_key("copilot_directline", &secrets),
        "dl-secret-123"
    );

    // Without directline secret or bearer token, must NOT leak ms_copilot_client_secret or generic LLM keys
    secrets.remove("ms_copilot_directline_secret");
    secrets.remove("ms_copilot_bearer_token");
    secrets.insert("rf_llm_api_key".into(), "generic-rf-key".into());
    secrets.insert("llm_api_key".into(), "generic-llm-key".into());
    assert_eq!(
        resolve_dedicated_llm_api_key("copilot_directline", &secrets),
        ""
    );
    assert_eq!(resolve_llm_api_key("copilot_directline", &secrets), "");

    // Origin-check precedence must match resolve_provider_base_url when both llm_base_url and ms_copilot_directline_url are set
    let mut mixed_settings = ConnectorSettings {
        llm_provider: "copilot_directline".into(),
        llm_base_url: "https://prior-base.example.test/v3/directline".into(),
        ..Default::default()
    };
    mixed_settings.custom_fields.insert(
        "ms_copilot_directline_url".into(),
        "https://regional-dl.example.test/v3/directline".into(),
    );
    let resolved_url = resolve_provider_base_url("copilot_directline", &mixed_settings);
    assert_eq!(
        resolved_url,
        "https://regional-dl.example.test/v3/directline"
    );
    assert!(can_attach_provider_key(
        "copilot_directline",
        &resolved_url,
        &mixed_settings
    ));
    assert!(!can_attach_provider_key(
        "copilot_directline",
        "https://prior-base.example.test/v3/directline",
        &mixed_settings
    ));

    let mut req = dl_req(
        "https://directline.example.test/v3/directline".into(),
        "dl-super-secret-canary-token-xyz",
        None,
    );
    req.directline_token_endpoint =
        Some("https://example.test/api/token?secret=ep-secret-canary".into());
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("dl-super-secret-canary-token-xyz"));
    assert!(!dbg.contains("ep-secret-canary"));
    assert!(dbg.contains("[REDACTED]"));

    // Error paths from failing token endpoint (with ?code=...) and failing /conversations echoing raw secret must scrub both
    let server = MockServer::start().await;
    let raw_dl_sec = "raw-echoed-dl-sec-987654";
    Mock::given(method("POST"))
        .and(path("/v3/directline/tokens/generate"))
        .respond_with(
            ResponseTemplate::new(500).set_body_string(format!("Upstream rejected {raw_dl_sec}")),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pva/token"))
        .respond_with(ResponseTemplate::new(500).set_body_string("token ep boom"))
        .mount(&server)
        .await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let probe_err = probe_directline(
        &client,
        &format!("{}/v3/directline", server.uri()),
        raw_dl_sec,
        None,
    )
    .await
    .expect_err("500 probe must fail");
    assert!(!probe_err.to_string().contains(raw_dl_sec));

    let secret_ep = format!("{}/pva/token?code=ep-query-secret-val", server.uri());
    let ep_err = probe_directline(
        &client,
        &format!("{}/v3/directline", server.uri()),
        "",
        Some(&secret_ep),
    )
    .await
    .expect_err("500 token endpoint must fail");
    assert!(!ep_err.to_string().contains("ep-query-secret-val"));
    assert!(!ep_err.to_string().contains(&secret_ep));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directline_session_cache_isolates_tenants_and_invalidates_on_secret_rotation() {
    let server = MockServer::start().await;
    let starts = Arc::new(AtomicUsize::new(0));
    let starts_c = Arc::clone(&starts);

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .respond_with(move |_: &Request| {
            let id = starts_c.fetch_add(1, Ordering::SeqCst) + 1;
            ResponseTemplate::new(201).set_body_json(json!({
                "conversationId": format!("iso-{id}"),
                "token": format!("tok-{id}"),
                "expires_in": 1800
            }))
        })
        .mount(&server)
        .await;

    struct IsoResp;
    impl Respond for IsoResp {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            if req.method.as_str() == "POST" {
                ResponseTemplate::new(200).set_body_json(json!({ "id": "u1" }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "activities": [{
                        "id": "b1", "type": "message", "replyToId": "u1",
                        "from": { "id": "bot" }, "text": "isolated-ok"
                    }],
                    "watermark": "1"
                }))
            }
        }
    }
    Mock::given(method("POST"))
        .and(wiremock::matchers::path_regex(
            r"^/v3/directline/conversations/iso-\d+/activities$",
        ))
        .respond_with(IsoResp)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(
            r"^/v3/directline/conversations/iso-\d+/activities$",
        ))
        .respond_with(IsoResp)
        .mount(&server)
        .await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("{}/v3/directline", server.uri());
    let shared_scope = format!("channel:shared-{}", uuid::Uuid::new_v4().simple());

    let (tx1, _rx1) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(
            base.clone(),
            "sec-a",
            Some(&format!("tenant-a:{shared_scope}")),
        ),
        StreamDeltaTx::Unbounded(tx1),
        fast_poll_cfg(),
    )
    .await
    .unwrap();

    // Different tenant with same channel ID must NOT reuse tenant-a's conversation
    let (tx2, _rx2) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(
            base.clone(),
            "sec-a",
            Some(&format!("tenant-b:{shared_scope}")),
        ),
        StreamDeltaTx::Unbounded(tx2),
        fast_poll_cfg(),
    )
    .await
    .unwrap();

    // Same tenant after secret rotation must NOT reuse old secret's conversation
    let (tx3, _rx3) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(
            base,
            "sec-rotated",
            Some(&format!("tenant-a:{shared_scope}")),
        ),
        StreamDeltaTx::Unbounded(tx3),
        fast_poll_cfg(),
    )
    .await
    .unwrap();

    assert_eq!(starts.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn directline_redacts_outbound_secrets_and_inbound_replies() {
    let server = MockServer::start().await;
    let out_secret = format!("sk-{}", "live1234567890abcdef1234567890");
    let in_secret = format!("ghp_{}", "1234567890abcdef1234567890abcdef1234");
    let in_secret_c = in_secret.clone();

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "conversationId": "conv-red",
            "token": "tok-red",
            "expires_in": 1800
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-red/activities"))
        .respond_with(move |req: &Request| {
            let body_str = String::from_utf8_lossy(&req.body);
            assert!(
                !body_str.contains("live1234567890abcdef1234567890"),
                "outbound activity leaked API key: {body_str}"
            );
            ResponseTemplate::new(200).set_body_json(json!({ "id": "u1" }))
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-red/activities"))
        .respond_with(move |_: &Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "activities": [{
                    "id": "b1",
                    "type": "message",
                    "replyToId": "u1",
                    "from": { "id": "bot" },
                    "text": format!("Found token {in_secret_c} in logs")
                }],
                "watermark": "1"
            }))
        })
        .mount(&server)
        .await;

    let mut req = dl_req(format!("{}/v3/directline", server.uri()), "dl-sec", None);
    req.user_prompt = format!("Check key {out_secret}");
    let (tx, mut rx) = mpsc::unbounded_channel();
    stream_llm_completion_with_policy(&req, tx, None, ToolLoopPolicy::default())
        .await
        .unwrap();

    let mut combined = String::new();
    while let Ok(d) = rx.try_recv() {
        if let StreamDelta::Token(t) = d {
            combined.push_str(&t);
        }
    }
    assert!(!combined.contains(&in_secret));
    assert!(combined.contains("[REDACTED_GITHUB_TOKEN]"));
}

#[tokio::test]
async fn directline_enforces_response_size_and_poll_timeout_bounds() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "conversationId": "conv-to",
            "token": "tok-to",
            "expires_in": 1800
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-to/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "u1" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-to/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "activities": [] })))
        .mount(&server)
        .await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let req = dl_req(format!("{}/v3/directline", server.uri()), "dl-sec", None);
    let (tx, _rx) = mpsc::unbounded_channel();
    let err = stream_directline_with_config(
        &client,
        &req,
        StreamDeltaTx::Unbounded(tx),
        DirectLinePollConfig {
            initial_delay: Duration::from_millis(2),
            poll_interval: Duration::from_millis(5),
            follow_up_delay: Duration::from_millis(2),
            max_wait: Duration::from_millis(40),
            max_polls: 3,
        },
    )
    .await
    .expect_err("empty polls must time out");
    assert!(err.to_string().contains("timed out"));

    // Oversized JSON response (> MAX_DIRECTLINE_RESPONSE_BYTES) must fail closed
    server.reset().await;
    let oversized_conv = "A".repeat(MAX_DIRECTLINE_RESPONSE_BYTES + 1024);
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_string(format!(r#"{{"conversationId":"{oversized_conv}"}}"#)),
        )
        .mount(&server)
        .await;
    let (tx_big, _rx_big) = mpsc::unbounded_channel();
    let big_err = stream_directline_with_config(
        &client,
        &dl_req(format!("{}/v3/directline", server.uri()), "dl-sec", None),
        StreamDeltaTx::Unbounded(tx_big),
        fast_poll_cfg(),
    )
    .await
    .expect_err("oversized JSON response must be rejected");
    let big_msg = big_err.to_string().to_lowercase();
    assert!(
        big_msg.contains("exceed")
            || big_msg.contains("limit")
            || big_msg.contains("large")
            || big_msg.contains("bytes"),
        "unexpected oversized response error: {big_err}"
    );
}

#[tokio::test]
async fn directline_discovery_live_probe_and_dual_chat_parity() {
    let server = MockServer::start().await;
    let dl_base = format!("{}/v3/directline", server.uri());

    Mock::given(method("POST"))
        .and(path("/v3/directline/tokens/generate"))
        .and(header("authorization", "Bearer dl-live-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversationId": "probe-conv",
            "token": "probe-tok",
            "expires_in": 1800
        })))
        .mount(&server)
        .await;

    let mut settings = ConnectorSettings {
        llm_provider: "copilot_directline".into(),
        ..Default::default()
    };
    settings
        .custom_fields
        .insert("ms_copilot_directline_url".into(), dl_base.clone());

    let mut secrets = HashMap::new();
    secrets.insert(
        "ms_copilot_directline_secret".into(),
        "dl-live-secret".into(),
    );

    assert!(can_attach_provider_key(
        "copilot_directline",
        &dl_base,
        &settings
    ));
    assert!(!can_attach_provider_key(
        "copilot_directline",
        "https://evil.example.test/v3/directline",
        &settings
    ));

    let cat = discover_ai_models(&settings, &secrets, Some("copilot_directline"), None, true).await;
    let entry = &cat["providers"][0];
    assert_eq!(entry["ok"], json!(true));
    assert_eq!(entry["live_verified"], json!(true));

    // Dual-Chat parity across channel and queue scopes
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "conversationId": "dual-conv",
            "token": "dual-tok",
            "expires_in": 1800
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/dual-conv/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "u-dual" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/dual-conv/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "activities": [{
                "id": "b-dual",
                "type": "message",
                "replyToId": "u-dual",
                "from": { "id": "bot" },
                "text": "Dual-chat Direct Line response."
            }],
            "watermark": "1"
        })))
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let storage = StorageEngine::connect_sqlite(&dir.path().join("dl_dual.db"))
        .await
        .unwrap();
    let now = Utc::now();
    queue_repo::upsert_queue_item(
        &storage.pool,
        &AlertQueueItem {
            id: "q-dl-1".into(),
            workspace_id: "ws_default".into(),
            source: AlertSource::SplunkEs,
            external_id: "src-1".into(),
            title: "Direct Line Queue Alert".into(),
            severity: "high".into(),
            status: "new".into(),
            disposition: "undetermined".into(),
            assignee: String::new(),
            tenant_id: "tenant-dl".into(),
            entities: vec![],
            summary: "Test alert".into(),
            raw_json: json!({}),
            occurred_at: now,
            updated_at: now,
            unread: true,
            source_label: "Splunk ES".into(),
            source_category: "siem".into(),
            ai_triage: None,
            evidence: None,
            closeout_note: String::new(),
            closed_at: None,
            closed_by: None,
            fingerprint: "fp-dl-1".into(),
            status_label: "New".into(),
            disposition_label: String::new(),
            instance_id: String::new(),
            instance_name: String::new(),
            notes: vec![],
        },
    )
    .await
    .unwrap();

    let ks = KillSwitchController::default();
    for (scope_type, scope_id) in [("channel", "ch-dl-1"), ("queue", "q-dl-1")] {
        let params = ChatTurnParams {
            scope_type: scope_type.into(),
            scope_id: scope_id.into(),
            sub_id: "main".into(),
            analyst: "alice".into(),
            tenant_id: "tenant-dl".into(),
            prompt: "Triage this".into(),
            settings: settings.clone(),
            secrets: secrets.clone(),
            enable_tools: true,
            ..Default::default()
        };
        let eff_req = resolve_effective_llm_request_with_tools(&params, &ChatToolConfig::default());
        assert_eq!(eff_req.base_url, dl_base);
        assert_eq!(eff_req.api_key, "dl-live-secret");
        assert!(eff_req.session_key.is_some());

        let msg = execute_dual_chat_turn(&storage, &ks, params)
            .await
            .expect("dual chat turn should succeed for copilot_directline");
        assert_eq!(msg.content, "Dual-chat Direct Line response.");
    }
}

#[tokio::test]
async fn directline_refreshes_expiring_cached_token_before_next_turn() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .and(header("authorization", "Bearer dl-refresh-secret"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "conversationId": "conv-ref-1",
            "token": "tok-initial",
            "expires_in": 60
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v3/directline/tokens/refresh"))
        .and(header("authorization", "Bearer tok-initial"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversationId": "conv-ref-1",
            "token": "tok-refreshed",
            "expires_in": 1800
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-ref-1/activities"))
        .and(header("authorization", "Bearer tok-initial"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "u-ref-1" })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-ref-1/activities"))
        .and(header("authorization", "Bearer tok-initial"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "activities": [{
                "id": "b-ref-1", "type": "message", "replyToId": "u-ref-1",
                "from": { "id": "bot" }, "text": "Turn 1 initial token"
            }],
            "watermark": "w1"
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-ref-1/activities"))
        .and(header("authorization", "Bearer tok-refreshed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "u-ref-2" })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-ref-1/activities"))
        .and(header("authorization", "Bearer tok-refreshed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "activities": [{
                "id": "b-ref-2", "type": "message", "replyToId": "u-ref-2",
                "from": { "id": "bot" }, "text": "Turn 2 refreshed token"
            }],
            "watermark": "w2"
        })))
        .mount(&server)
        .await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("{}/v3/directline", server.uri());
    let sk = format!("tenant-ref:channel:ch-{}", uuid::Uuid::new_v4().simple());

    let (tx1, rx1) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(base.clone(), "dl-refresh-secret", Some(&sk)),
        StreamDeltaTx::Unbounded(tx1),
        fast_poll_cfg(),
    )
    .await
    .unwrap();
    assert_eq!(collect_tokens(rx1), "Turn 1 initial token");

    let (tx2, rx2) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(base, "dl-refresh-secret", Some(&sk)),
        StreamDeltaTx::Unbounded(tx2),
        fast_poll_cfg(),
    )
    .await
    .unwrap();
    assert_eq!(collect_tokens(rx2), "Turn 2 refreshed token");
}

#[tokio::test]
async fn directline_dual_chat_parity_works_with_token_endpoint_only() {
    let server = MockServer::start().await;
    let dl_base = format!("{}/v3/directline", server.uri());
    let ep_url = format!(
        "{}/powervirtualagents/token?api-version=2022-03-01-preview",
        server.uri()
    );

    Mock::given(method("GET"))
        .and(path("/powervirtualagents/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token": "ep-only-tok",
            "expires_in": 1800
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "conversationId": "conv-ep-dual",
            "token": "ep-only-tok",
            "expires_in": 1800
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-ep-dual/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "u-ep" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-ep-dual/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "activities": [{
                "id": "b-ep",
                "type": "message",
                "replyToId": "u-ep",
                "from": { "id": "bot" },
                "text": "Token-endpoint-only dual chat ok."
            }],
            "watermark": "1"
        })))
        .mount(&server)
        .await;

    let mut settings = ConnectorSettings {
        llm_provider: "copilot_directline".into(),
        ..Default::default()
    };
    settings
        .custom_fields
        .insert("ms_copilot_directline_url".into(), dl_base);

    let mut secrets = HashMap::new();
    secrets.insert("ms_copilot_token_endpoint".into(), ep_url);

    let dir = TempDir::new().unwrap();
    let storage = StorageEngine::connect_sqlite(&dir.path().join("dl_ep_dual.db"))
        .await
        .unwrap();
    let ks = KillSwitchController::default();
    let params = ChatTurnParams {
        scope_type: "channel".into(),
        scope_id: "ch-ep-only".into(),
        sub_id: "main".into(),
        analyst: "alice".into(),
        tenant_id: "tenant-dl".into(),
        prompt: "Hello via token endpoint".into(),
        settings,
        secrets,
        enable_tools: false,
        ..Default::default()
    };
    let msg = execute_dual_chat_turn(&storage, &ks, params)
        .await
        .expect("token-endpoint-only copilot_directline must work in Dual-Chat");
    assert_eq!(msg.content, "Token-endpoint-only dual chat ok.");
}

#[tokio::test]
async fn directline_skips_un_echoed_pre_send_greeting_and_accepts_intermediate_reply_to_id() {
    let server = MockServer::start().await;
    let secret = "dl-greeting-race-sec";
    let conv_token = "dl-greeting-race-tok";

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "conversationId": "conv-real",
            "token": conv_token,
            "expires_in": 1800
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-real/activities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "conv-real|0000001"
        })))
        .mount(&server)
        .await;

    let poll_n = Arc::new(AtomicUsize::new(0));
    let poll_n_c = Arc::clone(&poll_n);
    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-real/activities"))
        .respond_with(move |_: &Request| {
            let step = poll_n_c.fetch_add(1, Ordering::SeqCst);
            match step {
                0 => {
                    // Poll 0: Direct Line returns Conversation Start greeting (seq 0) plus malformed,
                    // foreign-conv, and u64-overflow activity IDs BEFORE user activity conv-real|0000001
                    // has been echoed in GET. All must fail closed without panicking.
                    ResponseTemplate::new(200).set_body_json(json!({
                        "activities": [
                            {
                                "id": "conv-real|0000000",
                                "type": "message",
                                "from": { "id": "copilot-bot" },
                                "text": "Welcome to Copilot Studio! Ask me anything."
                            },
                            {
                                "id": "|1",
                                "type": "message",
                                "from": { "id": "copilot-bot" },
                                "text": "MALFORMED_EMPTY_CONV_GREETING"
                            },
                            {
                                "id": "conv-real|-1",
                                "type": "message",
                                "from": { "id": "copilot-bot" },
                                "text": "MALFORMED_NEGATIVE_SEQ_GREETING"
                            },
                            {
                                "id": "conv-real|99999999999999999999999999999",
                                "type": "message",
                                "from": { "id": "copilot-bot" },
                                "text": "OVERFLOW_U64_SEQ_GREETING"
                            },
                            {
                                "id": "foreign-conv|0000009",
                                "type": "message",
                                "from": { "id": "copilot-bot" },
                                "text": "FOREIGN_CONV_SEQ_GREETING"
                            }
                        ],
                        "watermark": "0"
                    }))
                }
                1 => {
                    // Poll 1: User echo + typing activity (seq 2)
                    ResponseTemplate::new(200).set_body_json(json!({
                        "activities": [
                            {
                                "id": "conv-real|0000001",
                                "type": "message",
                                "from": { "id": "dl_user" },
                                "text": "Summarize alert 198.51.100.42"
                            },
                            {
                                "id": "conv-real|0000002",
                                "type": "typing",
                                "replyToId": "conv-real|0000001",
                                "from": { "id": "copilot-bot" }
                            }
                        ],
                        "watermark": "2"
                    }))
                }
                _ => {
                    // Poll 2+: Copilot Studio generative answer referencing intermediate activity seq 2
                    ResponseTemplate::new(200).set_body_json(json!({
                        "activities": [{
                            "id": "conv-real|0000003",
                            "type": "message",
                            "replyToId": "conv-real|0000002",
                            "from": { "id": "copilot-bot" },
                            "text": "Actual Copilot Studio answer to your chat."
                        }],
                        "watermark": "3"
                    }))
                }
            }
        })
        .mount(&server)
        .await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let req = dl_req(format!("{}/v3/directline", server.uri()), secret, None);
    let (tx, rx) = mpsc::unbounded_channel();
    stream_directline_with_config(&client, &req, StreamDeltaTx::Unbounded(tx), fast_poll_cfg())
        .await
        .expect("Direct Line should wait past un-echoed greeting and return real answer");

    let text = collect_tokens(rx);
    assert!(
        !text.contains("Welcome to Copilot Studio"),
        "pre-send Conversation Start greeting must not be emitted as chat reply: {text}"
    );
    assert_eq!(text, "Actual Copilot Studio answer to your chat.");
}

#[tokio::test]
async fn directline_rejects_cross_turn_stale_non_seq_reply_to_id_and_caps_button_recursion() {
    let server = MockServer::start().await;

    let conv_starts = Arc::new(AtomicUsize::new(0));
    let conv_starts_c = Arc::clone(&conv_starts);
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations"))
        .respond_with(move |_: &Request| {
            conv_starts_c.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(201).set_body_json(json!({
                "conversationId": "conv-opaque",
                "token": "tok-opaque",
                "expires_in": 1800
            }))
        })
        .mount(&server)
        .await;

    let post_turn = Arc::new(AtomicUsize::new(0));
    let post_turn_c = Arc::clone(&post_turn);
    Mock::given(method("POST"))
        .and(path("/v3/directline/conversations/conv-opaque/activities"))
        .respond_with(move |_: &Request| {
            let t = post_turn_c.fetch_add(1, Ordering::SeqCst) + 1;
            ResponseTemplate::new(200).set_body_json(json!({
                "id": format!("opaque-user-uuid-{t}")
            }))
        })
        .mount(&server)
        .await;

    let mut deep_buttons = json!([{ "title": "DEEP_LEAF_PAST_32_MUST_BE_DROPPED" }]);
    for _ in 0..36 {
        deep_buttons = json!({ "buttons": deep_buttons });
    }

    let post_turn_r = Arc::clone(&post_turn);
    Mock::given(method("GET"))
        .and(path("/v3/directline/conversations/conv-opaque/activities"))
        .respond_with(move |_: &Request| {
            let turn = post_turn_r.load(Ordering::SeqCst);
            if turn <= 1 {
                // Turn 1: user echo omitted; bot replies directly to opaque-user-uuid-1
                ResponseTemplate::new(200).set_body_json(json!({
                    "activities": [{
                        "id": "opaque-bot-1",
                        "type": "message",
                        "replyToId": "opaque-user-uuid-1",
                        "from": { "id": "bot" },
                        "text": "Turn 1 opaque ok."
                    }],
                    "watermark": "wm-op-1"
                }))
            } else if turn == 2 {
                // Turn 2: valid Turn 2 reply sets saw_sent_echo = true FIRST, followed by a delayed/replayed
                // activity referencing Turn 1's un-echoed opaque-user-uuid-1 (plus HeroCard & deep buttons).
                ResponseTemplate::new(200).set_body_json(json!({
                    "activities": [
                        {
                            "id": "opaque-bot-2",
                            "type": "message",
                            "replyToId": "opaque-user-uuid-2",
                            "from": { "id": "bot" },
                            "text": "Turn 2 fresh reply.",
                            "attachments": [
                                {
                                    "contentType": "application/vnd.microsoft.card.hero",
                                    "content": {
                                        "buttons": [{ "type": "openUrl", "title": "Inspect Host" }]
                                    }
                                },
                                {
                                    "contentType": "application/vnd.microsoft.card.adaptive",
                                    "content": deep_buttons
                                }
                            ]
                        },
                        {
                            "id": "t1-late-typing",
                            "type": "typing",
                            "replyToId": "opaque-user-uuid-1",
                            "from": { "id": "bot" }
                        },
                        {
                            "id": "opaque-bot-1-chained-via-typing",
                            "type": "message",
                            "replyToId": "t1-late-typing",
                            "from": { "id": "bot" },
                            "text": "CHAINED_STALE_TYPING_LEAK"
                        },
                        {
                            "id": "t1-late-end",
                            "type": "endOfConversation",
                            "replyToId": "opaque-user-uuid-1",
                            "from": { "id": "bot" }
                        },
                        {
                            "id": "opaque-bot-1-late-replay",
                            "type": "message",
                            "replyToId": "opaque-user-uuid-1",
                            "from": { "id": "bot" },
                            "text": "STALE_TURN_1_REPLAY_LEAK"
                        }
                    ],
                    "watermark": "wm-op-2"
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "activities": [{
                        "id": format!("opaque-bot-{turn}"),
                        "type": "message",
                        "replyToId": format!("opaque-user-uuid-{turn}"),
                        "from": { "id": "bot" },
                        "text": "Turn 3 fresh conversation reply."
                    }],
                    "watermark": "wm-op-3"
                }))
            }
        })
        .mount(&server)
        .await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("{}/v3/directline", server.uri());
    let sk = format!("tenant-op:channel:{}", uuid::Uuid::new_v4().simple());

    let (tx1, rx1) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(base.clone(), "dl-op-sec", Some(&sk)),
        StreamDeltaTx::Unbounded(tx1),
        fast_poll_cfg(),
    )
    .await
    .unwrap();
    assert_eq!(collect_tokens(rx1), "Turn 1 opaque ok.");

    let (tx2, rx2) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(base, "dl-op-sec", Some(&sk)),
        StreamDeltaTx::Unbounded(tx2),
        fast_poll_cfg(),
    )
    .await
    .unwrap();
    let out2 = collect_tokens(rx2);
    assert!(
        !out2.contains("STALE_TURN_1_REPLAY_LEAK") && !out2.contains("CHAINED_STALE_TYPING_LEAK"),
        "stale cross-turn opaque replyToId (direct or chained via stale typing) must fail closed, got: {out2}"
    );
    assert!(out2.contains("Turn 2 fresh reply."));
    assert!(out2.contains("Inspect Host"));
    assert!(
        !out2.contains("DEEP_LEAF_PAST_32_MUST_BE_DROPPED"),
        "adaptive card button recursion must stop at MAX_ADAPTIVE_CARD_DEPTH"
    );

    // Clearing the Direct Line session cache (including mid-turn before cache_put) must evict and reject stale-epoch writes.
    assert_eq!(
        conv_starts.load(Ordering::SeqCst),
        1,
        "stale Turn 1 endOfConversation must not prematurely evict Turn 2 session"
    );
    soclens_ai::providers::clear_directline_session_cache();
    let (tx3, rx3) = mpsc::unbounded_channel();
    let mid_turn_cfg = DirectLinePollConfig {
        follow_up_delay: Duration::from_millis(60),
        ..fast_poll_cfg()
    };
    let clear_mid = tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(25)).await;
        soclens_ai::providers::clear_directline_session_cache();
    });
    stream_directline_with_config(
        &client,
        &dl_req(
            format!("{}/v3/directline", server.uri()),
            "dl-op-sec",
            Some(&sk),
        ),
        StreamDeltaTx::Unbounded(tx3),
        mid_turn_cfg,
    )
    .await
    .unwrap();
    clear_mid.await.unwrap();
    assert_eq!(collect_tokens(rx3), "Turn 3 fresh conversation reply.");
    assert_eq!(conv_starts.load(Ordering::SeqCst), 2);

    // Because clear_directline_session_cache fired mid-Turn-3 before cache_put, Turn 3's stale-epoch
    // cache_put must have been dropped, forcing Turn 4 to start conversation #3!
    let (tx4, _rx4) = mpsc::unbounded_channel();
    stream_directline_with_config(
        &client,
        &dl_req(
            format!("{}/v3/directline", server.uri()),
            "dl-op-sec",
            Some(&sk),
        ),
        StreamDeltaTx::Unbounded(tx4),
        fast_poll_cfg(),
    )
    .await
    .unwrap();
    assert_eq!(
        conv_starts.load(Ordering::SeqCst),
        3,
        "mid-turn clear_directline_session_cache must prevent post-lock cache_put from re-inserting stale token"
    );
}
