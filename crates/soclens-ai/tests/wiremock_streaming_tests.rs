use serde_json::json;
use soclens_ai::copilot::start_device_code_flow_with_http_options;
use soclens_ai::orchestrator::{ActiveRunInfo, KillSwitchController};
use soclens_ai::providers::{
    stream_llm_completion_with_policy, LlmStreamRequest, StreamDelta, ToolLoopPolicy,
};
use std::time::Duration;
use tokio::sync::mpsc;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn base_req(provider: &str, base_url: String, model: &str) -> LlmStreamRequest {
    LlmStreamRequest {
        provider: provider.into(),
        base_url,
        api_key: "mock-llm-api-key-01".into(),
        model: model.into(),
        system_prompt: "You are a SOC analyst.".into(),
        user_prompt: "Analyze 198.51.100.10".into(),
        reasoning_effort: None,
        response_format: None,
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        tools: vec![],
    }
}

#[tokio::test]
async fn wiremock_anthropic_sse_handles_no_space_thinking_text_utf8_and_errors() {
    let server = MockServer::start().await;
    // Mix `data:` (no trailing space) and `data: `, thinking + multi-byte UTF-8 text
    let sse_body = concat!(
        "event: content_block_delta\n",
        "data:{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Step 1\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Café 🚀 中\"}}\n\n",
        "data: {\"type\":\"message_stop\"}\n\n"
    );
    Mock::given(method("POST"))
        .and(path("/messages"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse_body),
        )
        .mount(&server)
        .await;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let req = base_req("anthropic", server.uri(), "claude-sonnet-4-5");
    stream_llm_completion_with_policy(&req, tx, None, ToolLoopPolicy::default())
        .await
        .expect("anthropic sse stream");

    let mut thinking = String::new();
    let mut text = String::new();
    while let Ok(d) = rx.try_recv() {
        match d {
            StreamDelta::Thinking(t) => thinking.push_str(&t),
            StreamDelta::Token(t) => text.push_str(&t),
            _ => {}
        }
    }
    assert_eq!(thinking, "Step 1");
    assert_eq!(text, "Café 🚀 中");

    // Error event in SSE stream must return Err
    let err_server = MockServer::start().await;
    let err_sse = "data: {\"type\":\"error\",\"error\":{\"message\":\"overloaded\"}}\n\n";
    Mock::given(method("POST"))
        .and(path("/messages"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(err_sse),
        )
        .mount(&err_server)
        .await;
    let (tx2, _rx2) = mpsc::unbounded_channel();
    let err_req = base_req("anthropic", err_server.uri(), "claude-sonnet-4-5");
    assert!(
        stream_llm_completion_with_policy(&err_req, tx2, None, ToolLoopPolicy::default())
            .await
            .is_err(),
        "anthropic SSE error event must fail"
    );
}

#[tokio::test]
async fn wiremock_ollama_ndjson_gemini_and_openai_streams() {
    // 1. Ollama NDJSON
    let ollama_srv = MockServer::start().await;
    let ndjson = concat!(
        "{\"message\":{\"thinking\":\"Check IP\",\"content\":\"\"},\"done\":false}\n",
        "{\"message\":{\"content\":\"Clean host.\"},\"done\":true}\n"
    );
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_string(ndjson))
        .mount(&ollama_srv)
        .await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut oreq = base_req("ollama", ollama_srv.uri(), "llama3.2");
    oreq.api_key.clear();
    stream_llm_completion_with_policy(&oreq, tx, None, ToolLoopPolicy::default())
        .await
        .expect("ollama stream");
    let mut out = String::new();
    while let Ok(d) = rx.try_recv() {
        if let StreamDelta::Token(t) = d {
            out.push_str(&t);
        }
    }
    assert_eq!(out, "Clean host.");

    // 2. Gemini JSON generateContent
    let gem_srv = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"^/models/.*:generateContent$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "candidates": [{ "content": { "parts": [{ "text": "Gemini ok" }] } }]
        })))
        .mount(&gem_srv)
        .await;
    let (gtx, mut grx) = mpsc::unbounded_channel();
    let greq = base_req("gemini", gem_srv.uri(), "gemini-2.5-flash");
    stream_llm_completion_with_policy(&greq, gtx, None, ToolLoopPolicy::default())
        .await
        .expect("gemini stream");
    let mut gout = String::new();
    while let Ok(d) = grx.try_recv() {
        if let StreamDelta::Token(t) = d {
            gout.push_str(&t);
        }
    }
    assert_eq!(gout, "Gemini ok");

    // 3. OpenAI SSE
    let oai_srv = MockServer::start().await;
    let oai_sse = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"OpenAI ok\"}}]}\n\n",
        "data: [DONE]\n\n"
    );
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(oai_sse),
        )
        .mount(&oai_srv)
        .await;
    let (otx, mut orx) = mpsc::unbounded_channel();
    let oai_req = base_req("openai", oai_srv.uri(), "gpt-4o-mini");
    stream_llm_completion_with_policy(&oai_req, otx, None, ToolLoopPolicy::default())
        .await
        .expect("openai stream");
    let mut oout = String::new();
    while let Ok(d) = orx.try_recv() {
        if let StreamDelta::Token(t) = d {
            oout.push_str(&t);
        }
    }
    assert_eq!(oout, "OpenAI ok");
}

#[tokio::test]
async fn kill_switch_cancels_in_flight_stream_and_copilot_rejects_empty_client_id() {
    let slow_srv = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(10))
                .set_body_string("data: [DONE]\n\n"),
        )
        .mount(&slow_srv)
        .await;

    let ks = KillSwitchController::default();
    let run_id = "run_wiremock_1";
    let cancel_tok = ks.register_run(ActiveRunInfo {
        run_id: run_id.into(),
        scope_type: "channel".into(),
        scope_id: "ch_1".into(),
        sub_id: "default".into(),
        analyst: "alice".into(),
    });
    assert_eq!(ks.list_active_runs().len(), 1);

    let req = base_req("openai", slow_srv.uri(), "gpt-4o-mini");
    let (tx, _rx) = mpsc::unbounded_channel();
    let stream_fut = tokio::spawn(async move {
        tokio::select! {
            _ = cancel_tok.cancelled() => "cancelled",
            res = stream_llm_completion_with_policy(&req, tx, None, ToolLoopPolicy::default()) => {
                if res.is_ok() { "ok" } else { "err" }
            }
        }
    });

    tokio::time::sleep(Duration::from_millis(40)).await;
    ks.set_engaged(true);
    let outcome = tokio::time::timeout(Duration::from_secs(2), stream_fut)
        .await
        .expect("kill switch must cancel promptly")
        .unwrap();
    assert_eq!(outcome, "cancelled");
    ks.unregister_run(run_id);

    // Copilot validation rejects empty client_id cleanly before network
    let copilot_err =
        start_device_code_flow_with_http_options("common", "   ", "User.Read", None, None)
            .await
            .unwrap_err()
            .to_string();
    assert!(
        copilot_err.to_ascii_lowercase().contains("client")
            || copilot_err.to_ascii_lowercase().contains("empty")
            || copilot_err.to_ascii_lowercase().contains("missing"),
        "expected copilot client_id validation error, got: {copilot_err}"
    );
    let _ = json!({});
}
