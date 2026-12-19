use serde_json::Value;
use soclens_ai::embeddings::embed_texts_with_config;
use soclens_ai::providers::{
    stream_llm_completion_with_policy, LlmHistoryMessage, LlmStreamRequest, StreamDelta,
    ToolLoopPolicy,
};
use soclens_ai::tool_exec::ToolExecutionOutput;
use soclens_core::ConnectorSettings;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn make_req(provider: &str, base_url: String, model: &str) -> LlmStreamRequest {
    LlmStreamRequest {
        provider: provider.into(),
        base_url,
        api_key: String::new(),
        model: model.into(),
        system_prompt: "You are a SOC analyst.".into(),
        user_prompt: "Current turn question".into(),
        history: vec![
            LlmHistoryMessage::new("user", "First question"),
            LlmHistoryMessage::new("assistant", "First answer"),
        ],
        reasoning_effort: None,
        response_format: None,
        verify_ssl: true,
        ca_bundle: None,
        https_proxy: None,
        tools: Vec::new(),
        session_key: None,
        directline_token_endpoint: None,
    }
}

#[tokio::test]
async fn wiremock_keyless_loopback_openai_sends_history_and_parses_vllm_gemma4_muse_thinking() {
    let server = MockServer::start().await;
    let captured_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let captured_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let body_clone = Arc::clone(&captured_body);
    let auth_clone = Arc::clone(&captured_auth);

    let sse = concat!(
        "data: {\"choices\":[{\"delta\":{\"reasoning\":\"vLLM step 1\\n\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"<|channel>thought\\nGemma4 step<channel|>to=self<|message|>Muse step<|eom|>to=user<|message|>Final verdict.<|eot|>\"}}]}\n\n",
        "data: [DONE]\n\n"
    );

    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(move |req: &Request| {
            *auth_clone.lock().unwrap() = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            *body_clone.lock().unwrap() = serde_json::from_slice(&req.body).ok();
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse)
        })
        .mount(&server)
        .await;

    let req = make_req("openai", format!("{}/v1", server.uri()), "gemma-4-26B");
    assert!(req.has_credentials());
    let (tx, mut rx) = mpsc::unbounded_channel();
    stream_llm_completion_with_policy(&req, tx, None, ToolLoopPolicy::default())
        .await
        .expect("keyless loopback openai should succeed");

    assert!(captured_auth.lock().unwrap().is_none());
    let sent = captured_body.lock().unwrap().clone().unwrap();
    let msgs = sent["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 4);
    assert_eq!(msgs[0]["role"], "system");
    assert_eq!(msgs[1]["role"], "user");
    assert_eq!(msgs[1]["content"], "First question");
    assert_eq!(msgs[2]["role"], "assistant");
    assert_eq!(msgs[2]["content"], "First answer");
    assert_eq!(msgs[3]["role"], "user");
    assert_eq!(msgs[3]["content"], "Current turn question");

    let mut thinking = String::new();
    let mut content = String::new();
    while let Ok(delta) = rx.try_recv() {
        match delta {
            StreamDelta::Thinking(t) => thinking.push_str(&t),
            StreamDelta::Token(c) => content.push_str(&c),
            _ => {}
        }
    }
    assert!(thinking.contains("vLLM step 1"));
    assert!(thinking.contains("Gemma4 step"));
    assert!(thinking.contains("Muse step"));
    assert_eq!(content.trim(), "Final verdict.");
}

#[tokio::test]
async fn wiremock_ollama_native_history_show_num_ctx_thinking_and_tools() {
    let server = MockServer::start().await;
    let captured_chat_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let bodies_clone = Arc::clone(&captured_chat_bodies);

    Mock::given(method("POST"))
        .and(path("/api/show"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "model_info": { "qwen3.context_length": 65536 }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let mut guard = bodies_clone.lock().unwrap();
            let call_num = guard.len();
            guard.push(body);
            if call_num == 0 {
                let ndjson = concat!(
                    "{\"message\":{\"role\":\"assistant\",\"thinking\":\"Planning tool call...\\n\",\"content\":\"\",\"tool_calls\":[{\"function\":{\"name\":\"ioc_extract\",\"arguments\":{\"text\":\"198.51.100.7\"}}}]}}\n",
                    "{\"done\":true}\n"
                );
                ResponseTemplate::new(200).set_body_string(ndjson)
            } else {
                let ndjson = concat!(
                    "{\"message\":{\"role\":\"assistant\",\"content\":\"Observed IOC 198.51.100.7.\"}}\n",
                    "{\"done\":true}\n"
                );
                ResponseTemplate::new(200).set_body_string(ndjson)
            }
        })
        .mount(&server)
        .await;

    let mut req = make_req("ollama", server.uri(), "qwen3-custom-show");
    req.tools = vec![serde_json::json!({
        "name": "ioc_extract",
        "description": "Extract IOCs",
        "parameters": {"type": "object", "properties": {"text": {"type": "string"}}}
    })];

    let tool_exec: soclens_ai::providers::NativeToolExecutor = Box::new(|name, _args| {
        Box::pin(async move {
            ToolExecutionOutput {
                summary: format!("ran {name}"),
                status: "ok".into(),
                result_json: serde_json::json!({ "iocs": ["198.51.100.7"] }),
                matched_findings: vec![],
                sigma_card: None,
                bisection_window: None,
            }
        })
    });

    let (tx, mut rx) = mpsc::unbounded_channel();
    stream_llm_completion_with_policy(&req, tx, Some(tool_exec), ToolLoopPolicy::default())
        .await
        .expect("ollama native tools should succeed");

    let bodies = captured_chat_bodies.lock().unwrap();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0]["options"]["num_ctx"], 65536);
    assert_eq!(bodies[0]["think"], true);
    assert_eq!(bodies[0]["messages"].as_array().unwrap().len(), 4);
    assert!(bodies[0]["tools"].as_array().unwrap().len() == 1);
    assert_eq!(bodies[1]["messages"].as_array().unwrap().len(), 6);

    let mut saw_thinking = false;
    let mut saw_token = false;
    while let Ok(d) = rx.try_recv() {
        match d {
            StreamDelta::Thinking(t) if t.contains("Planning tool call") => saw_thinking = true,
            StreamDelta::Token(c) if c.contains("Observed IOC 198.51.100.7") => saw_token = true,
            _ => {}
        }
    }
    assert!(saw_thinking && saw_token);
}

#[tokio::test]
async fn wiremock_anthropic_and_gemini_enforce_strict_history_alternation() {
    let server = MockServer::start().await;
    let anthropic_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let gemini_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let a_clone = Arc::clone(&anthropic_body);
    let g_clone = Arc::clone(&gemini_body);

    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(move |req: &Request| {
            *a_clone.lock().unwrap() = serde_json::from_slice(&req.body).ok();
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Anthropic ok\"}}\n\n")
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1beta/models/gemini-2.5-flash:generateContent"))
        .respond_with(move |req: &Request| {
            *g_clone.lock().unwrap() = serde_json::from_slice(&req.body).ok();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "candidates": [{"content": {"parts": [{"text": "Gemini ok"}]}}]
            }))
        })
        .mount(&server)
        .await;

    let history = vec![
        LlmHistoryMessage::new("user", "U1"),
        LlmHistoryMessage::new("user", "U2"),
        LlmHistoryMessage::new("assistant", "A1"),
    ];

    let mut a_req = make_req(
        "anthropic",
        format!("{}/v1", server.uri()),
        "claude-sonnet-4",
    );
    a_req.api_key = "sk-ant-test".into();
    a_req.history = history.clone();
    let (tx, _rx) = mpsc::unbounded_channel();
    stream_llm_completion_with_policy(&a_req, tx, None, ToolLoopPolicy::default())
        .await
        .unwrap();

    let a_sent = anthropic_body.lock().unwrap().clone().unwrap();
    let a_msgs = a_sent["messages"].as_array().unwrap();
    assert_eq!(a_msgs.len(), 3);
    assert_eq!(a_msgs[0]["role"], "user");
    assert!(a_msgs[0]["content"]
        .as_str()
        .unwrap()
        .contains("U1\n\n---\n\nU2"));
    assert_eq!(a_msgs[1]["role"], "assistant");
    assert_eq!(a_msgs[2]["role"], "user");

    let mut g_req = make_req(
        "gemini",
        format!("{}/v1beta", server.uri()),
        "gemini-2.5-flash",
    );
    g_req.api_key = "AIza-test".into();
    g_req.history = history;
    let (tx2, _rx2) = mpsc::unbounded_channel();
    stream_llm_completion_with_policy(&g_req, tx2, None, ToolLoopPolicy::default())
        .await
        .unwrap();

    let g_sent = gemini_body.lock().unwrap().clone().unwrap();
    let g_contents = g_sent["contents"].as_array().unwrap();
    assert_eq!(g_contents.len(), 3);
    assert_eq!(g_contents[0]["role"], "user");
    assert_eq!(g_contents[1]["role"], "model");
    assert_eq!(g_contents[2]["role"], "user");
}

#[tokio::test]
async fn wiremock_embeddings_loopback_openai_ollama_and_offline_default() {
    // 1. Blank ConnectorSettings::default() stays offline.
    let blank = ConnectorSettings::default();
    let empty_secrets = HashMap::new();
    let offline_res =
        embed_texts_with_config(&blank, &empty_secrets, None, &["hello".into()]).await;
    assert!(offline_res.is_none());

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [{"index": 0, "embedding": [0.1, 0.2, 0.3]}]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "embeddings": [[0.4, 0.5, 0.6]]
        })))
        .mount(&server)
        .await;

    // 2. Keyless loopback OpenAI /v1/embeddings
    let oa = ConnectorSettings {
        llm_provider: "openai".into(),
        llm_base_url: format!("{}/v1", server.uri()),
        ..Default::default()
    };
    let oa_vecs = embed_texts_with_config(&oa, &empty_secrets, None, &["ioc".into()])
        .await
        .expect("keyless loopback openai embeddings should work");
    assert_eq!(oa_vecs, vec![vec![0.1, 0.2, 0.3]]);

    // 3. Ollama /api/embed with empty llm_provider + explicit ollama_base_url
    let mut ol = ConnectorSettings::default();
    ol.custom_fields
        .insert("ollama_base_url".into(), server.uri());
    let ol_vecs = embed_texts_with_config(&ol, &empty_secrets, None, &["ioc".into()])
        .await
        .expect("ollama /api/embed should work");
    assert_eq!(ol_vecs, vec![vec![0.4, 0.5, 0.6]]);
}
