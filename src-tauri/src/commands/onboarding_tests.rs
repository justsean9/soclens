use super::probes::{
    apply_network_to_settings, test_onboarding_ai_connection_inner,
    test_onboarding_integration_connection_inner, OnboardingNetworkConfig, TestOnboardingAiPayload,
    TestOnboardingIntegrationPayload,
};
use super::{
    complete_onboarding_inner, probe_onboarding_database_inner, CompleteOnboardingPayload,
    OnboardingAiConfig, OnboardingInstanceEntry, OnboardingIntegrationEntry, OnboardingPamConfig,
};
use crate::auth_state::{AuthPhase, UnlockMode};
use crate::commands::test_support::TestWorkspace;
use soclens_secrets::local_vault::load_encrypted_secrets_async;
use soclens_secrets::settings_store::{default_local_keyfile_path, load_settings_from_path_async};
use std::collections::HashMap;
use zeroize::Zeroizing;

fn set_auth_phase(state: &crate::state::AppState, phase: AuthPhase) {
    state.auth.lock().unwrap().phase = phase;
}

#[tokio::test]
async fn test_onboarding_probe_and_complete_reject_locked_phase() {
    let ws = TestWorkspace::new("onboard_locked");
    let state = ws.state().await;
    set_auth_phase(&state, AuthPhase::Locked);

    let err_db = probe_onboarding_database_inner(
        &state,
        format!("postgres://{}:{}@localhost/db", "user", "pass"),
        None,
    )
    .await
    .unwrap_err();
    assert!(err_db.contains("Permission denied"));

    let err_int = test_onboarding_integration_connection_inner(
        &state,
        TestOnboardingIntegrationPayload {
            integration_id: "sentinelone".into(),
            instance_id: "default".into(),
            settings: HashMap::new(),
            secrets: HashMap::new(),
            network: None,
        },
    )
    .await
    .unwrap_err();
    assert!(err_int.contains("Permission denied"));

    let err_ai = test_onboarding_ai_connection_inner(
        &state,
        TestOnboardingAiPayload {
            provider: "openai".into(),
            model: None,
            base_url: None,
            api_key: None,
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
            network: None,
        },
    )
    .await
    .unwrap_err();
    assert!(err_ai.contains("Permission denied"));

    let err_complete = complete_onboarding_inner(
        &state,
        CompleteOnboardingPayload {
            setup_mode: "local_sqlite".into(),
            unlock_mode: UnlockMode::MasterPassphrase,
            master_passphrase: Some("CorrectHorseBatteryStaple123!".into()),
            postgres_url: None,
            seed_demo_alerts: false,
            allow_insecure_certs: false,
            admin_settings_key_b64: None,
            initial_admin_password: None,
            initial_tier2_password: None,
            role_session_ttl_minutes: None,
            display_name: None,
            timezone: None,
            network: None,
            pam: None,
            integrations: vec![],
            ai_config: None,
            personal_overrides: HashMap::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(err_complete.contains("already been completed"));

    // Unlocked phase still rejects complete_onboarding, while allowing probe calls
    set_auth_phase(&state, AuthPhase::Unlocked);
    let err_complete_unlocked = complete_onboarding_inner(
        &state,
        CompleteOnboardingPayload {
            setup_mode: "local_sqlite".into(),
            unlock_mode: UnlockMode::MasterPassphrase,
            master_passphrase: Some("CorrectHorseBatteryStaple123!".into()),
            postgres_url: None,
            seed_demo_alerts: false,
            allow_insecure_certs: false,
            admin_settings_key_b64: None,
            initial_admin_password: None,
            initial_tier2_password: None,
            role_session_ttl_minutes: None,
            display_name: None,
            timezone: None,
            network: None,
            pam: None,
            integrations: vec![],
            ai_config: None,
            personal_overrides: HashMap::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(err_complete_unlocked.contains("already been completed"));
}

#[tokio::test]
async fn test_onboarding_connection_test_redacts_secrets_and_blocks_bad_schemes() {
    let ws = TestWorkspace::new("onboard_probe_t05");
    let state = ws.state().await;
    set_auth_phase(&state, AuthPhase::OnboardingRequired);

    // 1. Default network settings enforce TLS; allow_insecure_certs / verify_ssl=false opts in cleanly
    let mut net_default = soclens_core::ConnectorSettings::default();
    apply_network_to_settings(None, &mut net_default).unwrap();
    assert!(net_default.effective_verify_ssl());
    let mut net_insecure = soclens_core::ConnectorSettings::default();
    apply_network_to_settings(
        Some(&OnboardingNetworkConfig {
            ca_bundle: None,
            https_proxy: None,
            verify_ssl: Some(false),
            allow_insecure_certs: Some(true),
        }),
        &mut net_insecure,
    )
    .unwrap();
    assert!(!net_insecure.effective_verify_ssl());

    // 2. Block bad URL schemes (file://, javascript:, etc.)
    let err_scheme = test_onboarding_integration_connection_inner(
        &state,
        TestOnboardingIntegrationPayload {
            integration_id: "sentinelone".into(),
            instance_id: "default".into(),
            settings: HashMap::from([("s1_console_url".into(), "file:///etc/passwd".into())]),
            secrets: HashMap::new(),
            network: None,
        },
    )
    .await
    .unwrap_err();
    assert!(err_scheme.contains("Invalid URL"));

    // 3. Block secret smuggled in settings
    let err_smuggle = test_onboarding_integration_connection_inner(
        &state,
        TestOnboardingIntegrationPayload {
            integration_id: "sentinelone".into(),
            instance_id: "default".into(),
            settings: HashMap::from([("s1_api_token".into(), "secret-in-settings".into())]),
            secrets: HashMap::new(),
            network: None,
        },
    )
    .await
    .unwrap_err();
    assert!(err_smuggle.contains("secrets, not settings"));

    // 4. Redact secrets in AI error output
    let leaked_key = format!("sk-{}", "proj-TestSecretKeyShouldBeRedacted1234567890");
    let ai_res = test_onboarding_ai_connection_inner(
        &state,
        TestOnboardingAiPayload {
            provider: "openai".into(),
            model: Some("gpt-4o".into()),
            base_url: Some("https://127.0.0.1:1/v1".into()),
            api_key: Some(leaked_key.clone()),
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
            network: None,
        },
    )
    .await
    .expect("probe returns result");
    assert!(!ai_res.ok);
    assert!(!ai_res.detail.contains(&leaked_key));
    if let Some(ref e) = ai_res.error {
        assert!(!e.contains(&leaked_key));
    }
}

#[tokio::test]
async fn test_complete_onboarding_round_trip_multi_instance_and_ai_profile() {
    let ws = TestWorkspace::new("onboard_roundtrip");
    let state = ws.state().await;
    set_auth_phase(&state, AuthPhase::OnboardingRequired);

    let pass = "CorrectHorseBatteryStaple-2026!";
    let payload = CompleteOnboardingPayload {
        setup_mode: "local_sqlite".into(),
        unlock_mode: UnlockMode::MasterPassphrase,
        master_passphrase: Some(pass.into()),
        postgres_url: None,
        seed_demo_alerts: false,
        allow_insecure_certs: false,
        admin_settings_key_b64: None,
        initial_admin_password: None,
        initial_tier2_password: None,
        role_session_ttl_minutes: None,
        display_name: Some("alice.soc".into()),
        timezone: Some("America/New_York".into()),
        network: Some(OnboardingNetworkConfig {
            ca_bundle: Some("/etc/ssl/certs/corp-ca.pem".into()),
            https_proxy: Some("https://proxy.example.com:8443".into()),
            verify_ssl: Some(true),
            allow_insecure_certs: None,
        }),
        pam: Some(OnboardingPamConfig {
            secret_provider: "vault".into(),
            url: Some("https://vault.example.com:8200".into()),
            token: Some(format!("hvs.{}", "test-vault-token-12345")),
        }),
        integrations: vec![
            OnboardingIntegrationEntry {
                integration_id: "sentinelone".into(),
                enabled: true,
                instances: vec![
                    OnboardingInstanceEntry {
                        id: "default".into(),
                        name: "Primary".into(),
                        enabled: true,
                        settings: HashMap::from([(
                            "s1_console_url".into(),
                            "https://prod.s1.example.com".into(),
                        )]),
                        secrets: HashMap::from([(
                            "s1_api_token".into(),
                            "s1-primary-token-abc".into(),
                        )]),
                    },
                    OnboardingInstanceEntry {
                        id: "mssp-eu".into(),
                        name: "MSSP EU".into(),
                        enabled: true,
                        settings: HashMap::from([(
                            "s1_console_url".into(),
                            "https://eu.s1.example.com".into(),
                        )]),
                        secrets: HashMap::from([(
                            "s1_api_token".into(),
                            "s1-mssp-eu-token-xyz".into(),
                        )]),
                    },
                ],
            },
            OnboardingIntegrationEntry {
                integration_id: "splunk".into(),
                enabled: true,
                instances: vec![OnboardingInstanceEntry {
                    id: "default".into(),
                    name: "Primary".into(),
                    enabled: true,
                    settings: HashMap::from([(
                        "splunk_host".into(),
                        "https://splunk.example.com:8089".into(),
                    )]),
                    secrets: HashMap::from([("splunk_token".into(), "splunk-tok-999".into())]),
                }],
            },
            OnboardingIntegrationEntry {
                integration_id: "recorded_future".into(),
                enabled: true,
                instances: vec![OnboardingInstanceEntry {
                    id: "default".into(),
                    name: "Primary".into(),
                    enabled: true,
                    settings: HashMap::from([(
                        "rf_base_url".into(),
                        "https://api.recordedfuture.com".into(),
                    )]),
                    secrets: HashMap::from([("rf_api_token".into(), "rf-tok-777".into())]),
                }],
            },
        ],
        ai_config: Some(OnboardingAiConfig {
            provider: "openai".into(),
            model: Some("gpt-4o".into()),
            base_url: None,
            api_key: Some("sk-test-openai-key-123".into()),
            reasoning_effort: Some("medium".into()),
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
        }),
        personal_overrides: HashMap::new(),
    };

    let _boot = complete_onboarding_inner(&state, payload)
        .await
        .expect("onboarding should succeed");
    assert_eq!(state.auth.lock().unwrap().phase, AuthPhase::Unlocked);

    // Verify encrypted SettingsStore contains non-secret fields and ZERO secrets
    let (loaded_store, _) = load_settings_from_path_async(
        std::path::PathBuf::from(&state.settings_path),
        default_local_keyfile_path(),
        Some(Zeroizing::new(pass.to_string())),
    )
    .await
    .expect("load settings");
    let prof = loaded_store
        .profiles
        .get(&loaded_store.active_profile)
        .expect("active profile");
    assert_eq!(
        prof.get("soclens_analyst_id").map(String::as_str),
        Some("alice.soc")
    );
    assert_eq!(
        prof.get("soclens_timezone").map(String::as_str),
        Some("America/New_York")
    );
    assert_eq!(
        prof.get("ca_bundle").map(String::as_str),
        Some("/etc/ssl/certs/corp-ca.pem")
    );
    assert_eq!(
        prof.get("https_proxy").map(String::as_str),
        Some("https://proxy.example.com:8443")
    );
    assert_eq!(
        prof.get("secret_provider").map(String::as_str),
        Some("vault")
    );
    assert_eq!(
        prof.get("vault_url").map(String::as_str),
        Some("https://vault.example.com:8200")
    );
    assert_eq!(
        prof.get("display_name").map(String::as_str),
        Some("alice.soc")
    );
    assert_eq!(
        prof.get("rf_llm_provider").map(String::as_str),
        Some("openai")
    );
    assert_eq!(prof.get("rf_llm_model").map(String::as_str), Some("gpt-4o"));
    assert!(prof
        .get("sentinelone_instances_json")
        .is_some_and(|j| j.contains("mssp-eu")));

    // Zero secrets in SettingsStore
    for forbidden in [
        "s1_api_token",
        "sentinelone_instance_mssp-eu_s1_api_token",
        "splunk_token",
        "rf_api_token",
        "openai_api_key",
        "vault_token",
    ] {
        assert!(
            !prof.contains_key(forbidden),
            "secret {forbidden} leaked to SettingsStore"
        );
    }

    // Verify encrypted vault.enc.json contains ALL secrets
    let vault_path = ws.path().join("vault.enc.json");
    let secrets = load_encrypted_secrets_async(
        vault_path,
        Zeroizing::new(pass.to_string()),
        "ws_default".to_string(),
    )
    .await
    .expect("load vault");
    assert_eq!(
        secrets.get("s1_api_token").map(String::as_str),
        Some("s1-primary-token-abc")
    );
    assert_eq!(
        secrets
            .get("sentinelone_instance_mssp-eu_s1_api_token")
            .map(String::as_str),
        Some("s1-mssp-eu-token-xyz")
    );
    assert_eq!(
        secrets.get("splunk_token").map(String::as_str),
        Some("splunk-tok-999")
    );
    assert_eq!(
        secrets.get("rf_api_token").map(String::as_str),
        Some("rf-tok-777")
    );
    assert_eq!(
        secrets.get("openai_api_key").map(String::as_str),
        Some("sk-test-openai-key-123")
    );
    assert_eq!(
        secrets.get("vault_token").map(String::as_str),
        Some(format!("hvs.{}", "test-vault-token-12345").as_str())
    );
}

#[tokio::test]
async fn test_ollama_http_and_https_discovery_and_onboarding_guards() {
    use crate::commands::studios::list_ai_models_inner;

    let ws = TestWorkspace::new("ollama_http_guards");
    let state = ws.state().await;
    set_auth_phase(&state, AuthPhase::OnboardingRequired);

    // 1. Saved non-loopback HTTP and HTTPS Ollama origins are permitted by list_ai_models_inner.
    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "ollama".into();
            snap.settings.llm_base_url = "http://192.0.2.50:11434".into();
        })
        .unwrap();
    assert!(list_ai_models_inner(
        &state,
        Some("ollama".into()),
        Some("http://192.0.2.50:11434".into()),
        Some(false),
    )
    .await
    .is_ok());

    // Unsaved non-loopback HTTP Ollama origin is rejected.
    assert!(list_ai_models_inner(
        &state,
        Some("ollama".into()),
        Some("http://192.0.2.99:11434".into()),
        Some(false),
    )
    .await
    .is_err());

    // Metadata IP is rejected even if saved.
    state
        .update_snapshot(|snap| {
            snap.settings.llm_base_url = "http://169.254.169.254".into();
        })
        .unwrap();
    assert!(list_ai_models_inner(
        &state,
        Some("ollama".into()),
        Some("http://169.254.169.254".into()),
        Some(false),
    )
    .await
    .is_err());

    // HTTPS Ollama origin continues to work.
    state
        .update_snapshot(|snap| {
            snap.settings.llm_base_url = "https://ollama.example.test:11434".into();
        })
        .unwrap();
    assert!(list_ai_models_inner(
        &state,
        Some("ollama".into()),
        Some("https://ollama.example.test:11434".into()),
        Some(false),
    )
    .await
    .is_ok());

    // Non-Ollama providers still reject remote HTTP in onboarding probe.
    let err_openai_http = test_onboarding_ai_connection_inner(
        &state,
        TestOnboardingAiPayload {
            provider: "openai".into(),
            model: Some("gpt-4o".into()),
            base_url: Some("http://192.0.2.50:8080/v1".into()),
            api_key: Some("sk-test-123".into()),
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
            network: None,
        },
    )
    .await
    .expect_err("openai remote http must fail validation");
    assert!(err_openai_http.contains("Invalid AI base URL"));

    // Ollama metadata IP fails onboarding probe validation before any network call.
    let err_ollama_meta = test_onboarding_ai_connection_inner(
        &state,
        TestOnboardingAiPayload {
            provider: "ollama".into(),
            model: Some("llama3.1".into()),
            base_url: Some("http://169.254.169.254".into()),
            api_key: None,
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
            network: None,
        },
    )
    .await
    .expect_err("ollama metadata IP must fail validation");
    assert!(err_ollama_meta.contains("Invalid AI base URL"));

    // Complete onboarding accepts non-loopback HTTP Ollama base_url.
    let pass = "CorrectHorseBatteryStaple-2026!";
    let payload = CompleteOnboardingPayload {
        setup_mode: "local_sqlite".into(),
        unlock_mode: UnlockMode::MasterPassphrase,
        master_passphrase: Some(pass.into()),
        postgres_url: None,
        seed_demo_alerts: false,
        allow_insecure_certs: false,
        admin_settings_key_b64: None,
        initial_admin_password: None,
        initial_tier2_password: None,
        role_session_ttl_minutes: None,
        display_name: Some("ollama.analyst".into()),
        timezone: Some("UTC".into()),
        network: None,
        pam: None,
        integrations: vec![],
        personal_overrides: HashMap::new(),
        ai_config: Some(OnboardingAiConfig {
            provider: "ollama".into(),
            model: Some("llama3.1:8b".into()),
            base_url: Some("http://192.0.2.50:11434".into()),
            api_key: None,
            reasoning_effort: None,
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
        }),
    };
    complete_onboarding_inner(&state, payload)
        .await
        .expect("complete_onboarding should accept http:// Ollama base_url");
    let snap = state.snapshot().unwrap();
    assert_eq!(snap.settings.llm_provider, "ollama");
    assert_eq!(snap.settings.llm_base_url, "http://192.0.2.50:11434");
}

#[tokio::test]
async fn test_copilot_directline_onboarding_saves_secret_and_url_and_blocks_bad_url() {
    let ws = TestWorkspace::new("copilot_directline_onboarding");
    let state = ws.state().await;
    set_auth_phase(&state, AuthPhase::OnboardingRequired);

    // Remote http:// Direct Line URL must fail closed during onboarding probe
    let err_http = test_onboarding_ai_connection_inner(
        &state,
        TestOnboardingAiPayload {
            provider: "copilot_directline".into(),
            model: None,
            base_url: Some("http://directline.example.test/v3/directline".into()),
            api_key: Some("dl-secret-test".into()),
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
            network: None,
        },
    )
    .await
    .expect_err("remote http:// Direct Line URL must be rejected");
    assert!(err_http.contains("Invalid Direct Line URL"));

    // Complete onboarding saves secret to ms_copilot_directline_secret (not ms_copilot_bearer_token)
    let pass = "CorrectHorseBatteryStaple-2026!";
    let payload = CompleteOnboardingPayload {
        setup_mode: "local_sqlite".into(),
        unlock_mode: UnlockMode::MasterPassphrase,
        master_passphrase: Some(pass.into()),
        postgres_url: None,
        seed_demo_alerts: false,
        allow_insecure_certs: false,
        admin_settings_key_b64: None,
        initial_admin_password: None,
        initial_tier2_password: None,
        role_session_ttl_minutes: None,
        display_name: Some("dl.analyst".into()),
        timezone: Some("UTC".into()),
        network: None,
        pam: None,
        integrations: vec![],
        personal_overrides: HashMap::new(),
        ai_config: Some(OnboardingAiConfig {
            provider: "copilot_directline".into(),
            model: Some("copilot-directline-agent".into()),
            base_url: Some("https://europe.directline.example.test/v3/directline/".into()),
            api_key: Some("dl-secret-onboarding-99".into()),
            reasoning_effort: None,
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
        }),
    };
    complete_onboarding_inner(&state, payload)
        .await
        .expect("complete_onboarding should succeed for copilot_directline");

    let snap = state.snapshot().unwrap();
    assert_eq!(snap.settings.llm_provider, "copilot_directline");
    assert_eq!(
        snap.settings
            .custom_fields
            .get("ms_copilot_directline_url")
            .map(String::as_str),
        Some("https://europe.directline.example.test/v3/directline")
    );

    let secrets = load_encrypted_secrets_async(
        ws.path().join("vault.enc.json"),
        Zeroizing::new(pass.to_string()),
        "ws_default".to_string(),
    )
    .await
    .expect("load vault");
    assert_eq!(
        secrets
            .get("ms_copilot_directline_secret")
            .map(String::as_str),
        Some("dl-secret-onboarding-99")
    );
    assert!(
        !secrets.contains_key("ms_copilot_bearer_token"),
        "Direct Line secret must not be stored under ms_copilot_bearer_token"
    );
}

#[tokio::test]
async fn test_unified_local_llm_onboarding_dialect_probe_key_isolation_and_unlocked_rbac() {
    use crate::commands::rbac::CallerRole;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let ws = TestWorkspace::new("unified_local_llm_onboarding");
    let state = ws.state().await;
    set_auth_phase(&state, AuthPhase::OnboardingRequired);

    // 1. Ephemeral onboarding probe auto-detects OpenAI-compat dialect when /api/tags returns 404.
    let srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .and(header("authorization", "Bearer demo-local-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [{"id": "qwen2.5-coder"}]
        })))
        .mount(&srv)
        .await;

    let probe_res = test_onboarding_ai_connection_inner(
        &state,
        TestOnboardingAiPayload {
            provider: "ollama".into(),
            model: None,
            base_url: Some(srv.uri()),
            api_key: Some("demo-local-key".into()),
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
            network: None,
        },
    )
    .await
    .expect("probe should succeed");
    assert!(probe_res.ok, "expected ok probe: {probe_res:?}");
    assert_eq!(probe_res.models, Some(vec!["qwen2.5-coder".to_string()]));
    assert!(
        probe_res.detail.contains("openai_compat"),
        "expected detected dialect in detail: {}",
        probe_res.detail
    );

    // 2. Completing onboarding stores ollama_base_url + ollama_api_key (not rf_llm_api_key/openai_api_key).
    let pass = "CorrectHorseBatteryStaple-2026!";
    let payload = CompleteOnboardingPayload {
        setup_mode: "local_sqlite".into(),
        unlock_mode: UnlockMode::MasterPassphrase,
        master_passphrase: Some(pass.into()),
        postgres_url: None,
        seed_demo_alerts: false,
        allow_insecure_certs: false,
        admin_settings_key_b64: None,
        initial_admin_password: None,
        initial_tier2_password: None,
        role_session_ttl_minutes: None,
        display_name: Some("local.analyst".into()),
        timezone: Some("UTC".into()),
        network: None,
        pam: None,
        integrations: vec![],
        personal_overrides: HashMap::new(),
        ai_config: Some(OnboardingAiConfig {
            provider: "local_llm".into(),
            model: Some("qwen2.5-coder".into()),
            base_url: Some("http://192.0.2.50:1234/v1".into()),
            api_key: Some("demo-local-key".into()),
            reasoning_effort: None,
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
        }),
    };
    complete_onboarding_inner(&state, payload)
        .await
        .expect("complete_onboarding should succeed");

    let snap = state.snapshot().unwrap();
    assert_eq!(snap.settings.llm_provider, "ollama");
    assert_eq!(
        snap.settings
            .custom_fields
            .get("ollama_base_url")
            .map(String::as_str),
        Some("http://192.0.2.50:1234/v1")
    );
    assert!(!snap.settings.custom_fields.contains_key("openai_base_url"));

    let secrets = load_encrypted_secrets_async(
        ws.path().join("vault.enc.json"),
        Zeroizing::new(pass.to_string()),
        "ws_default".to_string(),
    )
    .await
    .expect("load vault");
    assert_eq!(
        secrets.get("ollama_api_key").map(String::as_str),
        Some("demo-local-key")
    );
    assert!(!secrets.contains_key("rf_llm_api_key"));
    assert!(!secrets.contains_key("openai_api_key"));

    // 3. In AuthPhase::Unlocked, non-admin cannot probe unsaved non-loopback custom AI URLs.
    set_auth_phase(&state, AuthPhase::Unlocked);
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let err_analyst = test_onboarding_ai_connection_inner(
        &state,
        TestOnboardingAiPayload {
            provider: "ollama".into(),
            model: None,
            base_url: Some("http://192.0.2.99:11434".into()),
            api_key: None,
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
            network: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        err_analyst.contains("Permission denied"),
        "expected Permission denied for analyst custom probe, got: {err_analyst}"
    );

    // 4. In AuthPhase::Unlocked, non-admin cannot pass network overrides (proxy/TLS/CA) even on loopback.
    let err_net = test_onboarding_ai_connection_inner(
        &state,
        TestOnboardingAiPayload {
            provider: "ollama".into(),
            model: None,
            base_url: Some("http://127.0.0.1:11434".into()),
            api_key: None,
            copilot_auth_mode: None,
            copilot_tenant_id: None,
            copilot_client_id: None,
            copilot_client_secret: None,
            network: Some(OnboardingNetworkConfig {
                ca_bundle: None,
                https_proxy: Some("https://proxy.example.test:8443".into()),
                verify_ssl: None,
                allow_insecure_certs: Some(true),
            }),
        },
    )
    .await
    .unwrap_err();
    assert!(
        err_net.contains("Permission denied"),
        "expected Permission denied for analyst network override, got: {err_net}"
    );

    // 5. In AuthPhase::Unlocked, non-admin cannot pass an unsaved base_url to list_ai_models_inner.
    let err_list = crate::commands::studios::list_ai_models_inner(
        &state,
        Some("ollama".into()),
        Some("http://127.0.0.1:19999".into()),
        Some(true),
    )
    .await
    .unwrap_err();
    assert!(
        err_list.contains("Permission denied"),
        "expected Permission denied for analyst list_ai_models custom base_url, got: {err_list}"
    );
}
