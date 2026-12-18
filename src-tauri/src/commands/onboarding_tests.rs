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

#[tokio::test]
async fn test_llm_provider_health_card_includes_resolved_base_url_dialect_and_key_source() {
    use crate::commands::connectors::test_connector_health_mode_inner;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let ws = TestWorkspace::new("llm_health_card_detail");
    let state = ws.state().await;
    set_auth_phase(&state, AuthPhase::Unlocked);

    // 1. Offline (live == false), keyless local LLM reports source="local" and resolved base URL.
    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "ollama".into();
            snap.settings.llm_model = "qwen2.5-coder".into();
            snap.settings.custom_fields.insert(
                "ollama_base_url".into(),
                "http://192.0.2.50:1234/v1/".into(),
            );
            snap.secrets.clear();
            snap.secret_sources.clear();
        })
        .unwrap();
    let offline_cards = test_connector_health_mode_inner(&state, false)
        .await
        .expect("offline health check");
    let ai_card = offline_cards
        .iter()
        .find(|c| c["id"] == "ai")
        .expect("LLM Provider card");
    assert_eq!(ai_card["label"], serde_json::json!("LLM Provider"));
    assert_eq!(ai_card["configured"], serde_json::json!(true));
    assert_eq!(ai_card["ok"], serde_json::json!(true));
    assert_eq!(ai_card["status"], serde_json::json!("configured"));
    assert_eq!(ai_card["source"], serde_json::json!("local"));
    let offline_detail = ai_card["detail"].as_str().unwrap_or("");
    assert!(
        offline_detail.contains("ollama/qwen2.5-coder")
            && offline_detail.contains("http://192.0.2.50:1234/v1")
            && !offline_detail.ends_with('/'),
        "expected provider/model and normalized resolved base URL in offline detail, got: {offline_detail}"
    );

    // 2. Offline (live == false) with configured ollama_api_key reports its secret source, not "local".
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
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("ollama_base_url".into(), srv.uri());
            snap.secrets.insert(
                "ollama_api_key".into(),
                Zeroizing::new("demo-local-key".into()),
            );
            snap.secret_sources
                .insert("ollama_api_key".into(), "vault".into());
        })
        .unwrap();
    let offline_authed = test_connector_health_mode_inner(&state, false)
        .await
        .expect("offline authed health check");
    let ai_offline_authed = offline_authed.iter().find(|c| c["id"] == "ai").unwrap();
    assert_eq!(ai_offline_authed["source"], serde_json::json!("vault"));
    assert!(
        ai_offline_authed["detail"]
            .as_str()
            .unwrap_or("")
            .contains(&srv.uri()),
        "expected resolved base URL in offline authed detail, got: {}",
        ai_offline_authed["detail"]
    );

    // 3. Live (live == true) auto-detects openai_compat and includes resolved transport base URL + dialect.
    let live_cards = test_connector_health_mode_inner(&state, true)
        .await
        .expect("live health check");
    let ai_live = live_cards.iter().find(|c| c["id"] == "ai").unwrap();
    assert_eq!(ai_live["ok"], serde_json::json!(true));
    assert_eq!(ai_live["status"], serde_json::json!("healthy"));
    assert_eq!(ai_live["source"], serde_json::json!("vault"));
    let live_detail = ai_live["detail"].as_str().unwrap_or("");
    let expected_resolved = format!("{}/v1", srv.uri());
    assert!(
        live_detail.contains("openai_compat")
            && live_detail.contains("(1 models)")
            && live_detail.contains(&expected_resolved),
        "expected dialect, model count, and resolved base URL ({expected_resolved}) in live detail, got: {live_detail}"
    );
    assert_eq!(ai_live["error"], serde_json::json!(""));

    // 4. Live (live == true) failure preserves ok=false, status="error", and detail==error.
    let fail_srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&fail_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&fail_srv)
        .await;
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("ollama_base_url".into(), fail_srv.uri());
        })
        .unwrap();
    let fail_cards = test_connector_health_mode_inner(&state, true)
        .await
        .expect("live failing health check");
    let ai_fail = fail_cards.iter().find(|c| c["id"] == "ai").unwrap();
    assert_eq!(ai_fail["ok"], serde_json::json!(false));
    assert_eq!(ai_fail["status"], serde_json::json!("error"));
    let fail_err = ai_fail["error"].as_str().unwrap_or("");
    assert!(!fail_err.is_empty(), "expected non-empty error string");
    assert_eq!(ai_fail["detail"].as_str().unwrap_or(""), fail_err);
}

#[tokio::test]
async fn test_llm_provider_health_card_sanitizes_credentials_query_and_secrets_for_non_admin() {
    use crate::commands::connectors::test_connector_health_mode_inner;
    use crate::commands::rbac::CallerRole;

    let ws = TestWorkspace::new("llm_health_card_sanitize");
    let state = ws.state().await;
    set_auth_phase(&state, AuthPhase::Unlocked);
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    // 1. Unconfigured workspace still emits standard message.
    let uncfg_cards = test_connector_health_mode_inner(&state, false)
        .await
        .expect("unconfigured health check");
    let ai_uncfg = uncfg_cards.iter().find(|c| c["id"] == "ai").unwrap();
    assert_eq!(ai_uncfg["configured"], serde_json::json!(false));
    assert_eq!(
        ai_uncfg["detail"],
        serde_json::json!("No LLM provider configured")
    );

    // 2. Embedded userinfo, query, fragment, and secret-like path token never leak (offline or live).
    let path_tok = ["sk-", "proj-", "TEST0123456789abcdefghijkl"].concat();
    let poisoned_url = format!(
        "http://{}:{}@192.0.2.50:1234/v1/{path_tok}?api_key=qs_secret_99#frag_secret_88",
        "svc_user", "super_secret_pw"
    );
    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "ollama".into();
            snap.settings.llm_model = "qwen2.5-coder".into();
            snap.settings
                .custom_fields
                .insert("ollama_base_url".into(), poisoned_url);
        })
        .unwrap();

    let forbidden = [
        "svc_user",
        "super_secret_pw",
        "@",
        "api_key",
        "qs_secret_99",
        "?",
        "frag_secret_88",
        "#",
        path_tok.as_str(),
    ];

    let offline_cards = test_connector_health_mode_inner(&state, false)
        .await
        .expect("offline poisoned health check");
    let ai_offline = offline_cards.iter().find(|c| c["id"] == "ai").unwrap();
    let off_detail = ai_offline["detail"].as_str().unwrap_or("");
    let off_err = ai_offline["error"].as_str().unwrap_or("");
    assert!(
        off_detail.contains("http://192.0.2.50:1234/v1/"),
        "expected sanitized origin+path in offline detail, got: {off_detail}"
    );
    for needle in forbidden {
        assert!(
            !off_detail.contains(needle) && !off_err.contains(needle),
            "forbidden token `{needle}` leaked in offline card: detail={off_detail} error={off_err}"
        );
    }

    let live_cards = test_connector_health_mode_inner(&state, true)
        .await
        .expect("live poisoned health check");
    let ai_live = live_cards.iter().find(|c| c["id"] == "ai").unwrap();
    assert_eq!(ai_live["ok"], serde_json::json!(false));
    let live_detail = ai_live["detail"].as_str().unwrap_or("");
    let live_err = ai_live["error"].as_str().unwrap_or("");
    for needle in forbidden {
        assert!(
            !live_detail.contains(needle) && !live_err.contains(needle),
            "forbidden token `{needle}` leaked in live card: detail={live_detail} error={live_err}"
        );
    }

    // 3. Backslash-smuggled or non-http(s) URLs are omitted fail-closed (no leak).
    for bad_url in [
        format!(
            "http://{}:{}@evil.example.test\\@192.0.2.50:11434",
            "svc_user", "super_secret_pw"
        ),
        "file:///etc/passwd".to_string(),
        format!("{}:{}@192.0.2.50:11434", "svc_user", "super_secret_pw"),
    ] {
        state
            .update_snapshot(|snap| {
                snap.settings
                    .custom_fields
                    .insert("ollama_base_url".into(), bad_url);
            })
            .unwrap();
        let cards = test_connector_health_mode_inner(&state, false)
            .await
            .expect("offline malformed URL health check");
        let detail = cards.iter().find(|c| c["id"] == "ai").unwrap()["detail"]
            .as_str()
            .unwrap_or("");
        assert_eq!(
            detail, "ollama/qwen2.5-coder",
            "malformed/non-http URL should be omitted fail-closed, got: {detail}"
        );
    }

    // 4. Invisible Unicode/BiDi (constructed via escapes), port 0, and oversized URLs (>2048) fail closed.
    let bidi_url = "http://192.0.2.50:11434/v1/\u{202E}hidden".to_string();
    let zwsp_url = "http://192.0.2.50:11434/v1/\u{200B}hidden".to_string();
    let oversized_url = format!("http://192.0.2.50:11434/{}", "a".repeat(2040));
    for bad_url in [
        bidi_url,
        zwsp_url,
        "http://192.0.2.50:0/v1".to_string(),
        oversized_url,
    ] {
        state
            .update_snapshot(|snap| {
                snap.settings
                    .custom_fields
                    .insert("ollama_base_url".into(), bad_url);
            })
            .unwrap();
        let cards = test_connector_health_mode_inner(&state, false)
            .await
            .expect("offline edge-case URL health check");
        let detail = cards.iter().find(|c| c["id"] == "ai").unwrap()["detail"]
            .as_str()
            .unwrap_or("");
        assert_eq!(
            detail, "ollama/qwen2.5-coder",
            "invisible-unicode/port-0/oversized URL should be omitted fail-closed, got: {detail}"
        );
    }
}

#[tokio::test]
async fn test_llm_health_and_discovery_mask_is_sensitive_db_admin_endpoints() {
    use crate::commands::connectors::test_connector_health_mode_inner;
    use crate::commands::rbac::CallerRole;
    use crate::commands::studios::list_ai_models_inner;
    use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let make_sensitive_row = |key: &str, val: &str| AdminControlledSettingRow {
        profile_name: "default".into(),
        key: key.into(),
        category: "ai".into(),
        value_text: val.into(),
        is_sensitive: true,
        locked_for_analysts: true,
        updated_by: "admin".into(),
        updated_at: 1.0,
    };

    let ws = TestWorkspace::new("llm_sensitive_mask");
    let state = ws.state().await;
    set_auth_phase(&state, AuthPhase::Unlocked);

    let srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "models": [{"name": "llama3.3:8b"}]
        })))
        .mount(&srv)
        .await;
    let live_uri = srv.uri();
    let live_port = live_uri.rsplit(':').next().unwrap().to_string();

    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "ollama".into();
            snap.settings.llm_model = "secret-internal-model".into();
            snap.settings
                .custom_fields
                .insert("ollama_base_url".into(), live_uri.clone());
            snap.db_admin_rows = vec![
                make_sensitive_row("ollama_base_url", &live_uri),
                make_sensitive_row("rf_llm_model", "secret-internal-model"),
            ];
        })
        .unwrap();

    // Both Analyst and Admin must receive masked endpoints/models (matching get_bootstrap_state).
    for role in [CallerRole::Analyst, CallerRole::Admin] {
        state.rbac.lock().unwrap().role_override = Some(role);
        for live in [false, true] {
            let cards = test_connector_health_mode_inner(&state, live)
                .await
                .expect("sensitive health check");
            let ai = cards.iter().find(|c| c["id"] == "ai").unwrap();
            let detail = ai["detail"].as_str().unwrap_or("");
            let err = ai["error"].as_str().unwrap_or("");
            assert!(
                !detail.contains(&live_uri)
                    && !detail.contains(&live_port)
                    && !detail.contains("secret-internal-model")
                    && !err.contains(&live_uri),
                "sensitive ollama endpoint/model leaked (role={role:?}, live={live}): detail={detail} err={err}"
            );
            assert!(
                detail.contains("********"),
                "expected masked placeholder in detail (role={role:?}, live={live}), got: {detail}"
            );
        }
    }

    // list_ai_models must also mask the sensitive base_url for Analyst and reject origin-oracle probes.
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let cat = list_ai_models_inner(&state, Some("ollama".into()), None, Some(false))
        .await
        .expect("list_ai_models offline");
    let ollama_entry = cat["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["provider"] == "ollama")
        .unwrap();
    let cat_url = ollama_entry["base_url"].as_str().unwrap_or("");
    assert_eq!(cat_url, "********", "catalog base_url leaked: {cat_url}");
    assert_eq!(
        cat["default_model"],
        serde_json::json!("********"),
        "catalog default_model leaked: {}",
        cat["default_model"]
    );
    for (prov_k, def_v) in cat["provider_defaults"].as_object().unwrap() {
        assert_eq!(
            def_v.as_str().unwrap_or("non-str"),
            "",
            "catalog provider_defaults[{prov_k}] leaked: {def_v}"
        );
    }

    let oracle_err = list_ai_models_inner(
        &state,
        Some("ollama".into()),
        Some(live_uri.clone()),
        Some(false),
    )
    .await
    .unwrap_err();
    assert!(
        oracle_err.contains("Permission denied"),
        "expected analyst custom base_url oracle rejection, got: {oracle_err}"
    );

    // Failed live probe must not leak sensitive endpoint hostname/path in detail or error.
    let closed_url = "http://127.0.0.1:9/private-tenant-gw";
    state
        .update_snapshot(|snap| {
            snap.settings
                .custom_fields
                .insert("ollama_base_url".into(), closed_url.into());
            snap.db_admin_rows = vec![make_sensitive_row("ollama_base_url", closed_url)];
        })
        .unwrap();
    let fail_cards = test_connector_health_mode_inner(&state, true)
        .await
        .expect("failed sensitive live health check");
    let ai_fail = fail_cards.iter().find(|c| c["id"] == "ai").unwrap();
    assert_eq!(ai_fail["ok"], serde_json::json!(false));
    let fail_detail = ai_fail["detail"].as_str().unwrap_or("");
    let fail_err = ai_fail["error"].as_str().unwrap_or("");
    for needle in ["127.0.0.1:9", "private-tenant-gw"] {
        assert!(
            !fail_detail.contains(needle) && !fail_err.contains(needle),
            "sensitive failed endpoint leaked `{needle}`: detail={fail_detail} err={fail_err}"
        );
    }
    assert!(!fail_err.is_empty(), "expected redacted error message");

    // Failed list_ai_models live probe must also redact error and base_url.
    let fail_cat = list_ai_models_inner(&state, Some("ollama".into()), None, Some(true))
        .await
        .expect("failed list_ai_models live");
    let fail_entry = &fail_cat["providers"][0];
    assert_eq!(fail_entry["base_url"], serde_json::json!("********"));
    let fail_cat_err = fail_entry["error"].as_str().unwrap_or("");
    assert!(
        !fail_cat_err.contains("private-tenant-gw") && !fail_cat_err.contains("127.0.0.1:9"),
        "sensitive catalog error leaked endpoint: {fail_cat_err}"
    );

    // Non-sensitive provider (openai) stays visible when only ollama_base_url is sensitive,
    // and becomes masked when rf_llm_base_url is marked sensitive.
    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "openai".into();
            snap.settings.llm_model = "gpt-4.1".into();
            snap.secrets.insert(
                "openai_api_key".into(),
                Zeroizing::new("demo-openai-key".into()),
            );
            snap.settings.custom_fields.remove("openai_base_url");
            snap.settings.llm_base_url = "https://gw.example.com/v1".into();
            snap.db_admin_rows = vec![make_sensitive_row("ollama_base_url", closed_url)];
        })
        .unwrap();
    let openai_open = test_connector_health_mode_inner(&state, false)
        .await
        .unwrap();
    let openai_detail = openai_open.iter().find(|c| c["id"] == "ai").unwrap()["detail"]
        .as_str()
        .unwrap_or("");
    assert!(
        openai_detail.contains("https://gw.example.com/v1"),
        "non-sensitive openai URL should stay visible, got: {openai_detail}"
    );

    state
        .update_snapshot(|snap| {
            snap.db_admin_rows = vec![make_sensitive_row(
                "rf_llm_base_url",
                "https://gw.example.com/v1",
            )];
        })
        .unwrap();
    let openai_masked = test_connector_health_mode_inner(&state, false)
        .await
        .unwrap();
    let masked_detail = openai_masked.iter().find(|c| c["id"] == "ai").unwrap()["detail"]
        .as_str()
        .unwrap_or("");
    assert!(
        !masked_detail.contains("gw.example.com") && masked_detail.contains("********"),
        "sensitive rf_llm_base_url fallback should be masked, got: {masked_detail}"
    );

    // MEDIUM-1: Non-loopback is_sensitive endpoints must return the exact same Permission denied
    // error for wrong guesses and exact matches (no Validation error origin oracle).
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "ollama".into();
            snap.settings.llm_model = "qwen2.5-coder".into();
            snap.settings.llm_base_url.clear();
            snap.settings
                .custom_fields
                .insert("ollama_base_url".into(), "http://192.0.2.77:11434".into());
            snap.settings.custom_fields.insert(
                "openai_base_url".into(),
                "https://gw.example.com:8443/v1".into(),
            );
            snap.db_admin_rows = vec![
                make_sensitive_row("ollama_base_url", "http://192.0.2.77:11434"),
                make_sensitive_row("openai_base_url", "https://gw.example.com:8443/v1"),
            ];
        })
        .unwrap();
    for (prov, wrong_guess, exact_match) in [
        (
            "ollama",
            "http://192.0.2.88:11434",
            "http://192.0.2.77:11434",
        ),
        (
            "openai",
            "https://other.example.com:8443/v1",
            "https://gw.example.com:8443/v1",
        ),
    ] {
        let err_wrong = list_ai_models_inner(
            &state,
            Some(prov.into()),
            Some(wrong_guess.into()),
            Some(false),
        )
        .await
        .unwrap_err();
        let err_exact = list_ai_models_inner(
            &state,
            Some(prov.into()),
            Some(exact_match.into()),
            Some(false),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_wrong, err_exact,
            "origin oracle discrepancy for {prov}: wrong={err_wrong:?} exact={err_exact:?}"
        );
        assert!(
            err_wrong.contains("Permission denied") && !err_wrong.contains("Validation error"),
            "expected uniform Permission denied for {prov}, got: {err_wrong}"
        );
    }

    // MEDIUM-1 (provider=None) & MEDIUM-2: sensitive rf_llm_provider must not leak via
    // custom base_url error messages, default_provider, default_model (incl. gemini-2.5-flash),
    // provider_defaults, or inherited rf_llm_base_url.
    let mut provider_oracle_errs = Vec::new();
    for provider_id in ["ollama", "openai", "gemini"] {
        state
            .update_snapshot(|snap| {
                snap.settings.llm_provider = provider_id.into();
                snap.settings.llm_model.clear();
                snap.settings.llm_base_url = "https://shared-gw.example.com/v1".into();
                snap.settings.custom_fields.clear();
                snap.db_admin_rows = vec![make_sensitive_row("rf_llm_provider", provider_id)];
            })
            .unwrap();
        let err = list_ai_models_inner(
            &state,
            None,
            Some("http://192.0.2.50:11434".into()),
            Some(false),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("Permission denied") && !err.contains("Validation error"),
            "expected uniform Permission denied when rf_llm_provider is sensitive ({provider_id}), got: {err}"
        );
        provider_oracle_errs.push(err);

        let prov_cat = list_ai_models_inner(&state, None, None, Some(false))
            .await
            .unwrap();
        assert_eq!(
            prov_cat["default_provider"],
            serde_json::json!("********"),
            "default_provider leaked for {provider_id}"
        );
        let dm = prov_cat["default_model"].as_str().unwrap_or("");
        assert_eq!(
            dm, "********",
            "default_model must be uniformly masked when rf_llm_provider is sensitive ({provider_id}): {dm}"
        );
        for (pk, pv) in prov_cat["provider_defaults"].as_object().unwrap() {
            assert_eq!(
                pv.as_str().unwrap_or("non-str"),
                "",
                "provider_defaults[{pk}] leaked for {provider_id}: {pv}"
            );
        }
        for entry in prov_cat["providers"].as_array().unwrap() {
            let bu = entry["base_url"].as_str().unwrap_or("");
            assert!(
                !bu.contains("shared-gw.example.com"),
                "inherited rf_llm_base_url leaked default_provider ({provider_id}): {entry}"
            );
        }
    }
    assert!(
        provider_oracle_errs.windows(2).all(|w| w[0] == w[1]),
        "provider oracle errors differed: {provider_oracle_errs:?}"
    );

    // MEDIUM-2 (error branch): marking only rf_llm_model sensitive redacts failed catalog error too.
    state
        .update_snapshot(|snap| {
            snap.settings.llm_provider = "ollama".into();
            snap.settings.llm_model = "secret-internal-model".into();
            snap.settings.llm_base_url.clear();
            snap.settings
                .custom_fields
                .insert("ollama_base_url".into(), closed_url.into());
            snap.db_admin_rows = vec![make_sensitive_row("rf_llm_model", "secret-internal-model")];
        })
        .unwrap();
    let model_fail_cat = list_ai_models_inner(&state, Some("ollama".into()), None, Some(true))
        .await
        .unwrap();
    let model_fail_err = model_fail_cat["providers"][0]["error"]
        .as_str()
        .unwrap_or("");
    assert!(
        model_fail_err.contains("redacted") && !model_fail_err.contains("127.0.0.1:9"),
        "expected redacted catalog error when rf_llm_model is sensitive, got: {model_fail_err}"
    );

    // Health card must also mask provider, model, base_url, [dialect], and source when
    // ONLY rf_llm_provider is marked is_sensitive = true (offline and live).
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    for (provider_id, model, custom_url, shared_url, needles) in [
        (
            "openai",
            "gpt-4o",
            "",
            "https://shared-gw.example.com/v1",
            vec![
                "openai",
                "gpt-4o",
                "api.openai.com",
                "shared-gw.example.com",
            ],
        ),
        (
            "gemini",
            "gemini-2.5-pro",
            "",
            "",
            vec![
                "gemini",
                "gemini-2.5-pro",
                "generativelanguage.googleapis.com",
            ],
        ),
        (
            "ollama",
            "qwen2.5-coder",
            live_uri.as_str(),
            "",
            vec![
                "ollama",
                "qwen2.5-coder",
                "127.0.0.1",
                live_port.as_str(),
                "openai_compat",
                "local",
            ],
        ),
    ] {
        state
            .update_snapshot(|snap| {
                snap.settings.llm_provider = provider_id.into();
                snap.settings.llm_model = model.into();
                snap.settings.llm_base_url = shared_url.into();
                snap.settings.custom_fields.clear();
                if !custom_url.is_empty() {
                    snap.settings
                        .custom_fields
                        .insert("ollama_base_url".into(), custom_url.into());
                }
                snap.secrets.clear();
                snap.secret_sources.clear();
                if provider_id != "ollama" {
                    snap.secrets.insert(
                        format!("{provider_id}_api_key"),
                        Zeroizing::new("demo-cloud-key".into()),
                    );
                    snap.secret_sources
                        .insert(format!("{provider_id}_api_key"), "vault".into());
                }
                snap.db_admin_rows = vec![make_sensitive_row("rf_llm_provider", provider_id)];
            })
            .unwrap();
        let modes: &[bool] = if provider_id == "ollama" {
            &[false, true]
        } else {
            &[false]
        };
        for &live in modes {
            let cards = test_connector_health_mode_inner(&state, live)
                .await
                .expect("sensitive provider health check");
            let ai = cards.iter().find(|c| c["id"] == "ai").unwrap();
            let detail = ai["detail"].as_str().unwrap_or("");
            let err = ai["error"].as_str().unwrap_or("");
            let source = ai["source"].as_str().unwrap_or("");
            for needle in &needles {
                assert!(
                    !detail.contains(needle) && !err.contains(needle) && !source.contains(needle),
                    "sensitive rf_llm_provider ({provider_id}, live={live}) leaked `{needle}`: detail={detail} err={err} source={source}"
                );
            }
            assert!(
                detail.contains("********") && source == "********",
                "expected masked detail and source for sensitive rf_llm_provider ({provider_id}, live={live}), got detail={detail} source={source}"
            );
        }
    }

    // LOW-1: list_ai_models_inner must fail closed when AuthPhase::Locked races after snapshot read.
    set_auth_phase(&state, AuthPhase::Locked);
    for (prov, url) in [
        (Some("ollama".into()), Some(live_uri.clone())),
        (None, None),
    ] {
        let locked_err = list_ai_models_inner(&state, prov, url, Some(false))
            .await
            .unwrap_err();
        assert_eq!(
            locked_err, "Permission denied: workspace is locked.",
            "expected locked-workspace rejection, got: {locked_err}"
        );
    }

    // LOW-2: redact_sensitive_ai_catalog scrubs configured/ok/detected_dialect/models when
    // rf_llm_provider or rf_llm_model is marked is_sensitive.
    use crate::commands::connectors_extra::redact_sensitive_ai_catalog;
    use std::collections::HashSet;
    let mut cat_prov = serde_json::json!({
        "default_provider": "ollama",
        "default_model": "secret-model",
        "provider_defaults": { "ollama": "secret-model" },
        "providers": [{
            "provider": "ollama",
            "configured": true,
            "ok": false,
            "detected_dialect": "ollama",
            "base_url": "http://127.0.0.1:11434",
            "models": ["secret-model"],
            "error": "connection refused at 127.0.0.1:11434"
        }]
    });
    let prov_keys: HashSet<String> = ["rf_llm_provider".into()].into_iter().collect();
    redact_sensitive_ai_catalog(&mut cat_prov, &prov_keys);
    assert_eq!(
        cat_prov["providers"][0]["configured"],
        serde_json::json!(false)
    );
    assert_eq!(cat_prov["providers"][0]["ok"], serde_json::json!(false));
    assert_eq!(
        cat_prov["providers"][0]["detected_dialect"],
        serde_json::Value::Null
    );
    assert_eq!(cat_prov["providers"][0]["models"], serde_json::json!([]));
    assert!(!cat_prov["providers"][0]["error"]
        .as_str()
        .unwrap_or("")
        .contains("127.0.0.1"));

    let mut cat_model = serde_json::json!({
        "default_model": "secret-model",
        "providers": [{ "provider": "ollama", "ok": true, "models": ["secret-model"] }]
    });
    let model_keys: HashSet<String> = ["rf_llm_model".into()].into_iter().collect();
    redact_sensitive_ai_catalog(&mut cat_model, &model_keys);
    assert_eq!(cat_model["providers"][0]["models"], serde_json::json!([]));
}
