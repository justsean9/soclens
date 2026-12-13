use serde_json::json;
use soclens_secrets::fs_secure::ensure_private_dir;
use soclens_secrets::http::{build_hardened_http_client, HardenedHttpConfig};
use soclens_secrets::local_vault::{load_encrypted_secrets, save_encrypted_secrets};
use soclens_secrets::pam::{
    fetch_pam_secrets_with_options, parse_bitwarden_response, parse_delinea_response,
    parse_onepassword_response, parse_vault_kv_response, validate_and_encode_secret_path,
    PamFetchRequest, PamHttpOptions, PamProviderKind,
};
use std::collections::HashMap;
use std::time::Duration;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn pam_response_parsers_cover_all_four_backends_and_reject_missing_fields() {
    // 1. HashiCorp Vault KV2 (nested data.data) and KV1 (flat data)
    let kv2 = json!({ "data": { "data": { "api_key": "tok-kv2", "count": 42 } } });
    let m_kv2 = parse_vault_kv_response(&kv2);
    assert_eq!(m_kv2.get("api_key").map(String::as_str), Some("tok-kv2"));
    assert!(!m_kv2.contains_key("count"));

    let kv1 = json!({ "data": { "api_key": "tok-kv1" } });
    let m_kv1 = parse_vault_kv_response(&kv1);
    assert_eq!(m_kv1.get("api_key").map(String::as_str), Some("tok-kv1"));
    assert!(parse_vault_kv_response(&json!({})).is_empty());

    // 2. 1Password Connect
    let op = json!({
        "fields": [
            { "label": "username", "value": "svc_soc" },
            { "label": "credential", "value": "op-secret-1" },
            { "label": "empty_val" }
        ]
    });
    let m_op = parse_onepassword_response(&op);
    assert_eq!(m_op.get("username").map(String::as_str), Some("svc_soc"));
    assert_eq!(
        m_op.get("credential").map(String::as_str),
        Some("op-secret-1")
    );
    assert!(!m_op.contains_key("empty_val"));
    assert!(parse_onepassword_response(&json!({})).is_empty());

    // 3. Bitwarden
    let bw = json!({
        "data": {
            "login": { "password": "bw-login-pw" },
            "fields": [
                { "name": "splunk_token", "value": "bw-field-tok" }
            ]
        }
    });
    let m_bw = parse_bitwarden_response(&bw);
    assert_eq!(
        m_bw.get("password").map(String::as_str),
        Some("bw-login-pw")
    );
    assert_eq!(
        m_bw.get("splunk_token").map(String::as_str),
        Some("bw-field-tok")
    );
    assert!(parse_bitwarden_response(&json!({})).is_empty());

    // 4. Delinea Secret Server
    let del = json!({
        "items": [
            { "slug": "api-token", "itemValue": "delinea-tok" },
            { "slug": "incomplete" }
        ]
    });
    let m_del = parse_delinea_response(&del);
    assert_eq!(
        m_del.get("api-token").map(String::as_str),
        Some("delinea-tok")
    );
    assert!(!m_del.contains_key("incomplete"));
    assert!(parse_delinea_response(&json!({})).is_empty());
}

#[tokio::test]
async fn wiremock_hardened_http_blocks_redirects_timeouts_and_2mib_stream_overflow() {
    let server = MockServer::start().await;

    // 1. 302 Redirect must NOT be followed
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/redir"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/v1/secret/data/evil"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/evil"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": { "k": "v" } })))
        .expect(0)
        .mount(&server)
        .await;

    let redir_err = fetch_pam_secrets_with_options(
        &PamFetchRequest {
            provider: PamProviderKind::HashicorpVault,
            base_url: server.uri(),
            auth_token: "mock-vault-token".into(),
            secret_path: "secret/data/redir".into(),
            verify_ssl: true,
        },
        &PamHttpOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        redir_err.to_string().contains("302")
            || redir_err.to_string().to_lowercase().contains("http"),
        "expected redirect rejection, got: {redir_err}"
    );

    // 2. Timeout enforcement on build_hardened_http_client
    Mock::given(method("GET"))
        .and(path("/slow"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(3)))
        .mount(&server)
        .await;
    let fast_client = build_hardened_http_client(&HardenedHttpConfig {
        verify_ssl: true,
        request_timeout: Duration::from_secs(1),
        ..Default::default()
    })
    .unwrap();
    assert!(
        fast_client
            .get(format!("{}/slow", server.uri()))
            .send()
            .await
            .is_err(),
        "request exceeding timeout must fail"
    );

    // 3. 2 MiB streaming cap in pam.rs rejects >2 MiB body without OOM
    let oversized = format!(
        r#"{{"data":{{"blob":"{}"}}}}"#,
        "A".repeat(2 * 1024 * 1024 + 128)
    );
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/huge"))
        .respond_with(ResponseTemplate::new(200).set_body_string(oversized))
        .mount(&server)
        .await;
    let huge_err = fetch_pam_secrets_with_options(
        &PamFetchRequest {
            provider: PamProviderKind::HashicorpVault,
            base_url: server.uri(),
            auth_token: "mock-vault-token".into(),
            secret_path: "secret/data/huge".into(),
            verify_ssl: true,
        },
        &PamHttpOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        huge_err.to_string().to_lowercase().contains("size")
            || huge_err.to_string().to_lowercase().contains("limit")
            || huge_err.to_string().to_lowercase().contains("exceed"),
        "expected 2 MiB body cap error, got: {huge_err}"
    );
}

#[test]
fn secrets_mutation_holes_aad_tamper_private_dir_and_encoded_path_injection() {
    // 1. Header-AAD tamper detection in local_vault
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("vault.enc");
    let mut secrets = HashMap::new();
    secrets.insert("splunk_token".into(), "mock-tok-1".into());
    save_encrypted_secrets(&vault_path, "StrongPassphrase!123", "default", &secrets).unwrap();

    let mut raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&vault_path).unwrap()).unwrap();
    // Tamper with header metadata (mem_cost / version) bound into AEAD AAD
    if let Some(obj) = raw.as_object_mut() {
        obj.insert("version".into(), json!(99));
    }
    std::fs::write(&vault_path, serde_json::to_string(&raw).unwrap()).unwrap();
    assert!(
        load_encrypted_secrets(&vault_path, "StrongPassphrase!123", "default").is_err(),
        "tampering with vault header AAD must fail decryption"
    );

    // 2. ensure_private_dir rejects symlinks & tightens 0755 -> 0700
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let target = dir.path().join("real_dir");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&target).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "ensure_private_dir must tighten 0755 to 0700");

        let link_path = dir.path().join("sym_dir");
        symlink(&target, &link_path).unwrap();
        assert!(
            ensure_private_dir(&link_path).is_err(),
            "ensure_private_dir must reject symlinks"
        );
    }

    // 3. validate_and_encode_secret_path rejects encoded %00, %0d%0a, %23, and > 1024 len
    assert!(validate_and_encode_secret_path("app/prod%00key").is_err());
    assert!(validate_and_encode_secret_path("app/prod%0d%0akey").is_err());
    assert!(validate_and_encode_secret_path("app/prod%23frag").is_err());
    assert!(validate_and_encode_secret_path(&"a".repeat(1025)).is_err());
    assert!(validate_and_encode_secret_path(&"a".repeat(1024)).is_ok());
}
