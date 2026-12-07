use crate::pam::{
    build_pam_endpoint_url, check_pam_http_status, check_pam_response_len, fetch_pam_secrets,
    redact_pam_error_multi, validate_and_encode_secret_path, validate_pam_base_url,
    PamFetchRequest, PamProviderKind,
};
use crate::pam_akeyless::{
    build_akeyless_auth_url, extract_akeyless_auth_token, normalize_akeyless_secret_path,
    parse_akeyless_credential, parse_akeyless_secret_response, AkeylessCredential,
    DEFAULT_AKEYLESS_BASE_URL,
};
use crate::SecretError;
use serde_json::json;
use url::Url;
use zeroize::Zeroizing;

#[test]
fn rejects_remote_http_and_non_https_pam_base_urls() {
    for bad in [
        "http://vault.example.com:8200",
        "http://10.0.0.10:8200",
        "http://192.0.2.1:8200",
        "http://0.0.0.0:8200",
        "http://localhost.evil.example:8200",
        "ftp://vault.example.com/v1",
        "file:///etc/passwd",
        "https://user:pass@vault.example.com:8200",
        "https://vault.example.com:8200?foo=bar",
        "https://vault.example.com:8200#frag",
        "",
    ] {
        assert!(
            validate_pam_base_url(bad).is_err(),
            "expected PAM base_url '{bad}' to be rejected"
        );
    }

    for ok in [
        "https://vault.example.com:8200",
        "https://vault.example.com/custom-prefix",
        "http://127.0.0.1:8200",
        "http://localhost:8087",
        "http://[::1]:8200",
    ] {
        assert!(
            validate_pam_base_url(ok).is_ok(),
            "expected PAM base_url '{ok}' to be accepted"
        );
    }
}

#[test]
fn rejects_pam_path_traversal_delimiters_and_control_chars() {
    for bad in [
        "",
        "/",
        "//secret/data",
        "secret//data",
        "../sys/raw",
        "secret/../admin",
        "secret/./item",
        "secret/item?version=1",
        "secret/item#fragment",
        "secret\\admin",
        "secret/%2e%2e/admin",
        "secret/%2fadmin",
        "secret/%5cadmin",
        "secret/%3fquery",
        "secret/line1\r\nX-Injected: 1",
        "secret/null\0byte",
        "secret/trailing/",
    ] {
        assert!(
            validate_and_encode_secret_path(bad).is_err(),
            "expected malicious secret_path '{bad}' to be rejected"
        );
    }
}

#[test]
fn percent_encodes_valid_segments_and_preserves_origin() {
    let encoded = validate_and_encode_secret_path("/secret/data/my vault/item+1").unwrap();
    assert_eq!(encoded, "secret/data/my%20vault/item%2B1");

    let url = build_pam_endpoint_url(
        &PamProviderKind::HashicorpVault,
        "https://vault.example.com:8200/",
        "/secret/data/soc team/rf@key",
    )
    .unwrap();
    assert_eq!(
        url.as_str(),
        "https://vault.example.com:8200/v1/secret/data/soc%20team/rf%40key"
    );
    assert!(url.query().is_none());
    assert!(url.fragment().is_none());
}

#[test]
fn debug_and_error_redaction_never_expose_auth_tokens() {
    let req = PamFetchRequest {
        provider: PamProviderKind::HashicorpVault,
        base_url: "https://vault.example.com:8200".into(),
        auth_token: "super-secret-pam-token-99999999".into(),
        secret_path: "secret/data/soc".into(),
        verify_ssl: true,
    };
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("super-secret-pam-token-99999999"));
    assert!(dbg.contains("[REDACTED]"));

    let err = redact_pam_error_multi(
        "request failed with Bearer super_secret_bearer_token_123456 and custom super-secret-pam-token-99999999",
        &["super-secret-pam-token-99999999"],
    );
    assert!(!err.contains("super_secret_bearer_token_123456"));
    assert!(!err.contains("super-secret-pam-token-99999999"));
    assert!(err.contains("[REDACTED]"));
}

#[tokio::test]
async fn fetch_pam_secrets_rejects_remote_http_and_traversal_before_network() {
    let remote_http = PamFetchRequest {
        provider: PamProviderKind::HashicorpVault,
        base_url: "http://vault.example.com:8200".into(),
        auth_token: "token-placeholder".into(),
        secret_path: "secret/data/soc".into(),
        verify_ssl: true,
    };
    let err = fetch_pam_secrets(&remote_http).await.unwrap_err();
    assert!(err.to_string().contains("https://"));

    let traversal = PamFetchRequest {
        provider: PamProviderKind::HashicorpVault,
        base_url: "https://vault.example.com:8200".into(),
        auth_token: "token-placeholder".into(),
        secret_path: "../sys/mounts?raw=1".into(),
        verify_ssl: true,
    };
    let err2 = fetch_pam_secrets(&traversal).await.unwrap_err();
    assert!(matches!(err2, SecretError::Http(_)));
}

#[test]
fn parse_akeyless_credential_handles_api_keys_tokens_and_rejects_malformed() {
    let parsed_key = parse_akeyless_credential("p-abc123_XYZ-9:mySecretAccessKey+/=").unwrap();
    assert_eq!(
        parsed_key,
        AkeylessCredential::AccessKey {
            access_id: "p-abc123_XYZ-9".into(),
            access_key: Zeroizing::new("mySecretAccessKey+/=".into()),
        }
    );
    let dbg = format!("{parsed_key:?}");
    assert!(!dbg.contains("mySecretAccessKey+/=") && dbg.contains("[REDACTED]"));

    assert!(parse_akeyless_credential("p-a:k").is_ok());
    assert!(parse_akeyless_credential(&format!("p-{}:secret", "a".repeat(126))).is_ok());

    let parsed_tok = parse_akeyless_credential("t-shortlived-token-999").unwrap();
    assert!(matches!(parsed_tok, AkeylessCredential::DirectToken(_)));
    assert!(!format!("{parsed_tok:?}").contains("t-shortlived-token-999"));
    assert!(matches!(
        parse_akeyless_credential("generic-jwt.payload.sig").unwrap(),
        AkeylessCredential::DirectToken(_)
    ));

    let too_long_id = format!("p-{}:secret", "a".repeat(127));
    for bad in [
        "",
        "   ",
        "p-abc123:",
        "p-abc123",
        "p-:secret",
        too_long_id.as_str(),
        "p-bad/id:secret",
        "p-bad$id:secret",
        "p-bad id:secret",
        "p-bad\nid:secret",
        "p-bad\0id:secret",
        "p-abc123: secret",
        "p-abc123:secret ",
        "p-abc123:sec ret",
        "p-abc123:sec\r\nret",
        " p-abc123:secret",
        "p-abc123:secret\t",
        " t-leading-space",
        "t-trailing-space ",
        "t-inner space",
        "t-ctrl\nchar",
    ] {
        assert!(
            parse_akeyless_credential(bad).is_err(),
            "expected malformed credential '{bad:?}' to fail"
        );
    }
}

#[test]
fn build_akeyless_auth_url_and_secret_path_enforce_origin_and_traversal() {
    let official = build_akeyless_auth_url(DEFAULT_AKEYLESS_BASE_URL).unwrap();
    assert_eq!(official.as_str(), "https://api.akeyless.io/auth");
    assert!(official.query().is_none() && official.fragment().is_none());

    let gw = build_akeyless_auth_url("https://gw.example.com:8081/api/v2/").unwrap();
    assert_eq!(gw.as_str(), "https://gw.example.com:8081/api/v2/auth");
    assert_eq!(
        gw.origin(),
        Url::parse("https://gw.example.com:8081").unwrap().origin()
    );
    assert_eq!(
        build_akeyless_auth_url("http://127.0.0.1:8081")
            .unwrap()
            .as_str(),
        "http://127.0.0.1:8081/auth"
    );

    for bad_url in [
        "",
        "http://gw.example.com",
        "http://10.0.0.5:8081",
        "https://user:pass@gw.example.com",
        "https://gw.example.com?foo=bar",
        "https://gw.example.com#frag",
        "ftp://gw.example.com",
    ] {
        assert!(
            build_akeyless_auth_url(bad_url).is_err(),
            "bad url: {bad_url}"
        );
    }

    assert_eq!(
        normalize_akeyless_secret_path("/soclens/secrets").unwrap(),
        "/soclens/secrets"
    );
    assert_eq!(
        normalize_akeyless_secret_path("soclens/secrets").unwrap(),
        "/soclens/secrets"
    );
    for bad_path in [
        "",
        "/",
        "//soclens/secrets",
        "../admin",
        "/soclens/%2e%2e/admin",
        "/soclens/secrets?version=1",
        "/soclens/secrets#frag",
        "/soclens\\secrets",
        "/soclens/bad\nline",
    ] {
        assert!(
            normalize_akeyless_secret_path(bad_path).is_err(),
            "bad path: {bad_path:?}"
        );
    }
}

#[test]
fn parse_akeyless_secret_response_unpacks_json_bundles_scalars_and_leaves() {
    let bundle = parse_akeyless_secret_response(&json!({
        "/soclens/secrets": "{\"jira_api_token\":\"jira-1\",\"slack_bot_token\":\"slack-2\",\"empty\":\"\",\"spaces\":\"  \",\"num\":7,\"nested\":{\"a\":\"b\"},\"null_v\":null}"
    }));
    assert_eq!(
        bundle.get("jira_api_token").map(String::as_str),
        Some("jira-1")
    );
    assert_eq!(
        bundle.get("slack_bot_token").map(String::as_str),
        Some("slack-2")
    );
    assert_eq!(bundle.len(), 2);

    let obj = parse_akeyless_secret_response(&json!({
        "/soclens/obj": { "okta_api_token": "okta-3", "ignored_num": 42, "ignored_empty": "" }
    }));
    assert_eq!(obj.len(), 1);
    assert_eq!(
        obj.get("okta_api_token").map(String::as_str),
        Some("okta-3")
    );

    let mixed = parse_akeyless_secret_response(&json!({
        "/soclens/jira_api_token": "leaf-jira-val",
        "/soclens/raw_brace": "{not-valid-json-secret}",
        "/soclens/empty_val": "",
        "/soclens/num_val": 99,
        "plain_key": "plain-val",
        "existing": "explicit-val",
        "/nested/existing": "path-val",
        "/a/bundle": "{\"bundle_wins\":\"from-bundle\",\"existing\":\"bundle-must-not-clobber\"}",
        "/z/bundle_wins": "leaf-must-not-clobber",
        "z_bundle": "{\"plain_key\":\"bundle-must-not-clobber-top\",\"extra_k\":\"extra-v\"}"
    }));
    assert_eq!(
        mixed.get("/soclens/jira_api_token").map(String::as_str),
        Some("leaf-jira-val")
    );
    assert_eq!(
        mixed.get("jira_api_token").map(String::as_str),
        Some("leaf-jira-val")
    );
    assert_eq!(
        mixed.get("raw_brace").map(String::as_str),
        Some("{not-valid-json-secret}")
    );
    assert_eq!(
        mixed.get("plain_key").map(String::as_str),
        Some("plain-val")
    );
    assert_eq!(
        mixed.get("existing").map(String::as_str),
        Some("explicit-val")
    );
    assert_eq!(
        mixed.get("bundle_wins").map(String::as_str),
        Some("from-bundle")
    );
    assert_eq!(mixed.get("extra_k").map(String::as_str), Some("extra-v"));
    assert!(!mixed.contains_key("/soclens/empty_val") && !mixed.contains_key("/soclens/num_val"));
}

#[test]
fn extract_auth_token_and_error_redaction_scrub_access_key_and_exchanged_token() {
    let mut ok_json = json!({"token": "t-exchanged-123"});
    assert_eq!(
        extract_akeyless_auth_token(&mut ok_json).unwrap().as_str(),
        "t-exchanged-123"
    );
    assert_eq!(ok_json.get("token").and_then(|v| v.as_str()), Some(""));
    for mut bad in [
        json!({}),
        json!({"token": ""}),
        json!({"token": "   "}),
        json!({"token": "t-trailing\r\n"}),
        json!({"token": " t-leading"}),
        json!({"token": 123}),
        json!({"token": "t-a\nb"}),
    ] {
        assert!(extract_akeyless_auth_token(&mut bad).is_err());
    }

    let cred = "p-acc123:superSecretAccessKey9988";
    let key = "superSecretAccessKey9988";
    let tok = "t-exchangedSessionToken7766";
    let scrubbed = redact_pam_error_multi(
        &format!("Akeyless failed cred={cred} key={key} token={tok}"),
        &[cred, key, tok],
    );
    assert!(!scrubbed.contains(cred) && !scrubbed.contains(key) && !scrubbed.contains(tok));
    assert!(scrubbed.contains("[REDACTED]"));
}

#[test]
fn pam_http_status_rejects_redirects_and_response_len_enforces_2mib_cap() {
    use reqwest::StatusCode;
    assert!(check_pam_http_status(StatusCode::OK).is_ok());
    assert!(check_pam_http_status(StatusCode::CREATED).is_ok());
    for bad in [
        StatusCode::MOVED_PERMANENTLY,
        StatusCode::FOUND,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::PERMANENT_REDIRECT,
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        assert!(
            check_pam_http_status(bad).is_err(),
            "expected HTTP {bad} to fail closed"
        );
    }

    assert!(check_pam_response_len(2 * 1024 * 1024).is_ok());
    assert!(check_pam_response_len(2 * 1024 * 1024 + 1).is_err());

    let ak_ep = build_pam_endpoint_url(
        &PamProviderKind::Akeyless,
        DEFAULT_AKEYLESS_BASE_URL,
        "/soclens/secrets",
    )
    .unwrap();
    assert_eq!(ak_ep.as_str(), "https://api.akeyless.io/get-secret-value");
    assert!(build_pam_endpoint_url(
        &PamProviderKind::Akeyless,
        DEFAULT_AKEYLESS_BASE_URL,
        "../admin"
    )
    .is_err());
}

#[tokio::test]
async fn fetch_pam_secrets_akeyless_rejects_malformed_cred_and_unsafe_url_before_network() {
    let bad_cred_req = PamFetchRequest {
        provider: PamProviderKind::Akeyless,
        base_url: DEFAULT_AKEYLESS_BASE_URL.into(),
        auth_token: "p-acc123:".into(),
        secret_path: "/soclens/secrets".into(),
        verify_ssl: true,
    };
    let err = fetch_pam_secrets(&bad_cred_req).await.unwrap_err();
    assert!(matches!(err, SecretError::Http(_)));
    assert!(err.to_string().contains("access_key"));
    assert!(!err.to_string().contains("p-acc123:"));

    let bad_url_req = PamFetchRequest {
        provider: PamProviderKind::Akeyless,
        base_url: "http://gw.example.com".into(),
        auth_token: "t-short-canary-token-99".into(),
        secret_path: "/soclens/secrets".into(),
        verify_ssl: true,
    };
    let err2 = fetch_pam_secrets(&bad_url_req).await.unwrap_err();
    assert!(matches!(err2, SecretError::Http(_)));
    assert!(err2.to_string().contains("https://"));
    assert!(!err2.to_string().contains("t-short-canary-token-99"));
}

#[tokio::test]
async fn fetch_pam_secrets_rejects_disabled_verify_ssl_without_leaking_token() {
    let req = PamFetchRequest {
        provider: PamProviderKind::HashicorpVault,
        base_url: "https://vault.example.com:8200".into(),
        auth_token: "token-placeholder".into(),
        secret_path: "secret/data/soclens".into(),
        verify_ssl: false,
    };
    let err = fetch_pam_secrets(&req).await.unwrap_err();
    assert!(matches!(err, SecretError::Http(_)));
    let msg = err.to_string();
    assert!(
        msg.contains("ca_bundle") && msg.contains("TLS certificate verification"),
        "expected actionable CA bundle guidance"
    );
    assert!(!msg.contains("token-placeholder"));

    // Deserializing a JSON PamFetchRequest without `verify_ssl` defaults fail-closed to true.
    let parsed: PamFetchRequest = serde_json::from_str(
        r#"{"provider":"hashicorp_vault","base_url":"https://vault.example.com:8200","auth_token":"tok","secret_path":"secret/data/soclens"}"#,
    )
    .unwrap();
    assert!(parsed.verify_ssl);
}
