use super::*;
use std::fs;

#[test]
fn enforces_https_for_remote_and_allows_loopback_http() {
    assert!(validate_outbound_url("https://api.example.com/v1").is_ok());
    assert!(validate_outbound_url("http://127.0.0.1:11434").is_ok());
    assert!(validate_outbound_url("http://localhost:8089").is_ok());
    assert!(validate_outbound_url("http://[::1]:8089").is_ok());
    assert!(validate_outbound_url("http://api.example.com/v1").is_err());
    assert!(validate_outbound_url("file:///etc/passwd").is_err());
    assert!(validate_outbound_url_with_loopback("http://127.0.0.1:8080", false).is_err());
}

#[test]
fn rejects_non_public_ips_and_path_traversal_segments() {
    for non_public in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "198.51.100.1",
        "203.0.113.1",
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "2001:db8::1",
        "2001:2::1",
        "2001:2:0:ffff::1",
        "2001:10::1",
        "2001:1f::1",
        "2001:20::1",
        "2001:2f::1",
        "2002:0101:0101::1",
        "2002:0808:0808::1",
        "3fff::1",
        "3fff:0fff::1",
        "::ffff:10.0.0.5",
        "::ffff:127.0.0.1",
        "::ffff:192.88.99.1",
        "0200::1",
        "4000::1",
        "5f00::1",
        "8000::1",
        "fe00::1",
    ] {
        let ip: IpAddr = non_public.parse().unwrap();
        assert!(!is_public_ip(ip), "expected non-public: {non_public}");
    }
    assert!(is_public_ip("1.1.1.1".parse().unwrap()));
    assert!(is_public_ip("2001:2:1::1".parse().unwrap()));
    assert!(is_public_ip("2001:30::1".parse().unwrap()));
    assert!(is_public_ip("3fff:1000::1".parse().unwrap()));
    assert!(validate_and_encode_path_segment("../admin").is_err());
    assert!(validate_and_encode_path_segment("foo/bar").is_err());
    assert!(validate_and_encode_path_segment("foo?bar=1").is_err());
    assert!(validate_and_encode_path_segment("foo#frag").is_err());
    assert_eq!(
        validate_and_encode_path_segment("gemini-2.5-flash").unwrap(),
        "gemini-2.5-flash"
    );
}

#[test]
fn validate_external_ioc_target_blocks_obfuscated_ips_and_local_urls() {
    for blocked in [
        ("010.0.0.1", Some("ipv4")),
        ("127.00.00.01", Some("ip")),
        ("0x7f000001", None),
        ("2130706433", None),
        ("127.1", None),
        ("0177.0.0.1", Some("domain")),
        ("10.0.0.1", Some("ip")),
        ("fd00::1", None),
        ("http://10.0.0.1/admin", Some("url")),
        ("http://010.0.0.1/admin", Some("url")),
        ("http://127.0.0.1:8080/secret", None),
        ("http://[::1]/meta", Some("url")),
        (
            "https://metadata.google.internal/computeMetadata/v1",
            Some("url"),
        ),
        ("localhost", Some("domain")),
        ("alice@10.0.0.1", Some("email")),
    ] {
        assert!(
            validate_external_ioc_target(blocked.0, blocked.1).is_err(),
            "expected blocked target: {:?}",
            blocked
        );
    }
    for allowed in [
        ("1.1.1.1", Some("ip")),
        ("8.8.8.8", None),
        ("2001:4860:4860::8888", Some("ip")),
        ("evil.example", Some("domain")),
        ("https://evil.example/c2", Some("url")),
        ("alice@evil.example", Some("email")),
        ("CVE-2024-12345", Some("cve")),
    ] {
        assert!(
            validate_external_ioc_target(allowed.0, allowed.1).is_ok(),
            "expected allowed target: {:?}",
            allowed
        );
    }
}

#[test]
fn rejects_invalid_proxy_schemes_and_accepts_https_proxy() {
    let bad = HttpClientOptions {
        https_proxy: Some("file:///etc/passwd"),
        ..Default::default()
    };
    assert!(build_http_client_with_options(&bad).is_err());

    let good = HttpClientOptions {
        https_proxy: Some("https://proxy.example:8443"),
        ..Default::default()
    };
    assert!(build_http_client_with_options(&good).is_ok());
}

#[tokio::test]
async fn opt_in_insecure_certs_builds_cleanly_while_guards_still_fail_closed() {
    assert!(build_http_client(false, None).is_ok());
    assert!(build_http_client_with_options(&HttpClientOptions {
        verify_ssl: false,
        ..Default::default()
    })
    .is_ok());
    assert!(build_streaming_http_client(false, None, None, 30, 10).is_ok());

    // Invalid CA bundle still fails closed even when verify_ssl is false.
    assert!(build_http_client_with_timeout(false, Some("/nonexistent/custom.pem"), 15).is_err());

    // SSRF guard still blocks loopback/private targets even when verify_ssl is false.
    let ssrf_err = build_ssrf_pinned_client(
        "https://127.0.0.1/v1",
        &HttpClientConfig {
            verify_ssl: false,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(ssrf_err, ConnectorError::GuardBlocked(_)),
        "expected SSRF GuardBlocked even with verify_ssl=false"
    );
}

#[test]
fn tls_cert_verification_policy_maps_verify_ssl_fail_closed() {
    use crate::http_client::TlsCertVerification;
    assert!(!TlsCertVerification::from_verify_ssl(true).should_accept_invalid_certs());
    assert!(TlsCertVerification::from_verify_ssl(false).should_accept_invalid_certs());
}

#[test]
fn missing_or_invalid_ca_bundle_fails_closed() {
    assert!(build_http_client(true, Some("/nonexistent/path/ca-bundle.pem")).is_err());

    let bad_pem = std::env::temp_dir().join(format!("soclens-bad-ca-{}.pem", uuid::Uuid::new_v4()));
    fs::write(&bad_pem, b"not-a-valid-pem-certificate").unwrap();
    let res = build_http_client(true, Some(bad_pem.to_str().unwrap()));
    let _ = fs::remove_file(&bad_pem);
    assert!(res.is_err());

    let empty_pem =
        std::env::temp_dir().join(format!("soclens-empty-ca-{}.pem", uuid::Uuid::new_v4()));
    fs::write(&empty_pem, b"").unwrap();
    let empty_err = build_http_client(true, Some(empty_pem.to_str().unwrap())).unwrap_err();
    let _ = fs::remove_file(&empty_pem);
    assert!(
        empty_err
            .to_string()
            .contains("contained no valid PEM certificates"),
        "0-byte CA bundle must fail closed via empty-bundle guard"
    );
}

#[test]
fn pinned_no_proxy_client_and_metadata_ip_domain_guards() {
    let opts = HttpClientOptions::default();
    assert!(build_http_client_with_options_pinned_no_proxy(&opts, None, true).is_ok());

    assert!(!is_disallowed_metadata_ip("::1".parse().unwrap()));
    assert!(!is_disallowed_metadata_ip("127.0.0.1".parse().unwrap()));
    for blocked_ip in [
        "0.1.2.3",
        "::0.1.2.3",
        "169.254.169.254",
        "100.100.100.200",
        "168.63.129.16",
        "192.0.0.192",
        "::ffff:0:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "fd00:ec2::254",
        "fe80::1",
        "2002:a9fe:a9fe::1",
    ] {
        let ip: IpAddr = blocked_ip.parse().unwrap();
        assert!(
            is_disallowed_metadata_ip(ip),
            "expected metadata/reserved IP blocked: {blocked_ip}"
        );
    }

    assert!(is_disallowed_metadata_domain("metadata.google.internal"));
    assert!(is_disallowed_metadata_domain(
        "sub.metadata.google.internal."
    ));
    assert!(is_disallowed_metadata_domain(
        &["metadata", "azure", "com"].join(".")
    ));
    assert!(is_disallowed_metadata_domain("instance-data.ec2.internal"));
    assert!(!is_disallowed_metadata_domain("splunk.example.com"));
    assert!(validate_outbound_url_with_loopback("http://[::1]:3100/ready", true).is_ok());
    assert!(is_loopback_host("::ffff:127.0.0.1"));
    assert!(is_loopback_host("[::ffff:7f00:1]"));
    assert!(
        validate_outbound_url_with_loopback("http://[::ffff:127.0.0.1]:3100/ready", true).is_ok()
    );
    assert!(validate_outbound_url_with_loopback("http://%30177.0.0.1:3100", true).is_err());
    assert!(validate_outbound_url_with_loopback("https://2130706433/api", false).is_err());
    assert!(validate_outbound_url_with_loopback("https:@api.example.com/v1", false).is_err());
    assert!(contains_forbidden_invisible_char("abc\u{202E}def"));
    assert!(!contains_forbidden_invisible_char("abc def"));
}

#[test]
fn validate_ollama_base_url_allows_http_and_https_while_blocking_ssrf_and_smuggling() {
    // Positive: loopback and non-loopback HTTP & HTTPS Ollama endpoints are accepted.
    for valid in [
        "http://127.0.0.1:11434",
        "http://localhost:11434",
        "http://[::1]:11434",
        "http://192.168.1.50:11434",
        "http://10.0.0.25:11434",
        "http://ollama.example.test:11434",
        "https://ollama.example.test:11434",
        "https://192.168.1.50:11434",
    ] {
        assert!(
            validate_ollama_base_url(valid).is_ok(),
            "Expected validate_ollama_base_url to accept '{valid}'"
        );
    }

    // Standard outbound validator MUST STILL reject remote plaintext HTTP.
    assert!(validate_outbound_url("http://192.168.1.50:11434").is_err());
    assert!(validate_outbound_url("http://ollama.example.test:11434").is_err());

    let cred_url = format!("http://{}:{}@192.168.1.50:11434", "usr", "pwd");
    // Negative: metadata, link-local, reserved, obfuscated IPs, bad schemes, creds, query/fragment.
    for blocked in [
        "",
        "http://169.254.169.254",
        "https://169.254.169.254/latest/meta-data",
        "http://168.63.129.16:11434",
        "http://100.100.100.200:11434",
        "http://0.0.0.0:11434",
        "http://[fe80::1]:11434",
        "http://[::ffff:169.254.169.254]:11434",
        "http://metadata.google.internal",
        "http://metadata.goog",
        "http://0251.0376.0251.0376:11434",
        "http://2852039166:11434",
        "http://0x7f000001:11434",
        "file:///etc/passwd",
        "ftp://ollama.example.test:11434",
        "ws://ollama.example.test:11434",
        "gopher://127.0.0.1:11434",
        cred_url.as_str(),
        "http://192.168.1.50:11434?x=1",
        "http://192.168.1.50:11434#frag",
        "http://192.168.1.50:11434\\evil",
        "http://192.168.1.50:11434\r\nX-Injected: 1",
    ] {
        assert!(
            validate_ollama_base_url(blocked).is_err(),
            "Expected validate_ollama_base_url to reject '{blocked}'"
        );
    }
}
