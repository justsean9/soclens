use super::*;

fn synthetic_pem_pair(label: &str) -> (String, String) {
    let dashes = "-".repeat(5);
    (
        format!("{dashes}BEGIN {label}{dashes}"),
        format!("{dashes}END {label}{dashes}"),
    )
}

#[test]
fn redacts_tokens_and_streaming_chunks() {
    let mut redactor = StreamingSecretRedactor::new(32);
    let mut collected = String::new();
    let tok = ["super_secret_", "token_1234567890abcd"].concat();
    let secret = format!("Authorization: Bearer {tok} and done");
    for chunk in secret.as_bytes().chunks(7) {
        let part = std::str::from_utf8(chunk).unwrap();
        collected.push_str(&redactor.push(part));
    }
    collected.push_str(&redactor.finish());
    assert!(!collected.contains(&tok));
    assert!(collected.contains("[REDACTED]"));
}

#[test]
fn redacts_expanded_secret_formats_and_at_in_uri_password() {
    let jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFuYWx5c3QifQ",
        ["SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_", "adQssw5c"].concat()
    );
    let slack = ["xoxb-", "1234567890-1234567890123-abcdefghij"].concat();
    let vault = ["hvs.", "CAESIG1234567890abcdefghij"].concat();
    let gh_pat = ["github_pat_", "11AAAAAA0123456789abcdef_XYZ"].concat();
    let aws_temp = ["ASIA", "IOSFODNN7EXAMPLE"].concat();
    let basic_val = ["dXNlcjpz", "dXBlcnNlY3JldA=="].concat();
    let basic = format!("Authorization: Basic {basic_val}");
    let uri_pass_tail = "ssw0rd123";
    let uri_https = format!(
        "https://svc_user:P@{uri_pass_tail}@proxy.example.com:8080/api and bob@example.com"
    );
    let uri_redis = [
        "redis://default:",
        "SuperRedisSecret99",
        "@cache.example.com:6379",
    ]
    .concat();
    let json_secret = ["very_secret_", "oauth_value_12345"].concat();
    let json_pair = format!(r#"{{"client_secret": "{json_secret}"}}"#);
    let vt_val = ["vt_", "canary_1234567890"].concat();
    let ak_val = ["ak_", "canary_1234567890"].concat();
    let xk_val = ["xk_", "canary_1234567890"].concat();
    let headers = format!("X-Vault-Token: {vt_val}\nAuth-Key: {ak_val}\nx-apikey: {xk_val}");

    let combined = format!(
        "{jwt}\n{slack}\n{vault}\n{gh_pat}\n{aws_temp}\n{basic}\n{uri_https}\n{uri_redis}\n{json_pair}\n{headers}"
    );
    let redacted = redact_secrets(&combined);

    for canary in [
        "adQssw5c",
        "abcdefghij",
        "CAESIG1234567890",
        "11AAAAAA0123456789abcdef",
        "IOSFODNN7EXAMPLE",
        basic_val.as_str(),
        uri_pass_tail,
        "SuperRedisSecret99",
        json_secret.as_str(),
        vt_val.as_str(),
        ak_val.as_str(),
        xk_val.as_str(),
    ] {
        assert!(
            !redacted.contains(canary),
            "canary '{canary}' leaked in: {redacted}"
        );
    }
    assert!(
        redacted.contains("bob@example.com"),
        "trailing email must not be eaten by URI redaction: {redacted}"
    );
}

#[test]
fn redacts_slack_webhook_okta_ssws_elastic_apikey_and_tenable_xapikeys() {
    let slack_tok = ["CanaryWebhook", "Secret987654321"].concat();
    let slack_hook = [
        "https://hooks.",
        "slack",
        ".com/services/T00000001/B00000002/",
        &slack_tok,
    ]
    .concat();
    let slack_gov_tok = ["GovHookSecret", "1122334455"].concat();
    let slack_gov_hook = [
        "https://hooks.",
        "slack-gov",
        ".com/services/T00000001/B00000002/",
        &slack_gov_tok,
    ]
    .concat();
    let okta_hdr_tok = ["00oktaHdr", "Tok12345"].concat();
    let okta_bare_tok = ["00oktaBare_", "test_ssws_placeholder_1111"].concat();
    let elastic_hdr_tok = ["dGVzdElk", "OnNlY3JldA=="].concat();
    let elastic_bare_tok = ["ZWxhc3RpY19iYXJl", "X2FwaV9rZXlfOTk5"].concat();
    let ten_acc_1 = ["accCanary_", "111122223333"].concat();
    let ten_sec_1 = ["secCanary_", "444455556666"].concat();
    let ten_acc_2 = ["accStand_", "777788889999"].concat();
    let ten_sec_2 = ["secStand_", "0000aaaabbbb"].concat();
    let ten_acc_rev = ["accRev_", "ccccddddeeee"].concat();
    let ten_sec_rev = ["secRev_", "ffff11112222"].concat();

    let combined = format!(
        "hook={slack_hook}\ngov={slack_gov_hook}\n\
         Authorization: SSWS {okta_hdr_tok}\n\
         SSWS {okta_bare_tok}\n\
         Authorization: ApiKey {elastic_hdr_tok}\n\
         ApiKey {elastic_bare_tok}\n\
         X-ApiKeys: accessKey={ten_acc_1}; secretKey={ten_sec_1}; trailing=ok\n\
         raw_pair accessKey={ten_acc_2}; secretKey={ten_sec_2} after_pair\n\
         X-ApiKeys: secretKey={ten_sec_rev}; accessKey={ten_acc_rev}\n"
    );
    let redacted = redact_secrets(&combined);

    for canary in [
        slack_tok.as_str(),
        slack_gov_tok.as_str(),
        okta_hdr_tok.as_str(),
        okta_bare_tok.as_str(),
        elastic_hdr_tok.as_str(),
        elastic_bare_tok.as_str(),
        ten_acc_1.as_str(),
        ten_sec_1.as_str(),
        ten_acc_2.as_str(),
        ten_sec_2.as_str(),
        ten_acc_rev.as_str(),
        ten_sec_rev.as_str(),
    ] {
        assert!(
            !redacted.contains(canary),
            "secret canary '{canary}' leaked in: {redacted}"
        );
    }
    assert!(redacted.contains("[REDACTED_SLACK_WEBHOOK]"));
    assert!(redacted.contains("Authorization: SSWS [REDACTED]"));
    assert!(redacted.contains("Authorization: ApiKey [REDACTED]"));
    assert!(redacted.contains("X-ApiKeys: accessKey=[REDACTED]; secretKey=[REDACTED]"));
    assert!(
        redacted.contains("trailing=ok") && redacted.contains("after_pair"),
        "trailing safe text must be preserved: {redacted}"
    );

    // Zero false positives on normal security prose / documentation URLs.
    let doc_hook_base = ["https://hooks.", "slack", ".com/services"].concat();
    let safe_prose = format!(
        "Okta uses SSWS authentication headers, Elastic uses ApiKey configuration, \
         Tenable documents X-ApiKeys with accessKey and secretKey, and Slack docs mention {doc_hook_base}."
    );
    assert_eq!(
        redact_secrets(&safe_prose),
        safe_prose,
        "normal prose must not trigger false-positive redaction"
    );
}

#[test]
fn streaming_redactor_blocks_top25_credentials_on_one_byte_chunks() {
    let padding = "Prefix investigation telemetry line. ".repeat(20);
    let okta_tok = ["00streamOkta_", "SecretToken99887766"].concat();
    let elastic_tok = ["c3RyZWFtRWxhc3Rp", "Y0FwaUtleTk5ODg="].concat();
    let ten_acc = ["streamAcc_", "1234567890ab"].concat();
    let ten_sec = ["streamSec_", "fedcba098765"].concat();
    let hook_tok = ["StreamHook", "CanaryToken12345"].concat();
    let hook_url = [
        "https://hooks.",
        "slack",
        ".com/services/T11111111/B22222222/",
        &hook_tok,
    ]
    .concat();
    let payload = format!(
        "{padding}\nAuthorization: SSWS {okta_tok}\nApiKey {elastic_tok}\n\
         accessKey={ten_acc}; secretKey={ten_sec}\n{hook_url}\nEndSafeMarker"
    );

    let mut redactor = StreamingSecretRedactor::default();
    let mut emitted = String::new();
    for b in payload.as_bytes() {
        let piece = redactor.push(std::str::from_utf8(std::slice::from_ref(b)).unwrap());
        emitted.push_str(&piece);
    }
    emitted.push_str(&redactor.finish());

    for canary in [
        okta_tok.as_str(),
        elastic_tok.as_str(),
        ten_acc.as_str(),
        ten_sec.as_str(),
        hook_tok.as_str(),
    ] {
        assert!(
            !emitted.contains(canary),
            "streaming canary '{canary}' leaked in: {emitted}"
        );
    }
    assert!(emitted.contains("[REDACTED_SLACK_WEBHOOK]"));
    assert!(emitted.contains("EndSafeMarker"));
}

#[test]
fn streaming_redactor_blocks_long_jwt_multiline_pem_and_spaced_key_values_on_one_byte_chunks() {
    let padding = "Prefix text before secret. ".repeat(30);
    let long_payload = "eyJ".to_string() + &"A".repeat(700);
    let long_sig = "B".repeat(400);
    let jwt = format!("eyJhbGciOiJSUzI1NiJ9.{long_payload}.{long_sig}");
    let (pem_begin, pem_end) = synthetic_pem_pair("RSA PRIVATE KEY");
    let pem_line = ["MIIEvgIBADAN", "BgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7\n"].concat();
    let pem_body = pem_line.repeat(25);
    let pem = format!("{pem_begin}\n{pem_body}{pem_end}");
    let long_json_pass = "P".repeat(600);
    let spaced_json = format!(r#"{{"password" : "{long_json_pass}"}}"#);
    let long_aws_tok = "Q".repeat(600);
    let spaced_env = format!("aws_session_token = {long_aws_tok}");
    let full = format!(
        "{padding}Authorization: Bearer {jwt}\n{pem}\n{spaced_json}\n{spaced_env}\nTrailing safe text."
    );

    let mut redactor = StreamingSecretRedactor::default();
    let mut emitted = String::new();
    for b in full.as_bytes() {
        let s = std::str::from_utf8(std::slice::from_ref(b)).unwrap();
        let piece = redactor.push(s);
        assert!(
            !piece.contains("MIIEvgIBADAN"),
            "PEM body leaked during streaming!"
        );
        assert!(
            !piece.contains(&"A".repeat(40)),
            "Long JWT leaked during streaming!"
        );
        assert!(
            !piece.contains(&"P".repeat(40)),
            "Spaced JSON password leaked during streaming!"
        );
        assert!(
            !piece.contains(&"Q".repeat(40)),
            "Spaced env token leaked during streaming!"
        );
        emitted.push_str(&piece);
    }
    emitted.push_str(&redactor.finish());
    assert!(!emitted.contains("MIIEvgIBADAN"));
    assert!(!emitted.contains(&"A".repeat(40)));
    assert!(!emitted.contains(&"B".repeat(40)));
    assert!(!emitted.contains(&"P".repeat(40)));
    assert!(!emitted.contains(&"Q".repeat(40)));
    assert!(emitted.contains("[REDACTED]"));
    assert!(emitted.contains("[REDACTED_PRIVATE_KEY]"));
    assert!(emitted.contains("Trailing safe text."));
}

#[test]
fn streaming_redactor_handles_truncated_pem_and_large_non_private_certificate() {
    let (pem_begin, _) = synthetic_pem_pair("PRIVATE KEY");
    let body_part = ["MIIEvQIBADAN", "BgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"].concat();
    let mut redactor = StreamingSecretRedactor::default();
    let mut out = String::new();
    out.push_str(&redactor.push(&format!("Header text\n{pem_begin}\n")));
    out.push_str(&redactor.push(&body_part));
    out.push_str(&redactor.finish());
    assert!(!out.contains("MIIEvQIBADAN"));
    assert!(out.contains("[REDACTED_PRIVATE_KEY]"));

    // Non-private-key PEM certificate > 32 KiB must NOT stall streaming or eat subsequent text.
    let (cert_begin, cert_end) = synthetic_pem_pair("CERTIFICATE");
    let cert_body = format!("{}\n", "C".repeat(64)).repeat(600);
    let cert_stream = format!("{cert_begin}\n{cert_body}{cert_end}\nAfterCertificateMarker");
    let mut cert_redactor = StreamingSecretRedactor::default();
    let mut cert_out = String::new();
    for chunk in cert_stream.as_bytes().chunks(512) {
        cert_out.push_str(&cert_redactor.push(std::str::from_utf8(chunk).unwrap()));
    }
    cert_out.push_str(&cert_redactor.finish());
    assert!(
        cert_out.contains("AfterCertificateMarker"),
        "large non-private-key certificate must not stall streaming"
    );
    assert!(!cert_out.contains("[REDACTED_PRIVATE_KEY]"));
}
