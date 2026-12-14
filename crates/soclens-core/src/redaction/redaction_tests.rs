use super::*;

fn assert_canary_redacted(redacted_output: &str, label: &str, needle: &str) {
    assert!(
        !redacted_output.contains(needle),
        "canary '{label}' leaked during redaction"
    );
}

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
    let pad = "safe_log_prefix ".repeat(40); // > 512B MIN_TAIL_BYTES so push() flushes mid-stream
    let secret = format!("{pad}Authorization: Bearer {tok} and done");
    for chunk in secret.as_bytes().chunks(7) {
        let part = std::str::from_utf8(chunk).unwrap();
        let emitted = redactor.push(part);
        assert_canary_redacted(&emitted, "streaming_tok_mid", &tok);
        collected.push_str(&emitted);
    }
    collected.push_str(&redactor.finish());
    assert!(!collected.contains(&tok));
    assert!(collected.contains("[REDACTED]"));
    assert!(collected.contains("safe_log_prefix"));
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

    assert_canary_redacted(&redacted, "jwt_sig", "adQssw5c");
    assert_canary_redacted(&redacted, "slack_bot", "abcdefghij");
    assert_canary_redacted(&redacted, "vault_hvs", "CAESIG1234567890");
    assert_canary_redacted(&redacted, "gh_pat", "11AAAAAA0123456789abcdef");
    assert_canary_redacted(&redacted, "aws_sts", "IOSFODNN7EXAMPLE");
    assert_canary_redacted(&redacted, "basic_hdr", basic_val.as_str());
    assert_canary_redacted(&redacted, "uri_userinfo", uri_pass_tail);
    assert_canary_redacted(&redacted, "redis_uri", "SuperRedisSecret99");
    assert_canary_redacted(&redacted, "json_client_field", json_secret.as_str());
    assert_canary_redacted(&redacted, "x_vault_hdr", vt_val.as_str());
    assert_canary_redacted(&redacted, "auth_hdr", ak_val.as_str());
    assert_canary_redacted(&redacted, "x_api_hdr", xk_val.as_str());
    assert!(
        redacted.contains("bob@example.com"),
        "trailing email must not be eaten by URI redaction"
    );

    // JSON object containing both a plain website URL and a subsequent contact email must stay valid JSON.
    let json_url_and_email = r#"{"website":"https://acme.example.com","contacts":[{"id":"003","email":"lead@acme.example.com"}]}"#;
    assert_eq!(redact_secrets(json_url_and_email), json_url_and_email);

    // Embedded URI credentials inside JSON must still be redacted.
    let json_uri_creds = r#"{"proxy":"https://svc:TopSecret99@proxy.example.com:8443"}"#;
    let red_json_uri = redact_secrets(json_uri_creds);
    assert!(!red_json_uri.contains("TopSecret99"));
    assert!(red_json_uri.contains("https://svc:[REDACTED]@proxy.example.com:8443"));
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

    assert_canary_redacted(&redacted, "slack_webhook", slack_tok.as_str());
    assert_canary_redacted(&redacted, "slack_gov_webhook", slack_gov_tok.as_str());
    assert_canary_redacted(&redacted, "okta_hdr", okta_hdr_tok.as_str());
    assert_canary_redacted(&redacted, "okta_bare", okta_bare_tok.as_str());
    assert_canary_redacted(&redacted, "elastic_hdr", elastic_hdr_tok.as_str());
    assert_canary_redacted(&redacted, "elastic_bare", elastic_bare_tok.as_str());
    assert_canary_redacted(&redacted, "tenable_access_1", ten_acc_1.as_str());
    assert_canary_redacted(&redacted, "tenable_sec_1", ten_sec_1.as_str());
    assert_canary_redacted(&redacted, "tenable_access_2", ten_acc_2.as_str());
    assert_canary_redacted(&redacted, "tenable_sec_2", ten_sec_2.as_str());
    assert_canary_redacted(&redacted, "tenable_access_rev", ten_acc_rev.as_str());
    assert_canary_redacted(&redacted, "tenable_sec_rev", ten_sec_rev.as_str());
    assert!(redacted.contains("[REDACTED_SLACK_WEBHOOK]"));
    assert!(redacted.contains("Authorization: SSWS [REDACTED]"));
    assert!(redacted.contains("Authorization: ApiKey [REDACTED]"));
    assert!(redacted.contains("X-ApiKeys: accessKey=[REDACTED]; secretKey=[REDACTED]"));
    assert!(
        redacted.contains("trailing=ok") && redacted.contains("after_pair"),
        "trailing safe text must be preserved"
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

    assert_canary_redacted(&emitted, "streaming_okta", okta_tok.as_str());
    assert_canary_redacted(&emitted, "streaming_elastic", elastic_tok.as_str());
    assert_canary_redacted(&emitted, "streaming_tenable_access", ten_acc.as_str());
    assert_canary_redacted(&emitted, "streaming_tenable_sec", ten_sec.as_str());
    assert_canary_redacted(&emitted, "streaming_slack_hook", hook_tok.as_str());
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

#[test]
fn redacts_salesforce_session_ids_and_security_tokens_including_streaming() {
    let sf_sid_15 = ["00D5g0000012345", "!AQ8AQMockSessionSecret15"].concat();
    let sf_sid_18 = ["00D5g0000012345AAA", "!AQ8AQMockSessionSecret18"].concat();
    let sf_hdr_sid = ["00D5g0000099999", "!AQ8AQHeaderSessionSecret"].concat();
    let sf_sec_tok = ["SecTok", "Canary987654321"].concat();

    let combined = format!(
        "Authorization: Bearer {sf_sid_15}\n\
         bearer {sf_sid_18}\n\
         X-Auth-Token: {sf_hdr_sid}\n\
         raw_token={sf_sid_15}\n\
         {{\"security_token\":\"{sf_sec_tok}\",\"org_id\":\"00D5g0000012345\"}}"
    );
    let red = redact_secrets(&combined);
    assert_canary_redacted(&red, "sf_sid_15", &sf_sid_15);
    assert_canary_redacted(&red, "sf_sid_18", &sf_sid_18);
    assert_canary_redacted(&red, "sf_hdr_sid", &sf_hdr_sid);
    assert_canary_redacted(&red, "sf_sec_tok", &sf_sec_tok);
    assert!(
        !red.contains("AQ8AQMockSessionSecret"),
        "opaque tail after '!' must not remain intact: {red}"
    );
    assert!(
        red.contains("\"org_id\":\"00D5g0000012345\""),
        "non-secret 15-char org id without '!' session tail must remain intact"
    );

    // Streaming redactor across 1-byte chunks must never emit any secret substring.
    let stream_in = format!(
        "{}Authorization: Bearer {sf_sid_15} and {{\"security_token\": \"{sf_sec_tok}\"}} end.",
        "Telemetry context line. ".repeat(25)
    );
    let mut redactor = StreamingSecretRedactor::default();
    let mut streamed = String::new();
    for b in stream_in.as_bytes() {
        let s = std::str::from_utf8(std::slice::from_ref(b)).unwrap();
        let piece = redactor.push(s);
        assert!(!piece.contains("AQ8AQMockSessionSecret"));
        assert!(!piece.contains(&sf_sec_tok));
        streamed.push_str(&piece);
    }
    streamed.push_str(&redactor.finish());
    assert!(!streamed.contains("AQ8AQMockSessionSecret"));
    assert!(!streamed.contains(&sf_sec_tok));
    assert!(streamed.contains("end."));
}

#[test]
fn redacts_bare_token_quoted_and_nested_redirect_url_userinfo() {
    let sample = "Probe failed for 'https://tok_secret_987654321@splunk.example.com:8089/services' \
                  redirecting via https://edge.example.com/r?next=https://nested_tok_abc@loki.example.com:3100/loki";
    let redacted = redact_secrets(sample);
    assert!(
        !redacted.contains("tok_secret_987654321"),
        "got: {redacted}"
    );
    assert!(!redacted.contains("nested_tok_abc"), "got: {redacted}");
    assert!(
        redacted.contains("https://[REDACTED]@splunk.example.com:8089/services"),
        "got: {redacted}"
    );
    assert!(
        redacted.contains("https://[REDACTED]@loki.example.com:3100/loki"),
        "got: {redacted}"
    );

    let schemeless = crate::settings_specs::redact_url_userinfo(
        "proxyuser:proxysecret@proxy.example.com:8443/p?next=https://inner_tok@dest.example.com",
    );
    assert!(!schemeless.contains("proxysecret"), "got: {schemeless}");
    assert!(!schemeless.contains("proxyuser"), "got: {schemeless}");
    assert!(!schemeless.contains("inner_tok"), "got: {schemeless}");
    assert_eq!(
        crate::settings_specs::setting_category_for_key("grafana_ca_bundle"),
        "network"
    );
    assert_eq!(
        crate::settings_specs::setting_category_for_key("salesforce_ca_bundle"),
        "network"
    );
}

#[test]
fn percent_encoded_nested_urls_redact_userinfo_and_tokens() {
    let encoded_user_pass = "https://edge.example.com/r?next=https%3A%2F%2Fsvc_user%3ASuperSecret99%40loki.example.com%3A3100%2Floki&keep=1";
    let redacted_up = redact_secrets(encoded_user_pass);
    assert!(!redacted_up.contains("svc_user"), "got: {redacted_up}");
    assert!(!redacted_up.contains("SuperSecret99"), "got: {redacted_up}");
    assert_eq!(
        redacted_up,
        "https://edge.example.com/r?next=https%3A%2F%2F[REDACTED]%40loki.example.com%3A3100%2Floki&keep=1"
    );
    // Idempotent on already-redacted output
    assert_eq!(redact_secrets(&redacted_up), redacted_up);

    let encoded_bare_token =
        "https://edge.example.com/r#next=https%3a%2f%2ftok_secret_987654321%40loki.example.com";
    let redacted_tok = crate::settings_specs::redact_urls_in_text(encoded_bare_token);
    assert!(
        !redacted_tok.contains("tok_secret_987654321"),
        "got: {redacted_tok}"
    );
    assert_eq!(
        redacted_tok,
        "https://edge.example.com/r#next=https%3a%2f%2f[REDACTED]%40loki.example.com"
    );

    let schemeless_nested = crate::settings_specs::redact_url_userinfo(
        "proxyuser:proxysecret@proxy.example.com:8443/p?next=https%3A%2F%2Finner_tok%40dest.example.com%2Fv1&contact=ops@example.com",
    );
    assert!(
        !schemeless_nested.contains("proxyuser"),
        "got: {schemeless_nested}"
    );
    assert!(
        !schemeless_nested.contains("proxysecret"),
        "got: {schemeless_nested}"
    );
    assert!(
        !schemeless_nested.contains("inner_tok"),
        "got: {schemeless_nested}"
    );
    assert_eq!(
        schemeless_nested,
        "[REDACTED]@proxy.example.com:8443/p?next=https%3A%2F%2F[REDACTED]%40dest.example.com%2Fv1&contact=ops@example.com"
    );

    // Non-ASCII UTF-8 userinfo must never panic on byte-offset slicing near [REDACTED] (10 bytes)
    let utf8_nested =
        "https://edge.example.com/r?next=https%3A%2F%2Faaaa\u{00FC}1234567890%40loki.example.com";
    let redacted_utf8 = crate::settings_specs::redact_urls_in_text(utf8_nested);
    assert!(!redacted_utf8.contains("1234567890"));
    assert!(redacted_utf8.contains("%40loki.example.com"));

    let already_encoded_redacted =
        "https://edge.example.com/r?next=https%3A%2F%2Fuser%3A[REDACTED]%40loki.example.com";
    assert_eq!(
        crate::settings_specs::redact_urls_in_text(already_encoded_redacted),
        already_encoded_redacted
    );
}

#[test]
fn streaming_redactor_holds_across_double_whitespace_and_crlf_boundaries() {
    let jwt = [
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ]
    .concat();
    let pad = "a".repeat(520);

    // 1. Double space after Bearer: target_split lands right after the second space
    //    ("prefix Bearer  " is 15 bytes; total = 15 + jwt.len() + 520; tail = 512)
    //    If we push a chunk where `len - 512` lands right after `"Bearer  "`,
    //    the old rsplit-based split would emit `"prefix Bearer  "` and leak the JWT in the next chunk.
    let mut r1 = StreamingSecretRedactor::new(512);
    let prefix1 = "prefix Bearer  ";
    let tail_pad1 = "x".repeat(512 - jwt.len());
    let chunk1 = format!("{prefix1}{jwt}{tail_pad1}");
    let out1_a = r1.push(&chunk1);
    let out1_b = r1.push(&pad);
    let out1_c = r1.finish();
    let full1 = format!("{out1_a}{out1_b}{out1_c}");
    assert!(
        !full1.contains(&jwt),
        "double-space Bearer leaked JWT: {full1}"
    );

    // 2. Double space after JSON colon: `"api_key":  "<secret>"`
    let mut r2 = StreamingSecretRedactor::new(512);
    let secret = "super_secret_value_123456";
    let prefix2 = "{\"api_key\":  \"";
    let suffix2 = format!("{secret}\"}}");
    let tail_pad2 = "y".repeat(512 - suffix2.len());
    let chunk2 = format!("{prefix2}{suffix2}{tail_pad2}");
    let out2_a = r2.push(&chunk2);
    let out2_b = r2.push(&pad);
    let out2_c = r2.finish();
    let full2 = format!("{out2_a}{out2_b}{out2_c}");
    assert!(
        !full2.contains(secret),
        "double-space JSON secret leaked: {full2}"
    );

    // 3. CRLF between Authorization: and Bearer <tok>
    let mut r3 = StreamingSecretRedactor::new(512);
    let prefix3 = "Authorization:\r\n";
    let suffix3 = format!("Bearer {jwt}");
    let tail_pad3 = "z".repeat(512 - suffix3.len());
    let chunk3 = format!("{prefix3}{suffix3}{tail_pad3}");
    let out3_a = r3.push(&chunk3);
    let out3_b = r3.push(&pad);
    let out3_c = r3.finish();
    let full3 = format!("{out3_a}{out3_b}{out3_c}");
    assert!(
        !full3.contains(&jwt),
        "CRLF Authorization Bearer leaked JWT: {full3}"
    );
}

#[test]
fn redacts_defanged_single_slash_protocol_relative_path_and_query_credentials_without_false_positives(
) {
    let pw = "EmbeddedCredSecret987654";
    let pair = format!("alice:{pw}");
    let cases = [
        format!("https:/{pair}@example.com/login"),
        format!("https:\\{pair}@example.com/login"),
        format!("https:///{pw}@example.com/login"),
        format!("//{pair}@example.com/login"),
        format!("https(:)//{pair}@example.com/login"),
        format!("https[:]//{pair}(@)example.com/login"),
        format!("https[://]{pair}@example.com/login"),
        format!("https[:][//]{pair}[@]example[.]com/login"),
        format!("foo/{pair}@example.com"),
        format!("https://ok.example/?u={pair}@evil.example&x=1"),
        format!("https://ok.example/?u=://{pair}@evil.example"),
        format!("https://ok.example/?u=//{pw}@evil.example"),
        format!(r#"{{"indicator":"{pair}@example.com"}}"#),
        format!("Alert ftp:{pair}@example.com"),
        format!("Alert\u{00A0}{pair}@example.com"),
        format!("Alert\u{3000}https[:]//{pair}(@)example.com/p"),
        format!("mailto:{pair}@example.com"),
        // Invisible Unicode / BiDi evasion around separators and hosts
        format!("alice:{pw}@\u{200B}example.com"),
        format!("alice:{pw}@\u{202E}example.com"),
        format!("https:\u{200B}//{pw}@example.com/login"),
        format!("https://alice:\u{200B}{pw}@example.com/login"),
        // Non-ASCII / IDN hosts & IDNA fullwidth/ideographic dots
        format!("alice:{pw}@b\u{00FC}cher.example"),
        format!("alice:{pw}@\u{4F8B}\u{3048}.example"),
        format!("alice:{pw}@a\u{3002}example"),
        // Passwords containing `;`, `,`, `&`, and `=` on non-`://` forms
        format!("https:/alice:Pass;{pw}@example.com/login"),
        format!("https[:]//alice:Pass;{pw}@example.com/login"),
        format!("https:/alice:Pass,{pw}@example.com/login"),
        format!("//alice:Pass&{pw}@example.com/login"),
        format!("alice:Pass;{pw}@example.com"),
        format!("alice:Pass,{pw}@example.com"),
        format!("alice:Pass&{pw}@example.com"),
        format!("https://ok.example/?u=alice:Pass;{pw}@evil.example&contact=ops@example.com"),
        format!("https://ok.example/?u=alice:Pass&{pw}@evil.example&contact=ops@example.com"),
        format!("https://ok.example/?u=alice:{pw}==@evil.example&contact=ops@example.com"),
        // UTS #46 / IDNA-ignored invisible chars (`U+00AD`, `U+034F`, `U+061C`, `U+2061`)
        [
            "https://hooks.sl\u{00AD}",
            "ack",
            ".com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        format!("https://ok.example/?u=alice:{pw}@\u{00AD}evil.example"),
        format!("https://ok.example/?u=alice:{pw}@\u{061C}evil.example"),
        // Webhooks with `:443`, trailing root dot, defanged notation, and percent-encoding
        [
            "https://hooks.",
            "slack",
            ".com:443/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com./services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "hxxps://hooks[.]",
            "slack",
            "[.]com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://edge.example/r?next=https%3A%2F%2Fhooks.",
            "slack",
            ".com%2Fservices%2FT12345678%2FB12345678%2F",
            pw,
        ]
        .concat(),
        [
            "https://contoso.webhook.",
            "office",
            ".com:443/webhookb2/",
            pw,
        ]
        .concat(),
        // OAuth `#access_token=` fragments & percent-encoded nested query secrets
        format!("https://app.example.com/callback#access_token={pw}"),
        format!("https://edge.example/r?next=https%3A%2F%2Fapi.example%2Fv1%3Fapi_key%3D{pw}"),
        // Passwords containing BOTH `&` and `=`
        format!("https://ok.example/?u=alice:Pass&{pw}=@evil.example"),
        format!("https://ok.example/?u=https:/alice:Pass&{pw}=@evil.example"),
        format!("alice:Pass&{pw}=@example.com"),
        // Exemption bypasses (`mailto:` / `soclens:assignee:` / `19:` with embedded `:`)
        format!("https://ok.example/?u=mailto:a!b:{pw}@example.com"),
        format!("mailto:a!b:{pw}@example.com"),
        format!("soclens:assignee:a!b:{pw}@example.com"),
        format!("19:a!b:{pw}@thread.example.com"),
        // Bare-token URLs containing `;`, `,`, `&`, and `%26`
        format!(
            "https://ok.example/?next={}://tok;{pw}@evil.example/login",
            "https"
        ),
        format!("https://ok.example/?next=https%3A%2F%2Ftok%26{pw}%40evil.example"),
        format!("{}://tok;{pw}@example.com/login", "https"),
        format!("{}://tok,{pw}@example.com/login", "https"),
        format!("//tok&{pw}@example.com/login"),
        // `:[REDACTED]` & `:%2f%2f[REDACTED]` suffix spoofing, non-ASCII / sub-delim / empty usernames, and IPv4-mapped IPv6 hosts
        format!("https://ok.example/?u=alice:{pw}:[REDACTED]@evil.example"),
        format!("https:/alice:{pw}:[REDACTED]@example.com/login"),
        format!("https://ok.example/?next=https%3A%2F%2Falice%3A{pw}%3A[REDACTED]%40evil.example"),
        format!("alice:{pw}:%2f%2f[REDACTED]@evil.example"),
        format!("{pw}:%2f%2f[REDACTED]@evil.example"),
        format!("https://ok.example/?u=\u{00FC}:{pw}@evil.example"),
        format!("https://ok.example/?u=alice:{pw}@[::ffff:10.0.0.1]"),
        format!("https://ok.example/?u=:{pw}@evil.example"),
        format!("https://ok.example/?u=alice!:{pw}@evil.example"),
        format!("https://ok.example/?u=svc$1:{pw}@evil.example"),
        format!("Alert :{pw}@example.com"),
        // Dot-containing bare-token URLs with `;`/`,` and query `&k=v@host/path`
        format!("{}://tok.v1;{pw}@evil.example", "https"),
        format!(r#"{{"url":"{}://tok.example;{pw}@evil.example"}}"#, "https"),
        format!(
            "https://ok.example/?next={}://tok.v1;{pw}@evil.example",
            "https"
        ),
        format!(
            "https://ok.example/?next={}://{pw}&a=1@evil.example/login",
            "https"
        ),
        // WHATWG backslash, dot-segment, IDNA dot, and UTS #46 Variation Selector Supplement webhooks + mixed query encoding
        [
            "https://hooks.",
            "slack",
            ".com\\services\\T12345678\\B12345678\\",
            pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com/./services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com/x/../services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            "\u{3002}com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://hooks.sl\u{E0100}",
            "ack",
            ".com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        format!("https://ok.example/?u=alice:{pw}@\u{E0100}evil.example"),
        format!("https:\u{E0100}//{pw}@example.com/login"),
        format!("https://ok.example/reset?api_key%3D{pw}"),
        format!("https://ok.example/reset;api_key={pw}"),
        format!("https://ok.example/reset%3Bapi_key={pw}"),
        // H-1: Pre-`@` query-param `&a=1@host/path` and `:port` cases
        format!("https://ok.example/?u=alice:{pw}&a=1@evil.example/login"),
        format!("https://ok.example/?u=:{pw}&a=1@evil.example/login"),
        format!("https://ok.example/?u=alice:{pw}&a=1@evil.example:8443/login"),
        // H-2: Nested URLs with trailing `:bar`/`|`, single-slash, protocol-relative, and RFC 3986 `;` userinfo
        format!(
            "https://ok.example/?next={}://tok{pw}&a=1@evil.example&label=foo:bar",
            "https"
        ),
        format!(
            "https://ok.example/#next={}://a.example;{pw}@evil.example|1",
            "https"
        ),
        format!("https://ok.example/?next=https:/tok{pw}&a=1@evil.example"),
        format!("https://ok.example/?next=//tok{pw}&a=1@evil.example"),
        format!("{}://a.example;{pw}@evil.example", "https"),
        // H-3: RFC 3986 sub-delims `)` / `&` and `_`-prefixed hosts
        format!("https://ok.example/?u=user(1):{pw}@evil.example"),
        format!("https://ok.example/?u=(alice):{pw}@evil.example"),
        format!("https://ok.example/?foo=1&:{pw}@evil.example"),
        format!("https://ok.example/?u=alice:{pw}@_svc.example"),
        format!("Alert (alice):{pw}@example.com"),
        // H-4: Double-slash Slack webhooks, post-services dot-segments, empty port `:`, %2F, and UTS #46 non-fullwidth hosts
        [
            "https://hooks.",
            "slack",
            ".com/services//T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com/services/T12345678/./B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com:/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://hooks.",
            "slack",
            ".com/services/T12345678/B12345678%2F",
            pw,
        ]
        .concat(),
        [
            "https://hooks.\u{017F}",
            "lack",
            ".com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://hooks.slac\u{212A}",
            ".com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://contoso.webhook.o\u{FB03}",
            "ce",
            ".com/webhookb2/",
            pw,
        ]
        .concat(),
        // Nested / prefixed / zero-slash / userinfo-prefixed webhooks (constructed dynamically)
        [
            "https://ok.example/?next=https://hooks.\u{017F}",
            "lack",
            ".com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://ok.example/?next=https:///hooks.",
            "slack",
            ".com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "hook=https://hooks.\u{017F}",
            "lack",
            ".com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "[link](https://hooks.\u{017F}",
            "lack",
            ".com/services/T12345678/B12345678/",
            pw,
            ")",
        ]
        .concat(),
        [
            "https:hooks.",
            "slack",
            ".com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://x@hooks.",
            "slack",
            ".com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        [
            "https://x@hooks.\u{017F}",
            "lack",
            ".com/services/T12345678/B12345678/",
            pw,
        ]
        .concat(),
        // `{`, `}`, `|`, `^`, `` ` ``, `\` credentials
        format!("https://ok.example/?u=alice:P{{{pw}}}@evil.example"),
        format!("https://ok.example/?next=https:/tok{{{pw}}}@evil.example/login"),
        format!("https://ok.example/?next=//tok{{{pw}}}@evil.example/login"),
        format!("https://ok.example/?u=alice|:{pw}@evil.example"),
        format!("https://ok.example/?u=alice^:{pw}@evil.example"),
        format!("https://ok.example/?u=alice`:{pw}@evil.example"),
        format!("https://ok.example/?foo=1|:{pw}@evil.example"),
        format!("https://ok.example/?foo=1{{:{pw}@evil.example"),
        format!("https://ok.example/?u=alice:P\\{{{pw}}}@evil.example"),
        // Percent-encoded `%3A%2F%2F` with `%26` + IPv6 bracketed host and `%3A%2F%2F%2F`
        format!(
            "https://ok.example/?next=https%3A%2F%2Ftok{pw}%26a%3D1%40%5B2001%3A4860%3A4860%3A%3A8888%5D%2Flogin"
        ),
        format!("https://ok.example/?next=https%3A%2F%2F%2Ftok{pw}%40evil.example%2Flogin"),
        // Bare `?u=alice:{pw}&a=1@evil.example` (no path/port)
        format!("https://ok.example/?u=alice:{pw}&a=1@evil.example"),
    ];
    for c in &cases {
        let out = redact_secrets(c);
        assert!(
            !out.contains(pw),
            "secret password leaked from `{c}` -> `{out}`"
        );
        assert!(
            out.contains("[REDACTED"),
            "expected [REDACTED...] marker for `{c}` -> `{out}`"
        );
        assert_eq!(
            redact_secrets(&out),
            out,
            "redact_secrets must be idempotent for `{c}` -> `{out}`"
        );
    }

    // Verify `&contact=ops@example.com` adjacent to redacted query creds is preserved intact.
    let query_adj =
        format!("https://ok.example/?u=alice:Pass&{pw}@evil.example&contact=ops@example.com");
    let query_adj_out = redact_secrets(&query_adj);
    assert!(
        query_adj_out.ends_with("&contact=ops@example.com"),
        "got: {query_adj_out}"
    );

    // Zero false positives on legitimate non-credential SOC identifiers, URLs & JSON.
    for safe in [
        "19:abc123def456@thread.tacv2",
        "soclens:assignee:admin@example.com",
        "mailto:alice@example.com",
        "registry.example.com/org/app:v1.2.3@sha256:deadbeef",
        r#"{"website":"https://acme.example.com","contacts":[{"id":"003","email":"lead@acme.example.com"}]}"#,
        "// comment mentioning bob@example.com",
        "path:/home/bob@example.com",
        "https://example.com:8443/path?email=bob@example.com",
        "https://ok.example/?u=https://other.example&contact=ops@example.com",
        "https://ok.example/?time=12:30&contact=ops@example.com",
        "https://ok.example/?time=12:30&a=1&contact=ops@example.com",
        r"C:\Users\bob@example.com",
        "https://a.example, bob@example.com",
        "https://a.example; bob@example.com",
    ] {
        assert_eq!(
            redact_secrets(safe),
            safe,
            "unexpected redaction on safe non-credential string `{safe}`"
        );
    }
}
