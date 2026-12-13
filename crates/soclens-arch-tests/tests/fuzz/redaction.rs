use proptest::prelude::*;
use soclens_core::redaction::{redact_secrets, StreamingSecretRedactor};

#[test]
fn streaming_redactor_zero_leak_across_chunk_sizes_and_random_offsets() {
    let jwt_payload_body = "PayloadCanary98765".repeat(42);
    let jwt_sig_body = "SigCanary43210".repeat(32);
    let long_jwt = format!(
        "{}.{}{}.{}",
        ["eyJ", "hbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"].concat(),
        "eyJ",
        jwt_payload_body,
        jwt_sig_body
    );
    let entra_bearer = format!("EntraOAuthCanaryToken_{}", "Z".repeat(580));
    let rsa_line = "MIIECanaryRsaBodyLine0123456789abcdefABCDEF0123456789\n";
    let rsa_pem = format!(
        "{}RSA PRIVATE KEY-----\n{}{}RSA PRIVATE KEY-----",
        "-----BEGIN ",
        rsa_line.repeat(20),
        "-----END "
    );
    let ec_line = "MHcECanaryEcBodyLine0123456789abcdefABCDEF\n";
    let ec_pem = format!(
        "{}EC PRIVATE KEY-----\n{}{}EC PRIVATE KEY-----",
        "-----BEGIN ",
        ec_line.repeat(10),
        "-----END "
    );
    let ssh_line = "b3BlbnNzaC1rZXktdjECanaryOpenSshLine0123456789abcdef\n";
    let ssh_pem = format!(
        "{}OPENSSH PRIVATE KEY-----\n{}{}OPENSSH PRIVATE KEY-----",
        "-----BEGIN ",
        ssh_line.repeat(14),
        "-----END "
    );
    let basic_val = "dXNlcjpCYXNpY0NhbmFyeVBhc3M5OQ==";
    let vault_hdr = "vt_canary_header_secret_987654321";
    let gh_pat = ["github_", "pat_", "11CANARY0123456789abcdef_GHIJKL"].concat();
    let slack_tok = ["xox", "b-", "1234567890-9876543210-SlackCanaryXYZ"].concat();
    let aws_akia = ["AKI", "ACANARY0123456789"].concat();
    let aws_asia = ["ASI", "ACANARY9876543210"].concat();
    let aws_secret = format!("AwsCanary{}/+{}", "0123456789".repeat(2), "AABBCCDD");
    let uri_pass_https = "HttpsUriCanaryPass88";
    let uri_pass_pg = "PgUriCanaryPass77";
    let uri_https = format!("https://svc:{uri_pass_https}@proxy.example.com:8080/v1");
    let uri_pg = format!("postgresql://dbuser:{uri_pass_pg}@db.example.org:5432/soc");

    let body = format!(
        "Safe audit prefix. \
         JWT={long_jwt}\n\
         Authorization: Bearer {entra_bearer}\n\
         {rsa_pem}\n\
         {ec_pem}\n\
         {ssh_pem}\n\
         Authorization: Basic {basic_val}\n\
         X-Vault-Token: {vault_hdr}\n\
         GH={gh_pat}\n\
         Slack={slack_tok}\n\
         AWS1={aws_akia} AWS2={aws_asia} aws_secret_access_key={aws_secret}\n\
         PROXY={uri_https}\n\
         DB={uri_pg}\n\
         Safe trailing marker."
    );

    let canaries = [
        "PayloadCanary98765",
        "SigCanary43210",
        "EntraOAuthCanaryToken_",
        "MIIECanaryRsaBodyLine",
        "MHcECanaryEcBodyLine",
        "CanaryOpenSshLine",
        basic_val,
        vault_hdr,
        "11CANARY0123456789abcdef",
        "SlackCanaryXYZ",
        "CANARY0123456789",
        "CANARY9876543210",
        aws_secret.as_str(),
        uri_pass_https,
        uri_pass_pg,
    ];

    let assert_clean_stream = |stream: &str, chunks: Vec<&str>, label: &str| {
        let mut redactor = StreamingSecretRedactor::new(32);
        let mut emitted = String::new();
        for piece in chunks {
            let out = redactor.push(piece);
            for canary in canaries {
                assert!(
                    !out.contains(canary),
                    "[{label}] Canary '{canary}' leaked mid-stream!"
                );
            }
            emitted.push_str(&out);
        }
        emitted.push_str(&redactor.finish());
        for canary in canaries {
            assert!(
                !emitted.contains(canary),
                "[{label}] Canary '{canary}' leaked in final output!"
            );
        }
        assert!(
            emitted.contains("Safe audit prefix.") && emitted.contains("Safe trailing marker."),
            "[{label}] Safe surrounding text must be preserved (input len={})",
            stream.len()
        );
        assert!(emitted.contains("[REDACTED"));
    };

    for chunk_size in [1usize, 2, 3, 5, 7, 13, 31, 64, 97, 256, 512] {
        let chunks: Vec<&str> = body
            .as_bytes()
            .chunks(chunk_size)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        assert_clean_stream(&body, chunks, &format!("fixed_{chunk_size}"));
    }

    let mut r_pem = StreamingSecretRedactor::default();
    let mut pem_out = r_pem.push(&format!("lead\n{}PRIVATE KEY-----\n", "-----BEGIN "));
    pem_out.push_str(&r_pem.push(&rsa_line.repeat(5)));
    pem_out.push_str(&r_pem.finish());
    assert!(!pem_out.contains("MIIECanaryRsaBodyLine"));
    assert!(pem_out.contains("[REDACTED_PRIVATE_KEY]"));

    let mut r_huge = StreamingSecretRedactor::default();
    let huge_jwt = format!(
        "{}.eyJ{}.{}",
        ["eyJ", "hbGciOiJSUzI1NiJ9"].concat(),
        "HugeJwtCanary".repeat(700),
        "SigTail".repeat(100)
    );
    let mut huge_out = String::new();
    for chunk in huge_jwt.as_bytes().chunks(64) {
        huge_out.push_str(&r_huge.push(std::str::from_utf8(chunk).unwrap()));
    }
    huge_out.push_str(&r_huge.finish());
    assert!(!huge_out.contains("HugeJwtCanary"));
    assert!(!huge_out.contains("SigTail"));
}

#[test]
fn redaction_handles_at_in_uri_password_spaced_kv_splits_and_large_non_key_pems() {
    // 1. URI passwords containing '@' must be redacted greedily up to the final '@' before host.
    let pw_left = "P@ss";
    let pw_mid = "w0rdCanary";
    let pw_tail = "123Tail";
    let uri_single_at =
        format!("https://svc_user:{pw_left}{pw_mid}{pw_tail}@proxy.example.com:8080/api");
    let uri_multi_at =
        format!("postgresql://dbuser:{pw_left}@{pw_mid}@{pw_tail}@db.example.org:5432/soc");
    for uri in [&uri_single_at, &uri_multi_at] {
        let direct = redact_secrets(uri);
        for frag in ["P@ss", "w0rdCanary", "123Tail"] {
            assert!(
                !direct.contains(frag),
                "URI '@'-in-password fragment '{frag}' leaked: {direct}"
            );
        }
        assert!(
            direct.contains("@proxy.example.com:8080/api")
                || direct.contains("@db.example.org:5432/soc")
        );

        let mut r = StreamingSecretRedactor::new(32);
        let mut streamed = String::new();
        for b in uri.as_bytes() {
            streamed.push_str(&r.push(std::str::from_utf8(std::slice::from_ref(b)).unwrap()));
        }
        streamed.push_str(&r.finish());
        for frag in ["P@ss", "w0rdCanary", "123Tail"] {
            assert!(
                !streamed.contains(frag),
                "Streamed URI '@'-in-password fragment '{frag}' leaked: {streamed}"
            );
        }
    }

    // 2. Streaming splits right before spaced ':' / '=' with >512B secrets must not leak.
    let long_json_secret = "JsonColonCanary99".repeat(36);
    let long_eq_secret = "AwsEqCanary88".repeat(42);
    let spaced_payload = format!(
        "{} {{\"password\" : \"{long_json_secret}\"}} and aws_session_token = {long_eq_secret} done.",
        "pad ".repeat(140)
    );
    for chunk_size in [1usize, 5, 13, 64] {
        let mut r = StreamingSecretRedactor::default();
        let mut out = String::new();
        for c in spaced_payload.as_bytes().chunks(chunk_size) {
            let piece = r.push(std::str::from_utf8(c).unwrap());
            assert!(!piece.contains("JsonColonCanary99"));
            assert!(!piece.contains("AwsEqCanary88"));
            out.push_str(&piece);
        }
        out.push_str(&r.finish());
        assert!(!out.contains("JsonColonCanary99"));
        assert!(!out.contains("AwsEqCanary88"));
        assert!(out.contains("done."));
    }

    // 3. Large (>32 KiB) non-private-key PEM (e.g. X.509 CERTIFICATE) must not stall redactor.
    let cert_line = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0123456789ABCDEF\n";
    let cert_pem = format!(
        "{}CERTIFICATE-----\n{}{}CERTIFICATE-----",
        "-----BEGIN ",
        cert_line.repeat(620), // ~37 KiB > 32 KiB MAX_PEM_HOLD_BYTES
        "-----END "
    );
    let post_secret = format!("PostCertBearerCanary_{}", "Z".repeat(28));
    let stream_text = format!(
        "StartMarker\n{cert_pem}\nTrailingSafePostCertMarker Authorization: Bearer {post_secret}\n"
    );
    let mut r_cert = StreamingSecretRedactor::default();
    let mut cert_out = String::new();
    for chunk in stream_text.as_bytes().chunks(64) {
        cert_out.push_str(&r_cert.push(std::str::from_utf8(chunk).unwrap()));
    }
    cert_out.push_str(&r_cert.finish());
    assert!(
        cert_out.contains("TrailingSafePostCertMarker"),
        "Large non-private-key PEM must not stall subsequent stream output"
    );
    assert!(
        !cert_out.contains("PostCertBearerCanary_"),
        "Secrets emitted after large non-private-key PEM must still be redacted"
    );
    assert!(cert_out.contains("[REDACTED]"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn proptest_streaming_redactor_utf8_bounds_and_zero_canary_leak(
        prefix in "[a-zA-Z0-9 _.:-]{0,128}",
        chunk_sizes in proptest::collection::vec(1usize..=64, 1..=32),
        token_suffix in "[A-Za-z0-9]{32}",
    ) {
        let canary = format!("ghp_Canary{token_suffix}");
        let input = format!("SafePrefix {prefix} token={canary} SafeSuffix");
        let mut redactor = StreamingSecretRedactor::new(32);
        let mut out = String::new();
        let chars: Vec<char> = input.chars().collect();
        let mut idx = 0usize;
        let mut step_i = 0usize;
        while idx < chars.len() {
            let step = chunk_sizes[step_i % chunk_sizes.len()];
            let end = (idx + step).min(chars.len());
            let slice: String = chars[idx..end].iter().collect();
            let piece = redactor.push(&slice);
            prop_assert!(!piece.contains(&canary), "Canary leaked mid-stream");
            out.push_str(&piece);
            idx = end;
            step_i += 1;
        }
        out.push_str(&redactor.finish());
        prop_assert!(!out.contains(&canary), "Canary leaked in final output");
        prop_assert!(out.contains("SafePrefix ") && out.contains("SafeSuffix"));
        prop_assert!(out.contains("[REDACTED"));
    }

    #[test]
    fn proptest_redact_secrets_arbitrary_utf8_never_panics(s in "\\PC{0,256}") {
        let direct = redact_secrets(&s);
        let mut r = StreamingSecretRedactor::new(16);
        let mut streamed = String::new();
        for ch in s.chars() {
            let mut buf = [0u8; 4];
            streamed.push_str(&r.push(ch.encode_utf8(&mut buf)));
        }
        streamed.push_str(&r.finish());
        prop_assert_eq!(direct.is_empty(), streamed.is_empty() && s.is_empty());
    }
}
