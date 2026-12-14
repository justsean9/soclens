//! Negative security tests for OSINT catalog RBAC, allowlisted external URL launcher,
//! audit log credential redaction, credentialed/uppercase/dotless IOC blocking, and RF hit bounds.

use crate::commands::studios::{get_osint_feed_catalog_inner, lookup_ioc_intel_inner};
use crate::commands::studios_osint::open_osint_external_url_with_opener;
use crate::commands::test_support::TestWorkspace as TempDir;
use crate::state::AppState;
use soclens_connectors::osint::{build_recorded_future_hit, ALLOWED_OSINT_PORTAL_HOSTS};
use soclens_storage::audit_repo;

fn join_cred_url(scheme: &str, userinfo: &str, rest: &str) -> String {
    format!("{scheme}://{userinfo}@{rest}")
}

#[tokio::test]
async fn osint_catalog_and_external_url_enforce_identity_allowlist_and_redacted_audit() {
    let dir = TempDir::new("osint_ipc_hardening");
    let state = AppState::new_for_test(dir.path().to_path_buf()).await;

    state
        .update_snapshot(|snap| {
            snap.secrets.insert(
                "virustotal_api_key".into(),
                zeroize::Zeroizing::new("vt-secret-must-never-leak".into()),
            );
            snap.secrets.insert(
                "rf_api_token".into(),
                zeroize::Zeroizing::new("rf-secret-must-never-leak".into()),
            );
            snap.secrets.insert(
                "splunk_token".into(),
                zeroize::Zeroizing::new("splunk-unrelated-secret-999".into()),
            );
        })
        .unwrap();

    // 1. Catalog recognizes rf_api_token and never leaks any secret values.
    let catalog = get_osint_feed_catalog_inner(&state).await.unwrap();
    assert_eq!(catalog.feeds.len(), 17);
    assert!(
        catalog
            .feeds
            .iter()
            .find(|f| f.id == "recorded_future")
            .expect("recorded_future present")
            .configured,
        "rf_api_token must mark recorded_future as configured"
    );
    let serialized = serde_json::to_string(&catalog).unwrap();
    assert!(!serialized.contains("vt-secret-must-never-leak"));
    assert!(!serialized.contains("rf-secret-must-never-leak"));
    assert!(!serialized.contains("splunk-unrelated-secret-999"));

    // 2. open_osint_external_url_with_opener blocks unsafe URLs, never invokes opener,
    //    and scrubs embedded credentials before writing forensic audit logs.
    let allowed_host = ALLOWED_OSINT_PORTAL_HOSTS[0];
    let allowed_portal_url = format!("https://{allowed_host}/host/1.1.1.1");
    let cred_canary = "canarypass987654";
    let cred_pair = format!("analyst:{cred_canary}");
    let cred_portal_url =
        join_cred_url("https", &cred_pair, &format!("{allowed_host}/host/1.1.1.1"));
    let defanged_portal_cred = format!("https[:]//{cred_pair}@{allowed_host}/host/1.1.1.1");
    let colon_portal_cred = format!("{cred_pair}@{allowed_host}/host/1.1.1.1");
    let query_nested_portal_cred =
        format!("https://evil.example.com/?u={cred_pair}@evil.example.com");
    let query_sep_portal_cred =
        format!("https://evil.example.com/?u=://{cred_pair}@evil.example.com");
    let blocked_portal_urls = [
        "javascript:alert(1)".to_string(),
        format!("http://{allowed_host}/host/1.1.1.1"),
        "https://evil.example.com/phish".to_string(),
        cred_portal_url,
        defanged_portal_cred,
        colon_portal_cred,
        query_nested_portal_cred,
        query_sep_portal_cred,
        format!("https://{allowed_host}:8443/host/1.1.1.1"),
        "https://127.0.0.1/internal".to_string(),
    ];
    for bad_url in &blocked_portal_urls {
        let mut called = false;
        let err = open_osint_external_url_with_opener(&state, bad_url.clone(), |_| {
            called = true;
            Ok(())
        })
        .await
        .expect_err("unsafe OSINT portal URL must fail closed");
        assert!(!called, "opener must never run for blocked URL `{bad_url}`");
        assert!(err.to_lowercase().contains("blocked"));
    }

    let mut launched: Option<String> = None;
    let ok_url = open_osint_external_url_with_opener(&state, allowed_portal_url.clone(), |u| {
        launched = Some(u.to_string());
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(ok_url, allowed_portal_url);
    assert_eq!(launched.as_deref(), Some(allowed_portal_url.as_str()));

    // 3. Uppercase/non-HTTP/defanged/whitespace-wrapped credentialed URLs, colon-separated
    //    credentials, leading-dot/IDNA/dotless internal hosts all fail closed with zero egress
    //    and never leak credentials into bundle.indicator or persisted forensic audit logs.
    let alice_pair = format!("alice:{cred_canary}");
    let upper_cred_domain = join_cred_url("HTTPS", &alice_pair, "example.com/login");
    let upper_cred_ip = join_cred_url("HTTPS", &alice_pair, "1.1.1.1/login");
    let ftp_cred = join_cred_url("ftp", &alice_pair, "example.com/file");
    let user_only_cred = join_cred_url("https", cred_canary, "example.com/login");
    let ws_ftp_domain = format!(
        "Alert {}",
        join_cred_url("ftp", &alice_pair, "example.com/file")
    );
    let ws_ftp_ip = format!(
        "Alert {}",
        join_cred_url("ftp", &alice_pair, "1.1.1.1/file")
    );
    let defanged_cred = format!("https[:]//{alice_pair}@example.com/login");
    let defanged_hxxps = format!("hxxps[:]//{alice_pair}@example[.]com/login");
    let colon_email = format!("{alice_pair}@example.com");
    let multi_colon_email = format!("Alert {colon_email}");
    let multi_ftp_colon = format!("Alert ftp:{colon_email}");
    let bracketed_cred = format!("https[://]{alice_pair}@example.com/login");
    let query_url_cred = format!("{alice_pair}@example.com?next=https://ok.example");
    let single_slash_cred = format!("https:/{alice_pair}@example.com/login");
    let proto_rel_cred = format!("//{alice_pair}@example.com/login");
    let paren_defang_cred = format!("https(:)//{alice_pair}(@)example.com/login");
    let path_prefixed_cred = format!("foo/{alice_pair}@example.com");
    let query_nested_cred = format!("https://ok.example/?u={alice_pair}@evil.example");
    let query_api_key_url =
        format!("https://phish.example.com/reset?api_key=sk-proj-{cred_canary}");
    let slack_webhook_url = [
        "https://hooks.",
        "slack",
        ".com/services/T12345678/B12345678/",
        cred_canary,
    ]
    .concat();
    let idn_cred = format!("alice:{cred_canary}@b\u{00FC}cher.example");
    let semi_cred = format!("https:/alice:Pass;{cred_canary}@example.com/login");
    let zwsp_cred = format!("https:\u{200B}//{cred_canary}@example.com/login");
    let nbsp_cred = format!("Alert\u{00A0}{alice_pair}@example.com");
    let fullwidth_meta = format!("metadata.google.{}nternal", '\u{FF49}');
    let idna_octal = format!("010{}0{}0{}1", '\u{3002}', '\u{3002}', '\u{3002}');
    let idna_octal_scheme_decoy = format!("https:{idna_octal}#://8.0.0.1");
    for blocked in [
        upper_cred_domain,
        upper_cred_ip,
        ftp_cred,
        user_only_cred,
        ws_ftp_domain,
        ws_ftp_ip,
        defanged_cred,
        defanged_hxxps,
        colon_email,
        multi_colon_email,
        multi_ftp_colon,
        bracketed_cred,
        query_url_cred,
        single_slash_cred,
        proto_rel_cred,
        paren_defang_cred,
        path_prefixed_cred,
        query_nested_cred,
        query_api_key_url,
        slack_webhook_url,
        idn_cred,
        semi_cred,
        zwsp_cred,
        nbsp_cred,
        "Alert prod-db-01".to_string(),
        "https:010.0.0.1#://8.0.0.1".to_string(),
        "https:/010.0.0.1#://8.0.0.1".to_string(),
        idna_octal_scheme_decoy,
        "https:example%2ecom#://ok.example".to_string(),
        "https://intranet/admin".to_string(),
        "https://.intranet/admin".to_string(),
        ".intranet".to_string(),
        "metadata.google.%69nternal".to_string(),
        fullwidth_meta,
        idna_octal,
        "prod-db-01".to_string(),
    ] {
        let bundle = lookup_ioc_intel_inner(&state, blocked.clone())
            .await
            .unwrap();
        assert_eq!(
            bundle.kind, "blocked",
            "expected `{blocked}` to be blocked fail-closed"
        );
        assert!(bundle.feeds.iter().all(|f| f.status == "blocked"));
        assert!(
            !bundle.indicator.contains(cred_canary),
            "credential canary leaked into bundle.indicator for `{blocked}`: {}",
            bundle.indicator
        );
    }

    // Verify ALL persisted audit logs (both osint_external_url_* and osint_lookup_blocked)
    // exist and contain zero raw credential canary leaks.
    let all_logs = audit_repo::list_audit_logs(&state.storage.pool, 100)
        .await
        .unwrap();
    assert!(all_logs
        .iter()
        .any(|l| l.action == "osint_external_url_blocked"));
    assert!(all_logs
        .iter()
        .any(|l| l.action == "osint_external_url_opened" && l.status == "ok"));
    assert!(all_logs.iter().any(|l| l.action == "osint_lookup_blocked"));
    for log in &all_logs {
        assert!(
            !log.target.contains(cred_canary) && !log.detail.contains(cred_canary),
            "embedded URL credential leaked into audit log [{}]: target={} detail={}",
            log.action,
            log.target,
            log.detail
        );
    }

    // 4. Unverified 'system' identity fails closed on both catalog and external URL commands.
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("system".into());
        })
        .unwrap();
    assert!(
        get_osint_feed_catalog_inner(&state).await.is_err(),
        "system identity must be rejected by get_osint_feed_catalog_inner"
    );
    assert!(
        open_osint_external_url_with_opener(&state, allowed_portal_url, |_| Ok(()))
            .await
            .is_err(),
        "system identity must be rejected by open_osint_external_url"
    );
}

#[test]
fn recorded_future_hit_builder_scrubs_all_encodings_and_bounds_oversized_fields() {
    let tok = "rf secret+tok/val=9";
    let huge_summary = format!(
        "raw={tok} upper=rf%20secret%2Btok%2Fval%3D9 lower=rf%20secret%2btok%2fval%3d9 form=rf+secret%2Btok%2Fval%3D9 {}",
        "R".repeat(2000)
    );
    let huge_crit = format!("Critical-{tok}-{}", "C".repeat(300));
    let hit = build_recorded_future_hit(95, &huge_crit, &huge_summary, "ip", 42, tok);

    assert_eq!(hit.feed, "recorded_future");
    assert_eq!(hit.score, Some(95));
    assert!(hit.summary.chars().count() <= 503);
    assert!(hit.verdict.chars().count() <= 83);
    let serialized = serde_json::to_string(&hit).unwrap();
    for forbidden in [
        tok,
        "rf%20secret%2Btok%2Fval%3D9",
        "rf%20secret%2btok%2fval%3d9",
        "rf+secret%2Btok%2Fval%3D9",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "RF token variant `{forbidden}` leaked into hit: {serialized}"
        );
    }
}
