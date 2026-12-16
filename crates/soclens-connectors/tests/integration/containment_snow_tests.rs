//! Pure-Rust MockJsonTransport contract & negative security tests for:
//! - Shared `containment_guard` (CIDR math, IPv4/IPv6/mapped normalization, email/FQDN, TTL)
//! - Cloudflare IP access rule guard + rule_id + DELETE unblock
//! - Wazuh Active Response containment guard
//! - ServiceNow `change_request` support
//! - M365 Graph Beta email threat block/unblock + secret/token scrubbing

use serde_json::{json, Value};
use soclens_connectors::cloudflare::{CloudflareConfig, CloudflareConnector};
use soclens_connectors::containment_guard::{
    ip_matches_cidr, parse_cidr, parse_protected_list, resolve_block_duration_days,
    validate_containment_ip, validate_email_or_domain_block_target,
};
use soclens_connectors::ms_defender_xdr::{
    MsDefenderXdrConfig, MsDefenderXdrConnector, GRAPH_OAUTH_SCOPE,
};
use soclens_connectors::provider::builtin_provider_descriptors;
use soclens_connectors::servicenow::*;
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{
    HttpMethod, TransportBody, TransportRequest, TransportResponse, TransportResult,
};
use soclens_connectors::wazuh::{WazuhConfig, WazuhConnector};
use soclens_connectors::ConnectorError;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

fn ok_json(status: u16, val: Value) -> TransportResult {
    Ok(TransportResponse::new(status, val.to_string()))
}
fn is_guard<T>(res: Result<T, ConnectorError>) -> bool {
    matches!(res, Err(ConnectorError::GuardBlocked(_)))
}
fn req_json(req: &TransportRequest) -> Value {
    match &req.body {
        Some(TransportBody::Json(v)) => v.clone(),
        _ => Value::Null,
    }
}
fn synth_sk() -> String {
    ["sk-proj-", "containment9876543210abcdef"].concat()
}

#[test]
fn containment_guard_cidr_math_allowlists_email_fqdn_and_duration() {
    let parsed_list = parse_protected_list("1.1.1.0/24, 8.8.8.8; 2606:4700:4700::/48\n\n");
    assert_eq!(
        parsed_list,
        vec!["1.1.1.0/24", "8.8.8.8", "2606:4700:4700::/48"]
    );

    // parse_cidr valid + IPv4-mapped IPv6 normalization
    assert_eq!(
        parse_cidr("0.0.0.0/0").unwrap(),
        ("0.0.0.0".parse().unwrap(), 0)
    );
    assert_eq!(parse_cidr("::/0").unwrap(), ("::".parse().unwrap(), 0));
    assert_eq!(
        parse_cidr("1.1.1.1").unwrap(),
        ("1.1.1.1".parse().unwrap(), 32)
    );
    assert_eq!(
        parse_cidr("::ffff:1.1.1.0/120").unwrap(),
        ("1.1.1.0".parse().unwrap(), 24)
    );

    for bad_cidr in [
        "",
        "not-a-cidr",
        "1.1.1.0/33",
        "2001:db8::/129",
        "1.1.1.0/08",
        "1.1.1.0/+24",
        "1.1.1.0/24/8",
        "010.0.0.0/8",
        "0x7f000001/32",
        "127.1/16",
        "[2001:db8::]/32",
        "1.1.1.0/24\n",
        "1.1.1.0/\u{202E}24",
        "1.1.1.0 /24",
    ] {
        assert!(
            is_guard(parse_cidr(bad_cidr)),
            "expected parse_cidr reject: {bad_cidr:?}"
        );
    }

    // Direct CIDR math (using RFC 5737 / RFC 3849 / RFC 1918 + /0 + IPv4-mapped IPv6)
    let rfc5737: IpAddr = "192.0.2.42".parse().unwrap();
    let rfc3849: IpAddr = "2001:db8::42".parse().unwrap();
    let mapped_5737: IpAddr = "::ffff:192.0.2.42".parse().unwrap();
    assert!(ip_matches_cidr(rfc5737, "0.0.0.0/0").unwrap());
    assert!(ip_matches_cidr(rfc3849, "::/0").unwrap());
    assert!(!ip_matches_cidr(rfc5737, "::/0").unwrap());
    assert!(ip_matches_cidr(rfc5737, "192.0.2.0/24").unwrap());
    assert!(!ip_matches_cidr("198.51.100.1".parse().unwrap(), "192.0.2.0/24").unwrap());
    assert!(ip_matches_cidr(mapped_5737, "192.0.2.0/24").unwrap());
    assert!(ip_matches_cidr(rfc5737, "::ffff:192.0.2.0/120").unwrap());
    assert!(ip_matches_cidr(rfc3849, "2001:db8::/32").unwrap());
    assert!(ip_matches_cidr("10.20.30.40".parse().unwrap(), "10.0.0.0/8").unwrap());

    // MEDIUM-3: Strict IPv4 vs ::ffff:x.x.x.x symmetry across ALL IPv4 & IPv6 CIDRs (including < /96)
    let v4_dns: IpAddr = "8.8.8.8".parse().unwrap();
    let v6_mapped_dns: IpAddr = "::ffff:8.8.8.8".parse().unwrap();
    for (cidr, expected) in [
        ("0.0.0.0/0", true),
        ("8.8.8.0/24", true),
        ("1.1.1.0/24", false),
        ("::/0", false),
        ("::/64", false),
        ("::ffff:0:0/80", false),
        ("::ffff:0:0/96", true),
        ("::ffff:8.8.8.0/120", true),
        ("2001:4860::/32", false),
    ] {
        assert_eq!(
            ip_matches_cidr(v4_dns, cidr).unwrap(),
            expected,
            "v4_dns against {cidr}"
        );
        assert_eq!(
            ip_matches_cidr(v6_mapped_dns, cidr).unwrap(),
            expected,
            "v6_mapped_dns symmetry against {cidr}"
        );
    }
    // MEDIUM-3: 6to4 embedded IPv4 matches IPv4 CIDRs as defense-in-depth
    let six_to_four_1111: IpAddr = "2002:0101:0101::1".parse().unwrap();
    assert!(ip_matches_cidr(six_to_four_1111, "1.1.1.0/24").unwrap());
    assert!(!ip_matches_cidr(six_to_four_1111, "8.8.8.0/24").unwrap());
    assert!(ip_matches_cidr(six_to_four_1111, "2002::/16").unwrap());

    // validate_containment_ip: allow public DNS IPs, block non-public/obfuscated/protected/malformed allowlist
    let prot_cidrs = vec!["1.1.1.0/24".into(), "2606:4700:4700::/48".into()];
    assert_eq!(
        validate_containment_ip("8.8.8.8", &prot_cidrs).unwrap(),
        "8.8.8.8"
    );
    assert_eq!(
        validate_containment_ip("::ffff:8.8.8.8", &prot_cidrs).unwrap(),
        "8.8.8.8"
    );
    assert_eq!(
        validate_containment_ip("2001:4860:4860::8888", &prot_cidrs).unwrap(),
        "2001:4860:4860::8888"
    );
    for blocked in [
        "1.1.1.1",
        "::ffff:1.1.1.1",
        "2606:4700:4700::1111",
        "192.0.2.1",
        "192.88.99.1",
        "::ffff:192.88.99.1",
        "198.51.100.1",
        "203.0.113.1",
        "2001:db8::1",
        "2001:2::1",
        "2001:10::1",
        "2001:20::1",
        "2002:0101:0101::1",
        "2002:0808:0808::1",
        "3fff::1",
        "3fff:0fff::1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "::ffff:127.0.0.1",
        "010.0.0.1",
        "0x7f000001",
        "2130706433",
        "127.1",
    ] {
        assert!(
            is_guard(validate_containment_ip(blocked, &prot_cidrs)),
            "expected blocked IP: {blocked}"
        );
    }
    // Malformed protected CIDR fails closed even if earlier entry didn't match
    assert!(is_guard(validate_containment_ip(
        "8.8.8.8",
        &["1.1.1.0/24".into(), "bad-cidr".into()]
    )));

    // Email / domain validation
    let prot_domains = vec!["corp.example".into(), "partner.example.org".into()];
    assert_eq!(
        validate_email_or_domain_block_target("Attacker@Phish.Example.COM", &prot_domains).unwrap(),
        "attacker@phish.example.com"
    );
    assert_eq!(
        validate_email_or_domain_block_target("C2.Evil.Example", &prot_domains).unwrap(),
        "c2.evil.example"
    );
    assert_eq!(
        validate_email_or_domain_block_target("notcorp.example", &prot_domains).unwrap(),
        "notcorp.example"
    );
    for bad_target in [
        "",
        "*.evil.example",
        "*@evil.example",
        "bad @evil.example",
        "Evil <bad@evil.example>",
        "evil.example\n",
        "bad\u{202E}evil.example",
        "bad\u{200B}@evil.example",
        "1.1.1.1",
        "user@1.1.1.1",
        "user@[1.1.1.1]",
        "localhost",
        "mail.localhost",
        "box.local",
        "svc.internal",
        "router.home.arpa",
        "user@svc.internal",
        "corp.example",
        "sub.corp.example",
        "admin@corp.example",
        "alice@mail.partner.example.org",
    ] {
        assert!(
            is_guard(validate_email_or_domain_block_target(
                bad_target,
                &prot_domains
            )),
            "expected rejected email/domain target: {bad_target:?}"
        );
    }
    for bad_prot in [
        "*.corp.example",
        "bad domain",
        "1.1.1.1",
        "user@corp.example",
        "localhost",
        "",
    ] {
        assert!(
            is_guard(validate_email_or_domain_block_target(
                "evil.example",
                &[bad_prot.into()]
            )),
            "expected fail-closed on malformed protected domain: {bad_prot:?}"
        );
    }

    // Duration validation
    assert_eq!(resolve_block_duration_days(None, None).unwrap(), 30);
    assert_eq!(resolve_block_duration_days(None, Some("7")).unwrap(), 7);
    assert_eq!(resolve_block_duration_days(None, Some("90")).unwrap(), 30);
    assert_eq!(
        resolve_block_duration_days(Some(14), Some("30")).unwrap(),
        14
    );
    assert_eq!(
        resolve_block_duration_days(Some(365), Some("365")).unwrap(),
        365
    );
    for (req, max) in [
        (Some(0), None),
        (Some(31), None),
        (Some(366), Some("365")),
        (Some(15), Some("14")),
        (Some(1), Some("0")),
        (Some(1), Some("366")),
        (Some(1), Some("abc")),
        (Some(1), Some("-5")),
    ] {
        assert!(is_guard(resolve_block_duration_days(req, max)));
    }
}

#[tokio::test]
async fn cloudflare_guard_rule_id_and_delete_unblock_contract() {
    let mut cfg = CloudflareConfig::default();
    cfg.api_token = "cf-mock-token-01".into();
    cfg.zone_id = "zone-01".into();
    cfg.api_base_url = "https://cf.example.com/client/v4".into();
    let c = CloudflareConnector::new(cfg);

    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        let u = req.url.as_str();
        if req.method == HttpMethod::Post
            && u.ends_with("/zones/zone-01/firewall/access_rules/rules")
        {
            return ok_json(
                200,
                json!({"success": true, "errors": [], "result": {"id": "cf-rule-900"}}),
            );
        }
        if req.method == HttpMethod::Delete
            && u.ends_with("/zones/zone-01/firewall/access_rules/rules/cf-rule-900")
        {
            return ok_json(
                200,
                json!({"success": true, "errors": [], "result": {"id": "cf-rule-900"}}),
            );
        }
        if req.method == HttpMethod::Delete
            && u.ends_with("/accounts/acct-99/firewall/access_rules/rules/cf-rule-901")
        {
            return ok_json(
                200,
                json!({"success": true, "errors": [], "result": {"id": "cf-rule-901"}}),
            );
        }
        Ok(TransportResponse::new(404, "unexpected"))
    });

    // Protected CIDR blocks before network call.
    let prot = vec!["1.1.1.0/24".into(), "2606:4700:4700::/48".into()];
    assert!(is_guard(
        c.create_ip_access_rule_with_guard_and_transport("1.1.1.1", "block", "n", &prot, &mock)
            .await
    ));
    assert!(is_guard(
        c.create_ip_access_rule_with_guard_and_transport(
            "2606:4700:4700::1111",
            "block",
            "n",
            &prot,
            &mock
        )
        .await
    ));
    assert!(mock.recorded_requests().is_empty());

    // Allowed public IP returns structured rule_id and unblocks via DELETE.
    let created = c
        .create_ip_access_rule_with_guard_and_transport("8.8.8.8", "block", "C2", &prot, &mock)
        .await
        .unwrap();
    assert_eq!(
        (
            created.rule_id.as_str(),
            created.ip.as_str(),
            created.mode.as_str()
        ),
        ("cf-rule-900", "8.8.8.8", "block")
    );
    assert!(created.writeback.synced);

    let del = c
        .delete_ip_access_rule_with_transport("cf-rule-900", &mock)
        .await
        .unwrap();
    assert!(del.synced && del.upstream_action == "ip_access_rule:delete");

    // Traversal/BiDi rule_id blocked before HTTP.
    let before = mock.recorded_requests().len();
    assert!(is_guard(
        c.delete_ip_access_rule_with_transport("../cf-rule-900", &mock)
            .await
    ));
    assert!(is_guard(
        c.delete_ip_access_rule_with_transport("cf\u{202E}900", &mock)
            .await
    ));
    assert_eq!(mock.recorded_requests().len(), before);

    // Account-level fallback when zone_id is empty.
    let mut acct_cfg = c.config.clone();
    acct_cfg.zone_id.clear();
    acct_cfg.account_id = "acct-99".into();
    let acct_c = CloudflareConnector::new(acct_cfg);
    let del_acct = acct_c
        .delete_ip_access_rule_with_transport("cf-rule-901", &mock)
        .await
        .unwrap();
    assert!(del_acct.synced);
}

#[tokio::test]
async fn wazuh_guard_extracts_all_ip_pointers_and_blocks_protected_or_missing() {
    let mut cfg = WazuhConfig::default();
    cfg.manager_url = "https://wazuh.example.com:55000".into();
    cfg.manager_user = "wazuh".into();
    cfg.manager_password = "wazuh-mock-pass-01".into();
    let c = WazuhConnector::new(cfg);

    let sent_bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
    let sent_c = sent_bodies.clone();
    let mock = MockJsonTransport::new();
    mock.set_handler(move |req| {
        if req.method == HttpMethod::Post
            && req.url.ends_with("/security/user/authenticate?raw=true")
        {
            return Ok(TransportResponse::new(200, "mock-jwt-01"));
        }
        if req.method == HttpMethod::Put && req.url.contains("/active-response?agents_list=007") {
            sent_c.lock().unwrap().push(req_json(req));
            return ok_json(
                200,
                json!({"data":{"affected_items":["007"],"total_failed_items":0},"error":0}),
            );
        }
        Ok(TransportResponse::new(404, "unexpected"))
    });

    let prot = vec!["1.1.1.0/24".into()];
    // Blocked before auth/PUT across all 4 pointers + non-string scalars + conflicts + missing IP + malformed allowlist
    for bad_alert in [
        Some(json!({"data": {"srcip": "1.1.1.1"}})),
        Some(json!({"data": {"src_ip": "192.0.2.10"}})),
        Some(json!({"srcip": "10.0.0.5"})),
        Some(json!({"target_ip": "010.0.0.1"})),
        Some(json!({"data": {"srcip": 2130706433}})),
        Some(json!({"data": {"src_ip": true}})),
        Some(json!({"srcip": ["8.8.8.8"]})),
        Some(json!({"target_ip": {"ip": "8.8.8.8"}})),
        Some(json!({"data": {"srcip": "8.8.8.8"}, "srcip": "10.0.0.1"})),
        Some(json!({"data": {"srcip": "8.8.8.8", "src_ip": "1.1.1.1"}})),
        Some(json!({"data": {"srcip": "8.8.8.8"}, "target_ip": "9.9.9.9"})),
        Some(json!({"data": {"srcip": "2002:0101:0101::1"}})),
        Some(json!({})),
        None,
    ] {
        assert!(
            is_guard(
                c.trigger_active_response_with_guard_and_transport(
                    "007",
                    "firewall-drop",
                    bad_alert,
                    &prot,
                    &mock
                )
                .await
            ),
            "expected GuardBlocked for bad_alert"
        );
    }

    // Unallowlisted commands (including custom !scripts and non-IP commands) blocked by default
    for bad_cmd in [
        "!firewall-drop",
        "disable-account",
        "restart-wazuh",
        "!iptables-reject",
        "!nftables-ban",
        "!ban-host",
        "!nullroute",
        "!",
        "bad;cmd",
        "",
    ] {
        assert!(
            is_guard(
                c.trigger_active_response_guarded_with_transport(
                    "007",
                    bad_cmd,
                    Some(json!({"target_ip": "8.8.8.8"})),
                    &prot,
                    &[],
                    &mock,
                )
                .await
            ),
            "expected GuardBlocked for command {bad_cmd:?}"
        );
    }
    // Malformed admin allowlist entry fails closed even when requested command is valid
    assert!(is_guard(
        c.trigger_active_response_guarded_with_transport(
            "007",
            "firewall-drop",
            Some(json!({"target_ip": "8.8.8.8"})),
            &prot,
            &["firewall-drop".into(), "bad;entry".into()],
            &mock,
        )
        .await
    ));
    // Malformed protected CIDR fails closed
    assert!(is_guard(
        c.trigger_active_response_with_guard_and_transport(
            "007",
            "firewall-drop",
            Some(json!({"target_ip": "8.8.8.8"})),
            &["bad-cidr".into()],
            &mock,
        )
        .await
    ));
    assert!(mock.recorded_requests().is_empty());

    // Allowed public IP via consistent multi-pointer mapped IPv6 succeeds with minimal sanitized alert body
    let ok = c
        .trigger_active_response_guarded_with_transport(
            "007",
            "firewall-drop",
            Some(json!({
                "data": {"srcip": "::ffff:8.8.8.8", "raw_secret": "sensitive-alert-field-must-be-dropped"},
                "target_ip": "8.8.8.8",
                "smuggled_key": "must-be-dropped"
            })),
            &prot,
            &[],
            &mock,
        )
        .await
        .unwrap();
    assert!(ok.writeback.synced && ok.writeback.upstream_action == "active_response_block");
    assert_eq!(ok.canonical_ip, "8.8.8.8");
    assert_eq!(ok.command, "firewall-drop");

    // Admin-configured allowlist permits explicit custom command with custom=true
    let custom_allowed = vec!["firewall-drop".into(), "!custom-ip-block".into()];
    let ok_custom = c
        .trigger_active_response_guarded_with_transport(
            "007",
            "!custom-ip-block",
            Some(json!({"srcip": "8.8.4.4"})),
            &prot,
            &custom_allowed,
            &mock,
        )
        .await
        .unwrap();
    assert_eq!(ok_custom.canonical_ip, "8.8.4.4");
    assert_eq!(ok_custom.command, "!custom-ip-block");

    let bodies = sent_bodies.lock().unwrap();
    assert_eq!(
        bodies[0],
        json!({
            "command": "firewall-drop",
            "custom": false,
            "alert": {"data": {"srcip": "8.8.8.8"}}
        })
    );
    assert_eq!(
        bodies[1],
        json!({
            "command": "!custom-ip-block",
            "custom": true,
            "alert": {"data": {"srcip": "8.8.4.4"}}
        })
    );
}

#[tokio::test]
async fn servicenow_change_request_create_closeout_parser_and_choices() {
    assert!(SNOW_RECORD_TABLES.contains(&"change_request"));
    assert_eq!(
        validate_servicenow_table("change_request").unwrap(),
        "change_request"
    );
    assert_eq!(
        ServiceNowRecordType::from_table("change_request").unwrap(),
        ServiceNowRecordType::ChangeRequest
    );
    assert_eq!(
        ChangeType::parse_strict("emergency").unwrap(),
        ChangeType::Emergency
    );
    assert!(is_guard(ChangeType::parse_strict("adhoc_bypass")));

    let sk = synth_sk();
    let cfg: ServiceNowConfig = serde_json::from_str(
        r#"{"instance_url":"https://acme.service-now.example","auth_mode":"basic","username":"soc","password":"snow-pass-01","table":"change_request"}"#,
    )
    .unwrap();
    let c = ServiceNowConnector::new(cfg);

    let seen = Arc::new(Mutex::new(Vec::<(HttpMethod, Value)>::new()));
    let seen_c = seen.clone();
    let chg_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mock = MockJsonTransport::new();
    mock.set_handler(move |req| {
        if req.method == HttpMethod::Post && req.url.ends_with("/api/now/table/change_request") {
            seen_c.lock().unwrap().push((req.method, req_json(req)));
            return ok_json(
                201,
                json!({"result":{"sys_id": chg_id, "number": "CHG0042001"}}),
            );
        }
        if req.method == HttpMethod::Patch
            && req
                .url
                .ends_with(&format!("/api/now/table/change_request/{chg_id}"))
        {
            seen_c.lock().unwrap().push((req.method, req_json(req)));
            return ok_json(200, json!({"result":{"sys_id": chg_id, "state": "3"}}));
        }
        if req.method == HttpMethod::Get && req.url.ends_with("/api/now/table/sys_choice") {
            return ok_json(200, json!({"result": []}));
        }
        Ok(TransportResponse::new(404, "unexpected"))
    });

    // Strict validation rejects bad impact/extra_fields/empty short_description before HTTP
    let bad_chg = ServiceNowCreateChangeRequest {
        short_description: "Block C2".into(),
        impact: Some("9".into()),
        ..Default::default()
    };
    assert!(is_guard(
        c.create_change_request_with(&mock, &bad_chg).await
    ));
    let mut bad_extra = ServiceNowCreateChangeRequest {
        short_description: "Block C2".into(),
        ..Default::default()
    };
    bad_extra
        .extra_fields
        .insert("approval".into(), "approved".into());
    assert!(is_guard(
        c.create_change_request_with(&mock, &bad_extra).await
    ));
    assert!(mock.recorded_requests().is_empty());

    let req = ServiceNowCreateChangeRequest {
        short_description: format!("Emergency firewall block {sk}"),
        description: "Block verified C2 endpoint".into(),
        change_type: ChangeType::Emergency,
        category: Some("security".into()),
        state: Some("authorize".into()),
        impact: Some("2".into()),
        urgency: Some("1".into()),
        justification: Some(format!("Active C2 detected {sk}")),
        backout_plan: Some("Delete Cloudflare rule".into()),
        implementation_plan: Some("Apply Cloudflare IP Access Rule".into()),
        test_plan: Some("Verify egress blocked".into()),
        risk_impact_analysis: Some("Minimal customer impact".into()),
        correlation_id: Some("alert-chg-1".into()),
        extra_fields: BTreeMap::from([("u_soc_tier".into(), "tier2".into())]),
        ..Default::default()
    };
    let created = c.create_change_request_with(&mock, &req).await.unwrap();
    assert_eq!(
        (
            created.table.as_str(),
            created.number.as_str(),
            created.sys_id.as_str()
        ),
        ("change_request", "CHG0042001", chg_id)
    );
    assert!(created.url.contains("change_request.do?sys_id="));

    let close = ServiceNowCloseoutRequest {
        sys_id: chg_id.into(),
        table: Some("change_request".into()),
        status: "closed".into(),
        disposition: "true_positive".into(),
        work_notes: format!("Applied block {sk}"),
        close_code: None,
        close_notes: Some("Verified completed".into()),
    };
    let wb = c.update_closeout_with(&mock, &close).await.unwrap();
    assert!(wb.synced && wb.upstream_action == "change_request:state=3");

    {
        let log = seen.lock().unwrap();
        assert_eq!(log[0].1["type"], json!("emergency"));
        assert_eq!(log[0].1["state"], json!("-3"));
        assert_eq!(log[0].1["category"], json!("security"));
        assert_eq!(log[0].1["backout_plan"], json!("Delete Cloudflare rule"));
        assert_eq!(
            log[0].1["implementation_plan"],
            json!("Apply Cloudflare IP Access Rule")
        );
        assert_eq!(log[0].1["test_plan"], json!("Verify egress blocked"));
        assert_eq!(
            log[0].1["risk_impact_analysis"],
            json!("Minimal customer impact")
        );
        assert_eq!(log[0].1["u_soc_tier"], json!("tier2"));
        assert!(!log[0].1.to_string().contains(&sk));

        assert_eq!(log[1].1["state"], json!("3"));
        assert_eq!(log[1].1["close_code"], json!("successful"));
        assert_eq!(log[1].1["close_notes"], json!("Verified completed"));
        assert!(!log[1].1.to_string().contains(&sk));
    }

    // Parser & OOTB choices
    let alert = parse_servicenow_incident_to_alert(
        &json!({
            "sys_id": chg_id,
            "number": "CHG0042001",
            "short_description": "Emergency WAF Change",
            "type": {"value": "emergency", "display_value": "Emergency"},
            "state": {"value": "-3", "display_value": "Authorize"},
            "justification": "C2",
            "backout_plan": "Rollback",
            "implementation_plan": "Apply",
            "test_plan": "Test",
            "risk_impact_analysis": "Low"
        }),
        "change_request",
        "https://acme.service-now.example",
        "ws1",
    );
    assert_eq!(alert.status, "on_hold");
    let choices = c
        .fetch_table_choices_with(&mock, "change_request")
        .await
        .unwrap();
    assert!(
        choices.contains_key("state")
            && choices.contains_key("type")
            && choices.contains_key("close_code")
    );
}

#[tokio::test]
async fn ms_defender_graph_beta_email_threat_block_unblock_and_scrubbing() {
    let mut cfg = MsDefenderXdrConfig::default();
    cfg.tenant_id = "tenant-01".into();
    cfg.client_id = "cid-01".into();
    cfg.client_secret = "mde-secret-val-999".into();
    cfg.auth_base_url = "https://login.example.com".into();
    cfg.graph_base_url = "https://graph.example.com/beta/".into();
    assert_eq!(cfg.resolved_graph_base_url(), "https://graph.example.com");
    cfg.graph_base_url = "https://graph.example.com/v1.0".into();
    assert_eq!(cfg.resolved_graph_base_url(), "https://graph.example.com");

    let c = MsDefenderXdrConnector::new(cfg);
    let bearer_tok = "graph-bearer-secret-token-777";
    let captured = Arc::new(Mutex::new(Vec::<(HttpMethod, String, Value)>::new()));
    let cap2 = captured.clone();
    let mock = MockJsonTransport::new();
    mock.set_handler(move |req| {
        if req.method == HttpMethod::Post && req.url.ends_with("/tenant-01/oauth2/v2.0/token") {
            assert_eq!(
                req.body,
                Some(TransportBody::Form(vec![
                    ("grant_type".into(), "client_credentials".into()),
                    ("client_id".into(), "cid-01".into()),
                    ("client_secret".into(), "mde-secret-val-999".into()),
                    ("scope".into(), GRAPH_OAUTH_SCOPE.into()),
                ]))
            );
            return ok_json(200, json!({"access_token": bearer_tok, "expires_in": 3600}));
        }
        assert_eq!(
            req.header_value("authorization"),
            Some("Bearer graph-bearer-secret-token-777")
        );
        if req.method == HttpMethod::Post
            && req.url == "https://graph.example.com/beta/security/threatSubmission/emailThreats"
        {
            cap2.lock().unwrap().push((req.method, req.url.clone(), req_json(req)));
            return ok_json(201, json!({"id": "ethr-sub-42"}));
        }
        if req.method == HttpMethod::Delete
            && req.url == "https://graph.example.com/beta/security/threatSubmission/emailThreats/ethr-sub-42"
        {
            cap2.lock().unwrap().push((req.method, req.url.clone(), Value::Null));
            return Ok(TransportResponse::new(204, ""));
        }
        Ok(TransportResponse::new(404, "unexpected"))
    });

    let prot = vec!["corp.example".into()];
    // Guard rejects protected domain, wildcard, BiDi, and excessive duration BEFORE token/HTTP.
    assert!(is_guard(
        c.submit_email_threat_block_with_transport(
            "ceo@corp.example",
            "bad",
            &prot,
            Some(7),
            Some("30"),
            &mock
        )
        .await
    ));
    assert!(is_guard(
        c.submit_email_threat_block_with_transport(
            "*.evil.example",
            "bad",
            &prot,
            Some(7),
            Some("30"),
            &mock
        )
        .await
    ));
    assert!(is_guard(
        c.submit_email_threat_block_with_transport(
            "evil.example",
            "bad",
            &prot,
            Some(60),
            Some("30"),
            &mock
        )
        .await
    ));
    assert!(is_guard(
        c.delete_email_threat_block_with_transport("../ethr-sub-42", &mock)
            .await
    ));
    assert!(mock.recorded_requests().is_empty());

    // Valid block + unblock
    let res = c
        .submit_email_threat_block_with_transport(
            "Attacker@Phish.Example",
            "Confirmed phishing",
            &prot,
            Some(14),
            Some("30"),
            &mock,
        )
        .await
        .unwrap();
    assert_eq!(res.submission_id, "ethr-sub-42");
    assert_eq!(res.target, "attacker@phish.example");
    assert_eq!(res.expiration_days, 14);
    assert!(res.writeback.synced);

    let del = c
        .delete_email_threat_block_with_transport("ethr-sub-42", &mock)
        .await
        .unwrap();
    assert!(del.synced && del.upstream_action == "email_threat:delete");

    // Verify both client_secret and bearer token are scrubbed on error.
    let err_mock = MockJsonTransport::new();
    err_mock.set_handler(move |req| {
        if req.url.ends_with("/oauth2/v2.0/token") {
            return ok_json(200, json!({"access_token": bearer_tok}));
        }
        Ok(TransportResponse::new(
            500,
            format!("leak mde-secret-val-999 and {bearer_tok}"),
        ))
    });
    let err_str = c
        .submit_email_threat_block_with_transport(
            "phish.example",
            "bad",
            &prot,
            Some(7),
            Some("30"),
            &err_mock,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(!err_str.contains("mde-secret-val-999"));
    assert!(!err_str.contains(bearer_tok));
    assert!(err_str.contains("[REDACTED]"));

    // Verify descriptors expose all new actions with confirmation required.
    let descs = builtin_provider_descriptors();
    for (pid, act_id) in [
        ("servicenow", "escalate_change"),
        ("cloudflare", "unblock_ip"),
        ("ms_defender_xdr", "block_email_sender"),
        ("ms_defender_xdr", "unblock_email_sender"),
    ] {
        let desc = descs.iter().find(|d| d.id == pid).unwrap();
        assert!(
            desc.actions
                .iter()
                .any(|a| a.id == act_id && a.requires_confirmation),
            "descriptor '{pid}' missing confirmed action '{act_id}'"
        );
    }
}
