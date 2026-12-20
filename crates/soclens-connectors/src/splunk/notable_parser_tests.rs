use super::*;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[test]
fn drops_placeholder_empty_sha256_and_avoids_empty_endpoint_evidence() {
    let row = serde_json::json!({
        "event_id": "ad-priv-01",
        "rule_title": "[2185] Windows AD Privilege Change",
        "rule_description": "Account modified with empty digest e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "urgency": "high",
        "status": "1",
        "tenant": "2185",
        "sha256": EMPTY_SHA256,
        "hashes": EMPTY_SHA256,
        "TargetUserName": "alice.smith",
        "_time": "2026-12-20T04:00:00Z"
    });
    let item = parse_es_notable_row(&row, "ws_default", &["tenant".into()]);
    assert!(!item
        .entities
        .iter()
        .any(|e| e.eq_ignore_ascii_case(EMPTY_SHA256)));
    let ev = item.evidence.as_ref().expect("evidence");
    assert!(
        ev.endpoint.is_none(),
        "must not synthesize empty EndpointEvidence solely from placeholder SHA-256"
    );
}

#[test]
fn extracts_real_hash_when_sha256_is_placeholder_but_hashes_is_valid() {
    let real_sha = "44d88612fea8a8f36de82e1278abb02f8b0c0a5c8a1f3f1d8c7b6a5e4d3c2b1a";
    let row = serde_json::json!({
        "event_id": "real-hash-01",
        "rule_title": "Suspicious Binary",
        "urgency": "high",
        "status": "1",
        "tenant": "2185",
        "sha256": EMPTY_SHA256,
        "hashes": real_sha,
        "_time": "2026-12-20T04:00:00Z"
    });
    let item = parse_es_notable_row(&row, "ws_default", &["tenant".into()]);
    let ep = item
        .evidence
        .as_ref()
        .and_then(|ev| ev.endpoint.as_ref())
        .expect("endpoint evidence for real hash");
    assert_eq!(ep.sha256, real_sha);
}

#[test]
fn extracts_ad_user_fields_ignores_machine_accounts_and_redacts_secrets() {
    let tok = ["sk-", "proj-", "adLeakCanary1234567890"].concat();
    let row = serde_json::json!({
        "event_id": "ad-priv-02",
        "rule_title": "[2185] Windows AD Privilege Change",
        "urgency": "high",
        "status": "1",
        "tenant": "2185",
        "target_user": "bob.jones",
        "TargetUserName": "BOB.JONES",
        "dest_user": "carol.lee",
        "src_user": "DC01$",
        "SubjectUserName": "NT AUTHORITY\\SYSTEM",
        "risk_object_type": "user",
        "risk_object": format!("dave.admin {tok}"),
        "_time": "2026-12-20T04:00:00Z"
    });
    let item = parse_es_notable_row(&row, "ws_default", &["tenant".into()]);
    let user_obs: Vec<&str> = item
        .evidence
        .as_ref()
        .expect("evidence")
        .observables
        .iter()
        .filter(|o| o.kind == "user")
        .map(|o| o.value.as_str())
        .collect();

    assert!(user_obs.iter().any(|u| u.eq_ignore_ascii_case("bob.jones")));
    assert_eq!(
        user_obs
            .iter()
            .filter(|u| u.eq_ignore_ascii_case("bob.jones"))
            .count(),
        1,
        "case-insensitive dedup must avoid duplicate bob.jones observables"
    );
    assert!(user_obs.iter().any(|u| u.eq_ignore_ascii_case("carol.lee")));
    assert!(user_obs.iter().any(|u| u.contains("dave.admin")));
    assert!(
        !user_obs.iter().any(|u| u.contains(&tok)),
        "secret token must be redacted from user observables"
    );
    assert!(
        !user_obs.iter().any(|u| u.ends_with('$')),
        "Windows machine account DC01$ must be ignored"
    );
    assert!(
        !user_obs
            .iter()
            .any(|u| u.to_ascii_lowercase().contains("system")),
        "SYSTEM account must be ignored"
    );
    assert!(
        !item.entities.iter().any(|e| e.ends_with('$')),
        "Windows machine account DC01$ must not enter entities"
    );
    assert!(item.entities.iter().any(|e| e == "bob.jones"));
}

#[test]
fn does_not_extract_risk_object_as_user_when_risk_object_type_is_system() {
    let row = serde_json::json!({
        "event_id": "ad-priv-03",
        "rule_title": "[2185] Host Risk Event",
        "urgency": "medium",
        "status": "1",
        "tenant": "2185",
        "risk_object_type": "system",
        "risk_object": "wkstn-finance-04",
        "_time": "2026-12-20T04:00:00Z"
    });
    let item = parse_es_notable_row(&row, "ws_default", &["tenant".into()]);
    let user_obs: Vec<&str> = item
        .evidence
        .as_ref()
        .expect("evidence")
        .observables
        .iter()
        .filter(|o| o.kind == "user")
        .map(|o| o.value.as_str())
        .collect();
    assert!(
        user_obs.is_empty(),
        "non-user risk_object must not become user observable: {user_obs:?}"
    );
}

#[test]
fn redacts_and_filters_user_raw_target_users_risk_object_and_endpoint_username() {
    let tok_user = ["sk-", "proj-", "userFieldCanary111222"].concat();
    let tok_target = ["sk-", "proj-", "targetUsersCanary333444"].concat();
    let tok_risk = ["sk-", "proj-", "riskObjCanary555666"].concat();
    let row = serde_json::json!({
        "event_id": "ad-priv-04",
        "rule_title": "[2185] AD User Redaction Check",
        "urgency": "high",
        "status": "1",
        "tenant": "2185",
        "process_name": "cmd.exe",
        "user": format!("alice {tok_user}"),
        "target_users": format!("bob {tok_target}"),
        "risk_object_type": "user",
        "risk_object": format!("carol {tok_risk}"),
        "_time": "2026-12-20T04:00:00Z"
    });
    let item = parse_es_notable_row(&row, "ws_default", &["tenant".into()]);
    let ent_str = item.entities.join(" ");
    let ep_user = item
        .evidence
        .as_ref()
        .and_then(|e| e.endpoint.as_ref())
        .map(|ep| ep.username.as_str())
        .unwrap_or("");
    let obs_str = item
        .evidence
        .as_ref()
        .map(|e| {
            e.observables
                .iter()
                .map(|o| o.value.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    for secret in [&tok_user, &tok_target, &tok_risk] {
        assert!(!ent_str.contains(secret), "secret leaked in entities");
        assert!(
            !ep_user.contains(secret),
            "secret leaked in endpoint.username"
        );
        assert!(!obs_str.contains(secret), "secret leaked in observables");
    }

    // Machine account & SYSTEM in `user` and `_raw.user` must be rejected across all surfaces
    let row_machine = serde_json::json!({
        "event_id": "ad-priv-05",
        "rule_title": "[2185] AD Machine Account Check",
        "urgency": "medium",
        "status": "1",
        "tenant": "2185",
        "process_name": "lsass.exe",
        "user": "DC01$",
        "target_users": "NT AUTHORITY\\SYSTEM",
        "_raw": serde_json::json!({ "user": "WIN-SRV02$" }).to_string(),
        "_time": "2026-12-20T04:00:00Z"
    });
    let m_item = parse_es_notable_row(&row_machine, "ws_default", &["tenant".into()]);
    assert!(!m_item.entities.iter().any(|e| e.ends_with('$')));
    assert!(!m_item
        .entities
        .iter()
        .any(|e| e.to_ascii_lowercase().contains("system")));
    assert_eq!(
        m_item
            .evidence
            .as_ref()
            .and_then(|e| e.endpoint.as_ref())
            .map(|ep| ep.username.as_str()),
        Some("")
    );
    assert!(m_item
        .evidence
        .as_ref()
        .expect("evidence")
        .observables
        .iter()
        .all(|o| o.kind != "user"));
}

#[test]
fn bounds_oversized_ad_user_and_strips_invisible_bidi_chars() {
    let huge_user = "a".repeat(2 * 1024 * 1024);
    let row_huge = serde_json::json!({
        "event_id": "ad-dos-01",
        "rule_title": "[2185] Oversized User",
        "urgency": "medium",
        "status": "1",
        "tenant": "2185",
        "TargetUserName": huge_user,
        "_time": "2026-12-20T04:00:00Z"
    });
    let item_huge = parse_es_notable_row(&row_huge, "ws_default", &["tenant".into()]);
    assert!(item_huge
        .evidence
        .as_ref()
        .expect("evidence")
        .observables
        .iter()
        .all(|o| o.kind != "user"));
    assert!(item_huge.entities.iter().all(|e| e.len() <= 160));

    let row_uni = serde_json::json!({
        "event_id": "ad-uni-01",
        "rule_title": "[2185] Invisible Unicode User",
        "urgency": "medium",
        "status": "1",
        "tenant": "2185",
        "TargetUserName": "DC01$\u{200B}",
        "target_user": "NT AUTHORITY\\SYSTEM\u{200B}",
        "dest_user": "alice\u{202E}.smith",
        "_time": "2026-12-20T04:00:00Z"
    });
    let item_uni = parse_es_notable_row(&row_uni, "ws_default", &["tenant".into()]);
    let users: Vec<&str> = item_uni
        .evidence
        .as_ref()
        .expect("evidence")
        .observables
        .iter()
        .filter(|o| o.kind == "user")
        .map(|o| o.value.as_str())
        .collect();
    assert_eq!(users, vec!["alice.smith"]);
    assert!(!item_uni.entities.iter().any(|e| e.contains('\u{202E}')));
    assert!(!item_uni.entities.iter().any(|e| e.contains('\u{200B}')));
}

#[test]
fn skips_placeholder_sha256_in_hash_arrays_and_sysmon_kv_strings() {
    let real_sha = "44d88612fea8a8f36de82e1278abb02f8b0c0a5c8a1f3f1d8c7b6a5e4d3c2b1a";
    let row_arr = serde_json::json!({
        "event_id": "hash-arr-01",
        "rule_title": "Hash Array Notable",
        "urgency": "high",
        "status": "1",
        "tenant": "2185",
        "hashes": [EMPTY_SHA256, real_sha],
        "_time": "2026-12-20T04:00:00Z"
    });
    let item_arr = parse_es_notable_row(&row_arr, "ws_default", &["tenant".into()]);
    assert_eq!(
        item_arr
            .evidence
            .as_ref()
            .and_then(|e| e.endpoint.as_ref())
            .map(|ep| ep.sha256.as_str()),
        Some(real_sha)
    );

    let row_kv = serde_json::json!({
        "event_id": "hash-kv-01",
        "rule_title": "Sysmon KV Hash Notable",
        "urgency": "high",
        "status": "1",
        "tenant": "2185",
        "hashes": format!("SHA256={EMPTY_SHA256},MD5=9e107d9d372bb6826bd81d3542a419d6"),
        "_time": "2026-12-20T04:00:00Z"
    });
    let item_kv = parse_es_notable_row(&row_kv, "ws_default", &["tenant".into()]);
    let ep_hash = item_kv
        .evidence
        .as_ref()
        .and_then(|e| e.endpoint.as_ref())
        .map(|ep| ep.sha256.as_str())
        .unwrap_or("");
    assert!(!ep_hash.contains(EMPTY_SHA256));
    assert!(ep_hash.contains("MD5=9e107d9d372bb6826bd81d3542a419d6"));
}

#[test]
fn rejects_secret_smuggling_in_sha256_and_hashes_fields() {
    let canary = ["sk-", "proj-", "hashSmuggleCanary998877"].concat();
    let cases = [
        serde_json::json!({
            "event_id": "smug-1",
            "rule_title": "Hash Smuggle 1",
            "urgency": "high",
            "status": "1",
            "tenant": "2185",
            "sha256": canary,
        }),
        serde_json::json!({
            "event_id": "smug-2",
            "rule_title": "Hash Smuggle 2",
            "urgency": "high",
            "status": "1",
            "tenant": "2185",
            "hashes": format!("SHA256={EMPTY_SHA256},api_key={canary}"),
        }),
        serde_json::json!({
            "event_id": "smug-3",
            "rule_title": "Hash Smuggle 3",
            "urgency": "high",
            "status": "1",
            "tenant": "2185",
            "hashes": [EMPTY_SHA256, format!("token={canary}")],
        }),
    ];
    for row in cases {
        let item = parse_es_notable_row(&row, "ws_default", &["tenant".into()]);
        assert!(
            item.evidence
                .as_ref()
                .and_then(|e| e.endpoint.as_ref())
                .is_none(),
            "non-hash secret payload must not synthesize EndpointEvidence"
        );
        let ep_sha = item
            .evidence
            .as_ref()
            .and_then(|e| e.endpoint.as_ref())
            .map(|ep| ep.sha256.as_str())
            .unwrap_or("");
        assert!(!ep_sha.contains(&canary));
    }
}

#[test]
fn strips_extended_invisible_and_bidi_chars_from_users_hashes_and_risk_type() {
    let row = serde_json::json!({
        "event_id": "ext-uni-01",
        "rule_title": "[2185] Extended Unicode Check",
        "urgency": "medium",
        "status": "1",
        "tenant": "2185",
        "sha256": format!("{EMPTY_SHA256}\u{00AD}"),
        "TargetUserName": "DC01$\u{061C}",
        "target_user": "NT AUTHORITY\\SYSTEM\u{00AD}",
        "risk_object_type": "user\u{200B}",
        "risk_object": "DC01$",
        "_time": "2026-12-20T04:00:00Z"
    });
    let item = parse_es_notable_row(&row, "ws_default", &["tenant".into()]);
    assert!(
        item.evidence
            .as_ref()
            .and_then(|e| e.endpoint.as_ref())
            .is_none(),
        "soft-hyphen placeholder SHA-256 must not create EndpointEvidence"
    );
    assert!(item
        .evidence
        .as_ref()
        .expect("evidence")
        .observables
        .iter()
        .all(|o| o.kind != "user"));
    assert!(!item.entities.iter().any(|e| e.contains("DC01$")));
    assert!(!item
        .entities
        .iter()
        .any(|e| e.to_ascii_lowercase().contains("system")));
    assert!(!item
        .entities
        .iter()
        .any(|e| e.eq_ignore_ascii_case(EMPTY_SHA256)));
}

#[test]
fn rejects_empty_md5_sha1_sha512_object_sha256_sentinel_hex_and_mismatched_lengths() {
    let bad_values: Vec<serde_json::Value> = vec![
        serde_json::json!("d41d8cd98f00b204e9800998ecf8427e"), // empty MD5
        serde_json::json!("da39a3ee5e6b4b0d3255bfef95601890afd80709"), // empty SHA-1
        serde_json::json!("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"), // SHA-256("{}")
        serde_json::json!("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"), // empty SHA-512
        serde_json::json!("0".repeat(64)),
        serde_json::json!("f".repeat(64)),
        serde_json::json!(format!("SHA256={}", "9e107d9d372bb6826bd81d3542a419d6")), // 32-hex labeled SHA256
        serde_json::json!(format!(
            "MD5={}",
            "44d88612fea8a8f36de82e1278abb02f8b0c0a5c8a1f3f1d8c7b6a5e4d3c2b1a"
        )), // 64-hex labeled MD5
    ];
    for (idx, bad) in bad_values.into_iter().enumerate() {
        let row = serde_json::json!({
            "event_id": format!("bad-hash-{idx}"),
            "rule_title": "Bad Hash Rejection",
            "urgency": "medium",
            "status": "1",
            "tenant": "2185",
            "hashes": bad,
        });
        let item = parse_es_notable_row(&row, "ws_default", &["tenant".into()]);
        assert!(
            item.evidence
                .as_ref()
                .and_then(|e| e.endpoint.as_ref())
                .is_none(),
            "case {idx} placeholder/mismatched hash must not synthesize EndpointEvidence"
        );
    }
}
