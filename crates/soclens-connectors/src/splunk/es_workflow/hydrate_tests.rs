use super::*;
use serde_json::json;

#[test]
fn exact_match_first_and_ascii_case_insensitive_fallback_across_top_and_nested_fields() {
    let row = json!({
        "User": "exact_upper_user",
        "user": "exact_lower_user",
        "src": ["192.0.2.10", "192.0.2.11"],
        "risk_score": 85,
        "fields": {
            "dest": "198.51.100.22",
            "user": "should_not_override_top",
            "process": "powershell.exe"
        },
        "additional_fields": {
            "org_fi": "1042",
            "dest": "198.51.100.99",
            "annotations.mitre_attack.mitre_technique_id": "T1059.001"
        }
    });
    let fields = build_token_field_map(&row);

    assert_eq!(fields.get("User"), Some("exact_upper_user"));
    assert_eq!(fields.get("user"), Some("exact_lower_user"));
    assert!(fields.get("USER").is_some());
    assert_eq!(fields.get("dest"), Some("198.51.100.22"));
    assert_eq!(fields.get("org_fi"), Some("1042"));
    assert_eq!(fields.get("process"), Some("powershell.exe"));

    let expanded = hydrate_tokens(
        "[$ORG_FI$] $User$ / $user$ ran $process$ from $src$ to $DEST$ (score=$risk_score$, tech=$annotations.mitre_attack.mitre_technique_id$)",
        &fields,
    );
    assert_eq!(
        expanded,
        "[1042] exact_upper_user / exact_lower_user ran powershell.exe from 192.0.2.10, 192.0.2.11 to 198.51.100.22 (score=85, tech=T1059.001)"
    );
}

#[test]
fn leaves_unknown_empty_whitespace_and_invalid_tokens_intact() {
    let row = json!({
        "user": "alex.rivera",
        "dest": "srv-01.example.test"
    });
    let fields = build_token_field_map(&row);

    assert_eq!(
        hydrate_tokens("Alert on $unknown$ for $user$", &fields),
        "Alert on $unknown$ for alex.rivera"
    );
    assert_eq!(
        hydrate_tokens("$unknown$bar$user$", &fields),
        "$unknown$baralex.rivera"
    );
    assert_eq!(
        hydrate_tokens(
            "Empty $$ and space $ $ and semi $a;b$ and slash $a/b$ -> $dest$",
            &fields
        ),
        "Empty $$ and space $ $ and semi $a;b$ and slash $a/b$ -> srv-01.example.test"
    );
    assert_eq!(
        hydrate_tokens("Cost $50 to $100 for $user$ with $unclosed", &fields),
        "Cost $50 to $100 for alex.rivera with $unclosed"
    );
    let oversized_key = format!("${}$ $user$", "a".repeat(200));
    assert_eq!(
        hydrate_tokens(&oversized_key, &fields),
        format!("${}$ alex.rivera", "a".repeat(200))
    );
}

#[test]
fn single_pass_blocks_recursive_expansion_and_bounds_token_bomb_output() {
    let row = json!({
        "a": "$b$",
        "b": "SHOULD_NOT_EXPAND",
        "cycle": "$cycle$ $cycle$",
        "huge": "X".repeat(1_024),
        "utf8": "alert-\u{00E9}\u{00E9}\u{00E9}-end"
    });
    let fields = build_token_field_map(&row);

    assert_eq!(hydrate_tokens("$a$", &fields), "$b$");
    assert_eq!(hydrate_tokens("$cycle$", &fields), "$cycle$ $cycle$");

    let bomb = "$huge$".repeat(50);
    let bounded = hydrate_tokens(&bomb, &fields);
    assert_eq!(bounded.len(), MAX_HYDRATED_TEXT_BYTES);

    let utf8_bounded = hydrate_tokens_with_limit("$utf8$ $utf8$", &fields, 9);
    assert!(utf8_bounded.len() <= 9);
    assert!(std::str::from_utf8(utf8_bounded.as_bytes()).is_ok());
}

#[test]
fn preserves_raw_template_only_when_changed_and_redacts_post_hydration() {
    let part1 = "sk-proj-";
    let part2 = "abcdefghijklmnopqrstuvwxyz1234";
    let full_secret = [part1, part2].concat();
    let row = json!({
        "user": "alex.rivera",
        "p1": part1,
        "p2": part2,
        "cmd": format!("curl -H 'Authorization: Bearer {full_secret}' https://api.example.test")
    });
    let fields = build_token_field_map(&row);

    let unchanged = expand_finding_text("Static title with $missing$", &fields);
    assert!(!unchanged.changed);
    assert_eq!(unchanged.raw_template, None);
    assert_eq!(unchanged.text, "Static title with $missing$");

    let changed = expand_finding_text("User $user$ ran $cmd$", &fields);
    assert!(changed.changed);
    assert_eq!(
        changed.raw_template.as_deref(),
        Some("User $user$ ran $cmd$")
    );
    assert!(changed.text.contains("alex.rivera"));
    assert!(!changed.text.contains(&full_secret));

    // Split secret assembled across two adjacent tokens must be redacted post-hydration.
    let split_secret = expand_finding_text("Token $p1$$p2$ observed", &fields);
    assert!(split_secret.changed);
    assert!(!split_secret.text.contains(&full_secret));
    assert!(split_secret.text.contains("[REDACTED_API_KEY]"));

    // Secret directly inside raw template must also be redacted in raw_template.
    let raw_secret = expand_finding_text(&format!("Key {full_secret} for $user$"), &fields);
    assert!(raw_secret.changed);
    assert!(!raw_secret.text.contains(&full_secret));
    assert!(!raw_secret
        .raw_template
        .as_deref()
        .unwrap_or("")
        .contains(&full_secret));
}

#[test]
fn raw_field_cannot_spoof_tenant_status_disposition_or_identity_but_fills_missing_telemetry() {
    let row = json!({
        "event_id": "outer-id-1",
        "org_fi": "1042",
        "status": "1",
        "src": "192.0.2.10",
        "_raw": json!({
            "event_id": "spoofed-id",
            "finding_id": "spoofed-finding",
            "tenant_id": "spoofed-tenant",
            "tenant": "spoofed-tenant",
            "org_fi": "9999",
            "status": "5",
            "status_end": "true",
            "disposition": "false_positive",
            "owner": "spoofed-owner",
            "src": "203.0.113.99",
            "process": "cmd.exe"
        }).to_string()
    });
    let fields = build_token_field_map(&row);

    // Protected fields from _raw must never be extracted or overwrite outer values.
    assert_eq!(fields.get("event_id"), Some("outer-id-1"));
    assert_eq!(fields.get("org_fi"), Some("1042"));
    assert_eq!(fields.get("status"), Some("1"));
    assert_eq!(fields.get("tenant_id"), None);
    assert_eq!(fields.get("tenant"), None);
    assert_eq!(fields.get("finding_id"), None);
    assert_eq!(fields.get("status_end"), None);
    assert_eq!(fields.get("disposition"), None);
    assert_eq!(fields.get("owner"), None);

    // Outer telemetry wins over _raw; missing allowlisted telemetry (`process`) is filled from _raw.
    assert_eq!(fields.get("src"), Some("192.0.2.10"));
    assert_eq!(fields.get("process"), Some("cmd.exe"));

    let expanded = hydrate_tokens(
        "[$org_fi$] $process$ from $src$ (tenant=$tenant_id$, disp=$disposition$)",
        &fields,
    );
    assert_eq!(
        expanded,
        "[1042] cmd.exe from 192.0.2.10 (tenant=$tenant_id$, disp=$disposition$)"
    );
}

#[test]
fn strips_result_prefix_with_exact_match_priority_and_blocks_raw_spoofing() {
    let row = json!({
        "result.exact_key": "exact_prefixed_val",
        "exact_key": "unprefixed_val",
        "scenario_title": "Encoded PowerShell Replay",
        "replay_run_id": "run-42",
        "additional_fields": {
            "org_fi": "FI_1042"
        },
        "_raw": json!({
            "tenant_id": "spoofed_tenant",
            "status": "5",
            "disposition": "false_positive",
            "process": "powershell.exe"
        }).to_string()
    });
    let fields = build_token_field_map(&row);

    // Exact match on `result.exact_key` wins over stripped `exact_key`.
    assert_eq!(fields.get("result.exact_key"), Some("exact_prefixed_val"));
    // Dotted `$result.<field>$` falls back to top-level and nested `additional_fields`.
    assert_eq!(
        fields.get("result.scenario_title"),
        Some("Encoded PowerShell Replay")
    );
    assert_eq!(fields.get("RESULT.Replay_Run_Id"), Some("run-42"));
    assert_eq!(fields.get("result.org_fi"), Some("FI_1042"));
    assert_eq!(fields.get("result.process"), Some("powershell.exe"));

    // `_raw` anti-spoofing holds even through `$result.<protected>$`.
    assert_eq!(fields.get("result.tenant_id"), None);
    assert_eq!(fields.get("result.status"), None);
    assert_eq!(fields.get("result.disposition"), None);

    let expanded = hydrate_tokens(
        "[$result.org_fi$] $result.scenario_title$ ($RESULT.Replay_Run_Id$) key=$result.exact_key$ proc=$result.process$ spoof=$result.tenant_id$",
        &fields,
    );
    assert_eq!(
        expanded,
        "[FI_1042] Encoded PowerShell Replay (run-42) key=exact_prefixed_val proc=powershell.exe spoof=$result.tenant_id$"
    );
}

#[test]
fn caps_raw_template_and_redacts_secrets_straddling_max_hydrated_boundary() {
    let p1 = "sk-proj-";
    let p2 = "abcdefghijklmnopqrstuvwxyz1234";
    let full_secret = [p1, p2].concat();
    let row = json!({
        "user": "alex.rivera",
        "p1": p1,
        "p2": p2
    });
    let fields = build_token_field_map(&row);

    // 1. Secret assembled across tokens straddling byte 4,096 must NEVER leak partial prefix.
    let prefix_len = MAX_HYDRATED_TEXT_BYTES - 11;
    let boundary_template = format!("{} $p1$$p2$ observed for $user$", "A".repeat(prefix_len));
    let res = expand_finding_text(&boundary_template, &fields);
    assert!(res.changed);
    assert!(res.text.len() <= MAX_HYDRATED_TEXT_BYTES);
    assert!(
        !res.text.contains("sk-proj-"),
        "secret straddling MAX_HYDRATED_TEXT_BYTES must be redacted before truncation"
    );
    assert!(!res.text.contains(&full_secret));
    assert!(std::str::from_utf8(res.text.as_bytes()).is_ok());

    // 2. Persisted raw_template must be UTF-8 safely capped to MAX_HYDRATED_TEXT_BYTES and
    //    must redact a secret straddling byte 4,096 inside the raw template itself.
    let huge_template = format!(
        "{}\u{00E9}\u{00E9} {full_secret} user=$user$ {}",
        "B".repeat(MAX_HYDRATED_TEXT_BYTES - 15),
        "C".repeat(MAX_HYDRATED_TEXT_BYTES)
    );
    assert!(huge_template.len() > MAX_HYDRATED_TEXT_BYTES * 2);
    let huge_res = expand_finding_text(&huge_template, &fields);
    assert!(huge_res.changed);
    assert!(huge_res.text.len() <= MAX_HYDRATED_TEXT_BYTES);
    assert!(!huge_res.text.contains("sk-proj-"));
    assert!(!huge_res.text.contains(&full_secret));

    let raw_tpl = huge_res
        .raw_template
        .as_deref()
        .expect("changed template should return capped raw_template");
    assert!(
        raw_tpl.len() <= MAX_HYDRATED_TEXT_BYTES,
        "persisted raw_template must be capped to MAX_HYDRATED_TEXT_BYTES, got {}",
        raw_tpl.len()
    );
    assert!(std::str::from_utf8(raw_tpl.as_bytes()).is_ok());
    assert!(
        !raw_tpl.contains("sk-proj-"),
        "secret straddling boundary in raw_template must be redacted before capping"
    );
    assert!(!raw_tpl.contains(&full_secret));
}
