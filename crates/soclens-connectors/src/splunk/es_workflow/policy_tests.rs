use super::*;
use serde_json::json;

fn sample_es88_reviewstatuses_payload() -> Value {
    json!({
        "entry": [
            {
                "name": "0",
                "content": {
                    "status_type": "notable",
                    "label": "Unassigned",
                    "description": "Unassigned finding",
                    "end": "0",
                    "hidden": "1"
                }
            },
            {
                "name": "1",
                "content": {
                    "status_type": "notable",
                    "label": "New",
                    "description": "Newly created finding",
                    "default": "1",
                    "end": "0",
                    "rank": "10"
                }
            },
            {
                "name": "2",
                "content": {
                    "status_type": "notable",
                    "label": "In-progress",
                    "description": "Actively under analyst triage",
                    "end": "0",
                    "rank": "20"
                }
            },
            {
                "name": "3",
                "content": {
                    "status_type": "notable",
                    "label": "Pending",
                    "disabled": "1",
                    "end": "0",
                    "rank": "30"
                }
            },
            {
                "name": "4",
                "content": {
                    "status_type": "notable",
                    "label": "Resolved",
                    "disabled": true,
                    "end": "1",
                    "rank": "40"
                }
            },
            {
                "name": "5",
                "content": {
                    "status_type": "notable",
                    "label": "Closed",
                    "description": "Standard closed end status",
                    "end": "1",
                    "rank": "50"
                }
            },
            {
                "name": "6",
                "content": {
                    "status_type": "notable",
                    "label": "Escalated - Closed (Tier 2)",
                    "description": "Custom closed end status",
                    "end": "1",
                    "rank": "45"
                }
            },
            {
                "name": "9",
                "content": {
                    "status_type": "notable",
                    "label": "Custom Open Follow-up",
                    "description": "Custom non-end status with code 9",
                    "end": "0",
                    "rank": "25"
                }
            },
            {
                "name": "11",
                "content": {
                    "status_type": "notable",
                    "label": "Closed - Duplicate Finding",
                    "description": "Arbitrary custom end status",
                    "end": "1",
                    "rank": "60"
                }
            },
            {
                "name": "investigation:1",
                "content": {
                    "status_type": "investigation",
                    "label": "Investigation New",
                    "end": "0"
                }
            },
            {
                "name": "disposition:0",
                "content": {
                    "status_type": "disposition",
                    "label": "Unassigned",
                    "hidden": "1"
                }
            },
            {
                "name": "disposition:1",
                "content": {
                    "status_type": "disposition",
                    "label": "True Positive - Suspicious Activity",
                    "description": "Confirmed malicious activity",
                    "rank": "20"
                }
            },
            {
                "name": "disposition:3",
                "content": {
                    "status_type": "disposition",
                    "label": "False Positive - Incorrect Analytic Logic",
                    "description": "Detection logic false positive",
                    "rank": "30"
                }
            },
            {
                "name": "disposition:6",
                "content": {
                    "status_type": "disposition",
                    "label": "Undetermined",
                    "description": "Default untriaged disposition",
                    "default": "1",
                    "rank": "10"
                }
            },
            {
                "name": "disposition:7",
                "content": {
                    "status_type": "disposition",
                    "label": "CUSTOM - Authorized Security Test",
                    "description": "Approved red-team exercise",
                    "rank": "25"
                }
            },
            {
                "name": "transitioner:ess_analyst",
                "content": {
                    "disabled": false,
                    "transition_reviewstatus-1_to_2": "1",
                    "transition_reviewstatus-1_to_5": "0",
                    "transition_reviewstatus-1_to_6": "0",
                    "transition_reviewstatus-2_to_1": "0",
                    "transition_reviewstatus-2_to_3": "1",
                    "transition_reviewstatus-2_to_4": "1",
                    "transition_reviewstatus-2_to_5": "1",
                    "transition_reviewstatus-2_to_6": "1",
                    "transition_reviewstatus-2_to_9": "1",
                    "transition_reviewstatus-5_to_2": "1",
                    "transition_reviewstatus-6_to_2": "1",
                    "transition_reviewstatus-5_to_1": "0",
                    "transition_reviewstatus-6_to_1": "0",
                    "transition_reviewstatus-investigation:1_to_investigation:2": "1",
                    "transition_reviewstatus-1_to_investigation:2": "1",
                    "transition_investigation-1_to_5": "1"
                }
            },
            {
                "name": "transitioner:ess_admin",
                "content": {
                    "disabled": false,
                    "transition_reviewstatus-2_to_11": "1",
                    "transition_reviewstatus-11_to_2": "1"
                }
            },
            {
                "name": "transitioner:disabled_role",
                "content": {
                    "disabled": "1",
                    "transition_reviewstatus-1_to_5": "1"
                }
            }
        ]
    })
}

#[test]
fn parses_metadata_ranks_defaults_strict_end_flag_and_excludes_disabled_and_investigation_rules() {
    let payload = sample_es88_reviewstatuses_payload();
    let schema = parse_reviewstatuses_workflow_payload(&payload, "SA-ThreatIntelligence");

    // Disabled/hidden statuses (0 Unassigned, 3 Pending, 4 Resolved) must be excluded.
    let codes: Vec<&str> = schema
        .status_entries
        .iter()
        .map(|s| s.code.as_str())
        .collect();
    assert_eq!(codes, vec!["1", "2", "9", "6", "5", "11"]);

    // Verify rank sorting, description, default, and strict `end`-flag classification.
    let s1 = schema
        .status_entries
        .iter()
        .find(|s| s.code == "1")
        .unwrap();
    assert!(s1.is_default);
    assert!(!s1.is_closed);
    assert_eq!(s1.description, "Newly created finding");
    assert_eq!(s1.rank, Some(10));
    assert_eq!(schema.default_status.as_deref(), Some("1"));

    // Code "9" explicitly has end="0" -> MUST NOT be treated as closed (no hardcoded "9").
    let s9 = schema
        .status_entries
        .iter()
        .find(|s| s.code == "9")
        .unwrap();
    assert!(!s9.is_closed);
    assert!(!schema.is_status_closed("9"));

    // Custom End Statuses "6" and "11" have end="1" -> MUST be treated as closed.
    let s6 = schema
        .status_entries
        .iter()
        .find(|s| s.code == "6")
        .unwrap();
    assert!(s6.is_closed && s6.is_custom);
    assert!(schema.is_status_closed("6"));
    assert!(schema.is_status_closed("11"));
    assert!(schema.is_status_closed("Escalated - Closed (Tier 2)"));

    // Dispositions sorted by rank (10, 20, 25, 30) with default_disposition tracked.
    let disp_ids: Vec<&str> = schema
        .disposition_entries
        .iter()
        .map(|d| d.id.as_str())
        .collect();
    assert_eq!(
        disp_ids,
        vec![
            "disposition:6",
            "disposition:1",
            "disposition:7",
            "disposition:3"
        ]
    );
    assert_eq!(schema.default_disposition.as_deref(), Some("disposition:6"));
    let d6 = schema
        .disposition_entries
        .iter()
        .find(|d| d.id == "disposition:6")
        .unwrap();
    assert!(d6.is_default);
    assert_eq!(d6.description, "Default untriaged disposition");

    // Transitioners parsed cleanly; disabled_role excluded; investigation:* rules ignored.
    assert!(schema.transitions_by_role.contains_key("ess_analyst"));
    assert!(schema.transitions_by_role.contains_key("ess_admin"));
    assert!(!schema.transitions_by_role.contains_key("disabled_role"));
    let analyst_map = &schema.transitions_by_role["ess_analyst"];
    assert_eq!(analyst_map.get("1"), Some(&vec!["2".to_string()]));
    assert!(!analyst_map.keys().any(|k| k.contains("investigation")));
    assert!(!analyst_map
        .values()
        .flatten()
        .any(|v| v.contains("investigation")));
}

#[test]
fn resolves_hyphenated_in_progress_and_excludes_conflicting_disabled_stanzas() {
    assert_eq!(normalize_status_slug("In-progress"), "in_progress");
    assert_eq!(normalize_status_slug("In Progress"), "in_progress");
    assert_eq!(normalize_status_slug("in_progress"), "in_progress");

    let mut schema = parse_reviewstatuses_workflow_payload(
        &sample_es88_reviewstatuses_payload(),
        "SA-ThreatIntelligence",
    );
    schema.caller_roles = vec!["ess_analyst".into()];

    // Hyphenated In-progress resolves seamlessly from code, slug, space-form, and hyphen-form.
    assert_eq!(
        schema.resolve_status("2"),
        ("In-progress".into(), "2".into())
    );
    assert_eq!(
        schema.resolve_status("in_progress"),
        ("In-progress".into(), "2".into())
    );
    assert_eq!(
        schema.resolve_status("In-progress"),
        ("In-progress".into(), "2".into())
    );
    assert_eq!(
        schema.resolve_status("In Progress"),
        ("In-progress".into(), "2".into())
    );

    // Conflicting duplicate stanzas where one marks Pending/Resolved disabled must exclude them in EITHER order.
    let conflicting = json!({
        "entry": [
            {"name": "1", "content": {"status_type": "notable", "label": "New", "end": "0"}},
            {"name": "3", "content": {"status_type": "notable", "label": "Pending", "disabled": false}},
            {"name": "3", "content": {"status_type": "notable", "label": "Pending", "disabled": true}},
            {"name": "4", "content": {"status_type": "notable", "label": "Resolved", "disabled": "1", "end": "1"}},
            {"name": "4", "content": {"status_type": "notable", "label": "Resolved", "disabled": "0", "end": "1"}}
        ]
    });
    let parsed_conflict = parse_reviewstatuses_workflow_payload(&conflicting, "all");
    let conflict_codes: Vec<&str> = parsed_conflict
        .status_entries
        .iter()
        .map(|s| s.code.as_str())
        .collect();
    assert_eq!(conflict_codes, vec!["1"]);
}

#[test]
fn enforces_union_across_caller_roles_and_fails_closed_when_caller_roles_empty() {
    let schema = parse_reviewstatuses_workflow_payload(
        &sample_es88_reviewstatuses_payload(),
        "SA-ThreatIntelligence",
    );

    // Fail-closed: transitioners exist, caller_roles is empty -> empty allowed transitions + error.
    assert!(allowed_transitions_for_roles(&schema, &[]).is_empty());
    assert!(allowed_target_statuses_for_roles(&schema, &[], "new").is_empty());
    assert_eq!(
        validate_transition_and_disposition(&schema, Some(&[]), "new", "in_progress", ""),
        Err(EsWorkflowViolation::MissingCallerRoles)
    );

    // Single role ess_analyst: gets 2 -> [9, 6, 5] (3 Pending and 4 Resolved filtered out because disabled!).
    let analyst_only = allowed_transitions_for_roles(&schema, &["ess_analyst".into()]);
    assert_eq!(
        analyst_only.get("new"),
        Some(&vec!["in_progress".to_string()])
    );
    assert_eq!(
        analyst_only.get("in_progress"),
        Some(&vec![
            "9".to_string(),
            "6".to_string(),
            "closed".to_string()
        ])
    );
    assert!(!analyst_only["in_progress"].contains(&"pending".to_string()));
    assert!(!analyst_only["in_progress"].contains(&"resolved".to_string()));
    assert!(!analyst_only["in_progress"].contains(&"11".to_string()));

    // Union of [ess_analyst, ess_admin]: adds custom End Status "11" and reopen 11 -> in_progress.
    let combined =
        allowed_transitions_for_roles(&schema, &["ESS_ANALYST".into(), "ess_admin".into()]);
    assert_eq!(
        combined.get("in_progress"),
        Some(&vec![
            "9".to_string(),
            "6".to_string(),
            "closed".to_string(),
            "11".to_string()
        ])
    );
    assert_eq!(combined.get("11"), Some(&vec!["in_progress".to_string()]));
}

#[test]
fn validates_transitions_and_dispositions_fail_closed_and_allows_reopen() {
    let mut schema = parse_reviewstatuses_workflow_payload(
        &sample_es88_reviewstatuses_payload(),
        "SA-ThreatIntelligence",
    );
    schema.caller_roles = vec!["ess_analyst".into(), "ess_admin".into()];
    schema.comment_policy.require_disposition = true;

    // Allowed: New -> In-progress (non-end status, empty disposition permitted).
    let to_ip = validate_transition_and_disposition(&schema, None, "New", "In-progress", "")
        .expect("New -> In-progress must be allowed");
    assert_eq!(to_ip.target_code, "2");
    assert_eq!(to_ip.target_value, "in_progress");
    assert_eq!(to_ip.target_label, "In-progress");
    assert!(!to_ip.target_is_closed);

    // Rejected: New -> Closed, New -> custom End Status ("6" / "11").
    assert!(matches!(
        validate_transition_and_disposition(&schema, None, "new", "closed", "disposition:1"),
        Err(EsWorkflowViolation::TransitionNotAllowed { .. })
    ));
    assert!(matches!(
        validate_transition_and_disposition(&schema, None, "new", "6", "disposition:1"),
        Err(EsWorkflowViolation::TransitionNotAllowed { .. })
    ));
    assert!(matches!(
        validate_transition_and_disposition(&schema, None, "new", "11", "disposition:1"),
        Err(EsWorkflowViolation::TransitionNotAllowed { .. })
    ));

    // Rejected: In-progress -> New, Closed -> New, Custom End Status -> New.
    assert!(matches!(
        validate_transition_and_disposition(&schema, None, "In-progress", "new", ""),
        Err(EsWorkflowViolation::TransitionNotAllowed { .. })
    ));
    assert!(matches!(
        validate_transition_and_disposition(&schema, None, "closed", "new", ""),
        Err(EsWorkflowViolation::TransitionNotAllowed { .. })
    ));
    assert!(matches!(
        validate_transition_and_disposition(&schema, None, "6", "new", ""),
        Err(EsWorkflowViolation::TransitionNotAllowed { .. })
    ));

    // Rejected: Disabled/hidden statuses Pending & Resolved.
    assert!(matches!(
        validate_transition_and_disposition(&schema, None, "in_progress", "pending", ""),
        Err(EsWorkflowViolation::DisabledOrUnknownStatus { .. })
    ));
    assert!(matches!(
        validate_transition_and_disposition(
            &schema,
            None,
            "in_progress",
            "resolved",
            "disposition:1"
        ),
        Err(EsWorkflowViolation::DisabledOrUnknownStatus { .. })
    ));

    // Rejected: Closing to Closed or custom End Status with empty, unknown, or default (disposition:6 / Undetermined).
    for end_target in ["closed", "6", "11"] {
        assert!(matches!(
            validate_transition_and_disposition(&schema, None, "in_progress", end_target, ""),
            Err(EsWorkflowViolation::DispositionRequired { .. })
        ));
        assert!(matches!(
            validate_transition_and_disposition(
                &schema,
                None,
                "in_progress",
                end_target,
                "disposition:6"
            ),
            Err(EsWorkflowViolation::DefaultDispositionDisallowed { .. })
        ));
        assert!(matches!(
            validate_transition_and_disposition(
                &schema,
                None,
                "in_progress",
                end_target,
                "Undetermined"
            ),
            Err(EsWorkflowViolation::DefaultDispositionDisallowed { .. })
        ));
        assert!(matches!(
            validate_transition_and_disposition(
                &schema,
                None,
                "in_progress",
                end_target,
                "undetermined"
            ),
            Err(EsWorkflowViolation::DefaultDispositionDisallowed { .. })
        ));
        assert!(matches!(
            validate_transition_and_disposition(
                &schema,
                None,
                "in_progress",
                end_target,
                "disposition:999"
            ),
            Err(EsWorkflowViolation::UnknownDisposition { .. })
        ));
    }

    // Allowed: Closing to Closed or custom End Status with valid non-default disposition.
    let close_custom =
        validate_transition_and_disposition(&schema, None, "In-progress", "6", "disposition:7")
            .expect("In-progress -> custom End Status 6 with disposition:7 must succeed");
    assert!(close_custom.target_is_closed);
    assert_eq!(close_custom.target_code, "6");
    assert_eq!(
        close_custom.disposition_id.as_deref(),
        Some("disposition:7")
    );

    // Allowed: Reopen Closed -> In-progress and Custom End Status -> In-progress (even with empty or Undetermined disposition).
    for closed_src in ["closed", "6", "11"] {
        let reopened =
            validate_transition_and_disposition(&schema, None, closed_src, "In-progress", "")
                .expect("Reopen from End Status -> In-progress must succeed");
        assert_eq!(reopened.target_code, "2");
        assert!(!reopened.target_is_closed);
    }
}

#[test]
fn parses_enabled_and_disabled_string_transition_values_from_live_es88() {
    let payload = json!({
        "entry": [
            {"name": "1", "content": {"status_type": "notable", "label": "New", "default": "1", "end": "0"}},
            {"name": "2", "content": {"status_type": "notable", "label": "In-progress", "end": "0"}},
            {"name": "5", "content": {"status_type": "notable", "label": "Closed", "end": "1"}},
            {"name": "6", "content": {"status_type": "notable", "label": "Escalated - Sus", "end": "1"}},
            {
                "name": "transitioner:ess_analyst",
                "content": {
                    "disabled": false,
                    "transition_reviewstatus-1_to_2": "enabled",
                    "transition_reviewstatus-1_to_5": "disabled",
                    "transition_reviewstatus-2_to_5": "enabled",
                    "transition_reviewstatus-2_to_6": "enabled",
                    "transition_reviewstatus-2_to_1": "disabled",
                    "transition_reviewstatus-5_to_2": "enabled",
                    "transition_reviewstatus-6_to_2": "enabled"
                }
            }
        ]
    });
    let mut schema = parse_reviewstatuses_workflow_payload(&payload, "SA-ThreatIntelligence");
    schema.caller_roles = vec!["ess_analyst".into()];

    let transitions = schema.allowed_transitions_map();
    assert_eq!(
        transitions.get("new"),
        Some(&vec!["in_progress".to_string()])
    );
    assert_eq!(
        transitions.get("in_progress"),
        Some(&vec!["closed".to_string(), "6".to_string()])
    );
    assert_eq!(
        transitions.get("closed"),
        Some(&vec!["in_progress".to_string()])
    );
    assert_eq!(transitions.get("6"), Some(&vec!["in_progress".to_string()]));
    assert!(matches!(
        schema.validate_transition("new", "closed", "disposition:1"),
        Err(EsWorkflowViolation::TransitionNotAllowed { .. })
    ));
}

#[test]
fn duplicate_transitioners_prefer_sa_threat_intelligence_and_fail_closed_on_equal_tier_conflicts() {
    // Case 1: SA-ThreatIntelligence disables 1->5; a later other-app stanza trying to enable 1->5
    // MUST NOT override SA-ThreatIntelligence.
    // Case 2: Other-app disables 1->2, later SA-ThreatIntelligence enables 1->2 -> SA-TI wins.
    // Case 3: Equal-tier (no ACL app metadata) conflict between enabled and disabled in EITHER order -> deny wins.
    let payload = json!({
        "entry": [
            {"name": "1", "content": {"status_type": "notable", "label": "New", "end": "0"}},
            {"name": "2", "content": {"status_type": "notable", "label": "In-progress", "end": "0"}},
            {"name": "5", "content": {"status_type": "notable", "label": "Closed", "end": "1"}},
            {"name": "6", "content": {"status_type": "notable", "label": "Escalated", "end": "1"}},
            {
                "name": "transitioner:ess_analyst",
                "acl": { "app": "SplunkEnterpriseSecuritySuite" },
                "content": {
                    "transition_reviewstatus-1_to_2": "0",
                    "transition_reviewstatus-1_to_5": "1"
                }
            },
            {
                "name": "transitioner:ess_analyst",
                "acl": { "app": "SA-ThreatIntelligence" },
                "content": {
                    "transition_reviewstatus-1_to_2": "1",
                    "transition_reviewstatus-1_to_5": "0",
                    "transition_reviewstatus-2_to_5": "1",
                    "transition_reviewstatus-2_to_6": "0"
                }
            },
            {
                "name": "transitioner:ess_analyst",
                "acl": { "app": "missioncontrol" },
                "content": {
                    "transition_reviewstatus-1_to_5": "1",
                    "transition_reviewstatus-2_to_6": "1"
                }
            },
            {
                "name": "transitioner:conflict_role",
                "content": {
                    "transition_reviewstatus-1_to_5": "0",
                    "transition_reviewstatus-2_to_5": "1"
                }
            },
            {
                "name": "transitioner:conflict_role",
                "content": {
                    "transition_reviewstatus-1_to_5": "1",
                    "transition_reviewstatus-2_to_5": "0"
                }
            }
        ]
    });

    let mut schema = parse_reviewstatuses_workflow_payload(&payload, "all");
    schema.caller_roles = vec!["ess_analyst".into()];
    let analyst_map = schema.allowed_transitions_map();
    assert_eq!(
        analyst_map.get("new"),
        Some(&vec!["in_progress".to_string()])
    );
    assert_eq!(
        analyst_map.get("in_progress"),
        Some(&vec!["closed".to_string()])
    );
    assert!(matches!(
        schema.validate_transition("new", "closed", "disposition:1"),
        Err(EsWorkflowViolation::TransitionNotAllowed { .. })
    ));
    assert!(matches!(
        schema.validate_transition("in_progress", "6", "disposition:1"),
        Err(EsWorkflowViolation::TransitionNotAllowed { .. })
    ));

    // Equal-tier conflicts fail closed (deny wins in both orders).
    let conflict_map = allowed_transitions_for_roles(&schema, &["conflict_role".into()]);
    assert!(conflict_map.is_empty());
}

#[test]
fn non_sa_ti_disabled_stanza_cannot_disable_or_weaken_sa_ti_transitioner_in_either_order() {
    let sa_ti_stanza = json!({
        "name": "transitioner:ess_analyst",
        "acl": { "app": "SA-ThreatIntelligence" },
        "content": {
            "disabled": false,
            "transition_reviewstatus-1_to_2": "1"
        }
    });
    let non_sa_ti_disabled = json!({
        "name": "transitioner:ess_analyst",
        "acl": { "app": "missioncontrol" },
        "content": {
            "disabled": "1"
        }
    });
    let non_sa_ti_enabled_zero = json!({
        "name": "transitioner:ess_analyst",
        "acl": { "app": "SplunkEnterpriseSecuritySuite" },
        "content": {
            "enabled": "0"
        }
    });

    for entries in [
        vec![sa_ti_stanza.clone(), non_sa_ti_disabled.clone()],
        vec![non_sa_ti_disabled, sa_ti_stanza.clone()],
        vec![sa_ti_stanza.clone(), non_sa_ti_enabled_zero.clone()],
        vec![non_sa_ti_enabled_zero, sa_ti_stanza],
    ] {
        let mut all_entries = vec![
            json!({"name": "1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "New", "end": "0"}}),
            json!({"name": "2", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "In-progress", "end": "0"}}),
            json!({"name": "5", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Closed", "end": "1"}}),
        ];
        all_entries.extend(entries);
        let payload = json!({ "entry": all_entries });

        let mut schema = parse_reviewstatuses_workflow_payload(&payload, "all");
        schema.caller_roles = vec!["ess_analyst".into()];

        assert!(
            schema.workflow_enforced(),
            "non-SA-TI disabled stanza must never disarm SA-ThreatIntelligence workflow enforcement"
        );
        assert!(
            schema.validate_transition("1", "2", "").is_ok(),
            "SA-TI 1 -> 2 transition must remain allowed"
        );
        assert!(
            matches!(
                schema.validate_transition("1", "5", "disposition:1"),
                Err(EsWorkflowViolation::TransitionNotAllowed { .. })
            ),
            "omitted SA-TI 1 -> 5 transition must remain rejected"
        );
    }
}

#[test]
fn non_sa_ti_stanza_cannot_inject_omitted_edges_into_sa_ti_transitioner_in_either_order() {
    let sa_ti_stanza = json!({
        "name": "transitioner:ess_analyst",
        "acl": { "app": "SA-ThreatIntelligence" },
        "content": {
            "disabled": false,
            "transition_reviewstatus-1_to_2": "1"
        }
    });
    let non_sa_ti_inject = json!({
        "name": "transitioner:ess_analyst",
        "acl": { "app": "missioncontrol" },
        "content": {
            "disabled": false,
            "transition_reviewstatus-1_to_5": "1"
        }
    });

    for (label, entries) in [
        (
            "sa_ti_first",
            vec![sa_ti_stanza.clone(), non_sa_ti_inject.clone()],
        ),
        ("non_sa_ti_first", vec![non_sa_ti_inject, sa_ti_stanza]),
    ] {
        let mut all_entries = vec![
            json!({"name": "1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "New", "end": "0"}}),
            json!({"name": "2", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "In-progress", "end": "0"}}),
            json!({"name": "5", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "Closed", "end": "1"}}),
        ];
        all_entries.extend(entries);
        let payload = json!({ "entry": all_entries });

        let mut schema = parse_reviewstatuses_workflow_payload(&payload, "all");
        schema.caller_roles = vec!["ess_analyst".into()];

        assert!(schema.workflow_enforced(), "{label}: workflow enforced");
        assert!(
            schema.validate_transition("1", "2", "").is_ok(),
            "{label}: 1 -> 2 must remain allowed"
        );
        assert!(
            matches!(
                schema.validate_transition("1", "5", "disposition:1"),
                Err(EsWorkflowViolation::TransitionNotAllowed { .. })
            ),
            "{label}: non-SA-TI must never inject omitted edge 1 -> 5"
        );
    }
}

#[test]
fn enabled_transitioner_with_no_allowed_edges_retains_role_and_keeps_workflow_enforced() {
    for stanza in [
        json!({
            "name": "transitioner:ess_analyst",
            "acl": { "app": "SA-ThreatIntelligence" },
            "content": { "disabled": false }
        }),
        json!({
            "name": "transitioner:ess_analyst",
            "acl": { "app": "SA-ThreatIntelligence" },
            "content": {
                "disabled": false,
                "transition_reviewstatus-1_to_2": "0",
                "transition_reviewstatus-1_to_5": "disabled"
            }
        }),
    ] {
        let payload = json!({
            "entry": [
                {"name": "1", "content": {"status_type": "notable", "label": "New", "end": "0"}},
                {"name": "2", "content": {"status_type": "notable", "label": "In-progress", "end": "0"}},
                {"name": "5", "content": {"status_type": "notable", "label": "Closed", "end": "1"}},
                stanza
            ]
        });
        let mut schema = parse_reviewstatuses_workflow_payload(&payload, "SA-ThreatIntelligence");
        schema.caller_roles = vec!["ess_analyst".into()];

        assert!(
            schema.workflow_enforced(),
            "enabled transitioner with zero allowed edges must keep workflow_enforced() == true"
        );
        assert!(schema.transitions_by_role.contains_key("ess_analyst"));
        assert!(matches!(
            schema.validate_transition("1", "2", ""),
            Err(EsWorkflowViolation::TransitionNotAllowed { .. })
        ));
    }
}

#[test]
fn non_sa_ti_cannot_disable_sa_ti_statuses_and_all_disabled_statuses_never_fallback_to_builtins() {
    // 1. SA-TI defines active statuses/dispositions; non-SA-TI disables them in BOTH orders -> SA-TI must win!
    let sa_ti_new = json!({"name": "1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "notable", "label": "New", "end": "0"}});
    let sa_ti_disp = json!({"name": "disposition:1", "acl": {"app": "SA-ThreatIntelligence"}, "content": {"status_type": "disposition", "label": "True Positive"}});
    let non_sa_ti_disable_new = json!({"name": "1", "acl": {"app": "missioncontrol"}, "content": {"status_type": "notable", "label": "New", "disabled": "1"}});
    let non_sa_ti_disable_disp = json!({"name": "disposition:1", "acl": {"app": "missioncontrol"}, "content": {"status_type": "disposition", "label": "True Positive", "disabled": "1"}});

    for entries in [
        vec![
            sa_ti_new.clone(),
            non_sa_ti_disable_new.clone(),
            sa_ti_disp.clone(),
            non_sa_ti_disable_disp.clone(),
        ],
        vec![
            non_sa_ti_disable_new,
            sa_ti_new,
            non_sa_ti_disable_disp,
            sa_ti_disp,
        ],
    ] {
        let schema = parse_reviewstatuses_workflow_payload(&json!({ "entry": entries }), "all");
        assert!(
            schema.find_status("1").is_some(),
            "non-SA-TI disabled=1 must never remove SA-TI status 1"
        );
        assert!(
            schema.find_disposition("disposition:1").is_some(),
            "non-SA-TI disabled=1 must never remove SA-TI disposition:1"
        );
    }

    // 2. Non-SA-TI disabling ALL statuses (0 active statuses left) MUST NOT fall back to builtins re-enabling Pending/Resolved!
    let all_disabled_payload = json!({
        "entry": [
            {"name": "1", "acl": {"app": "missioncontrol"}, "content": {"status_type": "notable", "label": "New", "disabled": "1"}},
            {"name": "2", "acl": {"app": "missioncontrol"}, "content": {"status_type": "notable", "label": "In-progress", "disabled": "1"}},
            {"name": "3", "acl": {"app": "missioncontrol"}, "content": {"status_type": "notable", "label": "Pending", "disabled": "1"}},
            {"name": "4", "acl": {"app": "missioncontrol"}, "content": {"status_type": "notable", "label": "Resolved", "disabled": "1", "end": "1"}},
            {"name": "5", "acl": {"app": "missioncontrol"}, "content": {"status_type": "notable", "label": "Closed", "disabled": "1", "end": "1"}}
        ]
    });
    let schema = parse_reviewstatuses_workflow_payload(&all_disabled_payload, "all");
    assert!(schema.status_entries.is_empty());
    for forbidden in [
        "Pending", "pending", "3", "Resolved", "resolved", "4", "New", "Closed",
    ] {
        assert!(
            matches!(
                schema.validate_transition("1", forbidden, "disposition:1"),
                Err(EsWorkflowViolation::DisabledOrUnknownStatus { .. })
            ),
            "all-disabled catalog must never fall back to builtins for status {forbidden:?}"
        );
    }
}
