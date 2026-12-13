//! End-to-end & negative security tests exercising `execute_provider_action_inner`
//! and `execute_provider_action_with_transport` directly (no test-only dispatch shim):
//! - Protected org allowlist / duration RBAC hardening (`is_privileged_setting_key` & `enforce_save_settings_rbac`)
//! - `closeout_containment` via `execute_provider_action_*` (allowlist union/min, confirmation gates,
//!   verified identity, durable `(workspace_id, tenant_id)` `containment_blocks`, audit redaction)
//! - ServiceNow `change_request` confirmation gate, payload fields, and `escalate_change` dispatch

use crate::commands::closeout_top25::dispatch_top25_writeback;
use crate::commands::queue_v2::{
    execute_provider_action_inner, execute_provider_action_with_transport,
};
use crate::commands::rbac::{is_privileged_setting_key, CallerRole};
use crate::commands::settings_db::{save_settings_inner, SaveSettingsPayload};
use crate::commands::top25_contract_tests::{hydrate_top25, synthetic_openai_key, TempDirGuard};
use crate::commands::trio_actions_snow::{
    escalate_to_servicenow_and_close_source_with_transport, SnowEscalateAndCloseInput,
};
use crate::commands::trio_actions_snow_hydrate::dispatch_snow_create_action_with_transport;
use crate::state::AppState;
use serde_json::{json, Value};
use soclens_connectors::transport::mock::{MockJsonTransport, MockResponse, RequestMatcher};
use soclens_connectors::transport::{HttpMethod, TransportBody, TransportResponse};
use soclens_core::{AIPolicyConfig, AlertQueueItem, AlertSource, AppPreferences, UiBranding};
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use soclens_storage::{audit_repo, containment_blocks_repo, queue_repo};

async fn setup_state(prefix: &str) -> (TempDirGuard, AppState) {
    let dir = TempDirGuard::new(prefix);
    let state = AppState::new_for_test(dir.path_buf()).await;
    let (settings, secrets, _) = hydrate_top25();
    state
        .update_snapshot(|snap| {
            snap.settings = settings;
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            snap.secrets = secrets
                .into_iter()
                .map(|(k, v)| (k, zeroize::Zeroizing::new(v)))
                .collect();
        })
        .unwrap();
    state
        .update_snapshot(|snap| {
            snap.preferences.manual_analyst_id = Some("analyst.containment".into());
        })
        .unwrap();
    (dir, state)
}

fn admin_row(key: &str, val: &str) -> AdminControlledSettingRow {
    AdminControlledSettingRow {
        profile_name: "default".into(),
        key: key.into(),
        category: "workspace".into(),
        value_text: val.into(),
        is_sensitive: false,
        locked_for_analysts: true,
        updated_by: "admin.sec".into(),
        updated_at: 1.0,
    }
}

fn body_json(req: &soclens_connectors::transport::TransportRequest) -> Value {
    match &req.body {
        Some(TransportBody::Json(v)) => v.clone(),
        _ => Value::Null,
    }
}

#[tokio::test]
async fn rbac_locks_containment_settings_and_denies_custom_fields_without_db_rows() {
    for key in [
        "protected_blocklist_cidrs",
        "protected_email_domains",
        "max_ip_block_duration_days",
        "wazuh_allowed_active_response_commands",
    ] {
        assert!(
            is_privileged_setting_key(key),
            "missing privileged key '{key}'"
        );
    }

    let dir = TempDirGuard::new("rbac_priv_cf");
    let state = AppState::new_for_test(dir.path_buf()).await;
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let base_settings = state.snapshot().unwrap().settings.clone();
    let base_policy = state.snapshot().unwrap().policy.clone();
    let base_prefs = state.snapshot().unwrap().preferences.clone();
    let base_branding = state.snapshot().unwrap().branding.clone();

    for (priv_key, priv_val) in [
        ("protected_blocklist_cidrs", "1.1.1.0/24"),
        ("protected_email_domains", "corp.example"),
        ("max_ip_block_duration_days", "365"),
        ("splunk_es_tenant_field", "custom_tenant"),
        ("wazuh_allowed_active_response_commands", "!evil"),
    ] {
        let mut s_add = base_settings.clone();
        s_add.custom_fields.insert(priv_key.into(), priv_val.into());
        let err = save_settings_inner(
            &state,
            SaveSettingsPayload {
                settings: s_add,
                policy: base_policy.clone(),
                preferences: base_prefs.clone(),
                branding: base_branding.clone(),
                secrets: None,
                vault_passphrase: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("Permission denied"),
            "expected denial adding {priv_key}: {err}"
        );
    }

    state.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    state
        .update_snapshot(|snap| {
            let s = &mut snap.settings;
            s.custom_fields
                .insert("protected_blocklist_cidrs".into(), "1.1.1.0/24".into());
        })
        .unwrap();
    state.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);

    let mut s_mod = state.snapshot().unwrap().settings.clone();
    s_mod
        .custom_fields
        .insert("protected_blocklist_cidrs".into(), "".into());
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: s_mod,
            policy: base_policy.clone(),
            preferences: base_prefs.clone(),
            branding: base_branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    let mut s_rem = state.snapshot().unwrap().settings.clone();
    s_rem.custom_fields.remove("protected_blocklist_cidrs");
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: s_rem,
            policy: base_policy.clone(),
            preferences: base_prefs.clone(),
            branding: base_branding.clone(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .unwrap_err()
    .contains("Permission denied"));

    let mut s_ok = state.snapshot().unwrap().settings.clone();
    s_ok.custom_fields
        .insert("soclens_timezone".into(), "UTC".into());
    assert!(save_settings_inner(
        &state,
        SaveSettingsPayload {
            settings: s_ok,
            policy: AIPolicyConfig::default(),
            preferences: AppPreferences::default(),
            branding: UiBranding::default(),
            secrets: None,
            vault_passphrase: None,
        },
    )
    .await
    .is_ok());

    let logs = audit_repo::list_audit_logs(&state.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "save_settings" && l.status == "denied"));
}

#[tokio::test]
async fn closeout_containment_via_execute_provider_action_enforces_guards_and_persists_blocks() {
    let (_dir, st) = setup_state("containment_e2e").await;
    let tok = synthetic_openai_key();
    st.update_snapshot(|snap| {
        let s = &mut snap.settings;
        s.custom_fields
            .insert("protected_blocklist_cidrs".into(), "1.1.1.0/24".into());
        s.custom_fields
            .insert("protected_email_domains".into(), "corp.example".into());
        s.custom_fields
            .insert("max_ip_block_duration_days".into(), "60".into());
    })
    .unwrap();
    st.update_snapshot(|snap| {
        let rows = &mut snap.db_admin_rows;
        rows.push(admin_row(
            "protected_blocklist_cidrs",
            "2606:4700:4700::/48",
        ));
        rows.push(admin_row("protected_email_domains", "partner.example.org"));
        rows.push(admin_row("max_ip_block_duration_days", "14"));
    })
    .unwrap();

    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        let u = req.url.as_str();
        if req.method == HttpMethod::Post && u.ends_with("/firewall/access_rules/rules") {
            return Ok(TransportResponse::new(
                200,
                json!({"success":true,"errors":[],"result":{"id":"cf-blk-77"}}).to_string(),
            ));
        }
        if req.method == HttpMethod::Delete && u.ends_with("/firewall/access_rules/rules/cf-blk-77")
        {
            return Ok(TransportResponse::new(
                200,
                json!({"success":true,"errors":[],"result":{"id":"cf-blk-77"}}).to_string(),
            ));
        }
        if req.method == HttpMethod::Post && u.ends_with("/security/user/authenticate?raw=true") {
            return Ok(TransportResponse::new(200, "wz-jwt-01"));
        }
        if req.method == HttpMethod::Put && u.contains("/active-response?agents_list=009") {
            return Ok(TransportResponse::new(
                200,
                json!({"data":{"affected_items":["009"],"total_failed_items":0},"error":0})
                    .to_string(),
            ));
        }
        if req.method == HttpMethod::Post && u.ends_with("/oauth2/v2.0/token") {
            return Ok(TransportResponse::new(
                200,
                json!({"access_token":"mde-graph-tok-01","expires_in":3600}).to_string(),
            ));
        }
        if req.method == HttpMethod::Post
            && u.ends_with("/beta/security/threatSubmission/emailThreats")
        {
            return Ok(TransportResponse::new(
                201,
                json!({"id":"mde-sub-55"}).to_string(),
            ));
        }
        if req.method == HttpMethod::Delete
            && u.ends_with("/beta/security/threatSubmission/emailThreats/mde-sub-55")
        {
            return Ok(TransportResponse::new(204, ""));
        }
        Ok(TransportResponse::new(404, format!("unexpected {u}")))
    });

    let cf_alert = AlertQueueItem {
        id: "alert_cf_1".into(),
        source: AlertSource::Cloudflare,
        external_id: "ray-1".into(),
        title: "CF Block".into(),
        ..AlertQueueItem::default()
    };
    let wz_prot_alert = AlertQueueItem {
        id: "alert_wz_prot".into(),
        source: AlertSource::Wazuh,
        external_id: "wz-prot".into(),
        raw_json: json!({"agent": {"id": "009"}, "data": {"srcip": "1.1.1.1"}}),
        ..AlertQueueItem::default()
    };
    let wz_ok_alert = AlertQueueItem {
        id: "alert_wz_ok".into(),
        source: AlertSource::Wazuh,
        external_id: "wz-ok".into(),
        raw_json: json!({"agent": {"id": "009"}, "data": {"srcip": "8.8.8.8"}}),
        ..AlertQueueItem::default()
    };
    let mde_alert = AlertQueueItem {
        id: "alert_mde_1".into(),
        source: AlertSource::MicrosoftDefenderXdr,
        external_id: "mde-1".into(),
        ..AlertQueueItem::default()
    };
    for alert in [&cf_alert, &wz_prot_alert, &wz_ok_alert, &mde_alert] {
        queue_repo::upsert_queue_item(&st.storage.pool, alert)
            .await
            .unwrap();
    }

    // 1. Unverified "system" identity denied directly by `execute_provider_action_inner` BEFORE network.
    st.update_snapshot(|snap| {
        snap.preferences.manual_analyst_id = Some("system".into());
    })
    .unwrap();
    let denied_err = execute_provider_action_inner(
        &st,
        "alert_cf_1".into(),
        "block_ip".into(),
        "closed".into(),
        "true_positive".into(),
        "block".into(),
        Some(false),
        Some(json!({"ip": "8.8.8.8", "confirm_destructive": true})),
    )
    .await
    .unwrap_err();
    assert!(denied_err.contains("Permission denied"));

    // 2. Unconfirmed containment action denied directly by `execute_provider_action_inner` BEFORE network.
    st.update_snapshot(|snap| {
        snap.preferences.manual_analyst_id = Some("analyst.containment".into());
    })
    .unwrap();
    let unconf_err = execute_provider_action_inner(
        &st,
        "alert_cf_1".into(),
        "block_ip".into(),
        "closed".into(),
        "true_positive".into(),
        "block".into(),
        Some(false),
        Some(json!({"ip": "8.8.8.8"})),
    )
    .await
    .unwrap_err();
    assert!(unconf_err.contains("explicit confirmation"));

    // 3. Protected CIDRs from BOTH settings and db_admin_rows + strictest min duration (14) reject before HTTP.
    for extra in [
        json!({"ip": "1.1.1.1", "confirm_destructive": true}),
        json!({"ip": "2606:4700:4700::1111", "confirm_destructive": true}),
        json!({"ip": "8.8.8.8", "duration_days": 20, "confirm_destructive": true}),
    ] {
        let res = execute_provider_action_with_transport(
            &st,
            "alert_cf_1".into(),
            "block_ip".into(),
            "closed".into(),
            "true_positive".into(),
            "n".into(),
            Some(false),
            Some(extra.clone()),
            Some(&mock),
        )
        .await
        .unwrap();
        assert!(
            !res.upstream_synced,
            "expected containment block failure for {extra}: {}",
            res.upstream_message
        );
    }
    assert!(mock.recorded_requests().is_empty());

    // 4. Allowed CF block_ip persists durable scoped block (redacted reason) and unblock_ip resolves & marks unblocked.
    let cf_ok = execute_provider_action_with_transport(
        &st,
        "alert_cf_1".into(),
        "block_ip".into(),
        "closed".into(),
        "true_positive".into(),
        format!("Confirmed C2 {tok}"),
        Some(false),
        Some(json!({"ip": "8.8.8.8", "duration_days": 7, "ticket_number": "CHG001", "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(cf_ok.upstream_synced);
    let cf_rows = containment_blocks_repo::list_containment_blocks(
        &st.storage.pool,
        "ws_default",
        "global",
        Some("active"),
        Some("cloudflare"),
        10,
    )
    .await
    .unwrap();
    assert_eq!(cf_rows.len(), 1);
    assert_eq!(cf_rows[0].external_rule_id, "cf-blk-77");
    assert_eq!(cf_rows[0].ticket_number, "CHG001");
    assert!(!cf_rows[0].reason.contains(&tok));

    let cf_unblk = execute_provider_action_with_transport(
        &st,
        "alert_cf_1".into(),
        "unblock_ip".into(),
        "closed".into(),
        "false_positive".into(),
        "False positive cleared".into(),
        Some(false),
        Some(json!({"ip": "8.8.8.8", "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(cf_unblk.upstream_synced);
    let cf_after = containment_blocks_repo::get_containment_block(
        &st.storage.pool,
        "ws_default",
        "global",
        &cf_rows[0].id,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(cf_after.status, "unblocked");

    // 5. Wazuh active_response_block rejects protected IP and persists canonical IP on allowed IP.
    let wz_blk = execute_provider_action_with_transport(
        &st,
        "alert_wz_prot".into(),
        "active_response_block".into(),
        "closed".into(),
        "true_positive".into(),
        "Drop protected IP attempt".into(),
        Some(false),
        Some(json!({"confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(!wz_blk.upstream_synced);

    let wz_ok = execute_provider_action_with_transport(
        &st,
        "alert_wz_ok".into(),
        "active_response_block".into(),
        "closed".into(),
        "true_positive".into(),
        "Drop external scanner".into(),
        Some(false),
        Some(json!({"confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(wz_ok.upstream_synced);
    let wz_rows = containment_blocks_repo::list_containment_blocks(
        &st.storage.pool,
        "ws_default",
        "global",
        Some("active"),
        Some("wazuh"),
        10,
    )
    .await
    .unwrap();
    assert_eq!(wz_rows.len(), 1);
    assert_eq!(wz_rows[0].target, "8.8.8.8");

    // 6. Defender XDR email threat block enforces protected_email_domains union & unblocks cleanly.
    let mde_prot = execute_provider_action_with_transport(
        &st,
        "alert_mde_1".into(),
        "block_email_sender".into(),
        "closed".into(),
        "true_positive".into(),
        "Block partner".into(),
        Some(false),
        Some(json!({"target": "user@mail.partner.example.org", "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(!mde_prot.upstream_synced);

    let mde_ok = execute_provider_action_with_transport(
        &st,
        "alert_mde_1".into(),
        "block_email_sender".into(),
        "closed".into(),
        "true_positive".into(),
        format!("Block phish {tok}"),
        Some(false),
        Some(json!({"target": "phish@bad.example", "duration_days": 10, "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(mde_ok.upstream_synced);

    let mde_unblk = execute_provider_action_with_transport(
        &st,
        "alert_mde_1".into(),
        "unblock_email_sender".into(),
        "closed".into(),
        "false_positive".into(),
        "Cleared".into(),
        Some(false),
        Some(json!({"target": "phish@bad.example", "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(mde_unblk.upstream_synced);
    let mde_rows = containment_blocks_repo::list_containment_blocks(
        &st.storage.pool,
        "ws_default",
        "global",
        Some("unblocked"),
        Some("ms_defender_xdr"),
        10,
    )
    .await
    .unwrap();
    assert_eq!(mde_rows.len(), 1);
    assert_eq!(mde_rows[0].external_rule_id, "mde-sub-55");

    let logs = audit_repo::list_audit_logs(&st.storage.pool, 30)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .all(|l| !l.detail.contains(&tok) && !l.target.contains(&tok)));
}

#[tokio::test]
async fn servicenow_change_request_confirmation_ipc_and_escalate_change_dispatch() {
    let (_dir, st) = setup_state("snow_chg_ipc").await;
    let tok = synthetic_openai_key();
    let alert = AlertQueueItem {
        id: "alert_cf_chg_1".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::Cloudflare,
        external_id: "ray-chg-1".into(),
        title: "Suspicious C2 Egress".into(),
        severity: "critical".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        summary: "Outbound beacon detected".into(),
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&st.storage.pool, &alert)
        .await
        .unwrap();

    let mock = MockJsonTransport::new();
    let chg_id = "77777777777777777777777777777777";
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/api/now/table/change_request"),
        MockResponse::json(
            201,
            json!({"result":{"sys_id": chg_id, "number": "CHG0055001"}}),
        ),
    );
    mock.enqueue(
        RequestMatcher::new(HttpMethod::Post, "/api/now/table/change_request"),
        MockResponse::json(
            201,
            json!({"result":{"sys_id": chg_id, "number": "CHG0055002"}}),
        ),
    );

    let mut unconf = SnowEscalateAndCloseInput {
        alert_id: "alert_cf_chg_1".into(),
        table: "change_request".into(),
        short_description: "Emergency WAF block".into(),
        description: "Block C2".into(),
        confirmed_snow: Some(false),
        ..SnowEscalateAndCloseInput::default()
    };
    let deny_err =
        escalate_to_servicenow_and_close_source_with_transport(&st, unconf.clone(), Some(&mock))
            .await
            .unwrap_err();
    assert!(deny_err.contains("Confirmation required"));
    assert!(mock.recorded_requests().is_empty());

    let settings = st.snapshot().unwrap().settings.clone();
    let secrets = st.effective_secrets_snapshot().unwrap();
    let snow_alert = AlertQueueItem {
        id: "alert_snow_chg_1".into(),
        source: AlertSource::ServiceNow,
        external_id: "inc-1".into(),
        title: "Incident to Change".into(),
        ..AlertQueueItem::default()
    };
    let need_conf = dispatch_top25_writeback(
        &st,
        &settings,
        &secrets,
        &snow_alert,
        "escalate_change",
        "in_progress",
        "true_positive",
        "Need change",
        None,
    )
    .await
    .unwrap();
    assert!(!need_conf.0 && need_conf.1.contains("explicit confirmation"));

    unconf.confirmed_snow = Some(true);
    unconf.change_type = Some("emergency".into());
    unconf.justification = Some(format!("Block C2 {tok}"));
    unconf.backout_plan = Some("Delete CF rule".into());
    unconf.implementation_plan = Some("Apply CF block".into());
    unconf.test_plan = Some("Verify blocked".into());
    unconf.risk_impact_analysis = Some("Low impact".into());
    unconf.close_source = true;
    unconf.source_action_id = Some("close_true_positive".into());
    unconf.source_status = Some("closed".into());
    unconf.source_disposition = Some("true_positive".into());

    let res = escalate_to_servicenow_and_close_source_with_transport(&st, unconf, Some(&mock))
        .await
        .unwrap();
    assert!(res.ok && res.snow_ok && res.source_closed);
    assert_eq!(res.snow_table, "change_request");
    assert_eq!(res.snow_number, "CHG0055001");
    assert!(res.closing_note.ends_with(". Escalated via CHG0055001"));

    let conn = crate::commands::connectors_top25::build_servicenow_connector(&settings, &secrets);
    let action_res = dispatch_snow_create_action_with_transport(
        &conn,
        &settings,
        &snow_alert,
        "change_request",
        "Create change",
        Some(&json!({"change_type": "standard", "backout_plan": "Remove rule"})),
        Some(&mock),
    )
    .await;
    assert!(action_res.0 && action_res.1.contains("CHG0055002"));

    let reqs = mock.recorded_requests();
    assert_eq!(reqs.len(), 2);
    let b0 = body_json(&reqs[0]);
    assert_eq!(b0["type"], json!("emergency"));
    assert_eq!(b0["backout_plan"], json!("Delete CF rule"));
    assert!(!b0.to_string().contains(&tok));
    let b1 = body_json(&reqs[1]);
    assert_eq!(b1["type"], json!("standard"));
    assert_eq!(b1["backout_plan"], json!("Remove rule"));
}
