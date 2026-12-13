//! Negative security & lifecycle regression tests for HIGH-3, HIGH-4, MEDIUM-1, MEDIUM-2, and LOW-3
//! exercising production `execute_provider_action_*` and `containment_blocks` IPC commands directly.

use crate::commands::containment_blocks::{
    expire_containment_blocks_with_transport, list_containment_blocks_inner,
};
use crate::commands::queue_v2::execute_provider_action_with_transport;
use crate::commands::rbac::CallerRole;
use crate::commands::top25_contract_tests::{hydrate_top25, TempDirGuard};
use crate::state::AppState;
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use soclens_connectors::transport::mock::MockJsonTransport;
use soclens_connectors::transport::{HttpMethod, TransportBody, TransportResponse};
use soclens_core::{AlertQueueItem, AlertSource};
use soclens_storage::containment_blocks_repo::{self, ContainmentBlockRecord};
use soclens_storage::{audit_repo, queue_repo, DbPool};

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
            snap.preferences.manual_analyst_id = Some("analyst.sec".into());
        })
        .unwrap();
    (dir, state)
}

async fn seed_alert(
    st: &AppState,
    id: &str,
    ws: &str,
    tenant: &str,
    source: AlertSource,
    raw_json: Value,
) {
    let alert = AlertQueueItem {
        id: id.into(),
        workspace_id: ws.into(),
        tenant_id: tenant.into(),
        source,
        external_id: format!("ext_{id}"),
        title: format!("Alert {id}"),
        raw_json,
        ..AlertQueueItem::default()
    };
    queue_repo::upsert_queue_item(&st.storage.pool, &alert)
        .await
        .unwrap();
}

#[test]
fn lib_rs_registers_containment_blocks_ipc_commands() {
    let lib_src = include_str!("../lib.rs");
    assert!(lib_src.contains("commands::containment_blocks::list_containment_blocks"));
    assert!(lib_src.contains("commands::containment_blocks::expire_containment_blocks"));
}

#[tokio::test]
async fn high3_wazuh_enforces_command_allowlist_no_integer_coercion_and_canonical_ip() {
    let (_dir, st) = setup_state("high3_wazuh").await;
    seed_alert(
        &st,
        "wz_base",
        "ws_sec",
        "tenant_a",
        AlertSource::Wazuh,
        json!({"agent": {"id": "011"}, "data": {"srcip": "8.8.8.8"}}),
    )
    .await;
    seed_alert(
        &st,
        "wz_int",
        "ws_sec",
        "tenant_a",
        AlertSource::Wazuh,
        json!({"agent": {"id": "011"}, "data": {"srcip": 2130706433}}),
    )
    .await;
    seed_alert(
        &st,
        "wz_smuggle",
        "ws_sec",
        "tenant_a",
        AlertSource::Wazuh,
        json!({"agent": {"id": "011"}, "data": {"srcip": "8.8.8.8"}, "srcip": "10.0.0.1"}),
    )
    .await;
    seed_alert(
        &st,
        "wz_mapped",
        "ws_sec",
        "tenant_a",
        AlertSource::Wazuh,
        json!({"agent": {"id": "011"}, "data": {"srcip": "::ffff:8.8.8.8"}, "extra_raw": "untrusted"}),
    )
    .await;

    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        if req.method == HttpMethod::Post
            && req.url.ends_with("/security/user/authenticate?raw=true")
        {
            return Ok(TransportResponse::new(200, "wz-jwt-01"));
        }
        if req.method == HttpMethod::Put && req.url.contains("/active-response?agents_list=011") {
            return Ok(TransportResponse::new(
                200,
                json!({"data":{"affected_items":["011"],"total_failed_items":0},"error":0})
                    .to_string(),
            ));
        }
        Ok(TransportResponse::new(
            404,
            format!("unexpected {}", req.url),
        ))
    });

    // 1. Unallowlisted commands fail closed BEFORE any HTTP call.
    for bad_cmd in [
        "disable-account",
        "restart-wazuh",
        "!iptables-reject",
        "!ban-host",
    ] {
        let r = execute_provider_action_with_transport(
            &st,
            "wz_base".into(),
            "active_response_block".into(),
            "closed".into(),
            "true_positive".into(),
            "test".into(),
            Some(false),
            Some(json!({"command": bad_cmd, "confirm_destructive": true})),
            Some(&mock),
        )
        .await
        .unwrap();
        assert!(!r.upstream_synced, "command {bad_cmd} should be rejected");
    }

    // 2. Integer IP in `/data/srcip` AND in `extra.target_ip` fail closed BEFORE HTTP.
    let r_int = execute_provider_action_with_transport(
        &st,
        "wz_int".into(),
        "active_response_block".into(),
        "closed".into(),
        "true_positive".into(),
        "test".into(),
        Some(false),
        Some(json!({"confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(!r_int.upstream_synced);
    assert!(r_int.upstream_message.contains("must be a string"));

    let r_extra_int = execute_provider_action_with_transport(
        &st,
        "wz_base".into(),
        "active_response_block".into(),
        "closed".into(),
        "true_positive".into(),
        "test".into(),
        Some(false),
        Some(json!({"target_ip": 2130706433, "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(!r_extra_int.upstream_synced);

    // 3. Multi-pointer IP smuggling fails closed BEFORE HTTP.
    let r_smug = execute_provider_action_with_transport(
        &st,
        "wz_smuggle".into(),
        "active_response_block".into(),
        "closed".into(),
        "true_positive".into(),
        "test".into(),
        Some(false),
        Some(json!({"confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(!r_smug.upstream_synced);
    assert!(mock.recorded_requests().is_empty());

    // 4. Admin-configured `wazuh_allowed_active_response_commands` allows custom allowlisted command
    //    and persists canonicalized IP (`::ffff:8.8.8.8` -> `8.8.8.8`) with sanitized outbound alert.
    st.update_snapshot(|snap| {
        snap.settings.custom_fields.insert(
            "wazuh_allowed_active_response_commands".into(),
            "firewall-drop,host-deny".into(),
        );
    })
    .unwrap();
    let r_ok = execute_provider_action_with_transport(
        &st,
        "wz_mapped".into(),
        "active_response_block".into(),
        "closed".into(),
        "true_positive".into(),
        "Allowed host-deny".into(),
        Some(false),
        Some(json!({"command": "host-deny", "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(
        r_ok.upstream_synced,
        "expected success: {}",
        r_ok.upstream_message
    );

    let rows = containment_blocks_repo::list_containment_blocks(
        &st.storage.pool,
        "ws_sec",
        "tenant_a",
        Some("active"),
        Some("wazuh"),
        10,
    )
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].target, "8.8.8.8");
    assert_eq!(rows[0].external_rule_id, "host-deny");

    let put_req = mock
        .recorded_requests()
        .into_iter()
        .find(|r| r.method == HttpMethod::Put)
        .expect("PUT active-response request");
    let Some(TransportBody::Json(put_body)) = put_req.body else {
        panic!("expected JSON PUT body");
    };
    assert_eq!(put_body["alert"], json!({"data": {"srcip": "8.8.8.8"}}));
    assert!(!put_body.to_string().contains("untrusted"));
}

#[tokio::test]
async fn high4_and_medium1_enforce_tenant_isolation_block_id_binding_and_normalized_unblock() {
    let (_dir, st) = setup_state("high4_med1").await;
    seed_alert(
        &st,
        "cf_t_alpha",
        "ws_prod",
        "tenant_alpha",
        AlertSource::Cloudflare,
        json!({}),
    )
    .await;
    seed_alert(
        &st,
        "cf_t_beta",
        "ws_prod",
        "tenant_beta",
        AlertSource::Cloudflare,
        json!({}),
    )
    .await;
    seed_alert(
        &st,
        "cf_other_ws",
        "ws_other",
        "tenant_alpha",
        AlertSource::Cloudflare,
        json!({}),
    )
    .await;
    seed_alert(
        &st,
        "mde_t_alpha",
        "ws_prod",
        "tenant_alpha",
        AlertSource::MicrosoftDefenderXdr,
        json!({}),
    )
    .await;

    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        let u = req.url.as_str();
        if req.method == HttpMethod::Post && u.ends_with("/firewall/access_rules/rules") {
            return Ok(TransportResponse::new(
                200,
                json!({"success":true,"errors":[],"result":{"id":"cf-rule-alpha"}}).to_string(),
            ));
        }
        if req.method == HttpMethod::Delete
            && u.ends_with("/firewall/access_rules/rules/cf-rule-alpha")
        {
            return Ok(TransportResponse::new(
                200,
                json!({"success":true,"errors":[],"result":{"id":"cf-rule-alpha"}}).to_string(),
            ));
        }
        if req.method == HttpMethod::Post && u.ends_with("/oauth2/v2.0/token") {
            return Ok(TransportResponse::new(
                200,
                json!({"access_token":"mde-tok","expires_in":3600}).to_string(),
            ));
        }
        if req.method == HttpMethod::Post
            && u.ends_with("/beta/security/threatSubmission/emailThreats")
        {
            return Ok(TransportResponse::new(
                201,
                json!({"id":"mde-sub-alpha"}).to_string(),
            ));
        }
        if req.method == HttpMethod::Delete
            && u.ends_with("/beta/security/threatSubmission/emailThreats/mde-sub-alpha")
        {
            return Ok(TransportResponse::new(204, ""));
        }
        Ok(TransportResponse::new(404, format!("unexpected {u}")))
    });

    // Create Cloudflare block in (ws_prod, tenant_alpha) and Defender block in (ws_prod, tenant_alpha).
    let blk_cf = execute_provider_action_with_transport(
        &st,
        "cf_t_alpha".into(),
        "block_ip".into(),
        "closed".into(),
        "true_positive".into(),
        "block alpha".into(),
        Some(false),
        Some(json!({"ip": "8.8.8.8", "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(blk_cf.upstream_synced);

    let blk_mde = execute_provider_action_with_transport(
        &st,
        "mde_t_alpha".into(),
        "block_email_sender".into(),
        "closed".into(),
        "true_positive".into(),
        "block phish".into(),
        Some(false),
        Some(json!({"target": "phish@bad.example", "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(blk_mde.upstream_synced);

    let cf_rec = containment_blocks_repo::list_containment_blocks(
        &st.storage.pool,
        "ws_prod",
        "tenant_alpha",
        Some("active"),
        Some("cloudflare"),
        10,
    )
    .await
    .unwrap()
    .pop()
    .unwrap();
    let mde_rec = containment_blocks_repo::list_containment_blocks(
        &st.storage.pool,
        "ws_prod",
        "tenant_alpha",
        Some("active"),
        Some("ms_defender_xdr"),
        10,
    )
    .await
    .unwrap()
    .pop()
    .unwrap();
    let before_count = mock.recorded_requests().len();

    // 1. Cross-tenant (`tenant_beta`) and cross-workspace (`ws_other`) unblock attempts via target, rule_id, or block_id MUST fail closed!
    for (alert_id, extra) in [
        (
            "cf_t_beta",
            json!({"ip": "8.8.8.8", "confirm_destructive": true}),
        ),
        (
            "cf_t_beta",
            json!({"rule_id": "cf-rule-alpha", "confirm_destructive": true}),
        ),
        (
            "cf_t_beta",
            json!({"block_id": cf_rec.id, "confirm_destructive": true}),
        ),
        (
            "cf_other_ws",
            json!({"block_id": cf_rec.id, "confirm_destructive": true}),
        ),
    ] {
        let r = execute_provider_action_with_transport(
            &st,
            alert_id.into(),
            "unblock_ip".into(),
            "closed".into(),
            "false_positive".into(),
            "cross-tenant attempt".into(),
            Some(false),
            Some(extra),
            Some(&mock),
        )
        .await
        .unwrap();
        assert!(!r.upstream_synced, "cross-scope unblock must fail closed");
    }

    // 2. Cross-record `block_id` tampering: valid Cloudflare `rule_id` paired with Defender `block_id`
    //    MUST fail closed BEFORE upstream DELETE and MUST NOT corrupt Defender block status!
    let tamper = execute_provider_action_with_transport(
        &st,
        "cf_t_alpha".into(),
        "unblock_ip".into(),
        "closed".into(),
        "false_positive".into(),
        "tamper".into(),
        Some(false),
        Some(json!({
            "rule_id": "cf-rule-alpha",
            "block_id": mde_rec.id,
            "confirm_destructive": true
        })),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(!tamper.upstream_synced);
    assert_eq!(
        mock.recorded_requests().len(),
        before_count,
        "tampered/cross-tenant unblocks must issue zero HTTP DELETE requests"
    );
    let mde_still_active = containment_blocks_repo::get_containment_block(
        &st.storage.pool,
        "ws_prod",
        "tenant_alpha",
        &mde_rec.id,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(mde_still_active.status, "active");

    // 3. MEDIUM-1 normalized target lookup: unblocking Cloudflare `8.8.8.8` via `::ffff:8.8.8.8`
    //    and Defender `phish@bad.example` via mixed-case `Phish@BAD.EXAMPLE ` both succeed!
    let cf_norm_unblk = execute_provider_action_with_transport(
        &st,
        "cf_t_alpha".into(),
        "unblock_ip".into(),
        "closed".into(),
        "false_positive".into(),
        "unblock via mapped ipv6".into(),
        Some(false),
        Some(json!({"ip": "::ffff:8.8.8.8", "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(cf_norm_unblk.upstream_synced);

    let mde_norm_unblk = execute_provider_action_with_transport(
        &st,
        "mde_t_alpha".into(),
        "unblock_email_sender".into(),
        "closed".into(),
        "false_positive".into(),
        "unblock via mixed case".into(),
        Some(false),
        Some(json!({"target": "  Phish@BAD.EXAMPLE ", "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(mde_norm_unblk.upstream_synced);
}

#[tokio::test]
async fn medium1_storage_insert_error_is_surfaced_and_audited_not_swallowed() {
    let (_dir, st) = setup_state("med1_db_err").await;
    seed_alert(
        &st,
        "cf_db_fail",
        "ws_prod",
        "tenant_alpha",
        AlertSource::Cloudflare,
        json!({}),
    )
    .await;

    // Force `containment_blocks` INSERT failure in SQLite via a trigger to verify error propagation.
    if let DbPool::Sqlite(ref pool) = st.storage.pool {
        sqlx::query(
            "CREATE TRIGGER fail_blk_insert BEFORE INSERT ON containment_blocks \
             BEGIN SELECT RAISE(ABORT, 'simulated disk full'); END;",
        )
        .execute(pool)
        .await
        .unwrap();
    }

    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        if req.method == HttpMethod::Post && req.url.ends_with("/firewall/access_rules/rules") {
            return Ok(TransportResponse::new(
                200,
                json!({"success":true,"errors":[],"result":{"id":"cf-orphan-99"}}).to_string(),
            ));
        }
        Ok(TransportResponse::new(404, "unexpected"))
    });

    let res = execute_provider_action_with_transport(
        &st,
        "cf_db_fail".into(),
        "block_ip".into(),
        "closed".into(),
        "true_positive".into(),
        "test persistence failure".into(),
        Some(false),
        Some(json!({"ip": "8.8.8.8", "confirm_destructive": true})),
        Some(&mock),
    )
    .await
    .unwrap();
    assert!(
        !res.upstream_synced,
        "DB insert failure must not silently report synced=true"
    );
    assert!(
        res.upstream_message.contains("cf-orphan-99"),
        "expected external_rule_id in error message, got: {}",
        res.upstream_message
    );
    let logs = audit_repo::list_audit_logs(&st.storage.pool, 20)
        .await
        .unwrap();
    assert!(logs.iter().any(
        |l| l.action == "containment_block_persist_failed" && l.detail.contains("cf-orphan-99")
    ));
}

#[tokio::test]
async fn medium2_list_and_expire_containment_blocks_deletes_cloudflare_upstream_first_and_enforces_rbac(
) {
    let (_dir, st) = setup_state("med2_expire").await;
    let now = Utc::now();

    let blocks = [
        ContainmentBlockRecord {
            id: "blk_cf_ok".into(),
            workspace_id: "ws_ops".into(),
            tenant_id: "tenant_a".into(),
            action_id: "block_ip".into(),
            provider: "cloudflare".into(),
            target: "8.8.8.8".into(),
            external_rule_id: "cf-exp-ok".into(),
            actor: "analyst.sec".into(),
            reason: "due ok".into(),
            ticket_number: String::new(),
            created_at: now - ChronoDuration::days(10),
            expires_at: Some(now - ChronoDuration::hours(2)),
            status: "active".into(),
        },
        ContainmentBlockRecord {
            id: "blk_cf_fail".into(),
            workspace_id: "ws_ops".into(),
            tenant_id: "tenant_a".into(),
            action_id: "block_ip".into(),
            provider: "cloudflare".into(),
            target: "8.8.4.4".into(),
            external_rule_id: "cf-exp-fail".into(),
            actor: "analyst.sec".into(),
            reason: "due upstream 500".into(),
            ticket_number: String::new(),
            created_at: now - ChronoDuration::days(9),
            expires_at: Some(now - ChronoDuration::hours(1)),
            status: "active".into(),
        },
        ContainmentBlockRecord {
            id: "blk_cf_future".into(),
            workspace_id: "ws_ops".into(),
            tenant_id: "tenant_a".into(),
            action_id: "block_ip".into(),
            provider: "cloudflare".into(),
            target: "9.9.9.9".into(),
            external_rule_id: "cf-future".into(),
            actor: "analyst.sec".into(),
            reason: "not due".into(),
            ticket_number: String::new(),
            created_at: now - ChronoDuration::days(1),
            expires_at: Some(now + ChronoDuration::days(5)),
            status: "active".into(),
        },
        ContainmentBlockRecord {
            id: "blk_other_tenant".into(),
            workspace_id: "ws_ops".into(),
            tenant_id: "tenant_b".into(),
            action_id: "block_ip".into(),
            provider: "cloudflare".into(),
            target: "1.0.0.1".into(),
            external_rule_id: "cf-tenant-b".into(),
            actor: "analyst.sec".into(),
            reason: "other tenant due".into(),
            ticket_number: String::new(),
            created_at: now - ChronoDuration::days(10),
            expires_at: Some(now - ChronoDuration::hours(3)),
            status: "active".into(),
        },
    ];
    for b in &blocks {
        containment_blocks_repo::insert_containment_block(&st.storage.pool, b)
            .await
            .unwrap();
    }

    let mock = MockJsonTransport::new();
    mock.set_handler(|req| {
        if req.method == HttpMethod::Delete
            && req.url.ends_with("/firewall/access_rules/rules/cf-exp-ok")
        {
            return Ok(TransportResponse::new(
                200,
                json!({"success":true,"errors":[],"result":{"id":"cf-exp-ok"}}).to_string(),
            ));
        }
        if req.method == HttpMethod::Delete
            && req
                .url
                .ends_with("/firewall/access_rules/rules/cf-exp-fail")
        {
            return Ok(TransportResponse::new(
                500,
                json!({"success":false,"errors":[{"message":"upstream error"}]}).to_string(),
            ));
        }
        Ok(TransportResponse::new(
            404,
            format!("unexpected {}", req.url),
        ))
    });

    // 1. Non-admin Analyst can list scoped blocks, cannot expire them, and invalid filters fail closed.
    st.rbac.lock().unwrap().role_override = Some(CallerRole::Analyst);
    let listed = list_containment_blocks_inner(
        &st,
        Some("ws_ops".into()),
        Some("tenant_a".into()),
        Some("active".into()),
        Some("cloudflare".into()),
        Some(50),
    )
    .await
    .unwrap();
    assert_eq!(listed.len(), 3);
    assert!(listed.iter().all(|r| r.tenant_id == "tenant_a"));

    assert!(list_containment_blocks_inner(
        &st,
        Some("ws_ops".into()),
        Some("tenant_a".into()),
        Some("bogus_status".into()),
        None,
        None,
    )
    .await
    .is_err());

    let deny_exp = expire_containment_blocks_with_transport(
        &st,
        Some("ws_ops".into()),
        Some("tenant_a".into()),
        Some(50),
        Some(now),
        Some(&mock),
    )
    .await
    .unwrap_err();
    assert!(deny_exp.contains("Permission denied"));
    assert!(mock.recorded_requests().is_empty());

    // 2. Admin expires due blocks for (ws_ops, tenant_a):
    //    - `blk_cf_ok` deletes upstream rule AND transitions to `'expired'`
    //    - `blk_cf_fail` fails upstream DELETE -> STAYS `'active'` and is reported in `failures`
    //    - `blk_cf_future` and `blk_other_tenant` are untouched!
    st.rbac.lock().unwrap().role_override = Some(CallerRole::Admin);
    let res = expire_containment_blocks_with_transport(
        &st,
        Some("ws_ops".into()),
        Some("tenant_a".into()),
        Some(50),
        Some(now),
        Some(&mock),
    )
    .await
    .unwrap();
    assert_eq!(res.scanned, 2);
    assert_eq!(res.upstream_deleted_count, 1);
    assert_eq!(res.expired_count, 1);
    assert_eq!(res.failed_count, 1);
    assert_eq!(res.failures[0].block_id, "blk_cf_fail");

    let ok_after = containment_blocks_repo::get_containment_block(
        &st.storage.pool,
        "ws_ops",
        "tenant_a",
        "blk_cf_ok",
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ok_after.status, "expired");

    let fail_after = containment_blocks_repo::get_containment_block(
        &st.storage.pool,
        "ws_ops",
        "tenant_a",
        "blk_cf_fail",
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        fail_after.status, "active",
        "failed upstream Cloudflare delete must keep record active"
    );

    let other_tenant_after = containment_blocks_repo::get_containment_block(
        &st.storage.pool,
        "ws_ops",
        "tenant_b",
        "blk_other_tenant",
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(other_tenant_after.status, "active");
}
