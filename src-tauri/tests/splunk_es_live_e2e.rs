//! 100% generic, env-var-driven live E2E test harness for Splunk Enterprise Security (8.x+).
//!
//! Run read-only E2E against a local or lab Splunk ES instance:
//! ```bash
//! SPLUNK_ES_LIVE_URL=https://127.0.0.1:8089 \
//! SPLUNK_ES_LIVE_TOKEN=<bearer-token> \
//! SPLUNK_ES_LIVE_TENANT_FIELD=<indexed_tenant_field> \
//! SPLUNK_ES_LIVE_TENANT_ALIASES=tenant,tenant_id,org_id \
//! SPLUNK_ES_LIVE_INSECURE_LOCALHOST=1 \
//! cargo test -p soclens-app --test splunk_es_live_e2e -- --ignored --nocapture
//! ```
//!
//! To additionally exercise write/mutation round-trips (note creation, status transitions
//! `New -> In-progress -> End Status -> Reopen In-progress`) on a non-production test finding,
//! set `SPLUNK_ES_LIVE_ALLOW_MUTATION=1` (and optionally `SPLUNK_ES_LIVE_TEST_FINDING_ID`).

use soclens_app::commands::es_workflow::{
    apply_es_schema_to_provider_descriptor, enrich_notable_with_es_schema,
};
use soclens_connectors::provider::builtin_provider_descriptors;
use soclens_connectors::splunk::{
    validate_transition_and_disposition, EsClosingSchema, SplunkConnector,
};
use soclens_core::redaction::redact_secrets;
use soclens_storage::{queue_repo, StorageEngine};
use std::collections::HashSet;
use url::{Host, Url};
use uuid::Uuid;

struct LiveEsEnvConfig {
    base_url: String,
    token: String,
    app_name: String,
    tenant_fields: Vec<String>,
    ca_bundle: Option<String>,
    verify_ssl: bool,
    allow_mutation: bool,
    test_finding_id: Option<String>,
    owner_override: Option<String>,
}

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_flag(name: &str) -> bool {
    env_opt(name)
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

fn is_loopback_url_host(raw_url: &str) -> Result<bool, String> {
    let parsed =
        Url::parse(raw_url.trim()).map_err(|e| format!("Invalid SPLUNK_ES_LIVE_URL: {e}"))?;
    Ok(match parsed.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    })
}

/// Resolve TLS verification mode strictly fail-closed:
/// `SPLUNK_ES_LIVE_INSECURE_LOCALHOST=1` is ONLY permitted for `127.0.0.1` / `localhost` / `::1`.
fn resolve_verify_ssl(base_url: &str, insecure_localhost: bool) -> Result<bool, String> {
    if !insecure_localhost {
        return Ok(true);
    }
    if !is_loopback_url_host(base_url)? {
        return Err(
            "Refusing SPLUNK_ES_LIVE_INSECURE_LOCALHOST=1 for non-loopback SPLUNK_ES_LIVE_URL; supply SPLUNK_ES_LIVE_CA_BUNDLE instead."
                .into(),
        );
    }
    Ok(false)
}

fn load_live_config() -> Option<LiveEsEnvConfig> {
    let base_url = env_opt("SPLUNK_ES_LIVE_URL")?;
    let token = env_opt("SPLUNK_ES_LIVE_TOKEN")?;
    let verify_ssl = resolve_verify_ssl(&base_url, env_flag("SPLUNK_ES_LIVE_INSECURE_LOCALHOST"))
        .expect("TLS safety policy violation in SPLUNK_ES_LIVE_* env vars");

    let mut tenant_fields = Vec::new();
    let mut push_field = |raw: &str| {
        let f = raw.trim();
        if !f.is_empty()
            && !tenant_fields
                .iter()
                .any(|x: &String| x.eq_ignore_ascii_case(f))
        {
            tenant_fields.push(f.to_string());
        }
    };
    if let Some(primary) = env_opt("SPLUNK_ES_LIVE_TENANT_FIELD") {
        push_field(&primary);
    }
    if let Some(aliases) = env_opt("SPLUNK_ES_LIVE_TENANT_ALIASES") {
        for alias in aliases.split(',') {
            push_field(alias);
        }
    }

    Some(LiveEsEnvConfig {
        base_url,
        token,
        app_name: env_opt("SPLUNK_ES_LIVE_APP")
            .unwrap_or_else(|| "SplunkEnterpriseSecuritySuite".to_string()),
        tenant_fields,
        ca_bundle: env_opt("SPLUNK_ES_LIVE_CA_BUNDLE"),
        verify_ssl,
        allow_mutation: env_flag("SPLUNK_ES_LIVE_ALLOW_MUTATION"),
        test_finding_id: env_opt("SPLUNK_ES_LIVE_TEST_FINDING_ID"),
        owner_override: env_opt("SPLUNK_ES_LIVE_OWNER"),
    })
}

fn build_connector(cfg: &LiveEsEnvConfig) -> SplunkConnector {
    SplunkConnector {
        base_url: cfg.base_url.clone(),
        token: cfg.token.clone(),
        username: None,
        password: None,
        app: Some(cfg.app_name.clone()),
        verify_ssl: cfg.verify_ssl,
        ca_bundle: cfg.ca_bundle.clone(),
    }
}

fn pick_valid_non_default_disposition(schema: &EsClosingSchema) -> String {
    schema
        .disposition_entries
        .iter()
        .find(|d| {
            !schema.is_default_disposition(&d.id) && !d.id.eq_ignore_ascii_case("disposition:0")
        })
        .map(|d| d.value.clone())
        .unwrap_or_else(|| "true_positive".to_string())
}

fn pick_end_status_target(schema: &EsClosingSchema) -> (String, String) {
    // Prefer a custom End Status if available; otherwise fall back to standard Closed.
    if let Some(custom_end) = schema
        .status_entries
        .iter()
        .find(|s| s.is_closed && s.is_custom)
    {
        return (custom_end.value.clone(), custom_end.label.clone());
    }
    if let Some(std_end) = schema.status_entries.iter().find(|s| s.is_closed) {
        return (std_end.value.clone(), std_end.label.clone());
    }
    ("closed".into(), "Closed".into())
}

#[test]
fn insecure_localhost_refuses_non_loopback_hosts_fail_closed() {
    assert_eq!(
        resolve_verify_ssl("https://127.0.0.1:8089", true),
        Ok(false)
    );
    assert_eq!(
        resolve_verify_ssl("https://localhost:8089", true),
        Ok(false)
    );
    assert_eq!(resolve_verify_ssl("https://[::1]:8089", true), Ok(false));
    assert_eq!(
        resolve_verify_ssl("https://splunk.example.com:8089", false),
        Ok(true)
    );
    for remote in [
        "https://splunk.example.com:8089",
        "https://192.0.2.10:8089",
        "https://198.51.100.5:8089",
        "https://10.0.0.5:8089",
    ] {
        assert!(
            resolve_verify_ssl(remote, true).is_err(),
            "must refuse insecure TLS for non-loopback host {remote}"
        );
    }
}

#[tokio::test]
#[ignore = "opt-in live Splunk ES 8.x+ E2E test driven by SPLUNK_ES_LIVE_* env vars"]
async fn live_splunk_es_workflow_sync_notes_and_transitions_e2e() {
    let Some(cfg) = load_live_config() else {
        eprintln!(
            "[skip] live_splunk_es_workflow_e2e: set SPLUNK_ES_LIVE_URL and SPLUNK_ES_LIVE_TOKEN"
        );
        return;
    };
    let conn = build_connector(&cfg);
    let ca = cfg.ca_bundle.as_deref();

    // (a) Live ES schema fetch: conf-reviewstatuses + log_review/disposition + current-context roles.
    let schema = conn
        .fetch_es_closing_schema_with_http_options(ca, None)
        .await
        .expect("live fetch_es_closing_schema failed");
    assert!(
        !schema.status_entries.is_empty(),
        "expected active ES review statuses"
    );
    assert!(
        !schema.disposition_entries.is_empty(),
        "expected active ES dispositions"
    );
    assert!(
        !schema.caller_roles.is_empty(),
        "expected live caller roles from /services/authentication/current-context"
    );
    let mut desc = builtin_provider_descriptors()
        .into_iter()
        .find(|p| p.id == "splunk_es")
        .expect("builtin splunk_es descriptor");
    apply_es_schema_to_provider_descriptor(&mut desc, &schema);
    assert_eq!(desc.workflow_enforced, schema.workflow_enforced());
    assert_eq!(
        desc.require_disposition_on_close,
        schema.comment_policy.require_disposition
    );
    let EsClosingSchema {
        app: ref schema_app_name,
        ..
    } = schema;
    eprintln!(
        "[ok] (a) Live ES schema: app={} statuses={} dispositions={} roles={:?} enforced={} req_disp={}",
        schema_app_name,
        desc.statuses.len(),
        desc.dispositions.len(),
        schema.caller_roles,
        desc.workflow_enforced,
        desc.require_disposition_on_close
    );

    // (b) Live notable sync (expandtoken SPL + public/v2/findings) + tenant extraction + hydration.
    let mut spl_notables = conn
        .fetch_es_notables_with_http_options("ws_live_e2e", 200, &cfg.tenant_fields, None)
        .await
        .expect("live fetch_es_notables (expandtoken) failed");
    let v2_findings = conn
        .fetch_es_findings_v2_with_http_options("ws_live_e2e", 100, &cfg.tenant_fields, ca, None)
        .await
        .expect("live GET /public/v2/findings failed");

    let tmp_dir = tempfile::tempdir().expect("tempdir for ephemeral e2e sqlite");
    let storage = StorageEngine::connect_sqlite(&tmp_dir.path().join("live_e2e.db"))
        .await
        .expect("ephemeral e2e sqlite");

    let mut discovered_tenants: HashSet<String> = HashSet::new();
    for item in &mut spl_notables {
        enrich_notable_with_es_schema(item, &schema);
        assert!(
            !item.tenant_id.contains('$'),
            "tenant_id must never contain raw $token$: {}",
            item.tenant_id
        );
        if !item.tenant_id.is_empty() && !item.tenant_id.eq_ignore_ascii_case("global") {
            discovered_tenants.insert(item.tenant_id.clone());
        }
        if let Some(obj) = item.raw_json.as_object() {
            if obj.contains_key("scenario_title") {
                assert!(
                    !item.title.contains("$result.scenario_title$"),
                    "expected $result.scenario_title$ hydrated in '{}'",
                    item.title
                );
            }
        }
        queue_repo::upsert_queue_item(&storage.pool, item)
            .await
            .expect("sqlite upsert of live notable");
    }
    for item in &v2_findings {
        assert!(
            !item.tenant_id.contains('$'),
            "v2 finding tenant_id must never contain raw $token$: {}",
            item.tenant_id
        );
        if !item.tenant_id.is_empty() && !item.tenant_id.eq_ignore_ascii_case("global") {
            discovered_tenants.insert(item.tenant_id.clone());
        }
    }
    if !cfg.tenant_fields.is_empty() && (!spl_notables.is_empty() || !v2_findings.is_empty()) {
        assert!(
            !discovered_tenants.is_empty(),
            "expected at least one discovered tenant using fields {:?}",
            cfg.tenant_fields
        );
    }
    eprintln!(
        "[ok] (b) Live sync: spl_notables={} v2_findings={} discovered_tenants={:?}",
        spl_notables.len(),
        v2_findings.len(),
        discovered_tenants
    );

    // (c) Live notes read (bulk + per-finding) and optional write round-trip.
    let sample_ids: Vec<String> = spl_notables
        .iter()
        .chain(v2_findings.iter())
        .map(|i| i.external_id.trim().to_string())
        .filter(|id| !id.is_empty())
        .take(10)
        .collect();
    if !sample_ids.is_empty() {
        let bulk_notes = conn
            .fetch_notes_bulk_with_http_options(&sample_ids, ca, None)
            .await
            .expect("live fetch_notes_bulk failed");
        let per_finding_notes = conn
            .list_notes_for_notable_with_http_options(&sample_ids[0], ca, None)
            .await
            .expect("live list_notes_for_notable failed");
        eprintln!(
            "[ok] (c) Live notes read: bulk_findings_with_notes={} first_finding_notes={}",
            bulk_notes.len(),
            per_finding_notes.len()
        );
    }

    // (d) Live transition validation (fail-closed policy checks always; live mutations gated).
    if schema.workflow_enforced() {
        let allowed_from_new = desc
            .allowed_transitions
            .get("new")
            .cloned()
            .unwrap_or_default();
        if !allowed_from_new.iter().any(|s| s == "closed") {
            let blocked = validate_transition_and_disposition(
                &schema,
                None,
                "new",
                "closed",
                "true_positive",
            );
            assert!(
                blocked.is_err(),
                "expected fail-closed rejection on New -> Closed when disallowed"
            );
        }
    }
    let (end_val, end_label) = pick_end_status_target(&schema);
    if schema.comment_policy.require_disposition {
        assert!(
            validate_transition_and_disposition(&schema, None, "in_progress", &end_val, "")
                .is_err(),
            "expected empty disposition rejected when closing to '{end_label}'"
        );
        let def_disp = schema
            .effective_default_disposition()
            .unwrap_or_else(|| "undetermined".into());
        assert!(
            validate_transition_and_disposition(&schema, None, "in_progress", &end_val, &def_disp)
                .is_err(),
            "expected default disposition '{def_disp}' rejected when closing to '{end_label}'"
        );
    }

    if !cfg.allow_mutation {
        eprintln!(
            "[ok] (d) Read-only policy validation passed (set SPLUNK_ES_LIVE_ALLOW_MUTATION=1 for live write round-trip)"
        );
        return;
    }

    let current_user = conn
        .fetch_current_context_user_with_http_options(ca, None)
        .await
        .expect("fetch_current_context_user failed");
    let owner = cfg
        .owner_override
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(current_user.username.as_str());

    let target_item = if let Some(ref forced_id) = cfg.test_finding_id {
        conn.fetch_es_finding_by_id_v2_with_http_options(
            forced_id,
            "ws_live_e2e",
            &cfg.tenant_fields,
            ca,
            None,
        )
        .await
        .expect("fetch SPLUNK_ES_LIVE_TEST_FINDING_ID failed")
    } else {
        spl_notables
            .iter()
            .chain(v2_findings.iter())
            .find(|i| matches!(i.status.as_str(), "new" | "in_progress"))
            .cloned()
            .expect("no open finding found; set SPLUNK_ES_LIVE_TEST_FINDING_ID")
    };
    let finding_id = target_item.external_id.clone();

    // Live note write + readback round-trip on the target test finding.
    let marker = format!("soclens-e2e-note-{}", Uuid::new_v4().simple());
    conn.add_note_only_with_http_options(
        &finding_id,
        &format!("SOCLens generic E2E verification note ({marker})"),
        None,
        ca,
        None,
    )
    .await
    .expect("live add_note_only failed");
    let notes_after = conn
        .list_notes_for_notable_with_http_options(&finding_id, ca, None)
        .await
        .expect("live list_notes after write failed");
    assert!(
        notes_after.iter().any(|n| n.text.contains(&marker)),
        "expected newly written note marker '{marker}' in readback"
    );

    // Live transition sequence: (optional New -> Closed upstream rejection check) -> In-progress -> End Status -> Reopen In-progress.
    if target_item.status == "new" && schema.workflow_enforced() {
        let rej = conn
            .update_notable_with_http_options(
                &finding_id,
                "closed",
                &pick_valid_non_default_disposition(&schema),
                "",
                Some(owner),
                Some(&schema),
                None,
            )
            .await;
        let err = rej.expect_err("live ES 8.8.0 must reject New -> Closed transition");
        assert!(
            err.is_client_rejection(),
            "expected client rejection on New -> Closed, got: {}",
            redact_secrets(&err.to_string())
        );
    }

    // Move to In-progress with empty disposition (preserves disposition).
    conn.update_notable_with_http_options(
        &finding_id,
        "in_progress",
        "",
        "",
        Some(owner),
        Some(&schema),
        None,
    )
    .await
    .expect("live transition to In-progress failed");

    // Close to End Status with valid non-default disposition.
    let valid_disp = pick_valid_non_default_disposition(&schema);
    let validated_close =
        validate_transition_and_disposition(&schema, None, "in_progress", &end_val, &valid_disp)
            .expect("End Status transition must validate");
    assert!(validated_close.target_is_closed);
    conn.update_notable_with_http_options(
        &finding_id,
        &validated_close.target_value,
        &valid_disp,
        "SOCLens generic E2E closeout verification",
        Some(owner),
        Some(&schema),
        None,
    )
    .await
    .expect("live transition to End Status failed");

    // Verify SQLite storage marks custom End Status closed, then Reopen clears closed_at/closed_by.
    queue_repo::upsert_queue_item(&storage.pool, &target_item)
        .await
        .unwrap();
    let db_closed = queue_repo::update_alert_closeout_with_labels(
        &storage.pool,
        &target_item.id,
        &validated_close.target_value,
        &validated_close.target_label,
        &valid_disp,
        validated_close.disposition_label.as_deref().unwrap_or(""),
        owner,
        "SOCLens generic E2E closeout verification",
        Some(owner),
        Some(true),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(db_closed.closed_at.is_some());

    // Reopen End Status -> In-progress (omitting disposition upstream).
    conn.update_notable_with_http_options(
        &finding_id,
        "in_progress",
        "",
        "",
        Some(owner),
        Some(&schema),
        None,
    )
    .await
    .expect("live reopen to In-progress failed");
    let db_reopened = queue_repo::update_alert_closeout_with_labels(
        &storage.pool,
        &target_item.id,
        "in_progress",
        "In-progress",
        &db_closed.disposition,
        &db_closed.disposition_label,
        owner,
        "",
        None,
        Some(false),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(db_reopened.closed_at.is_none());
    assert!(db_reopened.closed_by.is_none());
    assert_eq!(db_reopened.disposition, db_closed.disposition);
    eprintln!(
        "[ok] (d) Live mutation round-trip passed on finding {finding_id} (End Status '{end_label}', disposition '{valid_disp}', reopened to In-progress)"
    );
}
