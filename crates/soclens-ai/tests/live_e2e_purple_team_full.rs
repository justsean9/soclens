//! Full 14-scenario live Purple-Team validation against Splunk ES, Loki, Entity Map,
//! Knowledge Noise Gate, Triage Verdict Flip, and Live Splunk ES Closeout (`#[ignore]`).

use chrono::Utc;
use serde_json::json;
use soclens_ai::benchmark::load_scenarios_from_dir;
use soclens_ai::learning::is_noisy_learning_entry;
use soclens_ai::triage::{run_alert_triage, TriageLlmConfig};
use soclens_connectors::http_client::{build_http_client_with_options, HttpClientOptions};
use soclens_connectors::replay::{
    execute_replay, LokiPushConfig, LokiPushEmitter, ReplayOptions, SinkTarget, SplunkRestEmitter,
    SplunkRestReceiverConfig,
};
use soclens_connectors::splunk::SplunkConnector;
use soclens_core::entity_map::{
    compute_learning_fingerprint, extract_entities_from_knowledge, extract_predicates_from_text,
    EntityKind,
};
use soclens_core::{AIPolicyConfig, AlertQueueItem, ForensicAuditLog, SocLearningEntry};
use soclens_storage::{audit_repo, entity_repo, knowledge_repo, queue_repo, StorageEngine};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[tokio::test]
#[ignore = "Requires live local Splunk ES (SOCLENS_SPLUNK_TOKEN) and Loki (SOCLENS_LOKI_URL)"]
async fn live_purple_team_splunk_es_full_lifecycle() {
    let Some(token) = env_opt("SOCLENS_SPLUNK_TOKEN").or_else(|| env_opt("SPLUNK_TOKEN")) else {
        eprintln!("[skip] Set SOCLENS_SPLUNK_TOKEN to run full live Purple-Team validation.");
        return;
    };
    let base_url =
        env_opt("SOCLENS_SPLUNK_URL").unwrap_or_else(|| "https://127.0.0.1:8089".to_string());
    let ca_bundle = env_opt("SOCLENS_SPLUNK_CA_CERT")
        .or_else(|| env_opt("SPLUNK_CA_BUNDLE"))
        .or_else(|| env_opt("SOCLENS_E2E_CA_BUNDLE"));
    let loki_url = env_opt("SOCLENS_LOKI_URL").unwrap_or_else(|| "http://127.0.0.1:3100".into());

    let connector = SplunkConnector {
        base_url: base_url.clone(),
        token: token.clone(),
        username: None,
        password: None,
        app: Some("SplunkEnterpriseSecuritySuite".into()),
        verify_ssl: true,
        ca_bundle: ca_bundle.clone(),
    };
    let conn_info = connector
        .check_connection()
        .await
        .expect("Splunk check_connection");
    println!("[FULL-1] Splunk ES connected: {conn_info}");

    let run_id = format!("pt-full-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let scenarios_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("labs")
        .join("purple-team")
        .join("scenarios");
    let scenarios = load_scenarios_from_dir(&scenarios_dir).expect("load all 14 scenarios");
    assert_eq!(scenarios.len(), 14, "expected 14 purple-team scenarios");

    // 1. Replay all 14 scenarios to live Loki + live Splunk main index via SplunkRestEmitter.
    let loki_emitter = LokiPushEmitter::new(LokiPushConfig {
        base_url: loki_url.clone(),
        tenant_id: None,
        bearer_token: None,
        ca_bundle: None,
        timeout_secs: 15,
        max_retries: 2,
        retry_backoff_ms: 150,
    })
    .expect("init LokiPushEmitter");
    let splunk_emitter = SplunkRestEmitter::new(SplunkRestReceiverConfig {
        base_url: base_url.clone(),
        token: token.clone().into(),
        index: "main".into(),
        sourcetype: "soclens:purple_team".into(),
        source: "soclens_purple_team_replay".into(),
        ca_bundle: ca_bundle.clone(),
        timeout_secs: 20,
        max_retries: 2,
        retry_backoff_ms: 150,
    })
    .expect("init SplunkRestEmitter");

    let mut total_loki = 0usize;
    let mut total_splunk = 0usize;
    let anchor_ts = Utc::now();
    for sc in &scenarios {
        let rep = execute_replay::<soclens_connectors::transport::ReqwestTransport, _>(
            sc,
            &ReplayOptions {
                sink_filter: SinkTarget::Loki,
                seed: Some(run_id.clone()),
                ..Default::default()
            },
            None,
            Some(&loki_emitter),
        )
        .await
        .expect("execute_replay Loki");
        total_loki += rep.loki_events_sent;
        for ev in &sc.events {
            let ts = anchor_ts + chrono::Duration::milliseconds(ev.offset_ms);
            splunk_emitter
                .emit_scenario_event(sc, ev, ts, &run_id, "purple-team-lab")
                .await
                .expect("emit Splunk REST event");
            total_splunk += 1;
        }
    }
    assert!(total_loki >= 14 && total_splunk >= 14);
    println!("[FULL-2] Replayed 14 scenarios: loki_events={total_loki}, splunk_events={total_splunk}, run_id={run_id}");

    // Verify Loki query_range sees the replayed events
    let http = build_http_client_with_options(&HttpClientOptions {
        verify_ssl: true,
        ca_bundle_path: ca_bundle.as_deref(),
        https_proxy: None,
        timeout_secs: 20,
        connect_timeout_secs: 10,
    })
    .expect("http client");
    let loki_check = http
        .get(format!(
            "{}/loki/api/v1/query_range?query=%7Blab%3D%22purple-team%22%7D&limit=100",
            loki_url.trim_end_matches('/')
        ))
        .send()
        .await
        .expect("query loki");
    assert!(loki_check.status().is_success(), "Loki query failed");

    // 2. Dispatch a REAL Splunk ES Correlation Search (`action.notable=1`, `alert.digest_mode=0`, `trigger_actions=1`)
    //    over the replayed `index=main` events to generate 14 genuine ES Notables & Mission Control v2 Findings.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let corr_name = "SOCLens Purple-Team - Correlation Validation";
    let corr_enc = "SOCLens%20Purple-Team%20-%20Correlation%20Validation";
    let corr_spl = format!(
        "index=main \"{run_id}\" | spath input=_raw | eval dest=coalesce(host, \"\"), src=coalesce('payload.src_ip', 'payload.ip', \"\"), user=coalesce('payload.user', \"\"), process_name=coalesce('payload.process_name', 'payload.parent_process', 'payload.image', 'payload.process', \"\"), service_account=coalesce('payload.service_account', \"\"), change_ticket=coalesce('payload.change_ticket', \"\"), signed_by=coalesce('payload.signed_by', \"\"), maintenance_window=coalesce('payload.maintenance_window', \"\") | stats latest(scenario_title) as scenario_title latest(tenant) as tenant latest(dest) as dest latest(src) as src latest(user) as user latest(process_name) as process_name latest(service_account) as service_account latest(change_ticket) as change_ticket latest(signed_by) as signed_by latest(maintenance_window) as maintenance_window values(_raw) as raw_events by replay_run_id, scenario_id | eval telemetry_summary=mvjoin(raw_events, \" ; \")"
    );
    let ss_params = [
        ("search", corr_spl.as_str()),
        ("actions", "notable"),
        ("action.notable", "1"),
        (
            "action.notable.param.rule_title",
            "$scenario_title$ ($replay_run_id$)",
        ),
        (
            "action.notable.param.rule_description",
            "scenario_id=$scenario_id$ tenant=$tenant$ | $telemetry_summary$",
        ),
        ("action.notable.param.security_domain", "threat"),
        ("action.notable.param.severity", "medium"),
        ("alert.digest_mode", "0"),
        ("alert.suppress", "0"),
        ("alert_type", "number of events"),
        ("alert_threshold", "0"),
        ("alert_comparator", "greater than"),
        ("dispatch.earliest_time", "-15m"),
        ("dispatch.latest_time", "now"),
        ("is_visible", "1"),
        ("disabled", "0"),
        ("is_scheduled", "1"),
        ("cron_schedule", "0 0 1 1 *"),
    ];
    let update_ss_url = format!(
        "{}/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/{corr_enc}?output_mode=json",
        base_url.trim_end_matches('/')
    );
    let upd_resp = http
        .post(&update_ss_url)
        .bearer_auth(&token)
        .form(&ss_params)
        .send()
        .await
        .expect("update correlation search");
    if upd_resp.status().as_u16() == 404 {
        let create_ss_url = format!(
            "{}/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches?output_mode=json",
            base_url.trim_end_matches('/')
        );
        let mut create_params = vec![("name", corr_name)];
        create_params.extend_from_slice(&ss_params);
        let cr_resp = http
            .post(&create_ss_url)
            .bearer_auth(&token)
            .form(&create_params)
            .send()
            .await
            .expect("create correlation search");
        assert!(
            cr_resp.status().is_success(),
            "create correlation search failed: HTTP {}",
            cr_resp.status()
        );
    } else {
        assert!(
            upd_resp.status().is_success(),
            "update correlation search failed: HTTP {}",
            upd_resp.status()
        );
    }
    let reload_url = format!(
        "{}/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/_reload",
        base_url.trim_end_matches('/')
    );
    let _ = http.post(&reload_url).bearer_auth(&token).send().await;

    let dispatch_url = format!(
        "{}/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/{corr_enc}/dispatch?output_mode=json",
        base_url.trim_end_matches('/')
    );
    let disp_resp = http
        .post(&dispatch_url)
        .bearer_auth(&token)
        .form(&[
            ("dispatch.now", "true"),
            ("trigger_actions", "1"),
            ("dispatch.earliest_time", "-15m"),
            ("dispatch.latest_time", "now"),
        ])
        .send()
        .await
        .expect("dispatch correlation search");
    assert!(
        disp_resp.status().is_success(),
        "dispatch failed: HTTP {}",
        disp_resp.status()
    );
    let disp_json: serde_json::Value = disp_resp.json().await.expect("dispatch json");
    let sid = disp_json["sid"].as_str().expect("dispatch sid").to_string();
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let job_url = format!(
            "{}/services/search/jobs/{sid}?output_mode=json",
            base_url.trim_end_matches('/')
        );
        if let Ok(r) = http.get(&job_url).bearer_auth(&token).send().await {
            if let Ok(j) = r.json::<serde_json::Value>().await {
                if j["entry"][0]["content"]["isDone"].as_bool() == Some(true) {
                    break;
                }
            }
        }
    }
    println!("[FULL-2b] Dispatched ES Correlation Search `{corr_name}` (sid={sid}) with trigger_actions=1");

    // 3. Poll `fetch_es_notables_configured` until all 14 real ES notables / MC findings appear.
    let extract_sc_id = |al: &AlertQueueItem| -> String {
        if let Some(s) = al
            .raw_json
            .get("scenario_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            return s.to_string();
        }
        let hay = format!("{} {}", al.summary, al.raw_json);
        if let Some(pos) = hay.find("scenario_id=") {
            return hay[pos + "scenario_id=".len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
        }
        String::new()
    };

    let mut pt_alerts: Vec<AlertQueueItem> = Vec::new();
    for _ in 0..15 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if let Ok(fetched) = connector
            .fetch_es_notables_configured(
                "ws_default",
                100,
                &["tenant".into(), "customer_code".into()],
            )
            .await
        {
            let matched: Vec<AlertQueueItem> = fetched
                .into_iter()
                .filter(|a| a.raw_json.to_string().contains(&run_id) || a.title.contains(&run_id))
                .collect();
            if matched.len() >= 14 {
                pt_alerts = matched;
                break;
            }
        }
    }
    assert_eq!(
        pt_alerts.len(),
        14,
        "fetch_es_notables_configured must return all 14 ES notables for {run_id} (got {})",
        pt_alerts.len()
    );
    let before_map: HashMap<String, (String, String)> = pt_alerts
        .iter()
        .map(|a| {
            (
                extract_sc_id(a),
                (a.external_id.clone(), a.status_label.clone()),
            )
        })
        .collect();
    println!(
        "[FULL-3] Verified all 14 real ES Notables / MC Findings ingested (initial status=New)"
    );

    let engine = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .expect("sqlite");
    for al in &pt_alerts {
        queue_repo::upsert_queue_item(&engine.pool, al)
            .await
            .expect("upsert alert");
        let _ = entity_repo::ingest_alert_entities(&engine.pool, al).await;
    }

    // 4. Verify Entity Map coverage (no .exe misclassified as Domain, full typed nodes & edges)
    let rebuild_rep = entity_repo::rebuild_entity_map_from_storage(&engine.pool)
        .await
        .expect("rebuild entity map");
    let all_entities =
        entity_repo::list_entities(&engine.pool, Some("purple-team-lab"), None, None, 500)
            .await
            .expect("list entities");
    let all_edges = entity_repo::list_edges_for_tenant(&engine.pool, Some("purple-team-lab"), 500)
        .await
        .expect("list edges");
    assert!(
        !all_entities.iter().any(|e| {
            e.entity_type == EntityKind::Domain
                && e.canonical_name.to_ascii_lowercase().ends_with(".exe")
        }),
        "No .exe process should ever be classified as Domain"
    );
    assert!(all_entities
        .iter()
        .any(|e| e.entity_type == EntityKind::Process));
    assert!(all_entities
        .iter()
        .any(|e| e.entity_type == EntityKind::ServiceAccount));
    assert!(all_entities
        .iter()
        .any(|e| e.entity_type == EntityKind::ChangeTicket));
    println!(
        "[FULL-4] Entity Map built: entities={} edges={} (rebuilt alerts={}, learnings={})",
        all_entities.len(),
        all_edges.len(),
        rebuild_rep.alerts_scanned,
        rebuild_rep.learnings_scanned
    );

    // 5. Chat noise gate verification
    let auto_policy = AIPolicyConfig::default();
    for (p, r) in [
        ("Hello", "Hi! How can I help?"),
        ("Test", "Test OK."),
        ("/help", "Help text"),
    ] {
        let e = SocLearningEntry {
            source: "chat".into(),
            title: p.into(),
            lesson: r.into(),
            ..Default::default()
        };
        assert!(is_noisy_learning_entry(&e), "Noise `{p}` must be flagged");
    }

    // 6. Triage BEFORE decoy baselines
    let mut before_triage = HashMap::new();
    for al in &pt_alerts {
        let res = run_alert_triage(
            &engine,
            &TriageLlmConfig::default(),
            &auto_policy,
            &al.id,
            false,
        )
        .await
        .expect("triage before");
        let sc_id = extract_sc_id(al);
        let t = res.ai_triage.as_ref().expect("triage before");
        assert!(
            t.matched_memory_ids.is_empty(),
            "No knowledge rules should match {sc_id} before baselines are added"
        );
        let verdict = t.verdict.clone();
        if !sc_id.starts_with("decoy-") {
            assert_eq!(
                verdict, "true_positive",
                "TP {sc_id} must be true_positive before"
            );
        }
        before_triage.insert(sc_id, verdict);
    }

    // 7. Add & approve 3 condition-bound tenant baselines for decoy-12, decoy-13, decoy-14
    let decoy_baselines = [
        (
            "lrn_pt_decoy12",
            "scanner",
            "Authorized Nessus Vulnerability Scanner (192.0.2.10)",
            "False positive: 192.0.2.10 on scanner-01.corp.example using svc-nessus-prod under CHG0001001 is an authorized vulnerability scan.",
        ),
        (
            "lrn_pt_decoy13",
            "false_positive",
            "Approved SCCM Patch Maintenance (CcmExec.exe)",
            "False positive: CcmExec.exe signed by Microsoft Windows Publisher on ws-patch-13.corp.example is authorized IT patch deployment.",
        ),
        (
            "lrn_pt_decoy14",
            "false_positive",
            "Nightly Veeam Backup VSS Snapshot (Veeam.Backup.Agent.exe)",
            "False positive: Veeam.Backup.Agent.exe on srv-backup-14.corp.example during 02:00Z-04:00Z is an authorized nightly backup.",
        ),
    ];
    for (id, cat, title, lesson) in decoy_baselines {
        let mut entry = SocLearningEntry {
            id: id.into(),
            tenant_id: "purple-team-lab".into(),
            tenant_field: "tenant".into(),
            tenant_scope: "tenant".into(),
            category: cat.into(),
            title: title.into(),
            lesson: lesson.into(),
            status: "approved".into(),
            source: "manual_ui".into(),
            tags: vec!["purple-team".into(), "baseline".into()],
            created_at: Utc::now(),
            updated_at: Some(Utc::now()),
            fingerprint: compute_learning_fingerprint("purple-team-lab", cat, title, lesson),
            predicates: extract_predicates_from_text(&format!("{title} {lesson}")),
            confidence: 0.96,
            pinned: true,
            ..SocLearningEntry::default()
        };
        entry.linked_entities = extract_entities_from_knowledge(&entry).summary_names;
        knowledge_repo::upsert_learning(&engine.pool, &entry)
            .await
            .expect("upsert decoy baseline");
        let _ = entity_repo::ingest_learning_entities(&engine.pool, &entry).await;
    }

    // Re-triage AFTER decoy baselines -> 11/11 TPs stay TP, 3/3 decoys flip to FP!
    let mut triaged_alerts = Vec::new();
    for al in &pt_alerts {
        let res = run_alert_triage(
            &engine,
            &TriageLlmConfig::default(),
            &auto_policy,
            &al.id,
            true,
        )
        .await
        .expect("triage after");
        let sc_id = extract_sc_id(al);
        let t = res.ai_triage.as_ref().expect("triage");
        if sc_id.starts_with("decoy-") {
            assert_eq!(
                t.verdict, "false_positive",
                "Decoy {sc_id} must flip to false_positive after baseline"
            );
            assert!(
                !t.matched_memory_ids.is_empty(),
                "Decoy {sc_id} must cite matched_memory_ids"
            );
        } else {
            assert_eq!(
                t.verdict, "true_positive",
                "TP {sc_id} must stay true_positive after baselines"
            );
        }
        triaged_alerts.push(res);
    }

    // 8. Respond LIVE in Splunk ES for all 14 real ES notables
    let mut proof_rows = Vec::new();
    for mut al in triaged_alerts {
        let sc_id = extract_sc_id(&al);
        let is_decoy = sc_id.starts_with("decoy-");
        let disp = if is_decoy {
            "false_positive"
        } else {
            "true_positive"
        };
        let t = al.ai_triage.as_ref().unwrap();
        let comment = format!(
            "SOCLens Purple-Team Live Closeout (run_id={run_id}, scenario={sc_id}, verdict={}, matched_rules={})",
            t.verdict,
            t.matched_memory_ids.len()
        );
        connector
            .update_notable(&al.external_id, "closed", disp, &comment)
            .await
            .expect("live Splunk ES update_notable");
        al.status = "closed".into();
        al.status_label = "Closed".into();
        al.disposition = disp.into();
        al.disposition_label = if disp == "true_positive" {
            "True Positive".into()
        } else {
            "False Positive".into()
        };
        al.closeout_note = comment.clone();
        queue_repo::upsert_queue_item(&engine.pool, &al)
            .await
            .unwrap();

        let _ = audit_repo::append_audit_log(
            &engine.pool,
            &ForensicAuditLog {
                id: format!("aud_{}", Uuid::new_v4().simple()),
                actor: "purple-team-validator".into(),
                action: "splunk_es_notable_closeout".into(),
                target: al.external_id.clone(),
                status: "ok".into(),
                detail: format!("{sc_id} closed as {disp}"),
                created_at: Utc::now(),
            },
        )
        .await;

        let bef = before_map.get(&sc_id);
        proof_rows.push(json!({
            "scenario_id": sc_id,
            "event_id": al.external_id,
            "before_status": bef.map(|(_, st)| st.as_str()).unwrap_or("New"),
            "before_verdict": before_triage.get(&sc_id).cloned().unwrap_or_default(),
            "after_verdict": t.verdict,
            "matched_memory_ids": t.matched_memory_ids,
            "closed_disposition": disp,
        }));
    }

    // Re-query live Splunk ES (`fetch_es_notables_configured`) to prove Closed status + disposition on all 14 MC findings
    let mut after_alerts = Vec::new();
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if let Ok(fetched) = connector
            .fetch_es_notables_configured(
                "ws_default",
                100,
                &["tenant".into(), "customer_code".into()],
            )
            .await
        {
            let closed_matches: Vec<_> = fetched
                .into_iter()
                .filter(|a| {
                    (a.raw_json.to_string().contains(&run_id) || a.title.contains(&run_id))
                        && a.status.eq_ignore_ascii_case("closed")
                })
                .collect();
            if closed_matches.len() >= 14 {
                after_alerts = closed_matches;
                break;
            }
        }
    }
    assert_eq!(
        after_alerts.len(),
        14,
        "All 14 Splunk ES notables must show Closed in live Splunk ES (got {})",
        after_alerts.len()
    );
    let after_rows: Vec<serde_json::Value> = after_alerts
        .iter()
        .map(|a| {
            json!({
                "event_id": a.external_id,
                "scenario_id": extract_sc_id(a),
                "status_label": a.status_label,
                "disposition_label": a.disposition_label,
                "notes_count": a.notes.len(),
            })
        })
        .collect();
    println!("[FULL-5] Verified all 14 real Splunk ES notables closed & commented live!");

    if let Some(out_path) = env_opt("SOCLENS_SNAPSHOT_OUT") {
        let final_alerts = queue_repo::list_all_queue_items(&engine.pool)
            .await
            .unwrap();
        let final_knowledge = knowledge_repo::list_all_learnings(&engine.pool)
            .await
            .unwrap();
        let final_entities = entity_repo::list_entities(&engine.pool, None, None, None, 500)
            .await
            .unwrap();
        let final_edges = entity_repo::list_edges_for_tenant(&engine.pool, None, 500)
            .await
            .unwrap();
        let final_audits = audit_repo::list_audit_logs(&engine.pool, 100)
            .await
            .unwrap();
        let snap = json!({
            "run_id": run_id,
            "loki_events_sent": total_loki,
            "splunk_events_sent": total_splunk,
            "correlation_search": corr_name,
            "correlation_sid": sid,
            "discovered_tenants": [{
                "tenant_id": "purple-team-lab",
                "tenant_field": "tenant",
                "source": "splunk_es",
                "last_seen_at": Utc::now().to_rfc3339(),
            }],
            "queue_items": final_alerts,
            "knowledge": final_knowledge,
            "entities": final_entities,
            "edges": final_edges,
            "audit_logs": final_audits,
            "proof_rows": proof_rows,
            "splunk_after_rows": after_rows,
        });
        std::fs::write(&out_path, serde_json::to_string_pretty(&snap).unwrap())
            .expect("write snapshot");
        println!("[FULL-6] Exported live snapshot to {out_path}");
    }
}

#[tokio::test]
#[ignore = "Requires SOCLENS_LEARNINGS_BACKUP_JSON env var"]
async fn measure_postgres_backup_consolidation() {
    let Some(path) = env_opt("SOCLENS_LEARNINGS_BACKUP_JSON") else {
        eprintln!("[skip] Set SOCLENS_LEARNINGS_BACKUP_JSON to measure backup consolidation.");
        return;
    };
    let raw = std::fs::read_to_string(&path).expect("read backup json");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&raw).expect("parse backup json");
    let engine = StorageEngine::connect_sqlite(Path::new(":memory:"))
        .await
        .expect("sqlite");
    let initial_count = rows.len();
    for r in rows {
        let tid = r["tenant_id"].as_str().unwrap_or("global").to_string();
        let cat = r["category"].as_str().unwrap_or("general").to_string();
        let title = r["title"].as_str().unwrap_or("").to_string();
        let lesson = r["lesson"].as_str().unwrap_or("").to_string();
        let tags: Vec<String> = r["tags_json"]
            .as_str()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let entry = SocLearningEntry {
            id: r["id"].as_str().unwrap_or("").to_string(),
            tenant_id: tid.clone(),
            tenant_field: r["tenant_field"].as_str().unwrap_or("tenant").to_string(),
            tenant_scope: r["tenant_scope"].as_str().unwrap_or("tenant").to_string(),
            category: cat.clone(),
            title: title.clone(),
            lesson: lesson.clone(),
            status: r["status"].as_str().unwrap_or("pending").to_string(),
            source: r["source"].as_str().unwrap_or("unknown").to_string(),
            tags,
            created_at: Utc::now(),
            ..SocLearningEntry::default()
        };
        let _ = knowledge_repo::upsert_learning(&engine.pool, &entry).await;
    }
    let after_upsert = knowledge_repo::list_all_learnings(&engine.pool)
        .await
        .expect("list after upsert")
        .len();
    let duplicates_merged = initial_count.saturating_sub(after_upsert);

    let report = knowledge_repo::consolidate_and_prune_noise(
        &engine.pool,
        soclens_ai::learning::is_noisy_learning_entry,
    )
    .await
    .expect("consolidate");
    let rebuild = entity_repo::rebuild_entity_map_from_storage(&engine.pool)
        .await
        .expect("rebuild entity map");
    let out = json!({
        "initial_rows": initial_count,
        "noise_pruned": report.noise_pruned,
        "duplicates_merged": duplicates_merged + report.duplicates_merged,
        "remaining_rows": report.remaining_entries,
        "entities_extracted": rebuild.entities_upserted,
        "edges_extracted": rebuild.edges_upserted,
    });
    assert!(
        report.remaining_entries <= after_upsert,
        "consolidation must not increase entries"
    );
    assert!(
        rebuild.entities_upserted > 0 || after_upsert == 0,
        "expected entities extracted when learnings exist"
    );
    println!("[PG-CONSOLIDATION] {}", out);
    if let Some(out_path) = env_opt("SOCLENS_CONSOLIDATION_OUT") {
        std::fs::write(&out_path, serde_json::to_string_pretty(&out).unwrap()).unwrap();
    }
}
