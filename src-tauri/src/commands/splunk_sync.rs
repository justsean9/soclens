//! Extracted Splunk ES notable sync routine with ES schema enrichment,
//! higher multi-tenant page limit, and bulk note hydration.

use crate::commands::connectors::{
    build_splunk_connector, record_sync_batch, resolve_connector_http_options,
};
use crate::commands::es_workflow::resolve_es_closing_schema_for_instance;
use crate::state::AppState;
use soclens_connectors::splunk::{normalize_and_dedupe_notes, EsClosingSchema};
use soclens_connectors::ConnectorError;
use soclens_core::multi_instance::{
    resolve_integration_instances, stamp_alert_instance_provenance, DEFAULT_INSTANCE_ID,
};
use soclens_core::{AlertQueueItem, ConnectorSettings, ConnectorSyncSourceResult};
use soclens_storage::DbPool;
use std::collections::{HashMap, HashSet};

/// Page limit for Splunk ES notable sync (raised from 50 to 200 for multi-tenant live queues).
pub(crate) const SPLUNK_ES_SYNC_LIMIT: usize = 200;

/// Enrich a synced Splunk ES notable with live `EsClosingSchema` labels and accurate
/// `closed_at` / `closed_by` state for arbitrary custom End Statuses (`end = 1`).
pub fn enrich_notable_with_es_schema(item: &mut AlertQueueItem, schema: &EsClosingSchema) {
    let status_meta = schema.find_status(&item.status).or_else(|| {
        (!item.status_label.trim().is_empty())
            .then(|| schema.find_status(&item.status_label))
            .flatten()
    });
    if let Some(meta) = status_meta {
        if item.status.trim().is_empty() {
            item.status = meta.value.clone();
        }
        if item.status_label.trim().is_empty()
            || item.status_label.eq_ignore_ascii_case(&item.status)
        {
            item.status_label = meta.label.clone();
        }
        if meta.is_closed {
            if item.closed_at.is_none() {
                item.closed_at = Some(item.updated_at);
            }
            if item.closed_by.is_none() && !item.assignee.trim().is_empty() {
                item.closed_by = Some(item.assignee.clone());
            }
        } else {
            item.closed_at = None;
            item.closed_by = None;
        }
    }

    if !item.disposition.trim().is_empty() {
        let disp_meta = schema.find_disposition(&item.disposition).or_else(|| {
            (!item.disposition_label.trim().is_empty())
                .then(|| schema.find_disposition(&item.disposition_label))
                .flatten()
        });
        if let Some(disp) = disp_meta {
            if item.disposition_label.trim().is_empty()
                || item
                    .disposition_label
                    .eq_ignore_ascii_case(&item.disposition)
            {
                item.disposition_label = disp.label.clone();
            }
        }
    }
}

pub(crate) fn collect_tenant_fields(
    settings: &ConnectorSettings,
    policy_fields: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |raw: &str| {
        let p = raw.trim();
        if !p.is_empty() && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(p)) {
            out.push(p.to_string());
        }
    };
    if let Some(primary) = settings.custom_fields.get("splunk_es_tenant_field") {
        push_unique(primary);
    }
    if let Some(aliases) = settings.custom_fields.get("splunk_es_tenant_aliases") {
        for a in aliases.split(',') {
            push_unique(a);
        }
    }
    for f in policy_fields {
        push_unique(f);
    }
    out
}

fn instance_source_id(base: &str, inst_id: &str) -> String {
    if inst_id == DEFAULT_INSTANCE_ID {
        base.to_string()
    } else {
        format!("{base}:{inst_id}")
    }
}

fn stamp_splunk_batch(
    res: Result<Vec<AlertQueueItem>, ConnectorError>,
    inst_id: &str,
    inst_name: &str,
) -> Result<Vec<AlertQueueItem>, ConnectorError> {
    res.map(|mut items| {
        for item in &mut items {
            stamp_alert_instance_provenance(item, "splunk", inst_id, inst_name);
        }
        items
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn sync_splunk_connectors(
    state: &AppState,
    pool: &DbPool,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    policy_tenant_fields: &[String],
    primary_tf: &str,
    total_synced: &mut usize,
    discovered_set: &mut HashSet<(String, String, String)>,
    sources: &mut Vec<ConnectorSyncSourceResult>,
) {
    let Ok(start_epoch) = crate::commands::auth::require_unlocked_epoch(state) else {
        return;
    };
    for inst in resolve_integration_instances("splunk", settings, secrets)
        .into_iter()
        .filter(|i| i.enabled)
    {
        if crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch).is_err() {
            return;
        }
        let splunk = build_splunk_connector(&inst.settings, &inst.secrets);
        if splunk.base_url.trim().is_empty() || !splunk.has_auth() {
            continue;
        }
        let inst_tf = collect_tenant_fields(&inst.settings, policy_tenant_fields);
        let inst_primary_tf = inst_tf
            .first()
            .cloned()
            .unwrap_or_else(|| primary_tf.to_string());
        let (inst_ca, inst_px) = resolve_connector_http_options(&inst.settings);

        let (mut splunk_res, es_schema_res) = tokio::join!(
            splunk.fetch_es_notables_with_http_options(
                "ws_default",
                SPLUNK_ES_SYNC_LIMIT,
                &inst_tf,
                inst_px.as_deref(),
            ),
            resolve_es_closing_schema_for_instance(
                state,
                &inst.instance_id,
                &inst.settings,
                &inst.secrets,
                Some(start_epoch),
            ),
        );
        if crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch).is_err() {
            return;
        }
        let es_schema = es_schema_res.ok().flatten();

        if let Ok(ref mut notables) = splunk_res {
            if let Some(ref schema) = es_schema {
                for item in notables.iter_mut() {
                    enrich_notable_with_es_schema(item, schema);
                }
            }
            let eids: Vec<String> = notables
                .iter()
                .map(|n| n.external_id.trim().to_string())
                .filter(|id| !id.is_empty())
                .collect();
            let notes_res = splunk
                .fetch_notes_bulk_with_http_options(&eids, inst_ca.as_deref(), inst_px.as_deref())
                .await;
            if crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch).is_err() {
                return;
            }
            if let Ok(mut notes_map) = notes_res {
                for item in notables.iter_mut() {
                    if let Some(fetched) = notes_map.remove(item.external_id.trim()) {
                        let mut combined = std::mem::take(&mut item.notes);
                        combined.extend(fetched);
                        item.notes = normalize_and_dedupe_notes(combined);
                    }
                }
            }
        }

        if crate::commands::auth::ensure_still_unlocked_at_epoch(state, start_epoch).is_err() {
            return;
        }
        let src = instance_source_id("splunk_es", &inst.instance_id);
        record_sync_batch(
            pool,
            &src,
            Some(inst_primary_tf.as_str()),
            Some("splunk_es"),
            stamp_splunk_batch(splunk_res, &inst.instance_id, &inst.instance_name),
            total_synced,
            discovered_set,
            sources,
        )
        .await;
    }
}
