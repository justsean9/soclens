use super::handlers_external::{
    connector_http_options, format_osint_tool_bundle_json, infer_rf_entity_type, rf_connector,
};
use super::helpers::{arg_str, osint_api_keys};
use super::{tenant_matches_scope, ToolExecutionOutput};
use crate::orchestrator::ChatTurnParams;
use serde_json::{json, Value};
use soclens_connectors::http_client::validate_external_ioc_target;
use soclens_connectors::osint::{
    lookup_ioc_across_16_feeds_with_tls_options, redact_indicator_for_display,
};
use soclens_core::integrations::is_integration_enabled_for_ai;
use soclens_core::ioc::refang_text;
use soclens_core::redaction::redact_secrets;
use soclens_storage::{entity_repo, knowledge_repo, queue_repo, StorageEngine};

pub(crate) async fn execute_local_or_unified_tool(
    storage: &StorageEngine,
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    match tool_name {
        "unified_research_target" => {
            let ind = arg_str(args, "indicator");
            let (ca_bundle, https_proxy) = connector_http_options(params);
            let osint_enabled = is_integration_enabled_for_ai(
                "osint",
                &params.settings,
                Some(&params.secrets),
                &params.policy,
            );
            let bundle_val = if osint_enabled {
                let osint_keys = osint_api_keys(params);
                let bundle = lookup_ioc_across_16_feeds_with_tls_options(
                    &ind,
                    &osint_keys,
                    params.settings.effective_verify_ssl(),
                    ca_bundle,
                    https_proxy,
                )
                .await;
                format_osint_tool_bundle_json(bundle)
            } else {
                Value::Null
            };
            let rf_enabled = is_integration_enabled_for_ai(
                "recorded_future",
                &params.settings,
                Some(&params.secrets),
                &params.policy,
            );
            let refanged = refang_text(&ind);
            let rf_type = infer_rf_entity_type(&refanged, "");
            let rf = if rf_enabled && validate_external_ioc_target(&refanged, Some(rf_type)).is_ok()
            {
                match rf_connector(params) {
                    Some(c) => c
                        .lookup_entity_with_http_options(rf_type, &refanged, ca_bundle, https_proxy)
                        .await
                        .ok(),
                    None => None,
                }
            } else {
                None
            };
            let q_items = queue_repo::list_queue_items(&storage.pool, "ws_default")
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|q| {
                    let needle = ind.to_lowercase();
                    tenant_matches_scope(&q.tenant_id, &params.tenant_id)
                        && !needle.is_empty()
                        && (q.title.to_lowercase().contains(&needle)
                            || q.summary.to_lowercase().contains(&needle)
                            || q.entities
                                .iter()
                                .any(|e| e.to_lowercase().contains(&needle)))
                })
                .take(10)
                .map(|q| {
                    json!({
                        "id": q.id,
                        "source": q.source,
                        "title": q.title,
                        "severity": q.severity,
                        "tenant_id": q.tenant_id
                    })
                })
                .collect::<Vec<_>>();
            let learnings = knowledge_repo::query_relevant_learnings(
                &storage.pool,
                Some(&params.tenant_id),
                Some("approved"),
            )
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|l| {
                let needle = ind.to_lowercase();
                !needle.is_empty()
                    && (l.title.to_lowercase().contains(&needle)
                        || l.lesson.to_lowercase().contains(&needle))
            })
            .take(5)
            .map(|l| {
                json!({
                    "id": l.id,
                    "title": l.title,
                    "lesson": l.lesson,
                    "tenant_id": l.tenant_id
                })
            })
            .collect::<Vec<_>>();
            let safe_ind = redact_indicator_for_display(&ind);
            ToolExecutionOutput {
                summary: format!(
                    "Unified research for {} ({} queue matches, {} learnings)",
                    safe_ind,
                    q_items.len(),
                    learnings.len()
                ),
                result_json: json!({
                    "indicator": safe_ind,
                    "osint": bundle_val,
                    "recorded_future": rf,
                    "local_queue_matches": q_items,
                    "tenant_knowledge": learnings,
                }),
                status: "ok".into(),
                matched_findings: if safe_ind.is_empty() {
                    vec![]
                } else {
                    vec![safe_ind]
                },
                sigma_card: None,
                bisection_window: None,
            }
        }
        "local_search_alerts_history" => {
            let q = arg_str(args, "query").to_lowercase();
            let items = queue_repo::list_queue_items(&storage.pool, "ws_default")
                .await
                .unwrap_or_default();
            let filtered: Vec<Value> = items
                .into_iter()
                .filter(|item| {
                    tenant_matches_scope(&item.tenant_id, &params.tenant_id)
                        && (q.is_empty()
                            || item.title.to_lowercase().contains(&q)
                            || item.summary.to_lowercase().contains(&q)
                            || item.tenant_id.to_lowercase().contains(&q)
                            || item.entities.iter().any(|e| e.to_lowercase().contains(&q)))
                })
                .take(20)
                .map(|i| {
                    json!({
                        "id": i.id,
                        "source": i.source,
                        "title": i.title,
                        "severity": i.severity,
                        "status": i.status,
                        "tenant_id": i.tenant_id
                    })
                })
                .collect();
            ToolExecutionOutput {
                summary: format!("Found {} matching local queue alert(s)", filtered.len()),
                result_json: json!({ "count": filtered.len(), "alerts": filtered }),
                status: "ok".into(),
                matched_findings: vec![],
                sigma_card: None,
                bisection_window: None,
            }
        }
        "local_search_soc_knowledge" => {
            let q = arg_str(args, "query").to_lowercase();
            let items = knowledge_repo::query_relevant_learnings(
                &storage.pool,
                Some(&params.tenant_id),
                Some("approved"),
            )
            .await
            .unwrap_or_default();
            let filtered: Vec<Value> = items
                .into_iter()
                .filter(|l| {
                    q.is_empty()
                        || l.title.to_lowercase().contains(&q)
                        || l.lesson.to_lowercase().contains(&q)
                })
                .take(15)
                .map(|l| {
                    json!({
                        "id": l.id,
                        "tenant_id": l.tenant_id,
                        "category": l.category,
                        "title": l.title,
                        "lesson": l.lesson
                    })
                })
                .collect();
            ToolExecutionOutput {
                summary: format!(
                    "Found {} tenant-isolated knowledge entry(ies)",
                    filtered.len()
                ),
                result_json: json!({ "count": filtered.len(), "entries": filtered }),
                status: "ok".into(),
                matched_findings: vec![],
                sigma_card: None,
                bisection_window: None,
            }
        }
        "local_lookup_entity_graph" => {
            let query = arg_str(args, "query");
            let kind = {
                let k = arg_str(args, "kind");
                if k.trim().is_empty() {
                    None
                } else {
                    Some(k)
                }
            };
            // Strictly enforce caller's active tenant scope; never allow cross-tenant escalation via args.
            let scope_tenant = params.tenant_id.trim();
            let entities = entity_repo::list_entities(
                &storage.pool,
                Some(scope_tenant),
                kind.as_deref(),
                if query.trim().is_empty() {
                    None
                } else {
                    Some(query.trim())
                },
                15,
            )
            .await
            .unwrap_or_default();

            let mut neighborhoods = Vec::new();
            for ent in entities.iter().take(5) {
                if !tenant_matches_scope(&ent.tenant_id, scope_tenant) {
                    continue;
                }
                if let Ok(Some(hood)) = entity_repo::get_entity_neighborhood(
                    &storage.pool,
                    &ent.entity_id,
                    Some(scope_tenant),
                )
                .await
                {
                    neighborhoods.push(json!({
                        "entity": {
                            "entity_id": hood.entity.entity_id,
                            "entity_type": hood.entity.entity_type,
                            "canonical_name": redact_secrets(&hood.entity.canonical_name),
                            "aliases": hood.entity.aliases.iter().map(|a| redact_secrets(a)).collect::<Vec<_>>(),
                            "tenant_id": hood.entity.tenant_id,
                            "sighting_count": hood.entity.sighting_count,
                        },
                        "edges": hood.edges.iter().take(20).map(|e| json!({
                            "rel_type": e.rel_type,
                            "src_entity_id": e.src_entity_id,
                            "dst_entity_id": e.dst_entity_id,
                            "observation_count": e.observation_count,
                        })).collect::<Vec<_>>(),
                        "neighbors": hood.neighbors.iter().take(15).map(|n| json!({
                            "entity_id": n.entity_id,
                            "entity_type": n.entity_type,
                            "canonical_name": redact_secrets(&n.canonical_name),
                        })).collect::<Vec<_>>(),
                        "linked_learnings": hood.linked_learnings.iter().filter(|l| {
                            l.status.eq_ignore_ascii_case("approved")
                                && !l.expires_at.is_some_and(|e| e < chrono::Utc::now())
                        }).take(5).map(|l| json!({
                            "id": l.id,
                            "category": l.category,
                            "title": redact_secrets(&l.title),
                            "status": l.status,
                        })).collect::<Vec<_>>(),
                        "linked_alerts": hood.linked_alerts.iter().take(5).map(|a| json!({
                            "id": a.id,
                            "title": redact_secrets(&a.title),
                            "severity": a.severity,
                            "disposition": a.disposition,
                        })).collect::<Vec<_>>(),
                    }));
                }
            }
            ToolExecutionOutput {
                summary: format!(
                    "Found {} tenant-isolated entity(ies) for `{}`",
                    entities.len(),
                    redact_secrets(&query)
                ),
                result_json: json!({
                    "tenant_scope": if scope_tenant.is_empty() { "global" } else { scope_tenant },
                    "count": entities.len(),
                    "neighborhoods": neighborhoods,
                }),
                status: "ok".into(),
                matched_findings: entities
                    .iter()
                    .take(5)
                    .map(|e| redact_secrets(&e.canonical_name))
                    .collect(),
                sigma_card: None,
                bisection_window: None,
            }
        }
        "local_lookup_static_context" => {
            let query = arg_str(args, "query");
            let kind = {
                let k = arg_str(args, "kind");
                if k.trim().is_empty() {
                    None
                } else {
                    Some(k)
                }
            };
            // Strictly enforce caller's active tenant scope; never allow cross-tenant escalation via args.
            let scope_tenant = params.tenant_id.trim();
            let entries = soclens_storage::static_context_repo::list_static_context(
                &storage.pool,
                Some(scope_tenant),
                kind.as_deref(),
                if query.trim().is_empty() {
                    None
                } else {
                    Some(query.trim())
                },
                20,
            )
            .await
            .unwrap_or_default();
            let items: Vec<serde_json::Value> = entries
                .iter()
                .map(|e| {
                    json!({
                        "id": e.id,
                        "tenant_id": e.tenant_id,
                        "kind": e.kind,
                        "key": redact_secrets(&e.key),
                        "title": redact_secrets(&e.title),
                        "body": redact_secrets(&e.body),
                        "priority": e.priority,
                        "bunit": redact_secrets(&e.bunit),
                        "owner": redact_secrets(&e.owner),
                        "category_tags": e.category_tags,
                        "expected_ips": e.expected_ips,
                        "expected_processes": e.expected_processes,
                    })
                })
                .collect();
            ToolExecutionOutput {
                summary: format!(
                    "Found {} tenant-isolated static reference entry(ies)",
                    items.len()
                ),
                result_json: json!({ "count": items.len(), "entries": items }),
                status: "ok".into(),
                matched_findings: vec![],
                sigma_card: None,
                bisection_window: None,
            }
        }
        "local_lookup_ioc_sightings" => {
            let ind = arg_str(args, "indicator").to_lowercase();
            let items = queue_repo::list_queue_items(&storage.pool, "ws_default")
                .await
                .unwrap_or_default();
            let matches: Vec<Value> = items
                .into_iter()
                .filter(|item| {
                    tenant_matches_scope(&item.tenant_id, &params.tenant_id)
                        && !ind.is_empty()
                        && (item.title.to_lowercase().contains(&ind)
                            || item.summary.to_lowercase().contains(&ind)
                            || item
                                .entities
                                .iter()
                                .any(|e| e.to_lowercase().contains(&ind)))
                })
                .take(15)
                .map(|i| {
                    json!({
                        "id": i.id,
                        "source": i.source,
                        "title": i.title,
                        "severity": i.severity,
                        "tenant_id": i.tenant_id
                    })
                })
                .collect();
            ToolExecutionOutput {
                summary: format!("Found {} local IOC sighting(s) for {}", matches.len(), ind),
                result_json: json!({ "indicator": ind, "count": matches.len(), "sightings": matches }),
                status: "ok".into(),
                matched_findings: vec![],
                sigma_card: None,
                bisection_window: None,
            }
        }
        other => ToolExecutionOutput {
            summary: format!("Unknown local tool `{other}`"),
            result_json: json!({ "error": format!("Tool `{other}` is not implemented.") }),
            status: "error".into(),
            matched_findings: vec![],
            sigma_card: None,
            bisection_window: None,
        },
    }
}
