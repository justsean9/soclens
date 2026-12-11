//! ServiceNow live hydration and Service Catalog item schema handlers.

use crate::commands::closeout_top25::extra_str;
use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::build_servicenow_connector;
use crate::commands::queue_v2_validate::is_destructive_action;
use crate::commands::rbac::resolve_verified_identity;
use crate::commands::trio_actions_snow_types::*;
use crate::state::AppState;
use serde_json::Value;
use soclens_connectors::provider::builtin_provider_descriptors;
use soclens_connectors::servicenow::{
    sanitize_snow_query_term, validate_servicenow_table, validate_snow_hex_sys_id,
    ServiceNowConnector, ServiceNowCreateRecordRequest, ServiceNowHydrationBundle,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};

pub(crate) fn clean_scale_digit(raw: Option<&str>, field: &str) -> Result<Option<String>, String> {
    let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if matches!(v, "1" | "2" | "3" | "4" | "5") {
        Ok(Some(v.to_string()))
    } else {
        Err(format!(
            "Validation error: invalid ServiceNow {field} '{v}'; expected 1..=5."
        ))
    }
}

pub(crate) fn opt_redacted(raw: Option<String>) -> Option<String> {
    raw.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(redact_secrets)
}

pub(crate) fn cf_opt(settings: &ConnectorSettings, key: &str) -> Option<String> {
    settings
        .custom_fields
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(redact_secrets)
}

pub(crate) fn source_action_requires_confirmation(
    source: Option<&AlertSource>,
    action_id: &str,
    status: &str,
    disposition: &str,
) -> bool {
    let norm = action_id.trim().to_ascii_lowercase();
    let norm_st = status.trim().to_ascii_lowercase();
    let norm_disp = disposition.trim().to_ascii_lowercase();
    if matches!(
        (source, norm_st.as_str(), norm_disp.as_str()),
        (Some(AlertSource::Misp), _, "false_positive")
            | (Some(AlertSource::Wiz), "rejected", _)
            | (
                Some(AlertSource::CheckpointHarmonyEmail),
                _,
                "false_positive"
            )
    ) {
        return true;
    }
    if let Some(src) = source {
        let pid = src.as_str();
        if let Some(desc) = builtin_provider_descriptors()
            .into_iter()
            .find(|d| d.id.eq_ignore_ascii_case(pid))
        {
            if desc.actions.iter().any(|a| {
                a.id.eq_ignore_ascii_case(&norm)
                    && (a.requires_confirmation || a.risk_level.eq_ignore_ascii_case("destructive"))
            }) {
                return true;
            }
        }
    }
    is_destructive_action(&norm, None)
}

pub(crate) async fn dispatch_snow_create_action(
    conn: &ServiceNowConnector,
    settings: &ConnectorSettings,
    alert: &AlertQueueItem,
    table: &str,
    note: &str,
    extra: Option<&Value>,
) -> (bool, String) {
    dispatch_snow_create_action_with_transport(conn, settings, alert, table, note, extra, None)
        .await
}

pub(crate) async fn dispatch_snow_create_action_with_transport(
    conn: &ServiceNowConnector,
    settings: &ConnectorSettings,
    alert: &AlertQueueItem,
    table: &str,
    note: &str,
    extra: Option<&Value>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> (bool, String) {
    let urgency = match clean_scale_digit(extra_str(extra, "urgency").as_deref(), "urgency") {
        Ok(v) => v,
        Err(e) => return (false, format!("Saved locally; {}", redact_secrets(&e))),
    };
    let impact = match clean_scale_digit(extra_str(extra, "impact").as_deref(), "impact") {
        Ok(v) => v,
        Err(e) => return (false, format!("Saved locally; {}", redact_secrets(&e))),
    };
    let req = ServiceNowCreateRecordRequest {
        table: Some(table.into()),
        short_description: redact_secrets(&alert.title),
        description: if note.is_empty() {
            redact_secrets(&alert.summary)
        } else {
            note.into()
        },
        account: extra_str(extra, "account").or_else(|| extra_str(extra, "account_sys_id")),
        contact: extra_str(extra, "contact").or_else(|| extra_str(extra, "contact_sys_id")),
        requested_for: extra_str(extra, "requested_for")
            .or_else(|| extra_str(extra, "requested_for_sys_id")),
        product: extra_str(extra, "product").or_else(|| extra_str(extra, "product_sys_id")),
        cmdb_ci: extra_str(extra, "cmdb_ci").or_else(|| extra_str(extra, "cmdb_ci_sys_id")),
        assignment_group: extra_str(extra, "assignment_group")
            .or_else(|| cf_opt(settings, "servicenow_default_assignment_group")),
        category: extra_str(extra, "category")
            .or_else(|| cf_opt(settings, "servicenow_default_category")),
        subcategory: extra_str(extra, "subcategory"),
        urgency,
        impact,
        cat_item: extra_str(extra, "cat_item").or_else(|| extra_str(extra, "cat_item_sys_id")),
        change_type: extra_str(extra, "change_type"),
        justification: extra_str(extra, "justification"),
        backout_plan: extra_str(extra, "backout_plan"),
        implementation_plan: extra_str(extra, "implementation_plan"),
        test_plan: extra_str(extra, "test_plan"),
        risk_impact_analysis: extra_str(extra, "risk_impact_analysis"),
        correlation_id: Some(redact_secrets(&alert.id)),
        correlation_display: Some("SOCLens".into()),
        work_notes: (!note.is_empty()).then(|| note.into()),
        ..ServiceNowCreateRecordRequest::default()
    };
    let res = match tx_override {
        Some(tx) => conn.create_record_with(tx, &req).await,
        None => conn.create_record(&req).await,
    };
    match res {
        Ok(rec) => (
            true,
            redact_secrets(&format!(
                "Escalated to ServiceNow {} {} ({}).",
                rec.table, rec.number, rec.sys_id
            )),
        ),
        Err(e) => (
            false,
            format!(
                "Saved locally; ServiceNow escalation failed: {}",
                redact_secrets(&e.to_string())
            ),
        ),
    }
}

pub(crate) fn ensure_verified_identity(state: &AppState) -> Result<String, String> {
    let id = resolve_verified_identity(state)?;
    let actor = id.analyst_id.trim().to_string();
    if actor.is_empty() {
        return Err("Permission denied: verified analyst identity is empty.".into());
    }
    Ok(actor)
}

fn map_hydration_bundle(bundle: ServiceNowHydrationBundle) -> ServiceNowHydrateOptionsResult {
    let accounts = bundle
        .accounts
        .into_iter()
        .map(|a| ServiceNowAccountOption {
            sys_id: redact_secrets(&a.sys_id),
            name: redact_secrets(&a.name),
            number: redact_secrets(&a.number),
            source_table: redact_secrets(&a.source_table),
        })
        .collect::<Vec<_>>();
    let contacts = bundle
        .contacts
        .into_iter()
        .map(|c| ServiceNowContactOption {
            sys_id: redact_secrets(&c.sys_id),
            name: redact_secrets(&c.name),
            email: redact_secrets(&c.email),
            title: redact_secrets(&c.title),
            phone: redact_secrets(&c.phone),
            account_sys_id: redact_secrets(&c.account_sys_id),
            account_name: redact_secrets(&c.account_name),
            source_table: redact_secrets(&c.source_table),
        })
        .collect::<Vec<_>>();
    let products = bundle
        .products
        .into_iter()
        .map(|p| ServiceNowProductOption {
            sys_id: redact_secrets(&p.sys_id),
            name: redact_secrets(&p.name),
            model_number: redact_secrets(&p.model_number),
            manufacturer: redact_secrets(&p.manufacturer),
            class_name: redact_secrets(&p.class_name),
        })
        .collect::<Vec<_>>();
    let groups = bundle
        .groups
        .into_iter()
        .map(|g| ServiceNowGroupOption {
            sys_id: redact_secrets(&g.sys_id),
            name: redact_secrets(&g.name),
            description: redact_secrets(&g.description),
        })
        .collect::<Vec<_>>();
    let assignees = bundle
        .assignees
        .into_iter()
        .map(|u| ServiceNowAssigneeOption {
            sys_id: redact_secrets(&u.sys_id),
            name: redact_secrets(&u.name),
            email: redact_secrets(&u.email),
            title: redact_secrets(&u.title),
        })
        .collect::<Vec<_>>();
    let cis = bundle
        .cis
        .into_iter()
        .map(|ci| ServiceNowCiOption {
            sys_id: redact_secrets(&ci.sys_id),
            name: redact_secrets(&ci.name),
            fqdn: redact_secrets(&ci.fqdn),
            ip_address: redact_secrets(&ci.ip_address),
            class_name: redact_secrets(&ci.sys_class_name),
        })
        .collect::<Vec<_>>();
    let catalog_items = bundle
        .catalog_items
        .into_iter()
        .map(|it| ServiceNowCatalogItemOption {
            sys_id: redact_secrets(&it.sys_id),
            name: redact_secrets(&it.name),
            short_description: redact_secrets(&it.short_description),
            category: redact_secrets(&it.category),
        })
        .collect::<Vec<_>>();
    let choices = bundle
        .choices
        .into_iter()
        .map(|(k, vals)| {
            let mapped = vals
                .into_iter()
                .map(|c| ServiceNowChoiceOption {
                    value: redact_secrets(&c.value),
                    label: redact_secrets(&c.label),
                    dependent_value: redact_secrets(&c.dependent_value),
                })
                .collect();
            (k, mapped)
        })
        .collect();
    let warnings = bundle
        .warnings
        .into_iter()
        .map(|w| redact_secrets(&w))
        .collect();
    let message = format!(
        "Hydrated {} account(s), {} contact(s), {} product(s), {} catalog item(s) for {}.",
        accounts.len(),
        contacts.len(),
        products.len(),
        catalog_items.len(),
        bundle.table
    );
    ServiceNowHydrateOptionsResult {
        ok: true,
        table: bundle.table,
        accounts,
        contacts,
        products,
        groups,
        assignees,
        cis,
        catalog_items,
        choices,
        warnings,
        message,
    }
}

pub async fn hydrate_servicenow_options_with_transport(
    state: &AppState,
    table: Option<String>,
    query: Option<String>,
    account_sys_id: Option<String>,
    limit: Option<usize>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowHydrateOptionsResult, String> {
    hydrate_servicenow_options_cached_with_transport(
        state,
        table,
        query,
        account_sys_id,
        limit,
        false,
        tx_override,
    )
    .await
}

pub async fn hydrate_servicenow_options_cached_with_transport(
    state: &AppState,
    table: Option<String>,
    query: Option<String>,
    account_sys_id: Option<String>,
    limit: Option<usize>,
    force_refresh: bool,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowHydrateOptionsResult, String> {
    let _ = ensure_verified_identity(state)?;
    let validated_table = match table.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => Some(validate_servicenow_table(t).map_err(|e| e.to_string())?),
        None => None,
    };
    let clean_query =
        sanitize_snow_query_term(query.as_deref().unwrap_or("")).map_err(|e| e.to_string())?;
    let clean_acct = match account_sys_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(id) => Some(validate_snow_hex_sys_id(id).map_err(|e| e.to_string())?),
        None => None,
    };

    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_servicenow_connector(&settings, &secrets);
    let eff_table = validated_table
        .unwrap_or_else(|| conn.config.resolved_table().unwrap_or("incident"))
        .to_string();
    if !conn.config.has_credentials() || !connector_not_disabled(&settings, "servicenow_enabled") {
        return Ok(ServiceNowHydrateOptionsResult {
            ok: false,
            table: eff_table,
            message: "ServiceNow connector is not configured or disabled in Settings.".into(),
            ..ServiceNowHydrateOptionsResult::default()
        });
    }

    let eff_limit = limit.unwrap_or(25).clamp(1, 50);
    let active_profile = state
        .settings_store
        .lock()
        .map(|g| g.active_profile.trim().to_string())
        .unwrap_or_default();
    let cache_key = serde_json::json!([
        active_profile,
        conn.config.instance_url.trim().trim_end_matches('/'),
        conn.config.credential_fingerprint(),
        conn.config.verify_ssl,
        conn.config.ca_bundle.as_deref().unwrap_or(""),
        conn.config.https_proxy.as_deref().unwrap_or(""),
        eff_table,
        clean_query,
        clean_acct.as_deref().unwrap_or(""),
        eff_limit,
    ])
    .to_string();
    if force_refresh {
        state.invalidate_snow_hydration_cache();
    } else if let Some(cached) = state.get_cached_snow_hydration(&cache_key) {
        return Ok(map_hydration_bundle(cached));
    }

    let q_opt = (!clean_query.is_empty()).then_some(clean_query.as_str());
    let res = match tx_override {
        Some(tx) => {
            conn.hydrate_options_with(tx, validated_table, q_opt, clean_acct.as_deref(), eff_limit)
                .await
        }
        None => {
            conn.hydrate_options(validated_table, q_opt, clean_acct.as_deref(), eff_limit)
                .await
        }
    };
    match res {
        Ok(bundle) => {
            state.set_cached_snow_hydration(cache_key, bundle.clone());
            Ok(map_hydration_bundle(bundle))
        }
        Err(ConnectorError::GuardBlocked(msg)) => Err(redact_secrets(&msg)),
        Err(e) => Ok(ServiceNowHydrateOptionsResult {
            ok: false,
            table: eff_table,
            message: format!(
                "ServiceNow hydration failed: {}",
                redact_secrets(&e.to_string())
            ),
            ..ServiceNowHydrateOptionsResult::default()
        }),
    }
}

pub async fn get_servicenow_catalog_item_with_transport(
    state: &AppState,
    cat_item_sys_id: String,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ServiceNowCatalogItemDetailResult, String> {
    let _ = ensure_verified_identity(state)?;
    let clean_id = validate_snow_hex_sys_id(&cat_item_sys_id).map_err(|e| e.to_string())?;
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let conn = build_servicenow_connector(&settings, &secrets);
    if !conn.config.has_credentials() || !connector_not_disabled(&settings, "servicenow_enabled") {
        return Ok(ServiceNowCatalogItemDetailResult {
            ok: false,
            sys_id: clean_id,
            message: "ServiceNow connector is not configured or disabled in Settings.".into(),
            ..ServiceNowCatalogItemDetailResult::default()
        });
    }
    let res = match tx_override {
        Some(tx) => conn.get_catalog_item_with(tx, &clean_id).await,
        None => conn.get_catalog_item(&clean_id).await,
    };
    match res {
        Ok(item) => {
            let name = redact_secrets(&item.name);
            let variables = item
                .variables
                .into_iter()
                .map(|v| ServiceNowCatalogVariable {
                    name: redact_secrets(&v.name),
                    label: redact_secrets(&v.label),
                    field_type: redact_secrets(&v.field_type),
                    mandatory: v.mandatory,
                    default_value: redact_secrets(&v.default_value),
                    reference: redact_secrets(&v.reference),
                    choices: v
                        .choices
                        .into_iter()
                        .map(|c| ServiceNowCatalogVariableChoice {
                            value: redact_secrets(&c.value),
                            label: redact_secrets(&c.label),
                        })
                        .collect(),
                })
                .collect::<Vec<_>>();
            let message = format!("Loaded {} variable(s) for {name}.", variables.len());
            Ok(ServiceNowCatalogItemDetailResult {
                ok: true,
                sys_id: redact_secrets(&item.sys_id),
                name,
                short_description: redact_secrets(&item.short_description),
                variables,
                message,
            })
        }
        Err(ConnectorError::GuardBlocked(msg)) => Err(redact_secrets(&msg)),
        Err(e) => Ok(ServiceNowCatalogItemDetailResult {
            ok: false,
            sys_id: clean_id,
            message: format!(
                "ServiceNow catalog item lookup failed: {}",
                redact_secrets(&e.to_string())
            ),
            ..ServiceNowCatalogItemDetailResult::default()
        }),
    }
}
