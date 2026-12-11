//! Tauri v2 IPC commands for multi-instance Salesforce Service Cloud
//! (Cases, CaseComments, reference hydration, assignment, and audited writes).

pub use crate::commands::salesforce_store::{
    get_cached_salesforce_hydration_inner, list_salesforce_instances_inner,
    save_cached_salesforce_hydration, save_salesforce_instances_inner,
};
pub use crate::commands::salesforce_types::*;

use crate::commands::connectors::connector_not_disabled;
use crate::commands::rbac::resolve_verified_identity;
use crate::commands::salesforce_types::{
    emit_sf_audit, is_fp_case_closure, redact_extra_fields, resolve_active_analyst_sf_user,
    resolve_config_or_audit, resolve_target_salesforce_config, SensitiveSfScrubber,
};
use crate::state::AppState;
use soclens_connectors::salesforce::{
    resolve_salesforce_instances, SalesforceAddCommentRequest, SalesforceCase,
    SalesforceCaseDetail, SalesforceCaseFilter, SalesforceClient, SalesforceConfig,
    SalesforceCreateCaseRequest, SalesforceCreatedRecord, SalesforceHydrationBundle,
    SalesforceUpdateCaseRequest,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use soclens_core::BootstrapState;
use std::collections::HashMap;
use tauri::State;

#[tauri::command]
pub async fn list_salesforce_instances(
    state: State<'_, AppState>,
) -> Result<Vec<SalesforceInstanceSummary>, String> {
    list_salesforce_instances_inner(&state)
}

#[tauri::command]
pub async fn save_salesforce_instances(
    state: State<'_, AppState>,
    profile: String,
    instances: Vec<SalesforceInstanceInput>,
    instance_secrets: Option<HashMap<String, SalesforceInstanceSecretInput>>,
) -> Result<BootstrapState, String> {
    save_salesforce_instances_inner(&state, profile, instances, instance_secrets, true).await
}

pub async fn test_salesforce_connection_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<SalesforceConnectionTestReport, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    if !connector_not_disabled(&settings, "salesforce_enabled") {
        emit_sf_audit(
            state,
            &actor,
            "salesforce_test_connection",
            "salesforce",
            "denied",
            "Salesforce connector is disabled in settings",
        )
        .await;
        return Err("Salesforce connector is disabled in settings.".into());
    }
    let secrets = state.effective_secrets_snapshot()?;
    let all = resolve_salesforce_instances(&settings, &secrets);
    let targets: Vec<SalesforceConfig> = if let Some(wanted) = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let found: Vec<_> = all
            .into_iter()
            .filter(|c| c.instance_id.eq_ignore_ascii_case(wanted))
            .collect();
        if found.is_empty() {
            let msg = format!(
                "Salesforce instance '{}' is not configured or disabled.",
                redact_secrets(wanted)
            );
            emit_sf_audit(
                state,
                &actor,
                "salesforce_test_connection",
                wanted,
                "error",
                &msg,
            )
            .await;
            return Err(msg);
        }
        found
    } else {
        all
    };

    let mut results = Vec::with_capacity(targets.len());
    for cfg in targets {
        let iid = cfg.instance_id.clone();
        let scrubber = SensitiveSfScrubber::from_state(state, &cfg)?;
        let raw_name = cfg.name.clone();
        let safe_url = redact_secrets(&redact_url_userinfo(&cfg.api_url));
        let display_name = if scrubber.mask_name && !raw_name.trim().is_empty() {
            "********".to_string()
        } else {
            raw_name
        };
        let display_url = if scrubber.mask_api_url && !safe_url.trim().is_empty() {
            "********".to_string()
        } else {
            safe_url
        };
        let client = SalesforceClient::new(cfg);
        let live_tx = client.transport();
        let tx: &dyn HttpJsonTransport = tx_opt.unwrap_or(&live_tx);
        match client.check_connection_with(tx).await {
            Ok(detail) => results.push(SalesforceInstanceTestResult {
                instance_id: iid,
                name: display_name,
                api_url: display_url,
                ok: true,
                detail: scrubber.scrub(&detail),
                error: None,
            }),
            Err(e) => {
                let msg = scrubber.scrub(&e.to_string());
                results.push(SalesforceInstanceTestResult {
                    instance_id: iid,
                    name: display_name,
                    api_url: display_url,
                    ok: false,
                    detail: String::new(),
                    error: Some(msg),
                });
            }
        }
    }
    let ok = !results.is_empty() && results.iter().all(|r| r.ok);
    emit_sf_audit(
        state,
        &actor,
        "salesforce_test_connection",
        "salesforce",
        if ok { "ok" } else { "error" },
        &format!("Tested {} Salesforce instance(s); ok={ok}", results.len()),
    )
    .await;
    Ok(SalesforceConnectionTestReport { ok, results })
}

#[tauri::command]
pub async fn test_salesforce_connection(
    state: State<'_, AppState>,
    instance_id: Option<String>,
) -> Result<SalesforceConnectionTestReport, String> {
    test_salesforce_connection_with_transport(&state, instance_id, None).await
}

pub async fn hydrate_salesforce_reference_data_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    limit: Option<usize>,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<SalesforceHydrationBundle, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let iid_label = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let cfg = resolve_config_or_audit(
        state,
        &actor,
        "salesforce_hydrate_reference_data",
        iid_label,
        &settings,
        &secrets,
        instance_id.as_deref(),
    )
    .await?;
    let iid = cfg.instance_id.clone();
    let scrubber = SensitiveSfScrubber::from_state(state, &cfg)?;
    let client = SalesforceClient::new(cfg);
    let live_tx = client.transport();
    let tx: &dyn HttpJsonTransport = tx_opt.unwrap_or(&live_tx);
    let mut bundle = match client
        .hydrate_reference_data_with(tx, limit.unwrap_or(100))
        .await
    {
        Ok(b) => b,
        Err(e) => {
            let msg = scrubber.scrub(&e.to_string());
            emit_sf_audit(
                state,
                &actor,
                "salesforce_hydrate_reference_data",
                &iid,
                "error",
                &msg,
            )
            .await;
            return Err(msg);
        }
    };
    for w in &mut bundle.warnings {
        *w = scrubber.scrub(w);
    }
    if let Err(e) = save_cached_salesforce_hydration(state, &iid, &bundle).await {
        let msg = scrubber.scrub(&e);
        emit_sf_audit(
            state,
            &actor,
            "salesforce_hydrate_reference_data",
            &iid,
            "error",
            &msg,
        )
        .await;
        return Err(msg);
    }
    emit_sf_audit(
        state,
        &actor,
        "salesforce_hydrate_reference_data",
        &iid,
        "ok",
        &format!(
            "Hydrated users={}, queues={}, accounts={}, contacts={}, warnings={}",
            bundle.users.len(),
            bundle.queues.len(),
            bundle.accounts.len(),
            bundle.contacts.len(),
            bundle.warnings.len()
        ),
    )
    .await;
    Ok(bundle)
}

#[tauri::command]
pub async fn hydrate_salesforce_reference_data(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    limit: Option<usize>,
) -> Result<SalesforceHydrationBundle, String> {
    hydrate_salesforce_reference_data_with_transport(&state, instance_id, limit, None).await
}

pub async fn get_salesforce_hydrated_reference_data_inner(
    state: &AppState,
    instance_id: Option<String>,
) -> Result<Option<SalesforceHydrationBundle>, String> {
    let _ = resolve_verified_identity(state)?;
    let iid = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    let mut cached = get_cached_salesforce_hydration_inner(state, iid).await?;
    if let Some(ref mut bundle) = cached {
        let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
        let secrets = state.effective_secrets_snapshot()?;
        if let Ok(cfg) = resolve_target_salesforce_config(&settings, &secrets, Some(iid)) {
            let scrubber = SensitiveSfScrubber::from_state(state, &cfg)?;
            for w in &mut bundle.warnings {
                *w = scrubber.scrub(w);
            }
        } else {
            for w in &mut bundle.warnings {
                *w = redact_secrets(w);
            }
        }
    }
    Ok(cached)
}

#[tauri::command]
pub async fn get_salesforce_hydrated_reference_data(
    state: State<'_, AppState>,
    instance_id: Option<String>,
) -> Result<Option<SalesforceHydrationBundle>, String> {
    get_salesforce_hydrated_reference_data_inner(&state, instance_id).await
}

pub async fn search_salesforce_cases_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    filter: SalesforceCaseFilter,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<Vec<SalesforceCase>, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let iid_label = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let cfg = resolve_config_or_audit(
        state,
        &actor,
        "salesforce_search_cases",
        iid_label,
        &settings,
        &secrets,
        instance_id.as_deref(),
    )
    .await?;
    let iid = cfg.instance_id.clone();
    let scrubber = SensitiveSfScrubber::from_state(state, &cfg)?;
    let client = SalesforceClient::new(cfg);
    let live_tx = client.transport();
    let tx: &dyn HttpJsonTransport = tx_opt.unwrap_or(&live_tx);
    match client.search_cases_with(tx, &filter).await {
        Ok(mut cases) => {
            for c in &mut cases {
                scrubber.strip_web_url_if_sensitive(&mut c.web_url);
            }
            emit_sf_audit(
                state,
                &actor,
                "salesforce_search_cases",
                &iid,
                "ok",
                &format!("Searched Salesforce Cases (returned={})", cases.len()),
            )
            .await;
            Ok(cases)
        }
        Err(e) => {
            let msg = scrubber.scrub(&e.to_string());
            emit_sf_audit(
                state,
                &actor,
                "salesforce_search_cases",
                &iid,
                "error",
                &msg,
            )
            .await;
            Err(msg)
        }
    }
}

#[tauri::command]
pub async fn search_salesforce_cases(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    filter: SalesforceCaseFilter,
) -> Result<Vec<SalesforceCase>, String> {
    search_salesforce_cases_with_transport(&state, instance_id, filter, None).await
}

pub async fn get_salesforce_case_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    case_id: String,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<SalesforceCaseDetail, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let iid_label = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let cfg = resolve_config_or_audit(
        state,
        &actor,
        "salesforce_get_case",
        &format!("{iid_label}:{case_id}"),
        &settings,
        &secrets,
        instance_id.as_deref(),
    )
    .await?;
    let iid = cfg.instance_id.clone();
    let scrubber = SensitiveSfScrubber::from_state(state, &cfg)?;
    let client = SalesforceClient::new(cfg);
    let live_tx = client.transport();
    let tx: &dyn HttpJsonTransport = tx_opt.unwrap_or(&live_tx);
    match client.get_case_with(tx, &case_id).await {
        Ok(mut detail) => {
            scrubber.strip_web_url_if_sensitive(&mut detail.case.web_url);
            emit_sf_audit(
                state,
                &actor,
                "salesforce_get_case",
                &format!("{iid}:{}", detail.case.id),
                "ok",
                &format!(
                    "Fetched Salesforce Case {} ({} comments)",
                    detail.case.case_number,
                    detail.comments.len()
                ),
            )
            .await;
            Ok(detail)
        }
        Err(e) => {
            let msg = scrubber.scrub(&e.to_string());
            emit_sf_audit(
                state,
                &actor,
                "salesforce_get_case",
                &format!("{iid}:{case_id}"),
                "error",
                &msg,
            )
            .await;
            Err(msg)
        }
    }
}

#[tauri::command]
pub async fn get_salesforce_case(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    case_id: String,
) -> Result<SalesforceCaseDetail, String> {
    get_salesforce_case_with_transport(&state, instance_id, case_id, None).await
}

pub async fn create_salesforce_case_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    request: SalesforceCreateCaseRequest,
    confirmed: bool,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<SalesforceCreatedRecord, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let iid_label = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    if !confirmed {
        emit_sf_audit(
            state,
            &actor,
            "salesforce_create_case",
            iid_label,
            "denied",
            "Denied create_salesforce_case without explicit confirmation",
        )
        .await;
        return Err("Confirmation required before creating a Salesforce Case.".into());
    }
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let cfg = resolve_config_or_audit(
        state,
        &actor,
        "salesforce_create_case",
        iid_label,
        &settings,
        &secrets,
        instance_id.as_deref(),
    )
    .await?;
    let iid = cfg.instance_id.clone();
    let clean_req = SalesforceCreateCaseRequest {
        subject: redact_secrets(request.subject.trim()),
        description: redact_secrets(request.description.trim()),
        status: request.status.as_deref().map(|s| redact_secrets(s.trim())),
        priority: request
            .priority
            .as_deref()
            .map(|s| redact_secrets(s.trim())),
        origin: request.origin.as_deref().map(|s| redact_secrets(s.trim())),
        case_type: request
            .case_type
            .as_deref()
            .map(|s| redact_secrets(s.trim())),
        reason: request.reason.as_deref().map(|s| redact_secrets(s.trim())),
        extra_fields: redact_extra_fields(&request.extra_fields),
        ..request
    };
    let scrubber = SensitiveSfScrubber::from_state(state, &cfg)?;
    let client = SalesforceClient::new(cfg);
    let live_tx = client.transport();
    let tx: &dyn HttpJsonTransport = tx_opt.unwrap_or(&live_tx);
    let mut created = match client.create_case_with(tx, &clean_req).await {
        Ok(c) => c,
        Err(e) => {
            let msg = scrubber.scrub(&e.to_string());
            emit_sf_audit(state, &actor, "salesforce_create_case", &iid, "error", &msg).await;
            return Err(msg);
        }
    };
    scrubber.strip_web_url_if_sensitive(&mut created.web_url);
    emit_sf_audit(
        state,
        &actor,
        "salesforce_create_case",
        &format!("{iid}:{}", created.id),
        "ok",
        &format!(
            "Created Salesforce Case {} (subject={})",
            created.id, clean_req.subject
        ),
    )
    .await;
    Ok(created)
}

#[tauri::command]
pub async fn create_salesforce_case(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    request: SalesforceCreateCaseRequest,
    confirmed: bool,
) -> Result<SalesforceCreatedRecord, String> {
    create_salesforce_case_with_transport(&state, instance_id, request, confirmed, None).await
}

pub async fn update_salesforce_case_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    case_id: String,
    request: SalesforceUpdateCaseRequest,
    confirmed: bool,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<(), String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let iid_label = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    if !confirmed {
        emit_sf_audit(
            state,
            &actor,
            "salesforce_update_case",
            &format!("{iid_label}:{case_id}"),
            "denied",
            "Denied update_salesforce_case without explicit confirmation",
        )
        .await;
        return Err("Confirmation required before updating a Salesforce Case.".into());
    }
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let cfg = resolve_config_or_audit(
        state,
        &actor,
        "salesforce_update_case",
        &format!("{iid_label}:{case_id}"),
        &settings,
        &secrets,
        instance_id.as_deref(),
    )
    .await?;
    let iid = cfg.instance_id.clone();
    let clean_req = SalesforceUpdateCaseRequest {
        subject: request.subject.as_deref().map(|s| redact_secrets(s.trim())),
        description: request
            .description
            .as_deref()
            .map(|s| redact_secrets(s.trim())),
        status: request.status.as_deref().map(|s| redact_secrets(s.trim())),
        priority: request
            .priority
            .as_deref()
            .map(|s| redact_secrets(s.trim())),
        case_type: request
            .case_type
            .as_deref()
            .map(|s| redact_secrets(s.trim())),
        reason: request.reason.as_deref().map(|s| redact_secrets(s.trim())),
        resolution_summary: request
            .resolution_summary
            .as_deref()
            .map(|s| redact_secrets(s.trim())),
        extra_fields: redact_extra_fields(&request.extra_fields),
        ..request
    };
    let scrubber = SensitiveSfScrubber::from_state(state, &cfg)?;
    let client = SalesforceClient::new(cfg);
    let live_tx = client.transport();
    let tx: &dyn HttpJsonTransport = tx_opt.unwrap_or(&live_tx);
    if let Err(e) = client.update_case_with(tx, &case_id, &clean_req).await {
        let msg = scrubber.scrub(&e.to_string());
        emit_sf_audit(
            state,
            &actor,
            "salesforce_update_case",
            &format!("{iid}:{case_id}"),
            "error",
            &msg,
        )
        .await;
        return Err(msg);
    }
    emit_sf_audit(
        state,
        &actor,
        "salesforce_update_case",
        &format!("{iid}:{case_id}"),
        "ok",
        &format!("Updated Salesforce Case {case_id}"),
    )
    .await;

    let policy_snap = state.policy.lock().map(|p| p.clone()).unwrap_or_default();
    if is_fp_case_closure(&clean_req)
        && !state.kill_switch.is_engaged()
        && soclens_ai::learning::can_run_background_env_scan("salesforce", &policy_snap)
    {
        if let Ok(detail) = client.get_case_with(tx, &case_id).await {
            if crate::commands::salesforce_types::is_fp_closure_confirmed(
                &clean_req,
                &detail.case,
                &detail.comments,
            ) {
                let note = clean_req.resolution_summary.as_deref().unwrap_or("");
                let _ = soclens_ai::learning::record_salesforce_fp_case_closure_learning(
                    &state.storage,
                    &policy_snap,
                    &detail.case,
                    note,
                )
                .await;
            }
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn update_salesforce_case(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    case_id: String,
    request: SalesforceUpdateCaseRequest,
    confirmed: bool,
) -> Result<(), String> {
    update_salesforce_case_with_transport(&state, instance_id, case_id, request, confirmed, None)
        .await
}

pub async fn assign_salesforce_case_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    case_id: String,
    owner_id: Option<String>,
    assign_to_me: bool,
    confirmed: bool,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<SalesforceAssignCaseResult, String> {
    let identity = resolve_verified_identity(state)?;
    let iid_label = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    if !confirmed {
        emit_sf_audit(
            state,
            &identity.analyst_id,
            "salesforce_assign_case",
            &format!("{iid_label}:{case_id}"),
            "denied",
            "Denied assign_salesforce_case without explicit confirmation",
        )
        .await;
        return Err("Confirmation required before assigning a Salesforce Case.".into());
    }
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let cfg = resolve_config_or_audit(
        state,
        &identity.analyst_id,
        "salesforce_assign_case",
        &format!("{iid_label}:{case_id}"),
        &settings,
        &secrets,
        instance_id.as_deref(),
    )
    .await?;
    let iid = cfg.instance_id.clone();

    let (resolved_owner, via_identity) = if assign_to_me {
        let bundle = match get_cached_salesforce_hydration_inner(state, &iid).await {
            Ok(Some(b)) => b,
            Ok(None) => {
                let msg = "Salesforce reference data must be hydrated before using Assign to Me."
                    .to_string();
                emit_sf_audit(
                    state,
                    &identity.analyst_id,
                    "salesforce_assign_case",
                    &format!("{iid}:{case_id}"),
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
            Err(e) => {
                let msg = redact_secrets(&e);
                emit_sf_audit(
                    state,
                    &identity.analyst_id,
                    "salesforce_assign_case",
                    &format!("{iid}:{case_id}"),
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
        };
        let user = match resolve_active_analyst_sf_user(
            &bundle.users,
            &identity.analyst_id,
            &identity.display_name,
        ) {
            Ok(u) => u,
            Err(msg) => {
                emit_sf_audit(
                    state,
                    &identity.analyst_id,
                    "salesforce_assign_case",
                    &format!("{iid}:{case_id}"),
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
        };
        (user.id.clone(), true)
    } else {
        let oid = match owner_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(oid) => oid,
            None => {
                let msg = "owner_id is required when assign_to_me is false.".to_string();
                emit_sf_audit(
                    state,
                    &identity.analyst_id,
                    "salesforce_assign_case",
                    &format!("{iid}:{case_id}"),
                    "error",
                    &msg,
                )
                .await;
                return Err(msg);
            }
        };
        (oid.to_string(), false)
    };

    let scrubber = SensitiveSfScrubber::from_state(state, &cfg)?;
    let client = SalesforceClient::new(cfg);
    let live_tx = client.transport();
    let tx: &dyn HttpJsonTransport = tx_opt.unwrap_or(&live_tx);
    if let Err(e) = client.assign_case_with(tx, &case_id, &resolved_owner).await {
        let msg = scrubber.scrub(&e.to_string());
        emit_sf_audit(
            state,
            &identity.analyst_id,
            "salesforce_assign_case",
            &format!("{iid}:{case_id}"),
            "error",
            &msg,
        )
        .await;
        return Err(msg);
    }
    emit_sf_audit(
        state,
        &identity.analyst_id,
        "salesforce_assign_case",
        &format!("{iid}:{case_id}"),
        "ok",
        &format!(
            "Assigned Salesforce Case {case_id} to {resolved_owner} (assign_to_me={via_identity})"
        ),
    )
    .await;
    Ok(SalesforceAssignCaseResult {
        case_id,
        owner_id: resolved_owner,
        resolved_via_identity: via_identity,
    })
}

#[tauri::command]
pub async fn assign_salesforce_case(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    case_id: String,
    owner_id: Option<String>,
    assign_to_me: bool,
    confirmed: bool,
) -> Result<SalesforceAssignCaseResult, String> {
    assign_salesforce_case_with_transport(
        &state,
        instance_id,
        case_id,
        owner_id,
        assign_to_me,
        confirmed,
        None,
    )
    .await
}

pub async fn add_salesforce_case_comment_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    request: SalesforceAddCommentRequest,
    confirmed: bool,
    published_confirmed: bool,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<SalesforceCreatedRecord, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let iid_label = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    if !confirmed {
        emit_sf_audit(
            state,
            &actor,
            "salesforce_add_case_comment",
            &format!("{iid_label}:{}", request.case_id),
            "denied",
            "Denied add_salesforce_case_comment without confirmation",
        )
        .await;
        return Err("Confirmation required before posting a Salesforce CaseComment.".into());
    }
    if request.is_published && !published_confirmed {
        emit_sf_audit(
            state,
            &actor,
            "salesforce_add_case_comment",
            &format!("{iid_label}:{}", request.case_id),
            "denied",
            "Denied published external CaseComment without published_confirmed=true",
        )
        .await;
        return Err(
            "Explicit external-visibility confirmation (published_confirmed=true) is required before posting a published client-visible CaseComment.".into(),
        );
    }
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let cfg = resolve_config_or_audit(
        state,
        &actor,
        "salesforce_add_case_comment",
        &format!("{iid_label}:{}", request.case_id),
        &settings,
        &secrets,
        instance_id.as_deref(),
    )
    .await?;
    let iid = cfg.instance_id.clone();
    let clean_req = SalesforceAddCommentRequest {
        comment_body: redact_secrets(request.comment_body.trim()),
        ..request
    };
    let scrubber = SensitiveSfScrubber::from_state(state, &cfg)?;
    let client = SalesforceClient::new(cfg);
    let live_tx = client.transport();
    let tx: &dyn HttpJsonTransport = tx_opt.unwrap_or(&live_tx);
    let mut created = match client.add_case_comment_with(tx, &clean_req).await {
        Ok(c) => c,
        Err(e) => {
            let msg = scrubber.scrub(&e.to_string());
            emit_sf_audit(
                state,
                &actor,
                "salesforce_add_case_comment",
                &format!("{iid}:{}", clean_req.case_id),
                "error",
                &msg,
            )
            .await;
            return Err(msg);
        }
    };
    scrubber.strip_web_url_if_sensitive(&mut created.web_url);
    let visibility = if clean_req.is_published {
        "published_external"
    } else {
        "internal"
    };
    emit_sf_audit(
        state,
        &actor,
        "salesforce_add_case_comment",
        &format!("{iid}:{}", clean_req.case_id),
        "ok",
        &format!(
            "Posted {visibility} CaseComment {} on Case {}",
            created.id, clean_req.case_id
        ),
    )
    .await;
    Ok(created)
}

#[tauri::command]
pub async fn add_salesforce_case_comment(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    request: SalesforceAddCommentRequest,
    confirmed: bool,
    published_confirmed: bool,
) -> Result<SalesforceCreatedRecord, String> {
    add_salesforce_case_comment_with_transport(
        &state,
        instance_id,
        request,
        confirmed,
        published_confirmed,
        None,
    )
    .await
}
