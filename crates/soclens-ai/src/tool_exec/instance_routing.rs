//! Multi-instance routing for integration AI tools (`scope_type = "queue"` and `"channel"`).

use super::helpers::{blocked_out, not_configured_out};
use super::ToolExecutionOutput;
use crate::orchestrator::ChatTurnParams;
use serde_json::Value;
use soclens_core::integrations::integration_meta;
use soclens_core::models::AlertSource;
use soclens_core::multi_instance::{
    canonical_multi_instance_integration_id, is_multi_instance_integration,
    pick_integration_instance_for_alert, resolve_integration_instances,
    ResolvedIntegrationInstance, DEFAULT_INSTANCE_ID,
};
use soclens_core::tools::tool_integration;
use soclens_storage::{queue_repo, StorageEngine};
use std::borrow::Cow;

pub(crate) fn integration_id_for_alert_source(source: &AlertSource) -> Option<&'static str> {
    match source {
        AlertSource::SplunkEs => Some("splunk"),
        AlertSource::SentinelOne => Some("sentinelone"),
        AlertSource::RecordedFuture => Some("recorded_future"),
        AlertSource::CheckpointHarmonyEmail => Some("checkpoint_email"),
        AlertSource::KnowBe4Phisher => Some("knowbe4"),
        _ => canonical_multi_instance_integration_id(source.as_str()),
    }
}

fn project_params_with_instance(
    params: &ChatTurnParams,
    inst: ResolvedIntegrationInstance,
) -> ChatTurnParams {
    let mut projected = params.clone();
    projected.settings = inst.settings;
    projected.secrets = inst.secrets;
    projected
}

fn available_slugs_list(instances: &[ResolvedIntegrationInstance]) -> String {
    let slugs: Vec<&str> = instances
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.instance_id.as_str())
        .collect();
    if slugs.is_empty() {
        "none".to_string()
    } else {
        slugs.join(", ")
    }
}

pub(crate) async fn resolve_params_for_multi_instance_tool<'a>(
    storage: &StorageEngine,
    params: &'a ChatTurnParams,
    tool_name: &str,
    args: &Value,
) -> Result<Cow<'a, ChatTurnParams>, Box<ToolExecutionOutput>> {
    let Some(integ_id) = tool_integration(tool_name) else {
        return Ok(Cow::Borrowed(params));
    };
    if !is_multi_instance_integration(integ_id) {
        return Ok(Cow::Borrowed(params));
    }

    let explicit_id = match args.get("instance_id") {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Some(Value::Null) | None => None,
        Some(_) => {
            return Err(Box::new(blocked_out(
                "Invalid `instance_id` parameter",
                "Parameter `instance_id` must be a string.",
            )));
        }
    };

    let instances = resolve_integration_instances(integ_id, &params.settings, &params.secrets);
    let label = integration_meta(integ_id)
        .map(|m| m.label)
        .unwrap_or(integ_id);

    if let Some(req_id) = explicit_id {
        if let Some(found) = instances
            .iter()
            .find(|r| r.instance_id.eq_ignore_ascii_case(&req_id))
            .cloned()
        {
            if found.enabled {
                return Ok(Cow::Owned(project_params_with_instance(params, found)));
            }
        }
        let avail = available_slugs_list(&instances);
        return Err(Box::new(blocked_out(
            format!("{label} instance `{req_id}` is not configured or disabled"),
            format!(
                "{label} instance `{req_id}` is not configured or disabled. Available enabled instances: {avail}."
            ),
        )));
    }

    if params.scope_type.eq_ignore_ascii_case("queue") {
        if let Ok(Some(alert)) = queue_repo::get_queue_item(&storage.pool, &params.scope_id).await {
            if integration_id_for_alert_source(&alert.source) == Some(integ_id) {
                return match pick_integration_instance_for_alert(
                    integ_id,
                    &params.settings,
                    &params.secrets,
                    &alert,
                ) {
                    Ok(inst) => Ok(Cow::Owned(project_params_with_instance(params, inst))),
                    Err(err) => Err(Box::new(blocked_out(
                        format!("{label} instance routing failed for queue alert"),
                        err,
                    ))),
                };
            }
        }
    }

    if instances.is_empty() {
        return Ok(Cow::Borrowed(params));
    }

    let enabled: Vec<ResolvedIntegrationInstance> =
        instances.into_iter().filter(|r| r.enabled).collect();
    if let Some(primary) = enabled
        .iter()
        .find(|r| r.instance_id == DEFAULT_INSTANCE_ID)
        .cloned()
    {
        return Ok(Cow::Owned(project_params_with_instance(params, primary)));
    }
    if enabled.len() == 1 {
        let sole = enabled.into_iter().next().unwrap();
        return Ok(Cow::Owned(project_params_with_instance(params, sole)));
    }
    if enabled.is_empty() {
        return Err(Box::new(not_configured_out(
            label,
            "no enabled configured instance found",
        )));
    }
    let avail = available_slugs_list(&enabled);
    Err(Box::new(blocked_out(
        format!("Multiple {label} instances are enabled; specify `instance_id`"),
        format!(
            "Multiple {label} instances are enabled ({avail}) and no primary `default` instance is configured. Pass `instance_id` to select one."
        ),
    )))
}
