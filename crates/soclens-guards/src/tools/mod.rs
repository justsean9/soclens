mod catalog_core;
mod catalog_integrations;

use crate::GuardError;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Maximum serialized JSON byte size permitted for tool call arguments.
pub const MAX_TOOL_ARGS_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ToolDefinition {
    pub name: &'static str,
    pub group: &'static str,
    pub integration: Option<&'static str>,
    pub label: &'static str,
    pub description: &'static str,
}

const TOTAL_READONLY_TOOLS: usize = catalog_core::CORE_READONLY_TOOLS.len()
    + catalog_integrations::INTEGRATION_READONLY_TOOLS.len();

const fn build_readonly_tool_catalog() -> [ToolDefinition; TOTAL_READONLY_TOOLS] {
    let mut out = [catalog_core::CORE_READONLY_TOOLS[0]; TOTAL_READONLY_TOOLS];
    let mut i = 0;
    while i < catalog_core::CORE_READONLY_TOOLS.len() {
        out[i] = catalog_core::CORE_READONLY_TOOLS[i];
        i += 1;
    }
    let mut j = 0;
    while j < catalog_integrations::INTEGRATION_READONLY_TOOLS.len() {
        out[i + j] = catalog_integrations::INTEGRATION_READONLY_TOOLS[j];
        j += 1;
    }
    out
}

static READONLY_TOOL_CATALOG_BUF: [ToolDefinition; TOTAL_READONLY_TOOLS] =
    build_readonly_tool_catalog();

/// Canonical 97 allowlisted read-only SOC tools (42 core + 55 integration tools)
/// mirrored by `READONLY_TOOL_GROUPS` in `ui/src/lib/toolCatalog.ts`.
pub static READONLY_TOOL_CATALOG: &[ToolDefinition] = &READONLY_TOOL_CATALOG_BUF;

/// Mutating integration method names strictly forbidden from AI tool execution.
pub const FORBIDDEN_MUTATING_METHOD_NAMES: &[&str] = &[
    "grafana_create_alert_rule",
    "grafana_update_alert_rule",
    "grafana_delete_alert_rule",
    "grafana_create_silence",
    "grafana_delete_silence",
    "grafana_create_dashboard",
    "grafana_update_dashboard",
    "grafana_delete_dashboard",
    "grafana_create_datasource",
    "grafana_update_datasource",
    "grafana_delete_datasource",
    "grafana_create_annotation",
    "grafana_update_annotation",
    "grafana_delete_annotation",
    "grafana_create_api_key",
    "grafana_delete_api_key",
    "grafana_create_service_account",
    "grafana_create_service_account_token",
    "grafana_delete_service_account_token",
    "grafana_acknowledge_alert",
    "send_webhook_notification",
    "dispatch_webhook",
    "trigger_webhook",
    "test_webhook_target",
    "send_xmatters_notification",
    "trigger_xmatters_flow",
    "xmatters_create_incident",
    "xmatters_page_on_call",
    "xmatters_update_incident",
    "xmatters_terminate_event",
    "evaluate_notification_rules",
    "save_webhook_targets",
    "save_notification_rules",
    "page_on_call_xmatters",
    "xmatters_add_timeline_entry",
    "xmatters_writeback_closeout",
    // Slack & Microsoft Teams outbound notification methods (strictly analyst-initiated)
    "slack_send_notification",
    "slack_post_message",
    "slack_post_webhook",
    "slack_post_alert_escalation",
    "slack_create_war_room",
    "slack_add_reaction",
    "slack_send_test_notification",
    "teams_send_notification",
    "teams_post_webhook",
    "teams_post_channel_message",
    "teams_send_test_notification",
    "send_slack_notification",
    "send_teams_notification",
    "send_test_notification",
    // ServiceNow ticketing write / mutation methods (strictly analyst-initiated)
    "snow_create_incident",
    "snow_create_record",
    "snow_create_case",
    "snow_create_ritm",
    "snow_create_change_request",
    "snow_update_record",
    "snow_update_closeout",
    "snow_assign_record",
    "snow_assign_to_me",
    "snow_post_comment",
    "snow_post_work_note",
    "snow_upload_attachment",
    "snow_close_incident",
    "snow_delete_record",
    "servicenow_create_record",
    "servicenow_update_record",
    "servicenow_assign_to_me",
    "servicenow_refresh_hydration_cache",
    "escalate_alert_to_servicenow",
    "escalate_to_servicenow_and_close_source",
    "escalate_to_salesforce_and_close_source",
    // Salesforce Service Cloud mutating/write IPC methods (strictly analyst-initiated)
    "sf_create_case",
    "sf_update_case",
    "sf_assign_case",
    "sf_add_case_comment",
    "sf_delete_case",
    "sf_close_case",
    "salesforce_create_case",
    "salesforce_update_case",
    "salesforce_assign_case",
    "salesforce_add_case_comment",
    "create_salesforce_case",
    "update_salesforce_case",
    "assign_salesforce_case",
    "add_salesforce_case_comment",
    "save_salesforce_instances",
    "hydrate_salesforce_reference_data",
    "test_salesforce_connection",
];

const GRAFANA_MUTATING_VERB_TOKENS: &[&str] = &[
    "create",
    "update",
    "delete",
    "remove",
    "post",
    "put",
    "patch",
    "write",
    "silence",
    "acknowledge",
    "revoke",
    "upsert",
    "modify",
    "mutate",
    "drop",
    "destroy",
    "set",
    "add",
    "import",
    "provision",
    "rotate",
    "pause",
    "unpause",
    "resolve",
    "close",
];

const GENERAL_MUTATING_VERB_TOKENS: &[&str] = &[
    "delete",
    "remove",
    "update",
    "create",
    "isolate",
    "unisolate",
    "contain",
    "suspend",
    "revoke",
    "block",
    "terminate",
    "resolve",
    "close",
    "post",
    "write",
    "drop",
    "quarantine",
    "restore",
];

pub fn list_readonly_tools() -> &'static [ToolDefinition] {
    READONLY_TOOL_CATALOG
}

pub fn tool_integration(name: &str) -> Option<&'static str> {
    let trimmed = name.trim();
    READONLY_TOOL_CATALOG
        .iter()
        .find(|t| t.name.eq_ignore_ascii_case(trimmed))
        .and_then(|t| t.integration)
}

pub fn tools_for_integration(integration_id: &str) -> Vec<&'static ToolDefinition> {
    let trimmed = integration_id.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    READONLY_TOOL_CATALOG
        .iter()
        .filter(|t| {
            t.integration
                .is_some_and(|id| id.eq_ignore_ascii_case(trimmed))
        })
        .collect()
}

pub fn core_builtin_tools() -> Vec<&'static ToolDefinition> {
    READONLY_TOOL_CATALOG
        .iter()
        .filter(|t| t.integration.is_none())
        .collect()
}

pub fn is_known_readonly_tool(name: &str) -> bool {
    let trimmed = name.trim();
    READONLY_TOOL_CATALOG
        .iter()
        .any(|t| t.name.eq_ignore_ascii_case(trimmed))
}

/// Returns true if `name` is an explicitly forbidden mutating method, any
/// `grafana_*` identifier carrying a mutating verb token, or any `slack_*`/`teams_*`
/// identifier carrying a mutating or outbound-notification verb token.
pub fn is_forbidden_mutating_method(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    if FORBIDDEN_MUTATING_METHOD_NAMES
        .iter()
        .any(|forbidden| forbidden.eq_ignore_ascii_case(trimmed))
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("grafana_") || lower.starts_with("grafana-") {
        return lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .skip(1)
            .any(|tok| GRAFANA_MUTATING_VERB_TOKENS.contains(&tok));
    }
    if lower.starts_with("webhook_")
        || lower.starts_with("webhook-")
        || lower.starts_with("webhooks_")
        || lower.starts_with("webhooks-")
        || lower.starts_with("xmatters_")
        || lower.starts_with("xmatters-")
        || lower.starts_with("xm_")
        || lower.starts_with("xm-")
    {
        return lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .skip(1)
            .any(|tok| {
                GRAFANA_MUTATING_VERB_TOKENS.contains(&tok)
                    || matches!(
                        tok,
                        "send"
                            | "dispatch"
                            | "trigger"
                            | "page"
                            | "terminate"
                            | "mitigate"
                            | "notify"
                            | "save"
                            | "evaluate"
                            | "writeback"
                            | "escalate"
                            | "forward"
                            | "broadcast"
                            | "fire"
                    )
            });
    }
    if lower.starts_with("slack_")
        || lower.starts_with("slack-")
        || lower.starts_with("teams_")
        || lower.starts_with("teams-")
    {
        return lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .skip(1)
            .any(|tok| {
                GRAFANA_MUTATING_VERB_TOKENS.contains(&tok)
                    || matches!(
                        tok,
                        "send"
                            | "notify"
                            | "escalate"
                            | "invite"
                            | "dispatch"
                            | "trigger"
                            | "react"
                    )
            });
    }
    if lower.starts_with("snow_")
        || lower.starts_with("snow-")
        || lower.starts_with("servicenow_")
        || lower.starts_with("servicenow-")
    {
        return lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .skip(1)
            .any(|tok| {
                GRAFANA_MUTATING_VERB_TOKENS.contains(&tok)
                    || matches!(
                        tok,
                        "assign"
                            | "comment"
                            | "comments"
                            | "upload"
                            | "escalate"
                            | "note"
                            | "notes"
                            | "refresh"
                            | "writeback"
                            | "transition"
                            | "approve"
                            | "reject"
                            | "edit"
                            | "attach"
                            | "closeout"
                            | "cancel"
                    )
            });
    }
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| matches!(tok, "sf" | "salesforce"))
    {
        return lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| {
                GRAFANA_MUTATING_VERB_TOKENS.contains(&tok)
                    || matches!(
                        tok,
                        "assign"
                            | "close"
                            | "comment"
                            | "publish"
                            | "escalate"
                            | "edit"
                            | "reassign"
                            | "merge"
                            | "send"
                            | "transfer"
                            | "reopen"
                    )
            });
    }
    false
}

fn contains_mutating_verb_token(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| GENERAL_MUTATING_VERB_TOKENS.contains(&tok))
}

/// Fail-closed registry of strictly read-only SOC tools.
///
/// Only tools present in the canonical `READONLY_TOOL_CATALOG` may be registered
/// or authorized. Unknown tools, case-variant names, whitespace-padded names,
/// mutating methods, non-object arguments, and oversized argument payloads are
/// deterministically rejected.
#[derive(Debug, Clone)]
pub struct ReadOnlyToolRegistry {
    tools: BTreeMap<&'static str, &'static ToolDefinition>,
    max_args_bytes: usize,
}

impl Default for ReadOnlyToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ReadOnlyToolRegistry {
    /// Build a registry pre-populated with all 97 canonical read-only SOC tools.
    pub fn new() -> Self {
        let mut tools = BTreeMap::new();
        for def in READONLY_TOOL_CATALOG {
            tools.insert(def.name, def);
        }
        Self {
            tools,
            max_args_bytes: MAX_TOOL_ARGS_BYTES,
        }
    }

    /// Build an empty fail-closed registry; tools must be explicitly registered
    /// from the canonical read-only catalog.
    pub fn empty() -> Self {
        Self {
            tools: BTreeMap::new(),
            max_args_bytes: MAX_TOOL_ARGS_BYTES,
        }
    }

    /// Build a scoped registry containing only the specified allowlisted tools.
    /// Fails closed if any requested tool is unknown, case-variant, or mutating.
    pub fn from_allowed<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Self, GuardError> {
        let mut reg = Self::empty();
        for name in names {
            reg.register(name)?;
        }
        Ok(reg)
    }

    /// Override the maximum serialized JSON argument size (capped to >= 1 byte).
    pub fn with_max_args_bytes(mut self, max_args_bytes: usize) -> Self {
        self.max_args_bytes = max_args_bytes.max(1);
        self
    }

    pub fn max_args_bytes(&self) -> usize {
        self.max_args_bytes
    }

    /// Register a tool by exact canonical name from `READONLY_TOOL_CATALOG`.
    /// Rejects mutating methods, unknown names, and case-variant names.
    pub fn register(&mut self, name: &str) -> Result<&'static ToolDefinition, GuardError> {
        if is_forbidden_mutating_method(name) || contains_mutating_verb_token(name) {
            return Err(GuardError::ForbiddenMutatingTool(name.trim().to_string()));
        }
        let def = READONLY_TOOL_CATALOG
            .iter()
            .find(|t| t.name == name)
            .ok_or_else(|| GuardError::UnknownTool(name.to_string()))?;
        self.tools.insert(def.name, def);
        Ok(def)
    }

    /// Return all registered tools in deterministic alphabetical order.
    pub fn list_tools(&self) -> Vec<&'static ToolDefinition> {
        self.tools.values().copied().collect()
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }

    pub fn get(&self, name: &str) -> Option<&'static ToolDefinition> {
        self.tools.get(name).copied()
    }

    /// Fail-closed authorization check for a tool invocation by exact name.
    pub fn authorize_tool(&self, name: &str) -> Result<&'static ToolDefinition, GuardError> {
        if is_forbidden_mutating_method(name) || contains_mutating_verb_token(name) {
            return Err(GuardError::ForbiddenMutatingTool(name.trim().to_string()));
        }
        if name.is_empty() || name.trim() != name {
            return Err(GuardError::UnknownTool(name.to_string()));
        }
        self.tools
            .get(name)
            .copied()
            .ok_or_else(|| GuardError::UnknownTool(name.to_string()))
    }

    /// Validate both tool authorization and argument envelope (must be a JSON
    /// object within `max_args_bytes`).
    pub fn validate_call(
        &self,
        name: &str,
        args: &Value,
    ) -> Result<&'static ToolDefinition, GuardError> {
        let def = self.authorize_tool(name)?;
        if !args.is_object() {
            return Err(GuardError::InvalidArguments {
                tool: def.name.to_string(),
                reason: "Tool arguments must be a JSON object.".into(),
            });
        }
        let encoded_len = serde_json::to_vec(args)
            .map(|buf| buf.len())
            .map_err(|err| GuardError::InvalidArguments {
                tool: def.name.to_string(),
                reason: format!("Failed to serialize arguments: {err}"),
            })?;
        if encoded_len > self.max_args_bytes {
            return Err(GuardError::InvalidArguments {
                tool: def.name.to_string(),
                reason: format!(
                    "Arguments payload ({encoded_len} bytes) exceeds limit ({} bytes).",
                    self.max_args_bytes
                ),
            });
        }
        Ok(def)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashSet;

    #[test]
    fn catalog_contains_97_unique_readonly_tools() {
        assert_eq!(READONLY_TOOL_CATALOG.len(), 97);
        let names: HashSet<&str> = READONLY_TOOL_CATALOG.iter().map(|t| t.name).collect();
        assert_eq!(names.len(), 97);
        assert_eq!(core_builtin_tools().len(), 8);
        let integration_owned: usize = READONLY_TOOL_CATALOG
            .iter()
            .filter(|t| t.integration.is_some())
            .count();
        assert_eq!(integration_owned, 89);
        assert_eq!(tool_integration("sigma_convert_rule"), None);
        assert_eq!(tool_integration("unified_research_target"), None);
        assert_eq!(tool_integration("local_search_soc_knowledge"), None);
        assert_eq!(tool_integration("splunk_search"), Some("splunk"));
        assert_eq!(tool_integration("SPLUNK_ES_LIST_NOTABLES"), Some("splunk"));
        assert_eq!(tool_integration("osint_lookup_ioc"), Some("osint"));
        assert_eq!(tool_integration("rf_get_alert"), Some("recorded_future"));
        assert_eq!(tool_integration("s1_list_threats"), Some("sentinelone"));
        assert_eq!(tool_integration("grafana_loki_query"), Some("grafana"));
        assert_eq!(tool_integration("sf_search_cases"), Some("salesforce"));
        assert_eq!(tools_for_integration("splunk").len(), 11);
        assert_eq!(tools_for_integration("grafana").len(), 10);
        assert_eq!(tools_for_integration("salesforce").len(), 5);
        assert_eq!(tools_for_integration("osint").len(), 2);
        assert_eq!(tools_for_integration("recorded_future").len(), 16);
        assert_eq!(tools_for_integration("sentinelone").len(), 7);

        assert!(is_known_readonly_tool("local_lookup_splunk_catalog"));
        assert!(is_known_readonly_tool("rf_get_threat_maps"));
        assert!(is_known_readonly_tool("rf_search_vulnerabilities"));
        assert!(is_known_readonly_tool("rf_search_detection_rules"));
        assert!(is_known_readonly_tool("rf_search_analyst_notes"));
        assert!(is_known_readonly_tool("rf_search_playbook_alerts"));
        assert!(is_known_readonly_tool("rf_search_lists"));
        assert!(is_known_readonly_tool("rf_search_identity_credentials"));
        assert!(is_known_readonly_tool("rf_search_collective_insights"));

        assert!(is_known_readonly_tool("sigma_convert_rule"));
        assert!(is_known_readonly_tool("splunk_es_list_notables"));
        assert!(is_known_readonly_tool("osint_lookup_ioc"));
        assert!(is_known_readonly_tool("grafana_loki_query"));
        assert!(is_known_readonly_tool("grafana_promql_query"));
        assert!(is_known_readonly_tool("sf_search_cases"));
        assert!(is_known_readonly_tool("sf_get_case"));
        assert!(is_known_readonly_tool("sf_list_hydrated_users"));
        assert!(is_known_readonly_tool("sf_list_hydrated_accounts"));
        assert!(is_known_readonly_tool("sf_get_case_comments"));
        assert!(!is_known_readonly_tool("unknown_tool"));
    }

    #[test]
    fn zero_overlap_between_readonly_catalog_and_forbidden_mutating_methods() {
        let readonly_names: HashSet<String> = READONLY_TOOL_CATALOG
            .iter()
            .map(|t| t.name.to_ascii_lowercase())
            .collect();

        for tool in READONLY_TOOL_CATALOG {
            assert!(
                !is_forbidden_mutating_method(tool.name),
                "Read-only tool '{}' must not be flagged as forbidden mutating method",
                tool.name
            );
        }

        for forbidden in FORBIDDEN_MUTATING_METHOD_NAMES {
            assert!(!readonly_names.contains(&forbidden.to_ascii_lowercase()));
            assert!(!is_known_readonly_tool(forbidden));
            assert!(is_forbidden_mutating_method(forbidden));
            assert!(is_forbidden_mutating_method(
                &forbidden.to_ascii_uppercase()
            ));
        }

        for adhoc_mutating in [
            "grafana_post_annotation",
            "grafana_put_dashboard",
            "grafana_patch_folder",
            "grafana_write_alert",
            "grafana_remove_user",
            "grafana_revoke_token",
            "grafana_silence_alert",
            "GRAFANA_ACKNOWLEDGE_INCIDENT",
            "slack_send_alert",
            "slack_notify_channel",
            "slack_escalate_incident",
            "slack_invite_user",
            "teams_dispatch_card",
            "teams_trigger_webhook",
            "teams_post_adaptive_card",
            "TEAMS_NOTIFY_CHANNEL",
            "snow_create_record",
            "snow_assign_ticket",
            "snow_post_comment",
            "snow_escalate_alert",
            "servicenow_update_case",
            "SERVICENOW_TRANSITION_STATE",
            "snow_edit_record",
            "snow_attach_file",
            "snow_closeout",
            "escalate_alert_to_servicenow",
            "escalate_to_servicenow_and_close_source",
            "sf_assign_owner",
            "salesforce_publish_comment",
            "sf_escalate_case",
        ] {
            assert!(is_forbidden_mutating_method(adhoc_mutating));
        }
    }

    #[test]
    fn catalog_rejects_mutating_or_destructive_tool_verbs() {
        for tool in READONLY_TOOL_CATALOG {
            assert!(
                !contains_mutating_verb_token(tool.name),
                "Read-only tool '{}' contains forbidden mutating token",
                tool.name
            );
        }
    }

    #[test]
    fn registry_fails_closed_on_unknown_case_variant_mutating_and_bad_args() {
        let reg = ReadOnlyToolRegistry::new();
        assert_eq!(reg.len(), 97);
        assert!(reg.authorize_tool("splunk_search").is_ok());
        assert!(reg.authorize_tool("grafana_loki_query").is_ok());
        assert!(reg.authorize_tool("grafana_promql_query").is_ok());

        // Unknown, case-variant, and padded names fail closed.
        assert!(matches!(
            reg.authorize_tool("unknown_tool"),
            Err(GuardError::UnknownTool(_))
        ));
        assert!(matches!(
            reg.authorize_tool("SPLUNK_SEARCH"),
            Err(GuardError::UnknownTool(_))
        ));
        assert!(matches!(
            reg.authorize_tool(" splunk_search "),
            Err(GuardError::UnknownTool(_))
        ));
        assert!(matches!(
            reg.authorize_tool(""),
            Err(GuardError::UnknownTool(_))
        ));

        // Mutating tools fail closed with ForbiddenMutatingTool (while read-only xMatters/Slack tools stay allowed).
        for ro_tool in [
            "xm_list_on_call",
            "slack_list_channels",
            "slack_read_channel_history",
            "slack_read_thread",
            "slack_lookup_user",
        ] {
            assert!(
                reg.authorize_tool(ro_tool).is_ok(),
                "Read-only tool '{ro_tool}' must stay authorized"
            );
        }
        for mutating in [
            "grafana_delete_dashboard",
            "GRAFANA_CREATE_SILENCE",
            "send_webhook_notification",
            "dispatch_webhook",
            "trigger_webhook",
            "test_webhook_target",
            "send_xmatters_notification",
            "trigger_xmatters_flow",
            "xmatters_create_incident",
            "xmatters_page_on_call",
            "xmatters_update_incident",
            "xmatters_terminate_event",
            "evaluate_notification_rules",
            "save_webhook_targets",
            "save_notification_rules",
            "webhook_send_alert",
            "webhooks_save",
            "xm_page_on_call",
            "xm_writeback",
            "webhook_escalate",
            "webhook_forward",
            "webhooks_broadcast",
            "xm_fire",
            "page_on_call_xmatters",
            "xmatters_add_timeline_entry",
            "xmatters_writeback_closeout",
            "send_slack_notification",
            "send_teams_notification",
            "send_test_notification",
            "slack_post_webhook",
            "teams_post_channel_message",
            "slack_send_alert",
            "teams_dispatch_card",
            "snow_create_incident",
            "snow_create_record",
            "snow_create_case",
            "snow_create_ritm",
            "snow_create_change_request",
            "snow_update_record",
            "snow_update_closeout",
            "snow_assign_record",
            "snow_assign_to_me",
            "snow_post_comment",
            "snow_post_work_note",
            "snow_upload_attachment",
            "snow_close_incident",
            "snow_delete_record",
            "servicenow_create_record",
            "servicenow_update_record",
            "servicenow_assign_to_me",
            "servicenow_refresh_hydration_cache",
            "sf_create_case",
            "sf_update_case",
            "sf_assign_case",
            "sf_add_case_comment",
            "salesforce_create_case",
        ] {
            assert!(
                is_forbidden_mutating_method(mutating),
                "is_forbidden_mutating_method must block '{mutating}'"
            );
            assert!(
                matches!(
                    reg.authorize_tool(mutating),
                    Err(GuardError::ForbiddenMutatingTool(_))
                ),
                "Expected ForbiddenMutatingTool for '{mutating}'"
            );
        }

        for snow_ro in [
            "snow_search_incidents",
            "snow_get_incident",
            "snow_lookup_ci",
            "snow_lookup_user",
            "snow_lookup_contacts",
            "snow_lookup_products",
            "snow_list_catalog_items",
            "snow_search_cases_ritms",
        ] {
            assert!(
                !is_forbidden_mutating_method(snow_ro),
                "Read-only SNOW tool '{snow_ro}' must not be blocked"
            );
            assert!(
                reg.authorize_tool(snow_ro).is_ok(),
                "Read-only SNOW tool '{snow_ro}' must stay authorized"
            );
        }

        // Arguments envelope checks.
        assert!(reg
            .validate_call("splunk_search", &json!({"query": "index=main"}))
            .is_ok());
        assert!(matches!(
            reg.validate_call("splunk_search", &Value::Null),
            Err(GuardError::InvalidArguments { .. })
        ));
        assert!(matches!(
            reg.validate_call("splunk_search", &json!([1, 2, 3])),
            Err(GuardError::InvalidArguments { .. })
        ));

        let small_reg = ReadOnlyToolRegistry::new().with_max_args_bytes(32);
        assert!(matches!(
            small_reg.validate_call("splunk_search", &json!({"query": "a".repeat(64)})),
            Err(GuardError::InvalidArguments { .. })
        ));

        // Subset registration fails closed on write/unknown tools.
        let subset = ReadOnlyToolRegistry::from_allowed([
            "splunk_search",
            "grafana_loki_query",
            "grafana_promql_query",
        ])
        .unwrap();
        assert_eq!(subset.len(), 3);
        assert!(subset.authorize_tool("splunk_search").is_ok());
        assert!(subset.authorize_tool("osint_lookup_ioc").is_err());
        assert!(ReadOnlyToolRegistry::from_allowed(["splunk_delete_index"]).is_err());
    }
}
