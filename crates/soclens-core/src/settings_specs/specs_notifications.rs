use super::{choice, enabled_flag, secret, text, url, verify_ssl, SettingSpec};

const TEAMS_DELIVERY_MODES: &[&str] = &["workflow_webhook", "legacy_connector", "graph_api"];

/// Outbound Slack multi-target and Microsoft Teams notification settings (Issue #14).
/// Strictly one-way outbound HTTPS delivery; zero inbound listeners or callbacks.
pub(super) const NOTIFICATION_SETTING_SPECS: &[SettingSpec] = &[
    text(
        "slack_targets_json",
        "slack",
        "Additional Slack Notification Targets (JSON Metadata)",
        "",
        "Non-secret JSON array of named Slack targets; secrets live under slack_target_<slug>_webhook_url and slack_target_<slug>_bot_token.",
    ),
    choice(
        "teams_delivery_mode",
        "teams",
        "Microsoft Teams Delivery Mode",
        "workflow_webhook",
        "Outbound delivery mode: Power Automate Workflow Webhook, Legacy O365 Connector, or Microsoft Graph Channel API.",
        TEAMS_DELIVERY_MODES,
    ),
    secret(
        "teams_webhook_url",
        "teams",
        "Microsoft Teams Webhook URL",
        "Power Automate / Teams Workflow HTTP trigger URL or legacy connector webhook URL (treated as secret).",
    ),
    url(
        "teams_graph_base_url",
        "teams",
        "Microsoft Graph API Base URL",
        "https://graph.microsoft.com/v1.0",
        "Base URL for optional Microsoft Graph Channel Messages API.",
    ),
    secret(
        "teams_graph_access_token",
        "teams",
        "Microsoft Graph Bearer Token",
        "Optional Entra ID / Microsoft Graph OAuth2 Bearer token for posting channel messages.",
    ),
    text(
        "teams_team_id",
        "teams",
        "Microsoft Teams Team ID",
        "",
        "Default Microsoft Teams Team ID (GUID) for Graph API channel notifications.",
    ),
    text(
        "teams_channel_id",
        "teams",
        "Microsoft Teams Channel ID",
        "",
        "Default Microsoft Teams Channel ID (e.g. 19:...@thread.tacv2) for Graph API channel notifications.",
    ),
    text(
        "teams_targets_json",
        "teams",
        "Additional Microsoft Teams Targets (JSON Metadata)",
        "",
        "Non-secret JSON array of named Teams targets; secrets live under teams_target_<slug>_webhook_url and teams_target_<slug>_graph_token.",
    ),
    text(
        "notification_routing_rules_json",
        "teams",
        "Policy-Gated Notification Routing Rules (JSON)",
        "",
        "Optional opt-in, off-by-default JSON array of alert notification routing rules with source/tenant/severity filters and cooldown_secs.",
    ),
    verify_ssl(
        "teams_verify_ssl",
        "teams",
        "Microsoft Teams SSL Verification",
    ),
    enabled_flag(
        "teams_enabled",
        "teams",
        "Enable Microsoft Teams Notifications",
    ),
];
