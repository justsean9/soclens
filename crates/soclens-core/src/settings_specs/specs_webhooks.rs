use super::{enabled_flag, text, verify_ssl, SettingSpec};

/// Outbound Webhooks & Notification Routing settings (multi-target xMatters & generic HTTP webhooks).
pub(super) const WEBHOOK_SETTING_SPECS: &[SettingSpec] = &[
    enabled_flag(
        "webhooks_enabled",
        "webhooks",
        "Enable Outbound Webhooks",
    ),
    text(
        "webhook_targets_json",
        "webhooks",
        "Outbound Webhook Targets (JSON Metadata)",
        "",
        "Non-secret JSON array of configured xMatters and generic outbound webhook targets; secrets are stored separately in the encrypted vault under webhook_target_<id>_{auth_token,password,signing_secret,url}.",
    ),
    text(
        "webhook_rules_json",
        "webhooks",
        "Policy-Gated Notification Rules (JSON)",
        "",
        "Opt-in admin-controlled JSON array of automatic notification routing rules (disabled by default; gated by Emergency AI Kill Switch and cooldown throttling).",
    ),
    verify_ssl(
        "webhooks_verify_ssl",
        "webhooks",
        "Outbound Webhooks SSL Verification",
    ),
];
