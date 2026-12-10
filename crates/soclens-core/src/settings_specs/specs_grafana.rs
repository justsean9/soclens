use super::{auto_learn, choice, enabled_flag, secret, text, url, verify_ssl, SettingSpec};

const GRAFANA_AUTH_MODES: &[&str] = &["bearer", "basic"];

/// Grafana Alerting, Loki, and Prometheus/Mimir integration settings.
pub(super) const GRAFANA_SETTING_SPECS: &[SettingSpec] = &[
    url(
        "grafana_base_url",
        "grafana",
        "Grafana Base URL",
        "",
        "Primary Grafana instance base URL (OSS, Enterprise, or Grafana Cloud).",
    ),
    choice(
        "grafana_auth_mode",
        "grafana",
        "Grafana Auth Mode",
        "bearer",
        "Authentication mode for Grafana HTTP APIs (Service Account Bearer token or HTTP Basic).",
        GRAFANA_AUTH_MODES,
    ),
    secret(
        "grafana_api_token",
        "grafana",
        "Grafana Service Account Token",
        "Grafana Service Account Bearer token (glsa_...) for the primary instance.",
    ),
    text(
        "grafana_username",
        "grafana",
        "Grafana Username",
        "",
        "Username for HTTP Basic authentication when auth mode is basic.",
    ),
    secret(
        "grafana_password",
        "grafana",
        "Grafana Password",
        "Password for HTTP Basic authentication when auth mode is basic.",
    ),
    text(
        "grafana_org_id",
        "grafana",
        "Grafana Org ID",
        "",
        "Optional numeric X-Grafana-Org-Id header for multi-org Grafana deployments.",
    ),
    text(
        "grafana_default_loki_uid",
        "grafana",
        "Default Loki Datasource UID",
        "",
        "Optional default Loki datasource UID (auto-discovered when omitted).",
    ),
    text(
        "grafana_default_prom_uid",
        "grafana",
        "Default Prometheus / Mimir Datasource UID",
        "",
        "Optional default Prometheus or Mimir datasource UID (auto-discovered when omitted).",
    ),
    url(
        "grafana_loki_direct_url",
        "grafana",
        "Direct Loki Base URL (Optional)",
        "",
        "Optional direct Loki HTTP API base URL bypassing Grafana datasource proxy.",
    ),
    text(
        "grafana_instances_json",
        "grafana",
        "Additional Grafana Instances (JSON Metadata)",
        "",
        "Non-secret JSON array of additional Grafana instance metadata; secrets are stored separately under grafana_instance_<id>_api_token and grafana_instance_<id>_password.",
    ),
    verify_ssl(
        "grafana_verify_ssl",
        "grafana",
        "Grafana SSL Verification",
    ),
    enabled_flag(
        "grafana_enabled",
        "grafana",
        "Enable Grafana Connector",
    ),
    auto_learn(
        "auto_grafana_learning_enabled",
        "grafana",
        "Auto-Learn from Grafana",
    ),
];
