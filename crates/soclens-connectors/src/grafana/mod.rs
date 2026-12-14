//! Grafana (OSS, Enterprise, Cloud), Loki (LogQL), and Prometheus/Mimir (PromQL)
//! observability & alerting connector.
//!
//! - `GrafanaClient` is strictly read-only (HTTP `GET` only).
//! - `GrafanaQueueWriteback` is a separate analyst-only writeback struct for
//!   Alert Queue acknowledgement annotations and confirmed Alertmanager silences.

pub mod client;
mod client_queries;
pub mod dashboard;
pub mod instances;
#[cfg(any(test, feature = "test-fixtures"))]
pub mod mock_fixture;
pub mod models;
mod normalize;
pub mod notes;
pub mod query_guard;
pub mod writeback;

pub use client::GrafanaClient;
pub use dashboard::{
    build_grafana_dashboard_url, build_grafana_explore_url, extract_dashboard_detail,
    MAX_DASHBOARD_PANELS, MAX_DASHBOARD_PANEL_DEPTH,
};
pub use instances::{
    canonicalize_grafana_instances_json, grafana_instance_password_secret_key,
    grafana_instance_token_secret_key, resolve_grafana_instances, validate_grafana_instances_json,
    GrafanaInstanceMeta, MAX_GRAFANA_INSTANCES,
};
#[cfg(any(test, feature = "test-fixtures"))]
pub use mock_fixture::{MockGrafanaFixture, MockGrafanaState};
pub use models::{
    GrafanaActiveAlert, GrafanaAlertRule, GrafanaAnnotation, GrafanaAuthMode, GrafanaConfig,
    GrafanaDashboardDetail, GrafanaDashboardSummary, GrafanaDatasource, GrafanaPanelTarget,
    GrafanaSilence, GrafanaTemplateVar, LokiLogEntry, LokiQueryRequest, LokiQueryResult,
    PromBaselineComparison, PromQueryRequest, PromQueryResult, PromSeries, DEFAULT_INSTANCE_ID,
};
pub use query_guard::{
    validate_instance_slug, validate_loki_window, validate_org_id, validate_prom_range_window,
    validate_readonly_logql, validate_readonly_promql, validate_unix_secs, DEFAULT_LOKI_LIMIT,
    MAX_LOGQL_LEN, MAX_LOKI_LIMIT, MAX_LOKI_RANGE_SECS, MAX_PROMQL_LEN, MAX_PROM_POINTS,
    MAX_PROM_RANGE_SECS, MAX_UNIX_SECS,
};
pub use writeback::{GrafanaQueueWriteback, MAX_SILENCE_MINUTES, MIN_SILENCE_MINUTES};
