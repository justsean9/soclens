//! Grafana dashboard JSON extraction (with bounded panel recursion) and
//! trusted deep-link URL builders for Dashboards and Explore.

use super::models::{GrafanaDashboardDetail, GrafanaPanelTarget, GrafanaTemplateVar};
use super::query_guard::validate_org_id;
use crate::event_links::validate_event_deep_link;
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::ConnectorError;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use url::form_urlencoded;

pub const MAX_DASHBOARD_PANEL_DEPTH: usize = 16;
pub const MAX_DASHBOARD_PANELS: usize = 250;
const MAX_VAR_NAME_LEN: usize = 64;
const MAX_VAR_VALUE_LEN: usize = 512;
const MAX_EXPLORE_EXPR_LEN: usize = 4096;

fn validate_trusted_base(base_url: &str) -> Result<String, ConnectorError> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ConnectorError::NotConfigured(
            "Grafana base URL is not configured.".into(),
        ));
    }
    let parsed = validate_outbound_url(trimmed)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Grafana base URL must not contain embedded credentials.".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Grafana base URL must not contain query or fragment components.".into(),
        ));
    }
    validate_event_deep_link(trimmed)?;
    Ok(trimmed.to_string())
}

fn validate_var_name(name: &str) -> Result<&str, ConnectorError> {
    let s = name.trim();
    if s.is_empty()
        || s.len() > MAX_VAR_NAME_LEN
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(ConnectorError::GuardBlocked(
            "Grafana dashboard template variable name must match [A-Za-z0-9_.-]{1,64}.".into(),
        ));
    }
    Ok(s)
}

/// Build a verified Grafana dashboard deep-link strictly from a trusted configured `base_url`.
pub fn build_grafana_dashboard_url(
    base_url: &str,
    dashboard_uid: &str,
    org_id: Option<&str>,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
    vars: &[(String, String)],
) -> Result<String, ConnectorError> {
    let base = validate_trusted_base(base_url)?;
    let encoded_uid = validate_and_encode_path_segment(dashboard_uid)?;
    let valid_org = match org_id {
        Some(raw) => validate_org_id(raw)?,
        None => None,
    };

    let mut params: Vec<(String, String)> = Vec::new();
    if let Some(org) = valid_org {
        params.push(("orgId".into(), org));
    }
    if let Some(from) = from_ms {
        params.push(("from".into(), from.to_string()));
    }
    if let Some(to) = to_ms {
        params.push(("to".into(), to.to_string()));
    }
    for (name, value) in vars {
        let clean_name = validate_var_name(name)?;
        if value.len() > MAX_VAR_VALUE_LEN || value.chars().any(char::is_control) {
            return Err(ConnectorError::GuardBlocked(
                "Grafana dashboard variable value is too long or contains control characters."
                    .into(),
            ));
        }
        params.push((format!("var-{clean_name}"), value.clone()));
    }

    let url = if params.is_empty() {
        format!("{base}/d/{encoded_uid}")
    } else {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &params {
            ser.append_pair(k, v);
        }
        format!("{base}/d/{encoded_uid}?{}", ser.finish())
    };
    validate_event_deep_link(&url)
}

/// Build a verified Grafana Explore deep-link strictly from a trusted configured `base_url`.
pub fn build_grafana_explore_url(
    base_url: &str,
    datasource_uid: &str,
    expr: &str,
    org_id: Option<&str>,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
) -> Result<String, ConnectorError> {
    let base = validate_trusted_base(base_url)?;
    let clean_ds_uid = datasource_uid.trim();
    validate_and_encode_path_segment(clean_ds_uid)?;
    let clean_expr = expr.trim();
    if clean_expr.is_empty()
        || clean_expr.len() > MAX_EXPLORE_EXPR_LEN
        || clean_expr
            .chars()
            .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        return Err(ConnectorError::GuardBlocked(
            "Grafana Explore expression is empty, too long, or contains control characters.".into(),
        ));
    }
    let valid_org = match org_id {
        Some(raw) => validate_org_id(raw)?,
        None => None,
    };

    let from_str = from_ms
        .map(|v| v.to_string())
        .unwrap_or_else(|| "now-1h".to_string());
    let to_str = to_ms
        .map(|v| v.to_string())
        .unwrap_or_else(|| "now".to_string());
    let panes = json!({
        "a": {
            "datasource": clean_ds_uid,
            "queries": [{ "refId": "A", "expr": clean_expr }],
            "range": { "from": from_str, "to": to_str }
        }
    })
    .to_string();

    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("schemaVersion", "1");
    if let Some(org) = valid_org {
        ser.append_pair("orgId", &org);
    }
    ser.append_pair("panes", &panes);
    let url = format!("{base}/explore?{}", ser.finish());
    validate_event_deep_link(&url)
}

fn str_field(obj: &Value, key: &str, scrub: &dyn Fn(&str) -> String) -> String {
    obj.get(key)
        .and_then(Value::as_str)
        .map(|s| scrub(s.trim()))
        .unwrap_or_default()
}

fn parse_datasource_ref(val: Option<&Value>, scrub: &dyn Fn(&str) -> String) -> (String, String) {
    let Some(v) = val else {
        return (String::new(), String::new());
    };
    if let Some(s) = v.as_str() {
        return (scrub(s.trim()), String::new());
    }
    let uid = str_field(v, "uid", scrub);
    let ds_type = str_field(v, "type", scrub);
    (uid, ds_type)
}

fn extract_target_expr(target: &Value, scrub: &dyn Fn(&str) -> String) -> String {
    for key in ["expr", "rawSql", "query"] {
        if let Some(s) = target.get(key).and_then(Value::as_str) {
            let t = s.trim();
            if !t.is_empty() {
                return scrub(t);
            }
        }
    }
    String::new()
}

fn walk_panels(
    panels: &[Value],
    depth: usize,
    scrub: &dyn Fn(&str) -> String,
    out: &mut Vec<GrafanaPanelTarget>,
) {
    if depth > MAX_DASHBOARD_PANEL_DEPTH || out.len() >= MAX_DASHBOARD_PANELS {
        return;
    }
    for panel in panels {
        if out.len() >= MAX_DASHBOARD_PANELS {
            break;
        }
        let panel_id = panel.get("id").and_then(Value::as_u64);
        let panel_title = str_field(panel, "title", scrub);
        let panel_type = str_field(panel, "type", scrub);
        let (panel_ds_uid, panel_ds_type) = parse_datasource_ref(panel.get("datasource"), scrub);

        if let Some(targets) = panel.get("targets").and_then(Value::as_array) {
            for target in targets {
                if out.len() >= MAX_DASHBOARD_PANELS {
                    break;
                }
                let (t_uid, t_type) = parse_datasource_ref(target.get("datasource"), scrub);
                let ds_uid = if t_uid.is_empty() {
                    panel_ds_uid.clone()
                } else {
                    t_uid
                };
                let ds_type = if t_type.is_empty() {
                    panel_ds_type.clone()
                } else {
                    t_type
                };
                out.push(GrafanaPanelTarget {
                    panel_id,
                    panel_title: panel_title.clone(),
                    panel_type: panel_type.clone(),
                    datasource_uid: ds_uid,
                    datasource_type: ds_type,
                    ref_id: str_field(target, "refId", scrub),
                    expr: extract_target_expr(target, scrub),
                    legend_format: str_field(target, "legendFormat", scrub),
                });
            }
        }

        if let Some(nested) = panel.get("panels").and_then(Value::as_array) {
            walk_panels(nested, depth + 1, scrub, out);
        }
    }
}

fn extract_template_vars(
    dashboard: &Value,
    scrub: &dyn Fn(&str) -> String,
) -> Vec<GrafanaTemplateVar> {
    let Some(list) = dashboard
        .pointer("/templating/list")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    list.iter()
        .take(64)
        .map(|item| {
            let current = item
                .pointer("/current/text")
                .or_else(|| item.pointer("/current/value"))
                .map(|v| match v {
                    Value::String(s) => scrub(s.trim()),
                    Value::Array(arr) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|s| scrub(s.trim()))
                        .collect::<Vec<_>>()
                        .join(","),
                    other => scrub(&other.to_string()),
                })
                .unwrap_or_default();
            let query = match item.get("query") {
                Some(Value::String(s)) => scrub(s.trim()),
                Some(Value::Object(map)) => map
                    .get("query")
                    .and_then(Value::as_str)
                    .map(|s| scrub(s.trim()))
                    .unwrap_or_default(),
                _ => String::new(),
            };
            GrafanaTemplateVar {
                name: str_field(item, "name", scrub),
                label: str_field(item, "label", scrub),
                var_type: str_field(item, "type", scrub),
                current,
                query,
            }
        })
        .collect()
}

/// Extract structured dashboard detail (recursing nested row panels up to depth 16,
/// templating variables, and a trusted deep-link built strictly from `base_url`).
pub fn extract_dashboard_detail(
    raw: &Value,
    base_url: &str,
    org_id: Option<&str>,
) -> GrafanaDashboardDetail {
    extract_dashboard_detail_with_scrubber(raw, base_url, org_id, &redact_secrets)
}

pub(super) fn extract_dashboard_detail_with_scrubber(
    raw: &Value,
    base_url: &str,
    org_id: Option<&str>,
    scrub: &dyn Fn(&str) -> String,
) -> GrafanaDashboardDetail {
    let meta = raw.get("meta");
    let dash = raw.get("dashboard").unwrap_or(raw);
    let uid = str_field(dash, "uid", scrub);
    let title = str_field(dash, "title", scrub);
    let description = str_field(dash, "description", scrub);
    let folder_uid = meta
        .map(|m| str_field(m, "folderUid", scrub))
        .unwrap_or_default();
    let folder_title = meta
        .map(|m| str_field(m, "folderTitle", scrub))
        .unwrap_or_default();
    let tags = dash
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| scrub(s.trim()))
                .filter(|s| !s.is_empty())
                .take(32)
                .collect()
        })
        .unwrap_or_default();

    let mut panels = Vec::new();
    if let Some(root_panels) = dash.get("panels").and_then(Value::as_array) {
        walk_panels(root_panels, 0, scrub, &mut panels);
    }
    let template_vars = extract_template_vars(dash, scrub);
    let dashboard_url = if !uid.is_empty() {
        build_grafana_dashboard_url(base_url, &uid, org_id, None, None, &[]).unwrap_or_default()
    } else {
        String::new()
    };

    GrafanaDashboardDetail {
        uid,
        title,
        description,
        folder_uid,
        folder_title,
        tags,
        panels,
        template_vars,
        dashboard_url,
    }
}
