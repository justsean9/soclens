//! Strictly read-only Loki (LogQL) and Prometheus/Mimir (PromQL) query methods on `GrafanaClient`.
//!
//! SECURITY INVARIANT: Exclusively delegates to `GrafanaClient::get_json` (HTTP `GET` only).

use super::client::GrafanaClient;
use super::dashboard::build_grafana_explore_url;
use super::models::{
    GrafanaDatasource, LokiQueryRequest, LokiQueryResult, PromQueryRequest, PromQueryResult,
};
use super::normalize::{compute_baseline_comparison, parse_loki_streams, parse_prom_series};
use super::query_guard::{
    validate_loki_window, validate_prom_range_window, validate_readonly_logql,
    validate_readonly_promql, validate_unix_secs, DEFAULT_LOKI_LIMIT, MAX_PROM_RANGE_SECS,
};
use crate::http_client::validate_and_encode_path_segment;
use crate::transport::HttpJsonTransport;
use crate::ConnectorError;
use chrono::Utc;
use serde_json::Value;
use url::Url;

type Res<T> = Result<T, ConnectorError>;
type Tx<'a> = &'a dyn HttpJsonTransport;

const MAX_LABELS_RETURNED: usize = 500;

fn same_origin(a: &str, b: &str) -> bool {
    let (Ok(ua), Ok(ub)) = (Url::parse(a), Url::parse(b)) else {
        return false;
    };
    ua.scheme() == ub.scheme()
        && ua.host_str() == ub.host_str()
        && ua.port_or_known_default() == ub.port_or_known_default()
}

impl GrafanaClient {
    async fn resolve_datasource_uid(
        &self,
        explicit: Option<&str>,
        configured_default: &str,
        accepted_types: &[&str],
        label: &str,
        tx: Tx<'_>,
    ) -> Res<String> {
        if let Some(u) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            validate_and_encode_path_segment(u)?;
            return Ok(u.to_string());
        }
        let def = configured_default.trim();
        if !def.is_empty() {
            validate_and_encode_path_segment(def)?;
            return Ok(def.to_string());
        }
        let ds_list = self.list_datasources_with_transport(tx).await?;
        let matches = |d: &&GrafanaDatasource| {
            accepted_types
                .iter()
                .any(|t| d.ds_type.eq_ignore_ascii_case(t))
                && !d.uid.is_empty()
        };
        let picked = ds_list
            .iter()
            .filter(matches)
            .find(|d| d.is_default)
            .or_else(|| ds_list.iter().find(matches));
        match picked {
            Some(ds) => {
                validate_and_encode_path_segment(&ds.uid)?;
                Ok(ds.uid.clone())
            }
            None => Err(ConnectorError::NotConfigured(format!(
                "No {label} datasource configured or discovered in Grafana."
            ))),
        }
    }

    async fn resolve_loki_endpoint(
        &self,
        explicit_uid: Option<&str>,
        tx: Tx<'_>,
    ) -> Res<(String, String, bool)> {
        let base = self.config.normalized_base_url()?;
        if let Some(uid) = explicit_uid.map(str::trim).filter(|s| !s.is_empty()) {
            let enc = validate_and_encode_path_segment(uid)?;
            return Ok((
                format!("{base}/api/datasources/proxy/uid/{enc}"),
                uid.to_string(),
                true,
            ));
        }
        if let Some(direct) = self.config.normalized_loki_direct_url()? {
            let attach_auth = same_origin(&base, &direct);
            let ds_uid = if !self.config.default_loki_uid.trim().is_empty() {
                self.config.default_loki_uid.trim().to_string()
            } else {
                "loki".to_string()
            };
            return Ok((direct, ds_uid, attach_auth));
        }
        let uid = self
            .resolve_datasource_uid(None, &self.config.default_loki_uid, &["loki"], "Loki", tx)
            .await?;
        let enc = validate_and_encode_path_segment(&uid)?;
        Ok((format!("{base}/api/datasources/proxy/uid/{enc}"), uid, true))
    }

    pub async fn query_loki(&self, req: &LokiQueryRequest) -> Res<LokiQueryResult> {
        self.query_loki_with_transport(req, &self.transport()).await
    }

    pub async fn query_loki_with_transport(
        &self,
        req: &LokiQueryRequest,
        tx: Tx<'_>,
    ) -> Res<LokiQueryResult> {
        let clean_query = validate_readonly_logql(&req.query)?;
        let now_secs = Utc::now().timestamp();
        let end_secs = validate_unix_secs(req.end_secs.unwrap_or(now_secs), "Loki end_secs")?;
        let lookback_secs = (req.lookback_minutes.unwrap_or(60).clamp(1, 7 * 24 * 60) as i64) * 60;
        let start_secs = validate_unix_secs(
            req.start_secs
                .unwrap_or_else(|| end_secs.saturating_sub(lookback_secs)),
            "Loki start_secs",
        )?;
        let start_ns = start_secs
            .checked_mul(1_000_000_000)
            .ok_or_else(|| ConnectorError::GuardBlocked("Loki start timestamp overflow.".into()))?;
        let end_ns = end_secs
            .checked_mul(1_000_000_000)
            .ok_or_else(|| ConnectorError::GuardBlocked("Loki end timestamp overflow.".into()))?;
        let (valid_start_ns, valid_end_ns, valid_limit) =
            validate_loki_window(start_ns, end_ns, req.limit.unwrap_or(DEFAULT_LOKI_LIMIT))?;
        let direction = match req.direction.as_deref().map(str::trim) {
            Some("forward") => "forward",
            Some("backward") | Some("") | None => "backward",
            Some(other) => {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Invalid Loki direction '{other}'; expected 'forward' or 'backward'."
                )));
            }
        };

        let base = self.config.normalized_base_url()?;
        let (prefix, ds_uid, attach_auth) = self
            .resolve_loki_endpoint(req.datasource_uid.as_deref(), tx)
            .await?;
        let params = vec![
            ("query".into(), clean_query.clone()),
            ("start".into(), valid_start_ns.to_string()),
            ("end".into(), valid_end_ns.to_string()),
            ("limit".into(), valid_limit.to_string()),
            ("direction".into(), direction.into()),
        ];
        let val = self
            .get_json(
                tx,
                format!("{prefix}/loki/api/v1/query_range"),
                params,
                attach_auth,
            )
            .await?;
        let result_type = val
            .pointer("/data/resultType")
            .and_then(Value::as_str)
            .unwrap_or("streams")
            .to_string();
        let arr = val
            .pointer("/data/result")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let scrub = |s: &str| self.scrub(s);
        let (entries, metrics, total_entries, truncated) = if result_type == "streams" {
            let (e, total, trunc) = parse_loki_streams(arr, valid_limit, &scrub);
            (e, Vec::new(), total, trunc)
        } else {
            let (series, total, trunc) = parse_prom_series(arr, &scrub);
            (Vec::new(), series, total, trunc)
        };
        let explore_url = build_grafana_explore_url(
            &base,
            &ds_uid,
            &clean_query,
            self.config.org_id_opt(),
            start_secs.checked_mul(1000),
            end_secs.checked_mul(1000),
        )
        .unwrap_or_default();

        Ok(LokiQueryResult {
            query: clean_query,
            datasource_uid: ds_uid,
            result_type,
            total_entries,
            truncated,
            entries,
            metrics,
            explore_url,
        })
    }

    pub async fn loki_labels(
        &self,
        datasource_uid: Option<&str>,
        label_name: Option<&str>,
        start_secs: Option<i64>,
        end_secs: Option<i64>,
    ) -> Res<Vec<String>> {
        self.loki_labels_with_transport(
            datasource_uid,
            label_name,
            start_secs,
            end_secs,
            &self.transport(),
        )
        .await
    }

    pub async fn loki_labels_with_transport(
        &self,
        datasource_uid: Option<&str>,
        label_name: Option<&str>,
        start_secs: Option<i64>,
        end_secs: Option<i64>,
        tx: Tx<'_>,
    ) -> Res<Vec<String>> {
        let (prefix, _, attach_auth) = self.resolve_loki_endpoint(datasource_uid, tx).await?;
        let url = match label_name.map(str::trim).filter(|s| !s.is_empty()) {
            Some(name) => format!(
                "{prefix}/loki/api/v1/label/{}/values",
                validate_and_encode_path_segment(name)?
            ),
            None => format!("{prefix}/loki/api/v1/labels"),
        };
        let mut params = Vec::new();
        if let (Some(s), Some(e)) = (start_secs, end_secs) {
            let s = validate_unix_secs(s, "Loki label start_secs")?;
            let e = validate_unix_secs(e, "Loki label end_secs")?;
            let s_ns = s.checked_mul(1_000_000_000).ok_or_else(|| {
                ConnectorError::GuardBlocked("Loki label start timestamp overflow.".into())
            })?;
            let e_ns = e.checked_mul(1_000_000_000).ok_or_else(|| {
                ConnectorError::GuardBlocked("Loki label end timestamp overflow.".into())
            })?;
            validate_loki_window(s_ns, e_ns, DEFAULT_LOKI_LIMIT)?;
            params.push(("start".into(), s_ns.to_string()));
            params.push(("end".into(), e_ns.to_string()));
        }
        let val = self.get_json(tx, url, params, attach_auth).await?;
        Ok(self.parse_label_array(&val))
    }

    pub async fn query_promql(&self, req: &PromQueryRequest) -> Res<PromQueryResult> {
        self.query_promql_with_transport(req, &self.transport())
            .await
    }

    pub async fn query_promql_with_transport(
        &self,
        req: &PromQueryRequest,
        tx: Tx<'_>,
    ) -> Res<PromQueryResult> {
        let clean_query = validate_readonly_promql(&req.query)?;
        let now_secs = Utc::now().timestamp();
        let end_secs = validate_unix_secs(req.end_secs.unwrap_or(now_secs), "Prometheus end_secs")?;
        let lookback_secs = (req.lookback_minutes.unwrap_or(60).clamp(1, 30 * 24 * 60) as i64) * 60;
        let start_secs = validate_unix_secs(
            req.start_secs
                .unwrap_or_else(|| end_secs.saturating_sub(lookback_secs)),
            "Prometheus start_secs",
        )?;

        let range_bounds = if req.range_query {
            let span = end_secs.checked_sub(start_secs).ok_or_else(|| {
                ConnectorError::GuardBlocked("Prometheus time window overflow.".into())
            })?;
            if span <= 0 {
                return Err(ConnectorError::GuardBlocked(
                    "Prometheus time window requires end_secs > start_secs.".into(),
                ));
            }
            let step_in = match req.step_secs {
                Some(s) => i64::try_from(s).unwrap_or(i64::MAX),
                None => (span / 200).max(15),
            };
            Some(validate_prom_range_window(start_secs, end_secs, step_in)?)
        } else {
            None
        };

        if let Some(offset) = req.baseline_offset_secs {
            if offset == 0 || offset > MAX_PROM_RANGE_SECS as u64 {
                return Err(ConnectorError::GuardBlocked(
                    "PromQL baseline_offset_secs must be between 1 and 2592000 (30 days).".into(),
                ));
            }
        }

        let base = self.config.normalized_base_url()?;
        let ds_uid = self
            .resolve_datasource_uid(
                req.datasource_uid.as_deref(),
                &self.config.default_prom_uid,
                &["prometheus", "mimir", "thanos"],
                "Prometheus/Mimir",
                tx,
            )
            .await?;
        let proxy_base = format!(
            "{base}/api/datasources/proxy/uid/{}",
            validate_and_encode_path_segment(&ds_uid)?
        );

        let (val, from_ms, to_ms) = if let Some((s, e, step)) = range_bounds {
            let params = vec![
                ("query".into(), clean_query.clone()),
                ("start".into(), s.to_string()),
                ("end".into(), e.to_string()),
                ("step".into(), step.to_string()),
            ];
            let v = self
                .get_json(tx, format!("{proxy_base}/api/v1/query_range"), params, true)
                .await?;
            (v, s.checked_mul(1000), e.checked_mul(1000))
        } else {
            let mut params = vec![("query".into(), clean_query.clone())];
            if req.end_secs.is_some() {
                params.push(("time".into(), end_secs.to_string()));
            }
            let v = self
                .get_json(tx, format!("{proxy_base}/api/v1/query"), params, true)
                .await?;
            (v, start_secs.checked_mul(1000), end_secs.checked_mul(1000))
        };

        let result_type = val
            .pointer("/data/resultType")
            .and_then(Value::as_str)
            .unwrap_or("vector")
            .to_string();
        let arr = val
            .pointer("/data/result")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let scrub = |s: &str| self.scrub(s);
        let (series, total_series, truncated) = parse_prom_series(arr, &scrub);

        let baseline = if let Some(offset) = req.baseline_offset_secs {
            let off_i64 = i64::try_from(offset).map_err(|_| {
                ConnectorError::GuardBlocked("PromQL baseline_offset_secs overflow.".into())
            })?;
            let base_val = if let Some((s, e, step)) = range_bounds {
                let bs = validate_unix_secs(
                    s.checked_sub(off_i64).ok_or_else(|| {
                        ConnectorError::GuardBlocked("PromQL baseline start underflow.".into())
                    })?,
                    "Prometheus baseline start_secs",
                )?;
                let be = validate_unix_secs(
                    e.checked_sub(off_i64).ok_or_else(|| {
                        ConnectorError::GuardBlocked("PromQL baseline end underflow.".into())
                    })?,
                    "Prometheus baseline end_secs",
                )?;
                let params = vec![
                    ("query".into(), clean_query.clone()),
                    ("start".into(), bs.to_string()),
                    ("end".into(), be.to_string()),
                    ("step".into(), step.to_string()),
                ];
                self.get_json(tx, format!("{proxy_base}/api/v1/query_range"), params, true)
                    .await?
            } else {
                let bt = validate_unix_secs(
                    end_secs.checked_sub(off_i64).ok_or_else(|| {
                        ConnectorError::GuardBlocked("PromQL baseline time underflow.".into())
                    })?,
                    "Prometheus baseline time",
                )?;
                let params = vec![
                    ("query".into(), clean_query.clone()),
                    ("time".into(), bt.to_string()),
                ];
                self.get_json(tx, format!("{proxy_base}/api/v1/query"), params, true)
                    .await?
            };
            let base_arr = base_val
                .pointer("/data/result")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let (base_series, _, _) = parse_prom_series(base_arr, &scrub);
            Some(compute_baseline_comparison(offset, &series, &base_series))
        } else {
            None
        };

        let explore_url = build_grafana_explore_url(
            &base,
            &ds_uid,
            &clean_query,
            self.config.org_id_opt(),
            from_ms,
            to_ms,
        )
        .unwrap_or_default();

        Ok(PromQueryResult {
            query: clean_query,
            datasource_uid: ds_uid,
            result_type,
            total_series,
            truncated,
            series,
            baseline,
            explore_url,
        })
    }

    pub async fn promql_labels(
        &self,
        datasource_uid: Option<&str>,
        label_name: Option<&str>,
        start_secs: Option<i64>,
        end_secs: Option<i64>,
    ) -> Res<Vec<String>> {
        self.promql_labels_with_transport(
            datasource_uid,
            label_name,
            start_secs,
            end_secs,
            &self.transport(),
        )
        .await
    }

    pub async fn promql_labels_with_transport(
        &self,
        datasource_uid: Option<&str>,
        label_name: Option<&str>,
        start_secs: Option<i64>,
        end_secs: Option<i64>,
        tx: Tx<'_>,
    ) -> Res<Vec<String>> {
        let base = self.config.normalized_base_url()?;
        let ds_uid = self
            .resolve_datasource_uid(
                datasource_uid,
                &self.config.default_prom_uid,
                &["prometheus", "mimir", "thanos"],
                "Prometheus/Mimir",
                tx,
            )
            .await?;
        let proxy = format!(
            "{base}/api/datasources/proxy/uid/{}",
            validate_and_encode_path_segment(&ds_uid)?
        );
        let url = match label_name.map(str::trim).filter(|s| !s.is_empty()) {
            Some(name) => format!(
                "{proxy}/api/v1/label/{}/values",
                validate_and_encode_path_segment(name)?
            ),
            None => format!("{proxy}/api/v1/labels"),
        };
        let mut params = Vec::new();
        if let (Some(s), Some(e)) = (start_secs, end_secs) {
            let s = validate_unix_secs(s, "Prometheus label start_secs")?;
            let e = validate_unix_secs(e, "Prometheus label end_secs")?;
            let span = e.checked_sub(s).ok_or_else(|| {
                ConnectorError::GuardBlocked("Prometheus label window overflow.".into())
            })?;
            if span <= 0 || span > MAX_PROM_RANGE_SECS {
                return Err(ConnectorError::GuardBlocked(
                    "Prometheus label window must be positive and <= 30 days.".into(),
                ));
            }
            params.push(("start".into(), s.to_string()));
            params.push(("end".into(), e.to_string()));
        }
        let val = self.get_json(tx, url, params, true).await?;
        Ok(self.parse_label_array(&val))
    }

    fn parse_label_array(&self, val: &Value) -> Vec<String> {
        val.get("data")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|s| self.scrub(s.trim()))
            .filter(|s| !s.is_empty())
            .take(MAX_LABELS_RETURNED)
            .collect()
    }
}
