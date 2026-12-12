//! Dual-sink telemetry emitters for Splunk HEC and Loki HTTP Push API.

use super::schema::{
    ReplayScenario, ScenarioEvent, LAB_ISOLATION_LABEL_KEY, LAB_ISOLATION_LABEL_VALUE,
};
use crate::http_client::validate_outbound_url;
use crate::transport::{HttpJsonTransport, ReqwestTransport, TransportBody, TransportRequest};
use crate::ConnectorError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use soclens_core::redaction::redact_secrets;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;
use zeroize::Zeroizing;

const DEFAULT_SPLUNK_INDEX: &str = "main";
const DEFAULT_TIMEOUT_SECS: u64 = 15;
const DEFAULT_MAX_RETRIES: usize = 2;
const DEFAULT_RETRY_BACKOFF_MS: u64 = 150;

#[derive(Clone)]
pub struct SplunkHecConfig {
    pub base_url: String,
    pub token: Zeroizing<String>,
    pub index: String,
    pub default_sourcetype: Option<String>,
    pub ca_bundle: Option<String>,
    pub timeout_secs: u64,
    pub max_retries: usize,
    pub retry_backoff_ms: u64,
}

impl fmt::Debug for SplunkHecConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SplunkHecConfig")
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .field("index", &self.index)
            .field("default_sourcetype", &self.default_sourcetype)
            .field("ca_bundle", &self.ca_bundle)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl SplunkHecConfig {
    /// Load Splunk HEC configuration strictly from environment variables.
    pub fn from_env() -> Result<Self, ConnectorError> {
        let base_url = env_non_empty("SOCLENS_SPLUNK_HEC_URL").ok_or_else(|| {
            ConnectorError::NotConfigured("SOCLENS_SPLUNK_HEC_URL is not set".into())
        })?;
        let token = env_non_empty("SOCLENS_SPLUNK_HEC_TOKEN").ok_or_else(|| {
            ConnectorError::NotConfigured("SOCLENS_SPLUNK_HEC_TOKEN is not set".into())
        })?;
        let index = env_non_empty("SOCLENS_SPLUNK_HEC_INDEX")
            .unwrap_or_else(|| DEFAULT_SPLUNK_INDEX.to_owned());
        let default_sourcetype = env_non_empty("SOCLENS_SPLUNK_HEC_SOURCETYPE");
        let ca_bundle = env_non_empty("SOCLENS_SPLUNK_CA_BUNDLE");
        let cfg = Self {
            base_url,
            token: Zeroizing::new(token),
            index,
            default_sourcetype,
            ca_bundle,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_backoff_ms: DEFAULT_RETRY_BACKOFF_MS,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConnectorError> {
        validate_outbound_url(&self.base_url)?;
        if self.token.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Splunk HEC token cannot be empty".into(),
            ));
        }
        if self.index.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Splunk HEC index cannot be empty".into(),
            ));
        }
        Ok(())
    }

    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: true,
            ca_bundle: self.ca_bundle.clone(),
            https_proxy: None,
            timeout_secs: self.timeout_secs,
            allow_loopback_http: true,
        }
    }
}

#[derive(Clone)]
pub struct LokiPushConfig {
    pub base_url: String,
    pub tenant_id: Option<String>,
    pub bearer_token: Option<Zeroizing<String>>,
    pub ca_bundle: Option<String>,
    pub timeout_secs: u64,
    pub max_retries: usize,
    pub retry_backoff_ms: u64,
}

impl fmt::Debug for LokiPushConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LokiPushConfig")
            .field("base_url", &self.base_url)
            .field("tenant_id", &self.tenant_id)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("ca_bundle", &self.ca_bundle)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl LokiPushConfig {
    /// Load Loki HTTP Push configuration strictly from environment variables.
    pub fn from_env() -> Result<Self, ConnectorError> {
        let base_url = env_non_empty("SOCLENS_LOKI_URL")
            .ok_or_else(|| ConnectorError::NotConfigured("SOCLENS_LOKI_URL is not set".into()))?;
        let tenant_id = env_non_empty("SOCLENS_LOKI_TENANT_ID");
        let bearer_token = env_non_empty("SOCLENS_LOKI_BEARER_TOKEN").map(Zeroizing::new);
        let ca_bundle = env_non_empty("SOCLENS_LOKI_CA_BUNDLE");
        let cfg = Self {
            base_url,
            tenant_id,
            bearer_token,
            ca_bundle,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_backoff_ms: DEFAULT_RETRY_BACKOFF_MS,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConnectorError> {
        validate_outbound_url(&self.base_url)?;
        Ok(())
    }

    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: true,
            ca_bundle: self.ca_bundle.clone(),
            https_proxy: None,
            timeout_secs: self.timeout_secs,
            allow_loopback_http: true,
        }
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SplunkHecPayload {
    pub time: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sourcetype: Option<String>,
    pub index: String,
    pub fields: BTreeMap<String, String>,
    pub event: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LokiStream {
    pub stream: BTreeMap<String, String>,
    pub values: Vec<[String; 2]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LokiPushPayload {
    pub streams: Vec<LokiStream>,
}

/// Build a Splunk HEC event payload with mandatory purple-team isolation fields.
pub fn build_splunk_payload(
    scenario: &ReplayScenario,
    event: &ScenarioEvent,
    rebased_ts: DateTime<Utc>,
    replay_run_id: &str,
    default_index: &str,
    default_sourcetype: Option<&str>,
) -> SplunkHecPayload {
    let mut fields = BTreeMap::new();
    for (k, v) in &event.labels {
        fields.insert(k.clone(), v.clone());
    }
    fields.insert(
        LAB_ISOLATION_LABEL_KEY.to_owned(),
        LAB_ISOLATION_LABEL_VALUE.to_owned(),
    );
    fields.insert("replay_run_id".to_owned(), replay_run_id.to_owned());
    fields.insert("scenario_id".to_owned(), scenario.scenario_id.clone());

    let time = (rebased_ts.timestamp_millis() as f64) / 1000.0;
    SplunkHecPayload {
        time,
        host: event.host.clone(),
        source: event.source.clone(),
        sourcetype: event
            .sourcetype
            .clone()
            .or_else(|| default_sourcetype.map(str::to_owned)),
        index: event
            .index
            .clone()
            .unwrap_or_else(|| default_index.to_owned()),
        fields,
        event: event.payload.clone(),
    }
}

/// Build a Loki `/loki/api/v1/push` payload enforcing mandatory isolation stream labels.
pub fn build_loki_payload(
    scenario: &ReplayScenario,
    event: &ScenarioEvent,
    rebased_ts: DateTime<Utc>,
    replay_run_id: &str,
) -> LokiPushPayload {
    let mut stream = BTreeMap::new();
    for (k, v) in &event.labels {
        stream.insert(k.clone(), v.clone());
    }
    if let Some(src) = &event.source {
        stream
            .entry("source".to_owned())
            .or_insert_with(|| src.clone());
    }
    if let Some(host) = &event.host {
        stream
            .entry("host".to_owned())
            .or_insert_with(|| host.clone());
    }
    // Enforce isolation labels last so scenario/event labels can never override them.
    stream.insert(
        LAB_ISOLATION_LABEL_KEY.to_owned(),
        LAB_ISOLATION_LABEL_VALUE.to_owned(),
    );
    stream.insert("replay_run_id".to_owned(), replay_run_id.to_owned());
    stream.insert("scenario_id".to_owned(), scenario.scenario_id.clone());

    let nanos = rebased_ts
        .timestamp_nanos_opt()
        .unwrap_or_else(|| rebased_ts.timestamp_millis().saturating_mul(1_000_000));
    let line = match &event.payload {
        Value::String(s) => s.clone(),
        other => {
            let mut obj = Map::new();
            obj.insert("payload".to_owned(), other.clone());
            obj.insert("replay_run_id".to_owned(), json!(replay_run_id));
            obj.insert("scenario_id".to_owned(), json!(scenario.scenario_id));
            Value::Object(obj).to_string()
        }
    };

    LokiPushPayload {
        streams: vec![LokiStream {
            stream,
            values: vec![[nanos.to_string(), line]],
        }],
    }
}

pub struct SplunkHecEmitter<T: HttpJsonTransport = ReqwestTransport> {
    config: SplunkHecConfig,
    transport: T,
}

impl SplunkHecEmitter<ReqwestTransport> {
    pub fn new(config: SplunkHecConfig) -> Result<Self, ConnectorError> {
        config.validate()?;
        let transport = config.transport();
        Ok(Self { config, transport })
    }
}

impl<T: HttpJsonTransport> SplunkHecEmitter<T> {
    pub fn with_transport(config: SplunkHecConfig, transport: T) -> Result<Self, ConnectorError> {
        config.validate()?;
        Ok(Self { config, transport })
    }

    pub fn config(&self) -> &SplunkHecConfig {
        &self.config
    }

    pub async fn emit(&self, payload: &SplunkHecPayload) -> Result<(), ConnectorError> {
        let url = format!(
            "{}/services/collector/event",
            self.config.base_url.trim_end_matches('/')
        );
        let body = serde_json::to_value(payload)
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        let auth_hdr = format!("Splunk {}", self.config.token.as_str().trim());
        send_with_retry(
            &self.transport,
            self.config.max_retries,
            self.config.retry_backoff_ms,
            || {
                TransportRequest::post(&url)
                    .header("Authorization", &auth_hdr)
                    .header("Content-Type", "application/json")
                    .with_json_body(body.clone())
            },
        )
        .await
    }

    pub async fn health_check(&self) -> Result<String, ConnectorError> {
        let url = format!(
            "{}/services/collector/health",
            self.config.base_url.trim_end_matches('/')
        );
        let auth_hdr = format!("Splunk {}", self.config.token.as_str().trim());
        let req = TransportRequest::get(&url).header("Authorization", &auth_hdr);
        let resp = self.transport.execute(req).await?.ensure_success()?;
        Ok(format!(
            "Splunk HEC healthy (status {}): {}",
            resp.status,
            resp.body.trim()
        ))
    }
}

#[derive(Clone)]
pub struct SplunkRestReceiverConfig {
    pub base_url: String,
    pub token: Zeroizing<String>,
    pub index: String,
    pub sourcetype: String,
    pub source: String,
    pub ca_bundle: Option<String>,
    pub timeout_secs: u64,
    pub max_retries: usize,
    pub retry_backoff_ms: u64,
}

impl fmt::Debug for SplunkRestReceiverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SplunkRestReceiverConfig")
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .field("index", &self.index)
            .field("sourcetype", &self.sourcetype)
            .field("source", &self.source)
            .field("ca_bundle", &self.ca_bundle)
            .finish()
    }
}

impl SplunkRestReceiverConfig {
    pub fn from_env() -> Result<Self, ConnectorError> {
        let base_url = env_non_empty("SOCLENS_SPLUNK_URL")
            .or_else(|| env_non_empty("SPLUNK_URL"))
            .unwrap_or_else(|| "https://127.0.0.1:8089".to_owned());
        let token = env_non_empty("SOCLENS_SPLUNK_TOKEN")
            .or_else(|| env_non_empty("SPLUNK_TOKEN"))
            .ok_or_else(|| {
                ConnectorError::NotConfigured("SOCLENS_SPLUNK_TOKEN is not set".into())
            })?;
        let index = env_non_empty("SOCLENS_SPLUNK_INDEX").unwrap_or_else(|| "main".to_owned());
        let sourcetype = env_non_empty("SOCLENS_SPLUNK_SOURCETYPE")
            .unwrap_or_else(|| "soclens:purple_team".to_owned());
        let ca_bundle =
            env_non_empty("SOCLENS_SPLUNK_CA_BUNDLE").or_else(|| env_non_empty("SPLUNK_CA_BUNDLE"));
        let cfg = Self {
            base_url,
            token: Zeroizing::new(token),
            index,
            sourcetype,
            source: "soclens_purple_team_replay".to_owned(),
            ca_bundle,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_backoff_ms: DEFAULT_RETRY_BACKOFF_MS,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConnectorError> {
        validate_outbound_url(&self.base_url)?;
        if self.token.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Splunk REST token cannot be empty".into(),
            ));
        }
        if self.index.trim().is_empty() {
            return Err(ConnectorError::NotConfigured(
                "Splunk REST index cannot be empty".into(),
            ));
        }
        Ok(())
    }

    pub fn transport(&self) -> ReqwestTransport {
        ReqwestTransport {
            verify_ssl: true,
            ca_bundle: self.ca_bundle.clone(),
            https_proxy: None,
            timeout_secs: self.timeout_secs,
            allow_loopback_http: false,
        }
    }
}

pub struct SplunkRestEmitter<T: HttpJsonTransport = ReqwestTransport> {
    config: SplunkRestReceiverConfig,
    transport: T,
}

impl SplunkRestEmitter<ReqwestTransport> {
    pub fn new(config: SplunkRestReceiverConfig) -> Result<Self, ConnectorError> {
        config.validate()?;
        let transport = config.transport();
        Ok(Self { config, transport })
    }
}

impl<T: HttpJsonTransport> SplunkRestEmitter<T> {
    pub fn with_transport(
        config: SplunkRestReceiverConfig,
        transport: T,
    ) -> Result<Self, ConnectorError> {
        config.validate()?;
        Ok(Self { config, transport })
    }

    pub async fn emit_scenario_event(
        &self,
        scenario: &ReplayScenario,
        event: &ScenarioEvent,
        rebased_ts: DateTime<Utc>,
        replay_run_id: &str,
        tenant_id: &str,
    ) -> Result<(), ConnectorError> {
        let index = event
            .index
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.config.index);
        let sourcetype = event
            .sourcetype
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.config.sourcetype);
        let enc =
            |v: &str| url::form_urlencoded::byte_serialize(v.trim().as_bytes()).collect::<String>();
        let host_q = event
            .host
            .as_deref()
            .filter(|h| !h.trim().is_empty())
            .map(|h| format!("&host={}", enc(h)))
            .unwrap_or_default();
        let url = format!(
            "{}/services/receivers/simple?index={}&sourcetype={}&source={}{}",
            self.config.base_url.trim_end_matches('/'),
            enc(index),
            enc(sourcetype),
            enc(&self.config.source),
            host_q
        );
        let body = json!({
            "timestamp": rebased_ts.to_rfc3339(),
            "lab": LAB_ISOLATION_LABEL_VALUE,
            "tenant": tenant_id,
            "replay_run_id": replay_run_id,
            "scenario_id": scenario.scenario_id,
            "scenario_title": scenario.title,
            "category": scenario.category,
            "host": event.host,
            "source": event.source,
            "labels": event.labels,
            "payload": event.payload,
        });
        let auth_hdr = format!("Bearer {}", self.config.token.as_str().trim());
        send_with_retry(
            &self.transport,
            self.config.max_retries,
            self.config.retry_backoff_ms,
            || {
                TransportRequest::post(&url)
                    .header("Authorization", &auth_hdr)
                    .header("Content-Type", "application/json")
                    .with_json_body(body.clone())
            },
        )
        .await
    }

    pub async fn health_check(&self) -> Result<String, ConnectorError> {
        let url = format!(
            "{}/services/server/info?output_mode=json",
            self.config.base_url.trim_end_matches('/')
        );
        let auth_hdr = format!("Bearer {}", self.config.token.as_str().trim());
        let req = TransportRequest::get(&url).header("Authorization", &auth_hdr);
        let resp = self.transport.execute(req).await?.ensure_success()?;
        Ok(format!("Splunk REST healthy (status {})", resp.status))
    }
}

pub struct LokiPushEmitter<T: HttpJsonTransport = ReqwestTransport> {
    config: LokiPushConfig,
    transport: T,
}

impl LokiPushEmitter<ReqwestTransport> {
    pub fn new(config: LokiPushConfig) -> Result<Self, ConnectorError> {
        config.validate()?;
        let transport = config.transport();
        Ok(Self { config, transport })
    }
}

impl<T: HttpJsonTransport> LokiPushEmitter<T> {
    pub fn with_transport(config: LokiPushConfig, transport: T) -> Result<Self, ConnectorError> {
        config.validate()?;
        Ok(Self { config, transport })
    }

    pub fn config(&self) -> &LokiPushConfig {
        &self.config
    }

    pub async fn emit(&self, payload: &LokiPushPayload) -> Result<(), ConnectorError> {
        enforce_loki_isolation(payload)?;
        let url = format!(
            "{}/loki/api/v1/push",
            self.config.base_url.trim_end_matches('/')
        );
        let body = serde_json::to_value(payload)
            .map_err(|e| ConnectorError::Http(redact_secrets(&e.to_string())))?;
        send_with_retry(
            &self.transport,
            self.config.max_retries,
            self.config.retry_backoff_ms,
            || {
                let mut req = TransportRequest::post(&url)
                    .header("Content-Type", "application/json")
                    .with_json_body(body.clone());
                if let Some(tid) = &self.config.tenant_id {
                    req = req.header("X-Scope-OrgID", tid);
                }
                if let Some(tok) = &self.config.bearer_token {
                    req = req.header("Authorization", format!("Bearer {}", tok.as_str().trim()));
                }
                req
            },
        )
        .await
    }

    pub async fn health_check(&self) -> Result<String, ConnectorError> {
        let url = format!("{}/ready", self.config.base_url.trim_end_matches('/'));
        let mut req = TransportRequest::get(&url);
        if let Some(tid) = &self.config.tenant_id {
            req = req.header("X-Scope-OrgID", tid);
        }
        if let Some(tok) = &self.config.bearer_token {
            req = req.header("Authorization", format!("Bearer {}", tok.as_str().trim()));
        }
        let resp = self.transport.execute(req).await?.ensure_success()?;
        Ok(format!(
            "Loki healthy (status {}): {}",
            resp.status,
            resp.body.trim()
        ))
    }
}

fn enforce_loki_isolation(payload: &LokiPushPayload) -> Result<(), ConnectorError> {
    for (idx, stream) in payload.streams.iter().enumerate() {
        if stream
            .stream
            .get(LAB_ISOLATION_LABEL_KEY)
            .map(String::as_str)
            != Some(LAB_ISOLATION_LABEL_VALUE)
        {
            return Err(ConnectorError::GuardBlocked(format!(
                "Loki stream[{idx}] missing mandatory {LAB_ISOLATION_LABEL_KEY}=\"{LAB_ISOLATION_LABEL_VALUE}\" isolation label"
            )));
        }
        for required in ["replay_run_id", "scenario_id"] {
            if stream
                .stream
                .get(required)
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Loki stream[{idx}] missing mandatory '{required}' isolation label"
                )));
            }
        }
    }
    Ok(())
}

trait TransportRequestExt {
    fn with_json_body(self, body: Value) -> Self;
}

impl TransportRequestExt for TransportRequest {
    fn with_json_body(mut self, body: Value) -> Self {
        self.body = Some(TransportBody::Json(body));
        self
    }
}

async fn send_with_retry<T, F>(
    transport: &T,
    max_retries: usize,
    base_backoff_ms: u64,
    make_req: F,
) -> Result<(), ConnectorError>
where
    T: HttpJsonTransport,
    F: Fn() -> TransportRequest,
{
    let mut attempt = 0usize;
    loop {
        let res = transport.execute(make_req()).await;
        let mapped = match res {
            Ok(resp) => resp.ensure_success().map(|_| ()),
            Err(e) => Err(e),
        };
        match mapped {
            Ok(()) => return Ok(()),
            Err(e) if attempt < max_retries && is_retryable(&e) => {
                attempt += 1;
                if base_backoff_ms > 0 {
                    let delay = base_backoff_ms.saturating_mul(1u64 << (attempt - 1).min(4));
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
            Err(e) => return Err(e),
        }
    }
}

fn is_retryable(err: &ConnectorError) -> bool {
    match err {
        ConnectorError::Http(_) => true,
        ConnectorError::Upstream { status, .. } => *status == 429 || *status >= 500,
        ConnectorError::NotConfigured(_) | ConnectorError::GuardBlocked(_) => false,
    }
}
