//! Replay orchestrator: timestamp rebasing, deterministic run IDs, pacing, and dry-run rendering.

use super::schema::{ReplayScenario, ReplaySchemaError, SinkTarget};
use super::sinks::{
    build_loki_payload, build_splunk_payload, LokiPushConfig, LokiPushEmitter, LokiPushPayload,
    SplunkHecConfig, SplunkHecEmitter, SplunkHecPayload,
};
use crate::transport::{HttpJsonTransport, ReqwestTransport};
use crate::ConnectorError;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReplayError {
    #[error(transparent)]
    Schema(#[from] ReplaySchemaError),
    #[error(transparent)]
    Connector(#[from] ConnectorError),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReplayPacing {
    #[default]
    Immediate,
    FixedIntervalMs(u64),
    TimeScaled {
        speed: f64,
        max_delay_ms: u64,
    },
}

#[derive(Debug, Clone)]
pub struct ReplayOptions {
    pub sink_filter: SinkTarget,
    pub anchor: DateTime<Utc>,
    pub seed: Option<String>,
    pub pacing: ReplayPacing,
    pub dry_run: bool,
    pub default_splunk_index: String,
    pub default_splunk_sourcetype: Option<String>,
}

impl Default for ReplayOptions {
    fn default() -> Self {
        Self {
            sink_filter: SinkTarget::Both,
            anchor: Utc::now(),
            seed: None,
            pacing: ReplayPacing::Immediate,
            dry_run: false,
            default_splunk_index: "main".to_owned(),
            default_splunk_sourcetype: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DryRunEventRender {
    pub event_index: usize,
    pub event_id: Option<String>,
    pub rebased_timestamp: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub splunk: Option<SplunkHecPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loki: Option<LokiPushPayload>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayRunReport {
    pub scenario_id: String,
    pub replay_run_id: String,
    pub anchor_timestamp: DateTime<Utc>,
    pub dry_run: bool,
    pub splunk_events_sent: usize,
    pub loki_events_sent: usize,
    pub rendered: Vec<DryRunEventRender>,
}

/// Deterministically generate a `replay_run_id` from scenario ID, anchor timestamp, and optional seed.
pub fn generate_replay_run_id(
    scenario_id: &str,
    anchor: DateTime<Utc>,
    seed: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(scenario_id.as_bytes());
    hasher.update(b"|" as &[u8]);
    hasher.update(anchor.timestamp_millis().to_le_bytes());
    hasher.update(b"|" as &[u8]);
    hasher.update(seed.unwrap_or("").as_bytes());
    let digest = hasher.finalize();
    let hex_str = hex::encode(&digest[..8]);
    format!("run-{hex_str}")
}

/// Shift a relative offset in milliseconds onto the replay window anchor.
pub fn rebase_timestamp_ms(anchor: DateTime<Utc>, offset_ms: i64) -> DateTime<Utc> {
    anchor + ChronoDuration::milliseconds(offset_ms)
}

fn compute_pace_delay(
    pacing: ReplayPacing,
    prev_offset_ms: Option<i64>,
    curr_offset_ms: i64,
) -> Duration {
    match pacing {
        ReplayPacing::Immediate => Duration::ZERO,
        ReplayPacing::FixedIntervalMs(ms) => {
            if prev_offset_ms.is_some() && ms > 0 {
                Duration::from_millis(ms)
            } else {
                Duration::ZERO
            }
        }
        ReplayPacing::TimeScaled {
            speed,
            max_delay_ms,
        } => {
            let Some(prev) = prev_offset_ms else {
                return Duration::ZERO;
            };
            let delta = curr_offset_ms.saturating_sub(prev).max(0) as f64;
            let factor = if speed.is_finite() && speed > 0.0 {
                speed
            } else {
                1.0
            };
            let scaled_ms = (delta / factor).round().clamp(0.0, max_delay_ms as f64) as u64;
            Duration::from_millis(scaled_ms)
        }
    }
}

/// Execute or dry-run a validated scenario against configured Splunk/Loki emitters.
pub async fn execute_replay<S: HttpJsonTransport, L: HttpJsonTransport>(
    scenario: &ReplayScenario,
    opts: &ReplayOptions,
    splunk: Option<&SplunkHecEmitter<S>>,
    loki: Option<&LokiPushEmitter<L>>,
) -> Result<ReplayRunReport, ReplayError> {
    scenario.validate()?;
    let replay_run_id =
        generate_replay_run_id(&scenario.scenario_id, opts.anchor, opts.seed.as_deref());
    let mut rendered = Vec::with_capacity(scenario.events.len());
    let mut splunk_sent = 0usize;
    let mut loki_sent = 0usize;
    let mut prev_offset: Option<i64> = None;

    for (idx, ev) in scenario.events.iter().enumerate() {
        let delay = compute_pace_delay(opts.pacing, prev_offset, ev.offset_ms);
        if !opts.dry_run && !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        prev_offset = Some(ev.offset_ms);

        let ts = rebase_timestamp_ms(opts.anchor, ev.offset_ms);
        let send_splunk = opts.sink_filter.includes_splunk() && ev.target.includes_splunk();
        let send_loki = opts.sink_filter.includes_loki() && ev.target.includes_loki();

        let splunk_payload = if send_splunk {
            let idx_name = splunk
                .map(|s| s.config().index.as_str())
                .unwrap_or(opts.default_splunk_index.as_str());
            let st_name = splunk
                .and_then(|s| s.config().default_sourcetype.as_deref())
                .or(opts.default_splunk_sourcetype.as_deref());
            let p = build_splunk_payload(scenario, ev, ts, &replay_run_id, idx_name, st_name);
            if !opts.dry_run {
                let emitter = splunk.ok_or_else(|| {
                    ConnectorError::NotConfigured("Splunk HEC emitter is not configured".into())
                })?;
                emitter.emit(&p).await?;
                splunk_sent += 1;
            }
            Some(p)
        } else {
            None
        };

        let loki_payload = if send_loki {
            let p = build_loki_payload(scenario, ev, ts, &replay_run_id);
            if !opts.dry_run {
                let emitter = loki.ok_or_else(|| {
                    ConnectorError::NotConfigured("Loki Push emitter is not configured".into())
                })?;
                emitter.emit(&p).await?;
                loki_sent += 1;
            }
            Some(p)
        } else {
            None
        };

        rendered.push(DryRunEventRender {
            event_index: idx,
            event_id: ev.id.clone(),
            rebased_timestamp: ts,
            splunk: splunk_payload,
            loki: loki_payload,
        });
    }

    Ok(ReplayRunReport {
        scenario_id: scenario.scenario_id.clone(),
        replay_run_id,
        anchor_timestamp: opts.anchor,
        dry_run: opts.dry_run,
        splunk_events_sent: splunk_sent,
        loki_events_sent: loki_sent,
        rendered,
    })
}

/// Convenience helper for CLI dry-run without requiring live sink environment variables.
pub fn dry_run_scenario(
    scenario: &ReplayScenario,
    opts: &ReplayOptions,
) -> Result<ReplayRunReport, ReplayError> {
    scenario.validate()?;
    let mut dry_opts = opts.clone();
    dry_opts.dry_run = true;
    let replay_run_id = generate_replay_run_id(
        &scenario.scenario_id,
        dry_opts.anchor,
        dry_opts.seed.as_deref(),
    );
    let mut rendered = Vec::with_capacity(scenario.events.len());
    for (idx, ev) in scenario.events.iter().enumerate() {
        let ts = rebase_timestamp_ms(dry_opts.anchor, ev.offset_ms);
        let send_splunk = dry_opts.sink_filter.includes_splunk() && ev.target.includes_splunk();
        let send_loki = dry_opts.sink_filter.includes_loki() && ev.target.includes_loki();
        rendered.push(DryRunEventRender {
            event_index: idx,
            event_id: ev.id.clone(),
            rebased_timestamp: ts,
            splunk: send_splunk.then(|| {
                build_splunk_payload(
                    scenario,
                    ev,
                    ts,
                    &replay_run_id,
                    &dry_opts.default_splunk_index,
                    dry_opts.default_splunk_sourcetype.as_deref(),
                )
            }),
            loki: send_loki.then(|| build_loki_payload(scenario, ev, ts, &replay_run_id)),
        });
    }
    Ok(ReplayRunReport {
        scenario_id: scenario.scenario_id.clone(),
        replay_run_id,
        anchor_timestamp: dry_opts.anchor,
        dry_run: true,
        splunk_events_sent: 0,
        loki_events_sent: 0,
        rendered,
    })
}

/// Run health checks against configured Splunk HEC and/or Loki sinks from environment.
pub async fn health_check_from_env(sink_filter: SinkTarget) -> Result<Vec<String>, ReplayError> {
    let mut statuses = Vec::new();
    if sink_filter.includes_splunk() {
        let cfg = SplunkHecConfig::from_env()?;
        let emitter: SplunkHecEmitter<ReqwestTransport> = SplunkHecEmitter::new(cfg)?;
        statuses.push(emitter.health_check().await?);
    }
    if sink_filter.includes_loki() {
        let cfg = LokiPushConfig::from_env()?;
        let emitter: LokiPushEmitter<ReqwestTransport> = LokiPushEmitter::new(cfg)?;
        statuses.push(emitter.health_check().await?);
    }
    Ok(statuses)
}
