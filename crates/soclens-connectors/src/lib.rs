//! Outbound TLS 1.2+ SOC connectors (Splunk Core/ES, SentinelOne, Recorded Future,
//! Check Point Harmony Email, KnowBe4 PhishER/KMSAT, generic ingest) and 16 passive OSINT feeds.

pub mod checkpoint_email;
pub mod email_util;
pub mod eml_parser;
pub mod generic_ingest;
pub mod http_client;
pub mod knowbe4;
pub mod osint;
pub mod provider;
pub mod recorded_future;
pub mod sentinelone;
pub mod splunk;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConnectorError {
    #[error("Configuration missing: {0}")]
    NotConfigured(String),
    #[error("Read-only guardrail blocked query: {0}")]
    GuardBlocked(String),
    #[error("HTTP request failed: {0}")]
    Http(String),
    #[error("Upstream API error ({status}): {detail}")]
    Upstream { status: u16, detail: String },
}
