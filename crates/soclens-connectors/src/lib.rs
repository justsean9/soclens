//! Outbound TLS 1.2+ SOC connectors (Splunk Core/ES, SentinelOne, Recorded Future,
//! Check Point Harmony Email, KnowBe4 PhishER/KMSAT, generic ingest) and 16 passive OSINT feeds.

pub mod adaptive_search;
pub mod checkpoint_email;
pub mod cloudflare;
pub mod containment_guard;
pub mod cortex_xdr;
pub mod crowdstrike;
pub mod dfir_iris;
pub mod dfir_iris_notes;
pub mod elastic_notes;
pub mod elastic_security;
pub mod email_util;
pub mod eml_parser;
pub mod event_links;
pub mod generic_ingest;
pub mod github_security;
pub mod grafana;
pub mod http_client;
pub mod http_guards;
pub mod jira;
pub mod knowbe4;
pub mod kql_guard;
pub mod misp;
pub mod misp_notes;
pub mod ms_defender_xdr;
pub mod ms_sentinel;
pub mod okta;
pub mod opencti;
pub mod opencti_notes;
pub mod opensearch_siem;
pub mod osint;
pub mod proofpoint_tap;
pub mod provider;
pub mod recorded_future;
pub mod replay;
pub mod salesforce;
pub mod sentinelone;
pub mod servicenow;
pub mod sigma_validation;
pub mod slack;
pub mod splunk;
pub(crate) mod target_json_guard;
pub mod teams;
pub mod tenable;
pub mod transport;
pub mod user_directory;
pub mod wazuh;
pub mod webhooks;
pub mod wiz;
pub mod xmatters;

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

impl From<soclens_guards::GuardError> for ConnectorError {
    fn from(err: soclens_guards::GuardError) -> Self {
        match err {
            soclens_guards::GuardError::QueryBlocked(msg) => ConnectorError::GuardBlocked(msg),
            other => ConnectorError::GuardBlocked(other.to_string()),
        }
    }
}
