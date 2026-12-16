use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

fn normalize_source_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum AlertSource {
    // Original 5 built-in SOC connectors
    SplunkEs,
    SentinelOne,
    RecordedFuture,
    CheckpointHarmonyEmail,
    KnowBe4Phisher,
    // Full-featured company trio (3)
    ServiceNow,
    XMatters,
    Slack,
    // Free-testable Top-25 integrations (10)
    Wazuh,
    ElasticSecurity,
    OpenSearchSiem,
    Misp,
    OpenCti,
    DfirIris,
    JiraCloud,
    Okta,
    Cloudflare,
    GitHubSecurity,
    Grafana,
    // Commercial Top-25 integrations (7)
    CrowdStrike,
    MicrosoftDefenderXdr,
    MicrosoftSentinel,
    CortexXdr,
    Wiz,
    TenableVm,
    ProofpointTap,
    // Synthetic / custom sources
    #[default]
    Demo,
    Custom(String),
}

impl AlertSource {
    pub fn as_str(&self) -> &str {
        match self {
            Self::SplunkEs => "splunk_es",
            Self::SentinelOne => "sentinel_one",
            Self::RecordedFuture => "recorded_future",
            Self::CheckpointHarmonyEmail => "checkpoint_harmony_email",
            Self::KnowBe4Phisher => "knowbe4_phisher",
            Self::ServiceNow => "servicenow",
            Self::XMatters => "xmatters",
            Self::Slack => "slack",
            Self::Wazuh => "wazuh",
            Self::ElasticSecurity => "elastic_security",
            Self::OpenSearchSiem => "opensearch_siem",
            Self::Misp => "misp",
            Self::OpenCti => "opencti",
            Self::DfirIris => "dfir_iris",
            Self::JiraCloud => "jira_cloud",
            Self::Okta => "okta",
            Self::Cloudflare => "cloudflare",
            Self::GitHubSecurity => "github_security",
            Self::Grafana => "grafana",
            Self::CrowdStrike => "crowdstrike",
            Self::MicrosoftDefenderXdr => "ms_defender_xdr",
            Self::MicrosoftSentinel => "ms_sentinel",
            Self::CortexXdr => "cortex_xdr",
            Self::Wiz => "wiz",
            Self::TenableVm => "tenable_vm",
            Self::ProofpointTap => "proofpoint_tap",
            Self::Demo => "demo",
            Self::Custom(s) => s.as_str(),
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        let norm = normalize_source_id(s);
        match norm.as_str() {
            "splunk_es" | "splunk" | "es" => Self::SplunkEs,
            "sentinel_one" | "sentinelone" | "s1" => Self::SentinelOne,
            "recorded_future" | "recordedfuture" | "rf" => Self::RecordedFuture,
            "checkpoint_harmony_email" | "checkpoint_email" | "harmony_email" | "avanan" => {
                Self::CheckpointHarmonyEmail
            }
            "knowbe4_phisher" | "knowbe4" | "phisher" | "kb4" => Self::KnowBe4Phisher,
            "servicenow" | "service_now" | "snow" | "sn_si_incident" => Self::ServiceNow,
            "xmatters" | "x_matters" | "xm" => Self::XMatters,
            "slack" | "slack_web_api" => Self::Slack,
            "wazuh" | "wazuh_siem" => Self::Wazuh,
            "elastic_security" | "elastic" | "elasticsearch_security" | "kibana_security" => {
                Self::ElasticSecurity
            }
            "opensearch_siem" | "opensearch" | "opensearch_security_analytics" => {
                Self::OpenSearchSiem
            }
            "misp" => Self::Misp,
            "opencti" | "open_cti" => Self::OpenCti,
            "dfir_iris" | "iris" => Self::DfirIris,
            "jira_cloud" | "jira" => Self::JiraCloud,
            "okta" | "okta_oie" => Self::Okta,
            "cloudflare" | "cloudflare_waf" => Self::Cloudflare,
            "github_security" | "github" | "ghas" => Self::GitHubSecurity,
            "grafana" | "grafana_alerting" | "grafana_alerts" | "grafana_loki"
            | "grafana_prometheus" | "grafana_mimir" => Self::Grafana,
            "crowdstrike" | "crowdstrike_falcon" | "falcon" => Self::CrowdStrike,
            "ms_defender_xdr"
            | "microsoft_defender_xdr"
            | "defender_xdr"
            | "ms_defender"
            | "mde" => Self::MicrosoftDefenderXdr,
            "ms_sentinel" | "microsoft_sentinel" | "azure_sentinel" | "sentinel" => {
                Self::MicrosoftSentinel
            }
            "cortex_xdr" | "palo_alto_cortex_xdr" => Self::CortexXdr,
            "wiz" | "wiz_cnapp" => Self::Wiz,
            "tenable_vm" | "tenable" | "tenable_io" => Self::TenableVm,
            "proofpoint_tap" | "proofpoint" => Self::ProofpointTap,
            "demo" => Self::Demo,
            "" => Self::Custom("custom".to_string()),
            _ => Self::Custom(norm),
        }
    }

    pub fn custom(id: impl AsRef<str>) -> Self {
        Self::from_str_lossy(id.as_ref())
    }

    pub fn is_builtin(&self) -> bool {
        !matches!(self, Self::Custom(_))
    }

    pub fn default_display_label(&self) -> String {
        match self {
            Self::SplunkEs => "Splunk ES".to_string(),
            Self::SentinelOne => "SentinelOne".to_string(),
            Self::RecordedFuture => "Recorded Future".to_string(),
            Self::CheckpointHarmonyEmail => "Check Point Email".to_string(),
            Self::KnowBe4Phisher => "KnowBe4 PhishER".to_string(),
            Self::ServiceNow => "ServiceNow".to_string(),
            Self::XMatters => "xMatters".to_string(),
            Self::Slack => "Slack".to_string(),
            Self::Wazuh => "Wazuh".to_string(),
            Self::ElasticSecurity => "Elastic Security".to_string(),
            Self::OpenSearchSiem => "OpenSearch Security Analytics".to_string(),
            Self::Misp => "MISP".to_string(),
            Self::OpenCti => "OpenCTI".to_string(),
            Self::DfirIris => "DFIR-IRIS".to_string(),
            Self::JiraCloud => "Jira Cloud".to_string(),
            Self::Okta => "Okta".to_string(),
            Self::Cloudflare => "Cloudflare".to_string(),
            Self::GitHubSecurity => "GitHub Security".to_string(),
            Self::Grafana => "Grafana".to_string(),
            Self::CrowdStrike => "CrowdStrike Falcon".to_string(),
            Self::MicrosoftDefenderXdr => "Microsoft Defender XDR".to_string(),
            Self::MicrosoftSentinel => "Microsoft Sentinel".to_string(),
            Self::CortexXdr => "Cortex XDR".to_string(),
            Self::Wiz => "Wiz".to_string(),
            Self::TenableVm => "Tenable VM".to_string(),
            Self::ProofpointTap => "Proofpoint TAP".to_string(),
            Self::Demo => "Demo".to_string(),
            Self::Custom(id) => {
                let words: Vec<String> = id
                    .split('_')
                    .filter(|w| !w.is_empty())
                    .map(|w| {
                        let mut chars = w.chars();
                        match chars.next() {
                            Some(first) => {
                                format!("{}{}", first.to_ascii_uppercase(), chars.as_str())
                            }
                            None => String::new(),
                        }
                    })
                    .collect();
                if words.is_empty() {
                    "Custom Source".to_string()
                } else {
                    words.join(" ")
                }
            }
        }
    }

    pub fn default_category(&self) -> &'static str {
        match self {
            Self::SplunkEs
            | Self::Wazuh
            | Self::ElasticSecurity
            | Self::OpenSearchSiem
            | Self::MicrosoftSentinel => "siem",
            Self::SentinelOne
            | Self::CrowdStrike
            | Self::MicrosoftDefenderXdr
            | Self::CortexXdr => "edr",
            Self::RecordedFuture | Self::Misp | Self::OpenCti => "threat_intel",
            Self::CheckpointHarmonyEmail | Self::KnowBe4Phisher | Self::ProofpointTap => {
                "email_security"
            }
            Self::ServiceNow | Self::JiraCloud => "itsm",
            Self::XMatters | Self::DfirIris => "incident_response",
            Self::Slack => "collaboration",
            Self::Okta => "identity",
            Self::Cloudflare => "network_edge",
            Self::GitHubSecurity => "appsec",
            Self::Grafana => "observability",
            Self::Wiz => "cloud",
            Self::TenableVm => "vuln_mgmt",
            Self::Demo => "demo",
            Self::Custom(_) => "custom",
        }
    }
}

impl fmt::Display for AlertSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for AlertSource {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AlertSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_str_lossy(&raw))
    }
}
