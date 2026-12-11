//! Versioned Purple-Team scenario & ground-truth schema with JSON/YAML parsing and validation.

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;
use thiserror::Error;
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::{Yaml, YamlLoader};

pub const SCENARIO_SCHEMA_VERSION: &str = "1.0";
pub const MAX_SCENARIO_EVENTS: usize = 10_000;
pub const MAX_SCENARIO_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_YAML_DEPTH: usize = 32;
pub const MAX_OFFSET_MS: i64 = 86_400_000;
pub const LAB_ISOLATION_LABEL_KEY: &str = "lab";
pub const LAB_ISOLATION_LABEL_VALUE: &str = "purple-team";

#[derive(Debug, Error)]
pub enum ReplaySchemaError {
    #[error("Scenario file exceeds {MAX_SCENARIO_BYTES} byte limit ({0} bytes)")]
    TooLarge(usize),
    #[error("I/O error reading scenario '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("Invalid JSON scenario: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Invalid YAML scenario: {0}")]
    Yaml(String),
    #[error("Scenario validation failed: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioCategory {
    AtomicRedTeam,
    WindowsSysmon,
    EdrDetection,
    CloudAudit,
    BenignDecoy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkTarget {
    Splunk,
    Loki,
    Both,
}

impl SinkTarget {
    pub fn includes_splunk(self) -> bool {
        matches!(self, Self::Splunk | Self::Both)
    }

    pub fn includes_loki(self) -> bool {
        matches!(self, Self::Loki | Self::Both)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedVerdict {
    Malicious,
    Suspicious,
    Benign,
    FalsePositive,
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExpectedEntity {
    Typed { kind: String, value: String },
    Raw(String),
}

impl ExpectedEntity {
    pub fn value_str(&self) -> &str {
        match self {
            Self::Typed { value, .. } => value.as_str(),
            Self::Raw(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundTruth {
    pub expected_verdict: ExpectedVerdict,
    pub expected_severity: ExpectedSeverity,
    pub is_true_positive: bool,
    #[serde(default)]
    pub mitre_techniques: Vec<String>,
    #[serde(default)]
    pub expected_entities: Vec<ExpectedEntity>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioEvent {
    #[serde(default)]
    pub id: Option<String>,
    pub target: SinkTarget,
    pub offset_ms: i64,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub sourcetype: Option<String>,
    #[serde(default)]
    pub index: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayScenario {
    pub schema_version: String,
    pub scenario_id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub category: ScenarioCategory,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    pub events: Vec<ScenarioEvent>,
    pub ground_truth: GroundTruth,
}

fn scenario_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{1,63}$").expect("valid regex"))
}

fn mitre_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^T\d{4}(?:\.\d{3})?$").expect("valid regex"))
}

fn loki_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z_][a-zA-Z0-9_]*$").expect("valid regex"))
}

impl ReplayScenario {
    /// Validate schema version, identifiers, bounds, isolation tags, and ground-truth consistency.
    pub fn validate(&self) -> Result<(), ReplaySchemaError> {
        let err = |msg: String| ReplaySchemaError::Validation(msg);
        if self.schema_version.trim() != SCENARIO_SCHEMA_VERSION {
            return Err(err(format!(
                "unsupported schema_version '{}'; expected '{SCENARIO_SCHEMA_VERSION}'",
                self.schema_version
            )));
        }
        if !scenario_id_re().is_match(&self.scenario_id) {
            return Err(err(format!(
                "invalid scenario_id '{}'; must match ^[a-z0-9][a-z0-9_-]{{1,63}}$",
                self.scenario_id
            )));
        }
        if self.title.trim().is_empty() {
            return Err(err("title must not be empty".into()));
        }
        if self.events.is_empty() {
            return Err(err("events must contain at least 1 event".into()));
        }
        if self.events.len() > MAX_SCENARIO_EVENTS {
            return Err(err(format!(
                "events count {} exceeds maximum {MAX_SCENARIO_EVENTS}",
                self.events.len()
            )));
        }
        for (idx, ev) in self.events.iter().enumerate() {
            validate_event(idx, ev)?;
        }
        validate_ground_truth(&self.ground_truth)
    }
}

fn validate_event(idx: usize, ev: &ScenarioEvent) -> Result<(), ReplaySchemaError> {
    let err = |msg: String| ReplaySchemaError::Validation(format!("events[{idx}]: {msg}"));
    if !(-MAX_OFFSET_MS..=MAX_OFFSET_MS).contains(&ev.offset_ms) {
        return Err(err(format!(
            "offset_ms {} out of bounds [-{MAX_OFFSET_MS}, {MAX_OFFSET_MS}]",
            ev.offset_ms
        )));
    }
    match &ev.payload {
        Value::Null => return Err(err("payload must not be null".into())),
        Value::String(s) if s.trim().is_empty() => {
            return Err(err("payload string must not be empty".into()));
        }
        _ => {}
    }
    for (k, v) in &ev.labels {
        if !loki_label_re().is_match(k) {
            return Err(err(format!("invalid label key '{k}'")));
        }
        if v.trim().is_empty() {
            return Err(err(format!("label '{k}' value must not be empty")));
        }
        if k == LAB_ISOLATION_LABEL_KEY && v != LAB_ISOLATION_LABEL_VALUE {
            return Err(err(format!(
                "reserved label '{LAB_ISOLATION_LABEL_KEY}' cannot be set to '{v}' (must be '{LAB_ISOLATION_LABEL_VALUE}')"
            )));
        }
        if matches!(k.as_str(), "replay_run_id" | "scenario_id") {
            return Err(err(format!(
                "reserved label '{k}' is managed by the replay harness and cannot be overridden"
            )));
        }
    }
    Ok(())
}

fn validate_ground_truth(gt: &GroundTruth) -> Result<(), ReplaySchemaError> {
    let err = |msg: String| ReplaySchemaError::Validation(format!("ground_truth: {msg}"));
    for tech in &gt.mitre_techniques {
        if !mitre_id_re().is_match(tech) {
            return Err(err(format!(
                "invalid MITRE technique ID '{tech}'; expected T1234 or T1234.001"
            )));
        }
    }
    for ent in &gt.expected_entities {
        if ent.value_str().trim().is_empty() {
            return Err(err("expected_entities entries must not be empty".into()));
        }
    }
    if gt.is_true_positive
        && matches!(
            gt.expected_verdict,
            ExpectedVerdict::Benign | ExpectedVerdict::FalsePositive
        )
    {
        return Err(err(
            "is_true_positive=true is inconsistent with benign/false_positive expected_verdict"
                .into(),
        ));
    }
    if !gt.is_true_positive && gt.expected_verdict == ExpectedVerdict::Malicious {
        return Err(err(
            "is_true_positive=false is inconsistent with malicious expected_verdict".into(),
        ));
    }
    Ok(())
}

pub fn parse_scenario_json(input: &str) -> Result<ReplayScenario, ReplaySchemaError> {
    if input.len() > MAX_SCENARIO_BYTES {
        return Err(ReplaySchemaError::TooLarge(input.len()));
    }
    let scenario: ReplayScenario = serde_json::from_str(input)?;
    scenario.validate()?;
    Ok(scenario)
}

pub fn parse_scenario_yaml(input: &str) -> Result<ReplayScenario, ReplaySchemaError> {
    if input.len() > MAX_SCENARIO_BYTES {
        return Err(ReplaySchemaError::TooLarge(input.len()));
    }
    let mut parser = Parser::new_from_str(input);
    loop {
        let (ev, _mark) = parser
            .next_token()
            .map_err(|e| ReplaySchemaError::Yaml(e.to_string()))?;
        match ev {
            Event::StreamEnd => break,
            Event::Alias(_) => {
                return Err(ReplaySchemaError::Yaml(
                    "YAML aliases are rejected for parser safety".into(),
                ));
            }
            _ => {}
        }
    }
    let docs =
        YamlLoader::load_from_str(input).map_err(|e| ReplaySchemaError::Yaml(e.to_string()))?;
    let doc = docs
        .into_iter()
        .next()
        .ok_or_else(|| ReplaySchemaError::Yaml("empty YAML document".into()))?;
    let json_val = yaml_to_json(&doc, 0)?;
    let scenario: ReplayScenario = serde_json::from_value(json_val)?;
    scenario.validate()?;
    Ok(scenario)
}

pub fn parse_scenario_str(
    input: &str,
    ext_hint: Option<&str>,
) -> Result<ReplayScenario, ReplaySchemaError> {
    match ext_hint.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("json") => parse_scenario_json(input),
        Some("yaml" | "yml") => parse_scenario_yaml(input),
        _ => {
            let trimmed = input.trim_start();
            if trimmed.starts_with('{') {
                parse_scenario_json(input)
            } else {
                parse_scenario_yaml(input)
            }
        }
    }
}

pub fn load_scenario_file(path: &Path) -> Result<ReplayScenario, ReplaySchemaError> {
    let meta = std::fs::metadata(path).map_err(|source| ReplaySchemaError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if meta.len() as usize > MAX_SCENARIO_BYTES {
        return Err(ReplaySchemaError::TooLarge(meta.len() as usize));
    }
    let raw = std::fs::read_to_string(path).map_err(|source| ReplaySchemaError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let ext = path.extension().and_then(|s| s.to_str());
    parse_scenario_str(&raw, ext)
}

fn yaml_to_json(yaml: &Yaml, depth: usize) -> Result<Value, ReplaySchemaError> {
    if depth > MAX_YAML_DEPTH {
        return Err(ReplaySchemaError::Yaml(format!(
            "YAML nesting exceeds max depth {MAX_YAML_DEPTH}"
        )));
    }
    match yaml {
        Yaml::Null => Ok(Value::Null),
        Yaml::Boolean(b) => Ok(Value::Bool(*b)),
        Yaml::Integer(i) => Ok(json!(*i)),
        Yaml::Real(r) => {
            let n = r
                .parse::<f64>()
                .map_err(|_| ReplaySchemaError::Yaml(format!("invalid float '{r}'")))?;
            serde_json::Number::from_f64(n)
                .map(Value::Number)
                .ok_or_else(|| ReplaySchemaError::Yaml(format!("non-finite float '{r}'")))
        }
        Yaml::String(s) => Ok(Value::String(s.clone())),
        Yaml::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(yaml_to_json(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Yaml::Hash(map) => {
            let mut obj = Map::new();
            for (k, v) in map {
                let key = k
                    .as_str()
                    .ok_or_else(|| ReplaySchemaError::Yaml("YAML map keys must be strings".into()))?
                    .to_owned();
                obj.insert(key, yaml_to_json(v, depth + 1)?);
            }
            Ok(Value::Object(obj))
        }
        Yaml::Alias(_) => Err(ReplaySchemaError::Yaml(
            "YAML aliases are rejected for parser safety".into(),
        )),
        Yaml::BadValue => Err(ReplaySchemaError::Yaml("invalid YAML value".into())),
    }
}

/// Canonical JSON Schema (Draft 2020-12) for `ReplayScenario` v1.0.
pub fn scenario_json_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://soclens.local/schemas/purple-team-scenario-v1.json",
        "title": "SOCLens Purple-Team Replay Scenario v1.0",
        "type": "object",
        "required": ["schema_version", "scenario_id", "title", "category", "events", "ground_truth"],
        "properties": {
            "schema_version": { "type": "string", "const": SCENARIO_SCHEMA_VERSION },
            "scenario_id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{1,63}$" },
            "title": { "type": "string", "minLength": 1 },
            "description": { "type": "string" },
            "category": {
                "type": "string",
                "enum": ["atomic_red_team", "windows_sysmon", "edr_detection", "cloud_audit", "benign_decoy"]
            },
            "tags": { "type": "object", "additionalProperties": { "type": "string" } },
            "events": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_SCENARIO_EVENTS,
                "items": {
                    "type": "object",
                    "required": ["target", "offset_ms", "payload"],
                    "properties": {
                        "id": { "type": "string" },
                        "target": { "type": "string", "enum": ["splunk", "loki", "both"] },
                        "offset_ms": { "type": "integer", "minimum": -MAX_OFFSET_MS, "maximum": MAX_OFFSET_MS },
                        "source": { "type": "string" },
                        "sourcetype": { "type": "string" },
                        "index": { "type": "string" },
                        "host": { "type": "string" },
                        "labels": { "type": "object", "additionalProperties": { "type": "string" } },
                        "payload": {}
                    }
                }
            },
            "ground_truth": {
                "type": "object",
                "required": ["expected_verdict", "expected_severity", "is_true_positive"],
                "properties": {
                    "expected_verdict": { "type": "string", "enum": ["malicious", "suspicious", "benign", "false_positive", "inconclusive"] },
                    "expected_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                    "is_true_positive": { "type": "boolean" },
                    "mitre_techniques": { "type": "array", "items": { "type": "string", "pattern": "^T\\d{4}(?:\\.\\d{3})?$" } },
                    "expected_entities": { "type": "array" },
                    "notes": { "type": "string" }
                }
            }
        }
    })
}
