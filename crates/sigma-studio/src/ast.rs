use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Logsource metadata from a Sigma rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SigmaLogsource {
    pub category: Option<String>,
    pub product: Option<String>,
    pub service: Option<String>,
    pub definition: Option<String>,
}

/// Sigma field value modifiers (`field|mod1|mod2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigmaModifier {
    Contains,
    StartsWith,
    EndsWith,
    All,
    Re,
    CaseInsensitive,
    CaseSensitive,
    Cidr,
    Base64,
    Base64Offset,
    Windash,
    Exists,
    Gt,
    Gte,
    Lt,
    Lte,
    Unknown(String),
}

/// Scalar literal value inside a Sigma selection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SigmaScalar {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

impl SigmaScalar {
    pub fn as_lossy_string(&self) -> String {
        match self {
            Self::Str(s) => s.clone(),
            Self::Int(i) => i.to_string(),
            Self::Float(f) => f.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Null => String::new(),
        }
    }

    pub fn as_number(&self) -> Option<f64> {
        match self {
            Self::Int(i) => Some(*i as f64),
            Self::Float(f) => Some(*f),
            Self::Str(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        }
    }
}

/// A single field-value predicate inside a Sigma selection map.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldMatch {
    pub field: Option<String>,
    pub modifiers: Vec<SigmaModifier>,
    pub values: Vec<SigmaScalar>,
    pub line: Option<usize>,
}

/// Definition of a named detection selection or filter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "items", rename_all = "snake_case")]
pub enum SelectionDef {
    /// List of unfielded keyword literals OR'd together.
    Keywords(Vec<SigmaScalar>),
    /// Mapping of field predicates AND'd together.
    Map(Vec<FieldMatch>),
    /// List of mappings OR'd together (fields within each map are AND'd).
    MapList(Vec<Vec<FieldMatch>>),
}

/// Parsed Sigma boolean condition expression AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ConditionExpr {
    Identifier {
        name: String,
    },
    Not {
        expr: Box<ConditionExpr>,
    },
    And {
        left: Box<ConditionExpr>,
        right: Box<ConditionExpr>,
    },
    Or {
        left: Box<ConditionExpr>,
        right: Box<ConditionExpr>,
    },
    OneOf {
        pattern: String,
    },
    AllOf {
        pattern: String,
    },
    OneOfThem,
    AllOfThem,
}

/// Parsed representation of a Sigma v1/v2 detection rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SigmaRule {
    pub title: String,
    pub id: Option<String>,
    pub status: Option<String>,
    pub description: Option<String>,
    pub author: Option<String>,
    pub date: Option<String>,
    pub modified: Option<String>,
    pub references: Vec<String>,
    pub logsource: SigmaLogsource,
    pub selections: BTreeMap<String, SelectionDef>,
    pub condition: ConditionExpr,
    pub condition_raw: String,
    pub timeframe: Option<String>,
    pub fields: Vec<String>,
    pub falsepositives: Vec<String>,
    pub level: Option<String>,
    pub tags: Vec<String>,
}

impl SigmaRule {
    /// Extract MITRE ATT&CK tags (`attack.*`).
    pub fn mitre_tags(&self) -> Vec<String> {
        self.tags
            .iter()
            .filter(|t| t.to_ascii_lowercase().starts_with("attack."))
            .cloned()
            .collect()
    }

    /// Concise colon-joined summary of logsource fields (`product:service:category`).
    pub fn logsource_summary(&self) -> String {
        [
            self.logsource.product.as_deref().unwrap_or(""),
            self.logsource.service.as_deref().unwrap_or(""),
            self.logsource.category.as_deref().unwrap_or(""),
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(":")
    }
}
