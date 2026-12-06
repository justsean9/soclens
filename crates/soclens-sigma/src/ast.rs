use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SigmaLogsource {
    pub category: Option<String>,
    pub product: Option<String>,
    pub service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigmaModifier {
    Contains,
    StartsWith,
    EndsWith,
    All,
    Re,
    CaseInsensitive,
    Cidr,
    Base64,
    Base64Offset,
    Windash,
    Exists,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SigmaScalar {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone)]
pub struct FieldMatch {
    pub field: Option<String>,
    pub modifiers: Vec<SigmaModifier>,
    pub values: Vec<SigmaScalar>,
}

#[derive(Debug, Clone)]
pub enum SelectionDef {
    /// A list of scalar keywords OR'd together.
    Keywords(Vec<SigmaScalar>),
    /// A map of field -> values AND'd together.
    Map(Vec<FieldMatch>),
    /// A list of maps OR'd together (each map's fields are AND'd).
    MapList(Vec<Vec<FieldMatch>>),
}

#[derive(Debug, Clone)]
pub enum ConditionExpr {
    Identifier(String),
    Not(Box<ConditionExpr>),
    And(Box<ConditionExpr>, Box<ConditionExpr>),
    Or(Box<ConditionExpr>, Box<ConditionExpr>),
    OneOf(String),
    AllOf(String),
    OneOfThem,
    AllOfThem,
}

#[derive(Debug, Clone)]
pub struct SigmaRule {
    pub id: Option<String>,
    pub title: String,
    pub status: Option<String>,
    pub description: Option<String>,
    pub author: Option<String>,
    pub level: Option<String>,
    pub logsource: SigmaLogsource,
    pub tags: Vec<String>,
    pub fields: Vec<String>,
    pub falsepositives: Vec<String>,
    pub selections: BTreeMap<String, SelectionDef>,
    pub condition: ConditionExpr,
}

impl SigmaRule {
    pub fn mitre_tags(&self) -> Vec<String> {
        self.tags
            .iter()
            .filter(|t| t.to_lowercase().starts_with("attack."))
            .cloned()
            .collect()
    }
}
