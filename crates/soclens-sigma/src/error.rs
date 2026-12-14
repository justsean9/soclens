use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// Structured diagnostic error returned by Sigma parsing and transpilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SigmaError {
    #[error("YAML parse error{}: {message}", format_loc(*.line, *.column))]
    YamlParse {
        message: String,
        line: Option<usize>,
        column: Option<usize>,
    },

    #[error("Input limit exceeded ({limit}): {detail}")]
    LimitExceeded { limit: String, detail: String },

    #[error("Invalid Sigma rule{}{}: {message}", format_field(.field.as_deref()), format_line(*.line))]
    InvalidRule {
        field: Option<String>,
        message: String,
        line: Option<usize>,
    },

    #[error("Invalid condition expression{}: {message}", format_pos(*.position))]
    InvalidCondition {
        message: String,
        position: Option<usize>,
    },

    #[error("Invalid field identifier '{field}': {reason}")]
    InvalidFieldIdentifier { field: String, reason: String },

    #[error("Invalid value for field '{field}': {message}")]
    InvalidValue { field: String, message: String },

    #[error("Unsupported dialect: '{dialect}'")]
    UnsupportedDialect { dialect: String },

    #[error("I/O error: {message}")]
    Io { message: String },
}

impl From<std::io::Error> for SigmaError {
    fn from(err: std::io::Error) -> Self {
        Self::Io {
            message: err.to_string(),
        }
    }
}

/// Structured non-fatal warning emitted during transpilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranspileWarning {
    pub code: String,
    pub field: Option<String>,
    pub message: String,
}

impl TranspileWarning {
    pub fn new(code: impl Into<String>, field: Option<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            field,
            message: message.into(),
        }
    }
}

impl fmt::Display for TranspileWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.field {
            Some(field) => write!(f, "[{}] ({field}): {}", self.code, self.message),
            None => write!(f, "[{}]: {}", self.code, self.message),
        }
    }
}

fn format_loc(line: Option<usize>, column: Option<usize>) -> String {
    match (line, column) {
        (Some(l), Some(c)) => format!(" at line {l}, column {c}"),
        (Some(l), None) => format!(" at line {l}"),
        _ => String::new(),
    }
}

fn format_field(field: Option<&str>) -> String {
    match field {
        Some(f) => format!(" in '{f}'"),
        None => String::new(),
    }
}

fn format_line(line: Option<usize>) -> String {
    match line {
        Some(l) => format!(" (line {l})"),
        None => String::new(),
    }
}

fn format_pos(pos: Option<usize>) -> String {
    match pos {
        Some(p) => format!(" at offset {p}"),
        None => String::new(),
    }
}
