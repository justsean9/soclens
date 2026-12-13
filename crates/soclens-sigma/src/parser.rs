use crate::ast::{ConditionExpr, SigmaRule};
use crate::SigmaError;

pub use sigma_studio::{MAX_CONDITION_DEPTH, MAX_SIGMA_YAML_BYTES};

pub fn parse_sigma_collection(yaml_text: &str) -> Result<Vec<SigmaRule>, SigmaError> {
    Ok(sigma_studio::parse_sigma_collection(yaml_text)?)
}

pub fn parse_sigma_rule(yaml_text: &str) -> Result<SigmaRule, SigmaError> {
    Ok(sigma_studio::parse_sigma_rule(yaml_text)?)
}

pub fn parse_condition(raw: &str) -> Result<ConditionExpr, SigmaError> {
    Ok(sigma_studio::parse_condition(raw)?)
}
