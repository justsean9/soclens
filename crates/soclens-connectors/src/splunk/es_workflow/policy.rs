use crate::splunk::es_schema::{
    builtin_disposition_value_for_id, builtin_status_value_for_code, cmp_numeric_code, falsy_flag,
    parse_reviewstatuses_payload, resolve_builtin_disposition, resolve_builtin_status, truthy_flag,
    EsClosingSchema, EsStatusMeta,
};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEsTransition {
    pub from_code: Option<String>,
    pub target_code: String,
    pub target_value: String,
    pub target_label: String,
    pub target_is_closed: bool,
    pub disposition_id: Option<String>,
    pub disposition_value: Option<String>,
    pub disposition_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EsWorkflowViolation {
    DisabledOrUnknownStatus {
        status: String,
    },
    MissingCallerRoles,
    TransitionNotAllowed {
        from_status: String,
        target_status: String,
    },
    DispositionRequired {
        target_status: String,
    },
    DefaultDispositionDisallowed {
        target_status: String,
        disposition: String,
    },
    UnknownDisposition {
        disposition: String,
    },
}

impl fmt::Display for EsWorkflowViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisabledOrUnknownStatus { status } => write!(
                f,
                "Splunk ES status '{}' is disabled or not available in the active workflow.",
                redact_secrets(status)
            ),
            Self::MissingCallerRoles => write!(
                f,
                "Splunk ES transition policy is active, but no caller roles could be verified."
            ),
            Self::TransitionNotAllowed {
                from_status,
                target_status,
            } => write!(
                f,
                "Splunk ES workflow forbids transitioning from '{}' to '{}'.",
                redact_secrets(from_status),
                redact_secrets(target_status)
            ),
            Self::DispositionRequired { target_status } => write!(
                f,
                "Splunk ES requires a non-default disposition when closing to '{}'.",
                redact_secrets(target_status)
            ),
            Self::DefaultDispositionDisallowed {
                target_status,
                disposition,
            } => write!(
                f,
                "Splunk ES rejects default disposition '{}' when closing to '{}'.",
                redact_secrets(disposition),
                redact_secrets(target_status)
            ),
            Self::UnknownDisposition { disposition } => write!(
                f,
                "Splunk ES disposition '{}' is not in the active disposition catalog.",
                redact_secrets(disposition)
            ),
        }
    }
}

impl std::error::Error for EsWorkflowViolation {}

/// Canonical lowercase underscore slug that maps `In-progress`, `In Progress`, and `in_progress`
/// identically to `"in_progress"`.
pub fn normalize_status_slug(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_sep = false;
    for ch in input.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if matches!(ch, ' ' | '-' | '_') && !out.is_empty() && !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

fn is_transition_enabled(val: Option<&Value>) -> bool {
    match val {
        Some(Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on" | "enabled"
        ),
        other => truthy_flag(other),
    }
}

fn is_valid_transition_code(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(':')
        && !s.to_ascii_lowercase().contains("investigation")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Parse `[transitioner:<role>]` stanzas (`transition_reviewstatus-<from>_to_<to>`)
/// from a Splunk REST `conf-reviewstatuses` payload, ignoring cross-type `investigation:*`
/// rules and disabled transitioner stanzas.
pub fn parse_transitioners_payload(
    json: &Value,
) -> BTreeMap<String, BTreeMap<String, Vec<String>>> {
    let Some(entries) = json.get("entry").and_then(Value::as_array) else {
        return BTreeMap::new();
    };
    let mut sa_ti_roles: HashSet<String> = HashSet::new();
    let mut sa_ti_disabled: HashSet<String> = HashSet::new();
    let mut other_disabled: HashSet<String> = HashSet::new();
    let mut role_edges: BTreeMap<String, BTreeMap<(String, String), bool>> = BTreeMap::new();

    for entry in entries {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let low = name.to_ascii_lowercase();
        let Some(role_raw) = low
            .strip_prefix("transitioner:")
            .or_else(|| low.strip_prefix("transitioner="))
        else {
            continue;
        };
        let role = role_raw.trim().to_string();
        if role.is_empty() {
            continue;
        }
        let Some(content) = entry.get("content").and_then(Value::as_object) else {
            continue;
        };
        let from_sa_ti = entry
            .pointer("/acl/app")
            .and_then(Value::as_str)
            .is_some_and(|a| a.eq_ignore_ascii_case("SA-ThreatIntelligence"));
        let stanza_disabled =
            truthy_flag(content.get("disabled")) || falsy_flag(content.get("enabled"));

        if !from_sa_ti {
            // Authoritative SA-ThreatIntelligence stanzas own the role; ignore all non-SA-TI stanzas.
            if sa_ti_roles.contains(&role) {
                continue;
            }
            if stanza_disabled {
                other_disabled.insert(role.clone());
                role_edges.remove(&role);
                continue;
            }
            if other_disabled.contains(&role) {
                continue;
            }
        } else {
            if sa_ti_roles.insert(role.clone()) {
                // First SA-TI stanza clears any prior non-SA-TI edges or disabled flags.
                other_disabled.remove(&role);
                role_edges.remove(&role);
            }
            if stanza_disabled {
                sa_ti_disabled.insert(role.clone());
                role_edges.remove(&role);
                continue;
            }
            if sa_ti_disabled.contains(&role) {
                continue;
            }
        }

        // Retain the role entry even when all rules are disabled or omitted so workflow_enforced() stays true.
        let slot = role_edges.entry(role).or_default();
        for (key, val) in content {
            let key_low = key.trim().to_ascii_lowercase();
            let Some(rest) = key_low.strip_prefix("transition_reviewstatus-") else {
                continue;
            };
            let Some((from_raw, to_raw)) = rest.split_once("_to_") else {
                continue;
            };
            let (from_code, to_code) = (from_raw.trim(), to_raw.trim());
            if !is_valid_transition_code(from_code) || !is_valid_transition_code(to_code) {
                continue;
            }
            let allowed = is_transition_enabled(Some(val));
            slot.entry((from_code.to_string(), to_code.to_string()))
                .and_modify(|existing| *existing = *existing && allowed)
                .or_insert(allowed);
        }
    }

    let mut out: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    for (role, edges) in role_edges {
        let mut from_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for ((from_code, to_code), allowed) in edges {
            if allowed {
                let targets = from_map.entry(from_code).or_default();
                if !targets.iter().any(|t| t == &to_code) {
                    targets.push(to_code);
                }
            }
        }
        for targets in from_map.values_mut() {
            targets.sort_by(|a, b| cmp_numeric_code(a, b));
        }
        out.insert(role, from_map);
    }
    out
}

/// Alias delegating to `es_schema::parse_reviewstatuses_payload` (which includes full
/// metadata, strict `end`-flag closed classification, and `[transitioner:<role>]` parsing).
pub fn parse_reviewstatuses_workflow_payload(json: &Value, app: &str) -> EsClosingSchema {
    parse_reviewstatuses_payload(json, app)
}

fn union_allowed_target_codes_for_code(
    schema: &EsClosingSchema,
    roles: &[String],
    from_code: &str,
) -> HashSet<String> {
    let mut allowed = HashSet::new();
    for role in roles {
        let role_key = role.trim().to_ascii_lowercase();
        if let Some(role_map) = schema.transitions_by_role.get(&role_key) {
            if let Some(targets) = role_map.get(from_code) {
                for t in targets {
                    allowed.insert(t.clone());
                }
            }
        }
    }
    allowed
}

/// Compute the merged allowed transition map (`from_value -> [to_value, ...]`) using logical OR
/// across `roles`. Returns an empty map fail-closed when transitioners exist and `roles` is empty.
/// Disabled/hidden targets absent from `schema.status_entries` are always excluded.
pub fn allowed_transitions_for_roles(
    schema: &EsClosingSchema,
    roles: &[String],
) -> BTreeMap<String, Vec<String>> {
    if schema.transitions_by_role.is_empty() || roles.is_empty() {
        return BTreeMap::new();
    }
    let active_by_code: HashMap<&str, (usize, &EsStatusMeta)> = schema
        .status_entries
        .iter()
        .enumerate()
        .map(|(idx, s)| (s.code.as_str(), (idx, s)))
        .collect();

    let mut merged_codes: BTreeMap<String, HashSet<String>> = BTreeMap::new();
    for role in roles {
        let role_key = role.trim().to_ascii_lowercase();
        if let Some(role_map) = schema.transitions_by_role.get(&role_key) {
            for (from_code, targets) in role_map {
                let entry = merged_codes.entry(from_code.clone()).or_default();
                for target_code in targets {
                    if active_by_code.contains_key(target_code.as_str()) {
                        entry.insert(target_code.clone());
                    }
                }
            }
        }
    }

    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (from_code, target_codes) in merged_codes {
        let from_value = active_by_code
            .get(from_code.as_str())
            .map(|(_, meta)| meta.value.clone())
            .unwrap_or_else(|| builtin_status_value_for_code(&from_code));
        let mut ordered: Vec<(usize, String)> = target_codes
            .into_iter()
            .filter_map(|tc| {
                active_by_code
                    .get(tc.as_str())
                    .map(|(idx, meta)| (*idx, meta.value.clone()))
            })
            .collect();
        ordered.sort_by_key(|(idx, _)| *idx);
        let values: Vec<String> = ordered.into_iter().map(|(_, v)| v).collect();
        if !values.is_empty() {
            out.insert(from_value, values);
        }
    }
    out
}

/// Return the ordered list of active target `EsStatusMeta` entries reachable from `current_status`
/// for `roles`. Fails closed (empty Vec) when transitioners exist and `roles` is empty.
pub fn allowed_target_statuses_for_roles<'a>(
    schema: &'a EsClosingSchema,
    roles: &[String],
    current_status: &str,
) -> Vec<&'a EsStatusMeta> {
    if schema.transitions_by_role.is_empty() {
        return schema.status_entries.iter().collect();
    }
    if roles.is_empty() {
        return Vec::new();
    }
    let Some(from_code) = resolve_status_code_for_policy(schema, current_status) else {
        return Vec::new();
    };
    let allowed = union_allowed_target_codes_for_code(schema, roles, &from_code);
    schema
        .status_entries
        .iter()
        .filter(|s| allowed.contains(&s.code))
        .collect()
}

fn resolve_status_code_for_policy(schema: &EsClosingSchema, input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(meta) = schema.find_status(trimmed) {
        return Some(meta.code.clone());
    }
    let (_, code) = resolve_builtin_status(trimmed);
    (!code.is_empty()).then_some(code)
}

/// Validate a Splunk ES status transition and disposition against active statuses,
/// `[transitioner:<role>]` rules (union across caller roles, fail-closed when roles are empty),
/// and `require_disposition` on any End Status (`is_closed = true`).
pub fn validate_transition_and_disposition(
    schema: &EsClosingSchema,
    caller_roles_override: Option<&[String]>,
    current_status: &str,
    target_status: &str,
    disposition: &str,
) -> Result<ValidatedEsTransition, EsWorkflowViolation> {
    let target_trimmed = target_status.trim();
    let target = if !schema.status_entries.is_empty() || schema.has_status_catalog {
        schema.find_status(target_trimmed).cloned().ok_or_else(|| {
            EsWorkflowViolation::DisabledOrUnknownStatus {
                status: target_trimmed.to_string(),
            }
        })?
    } else {
        let (lbl, code) = resolve_builtin_status(target_trimmed);
        if code.is_empty() {
            return Err(EsWorkflowViolation::DisabledOrUnknownStatus {
                status: target_trimmed.to_string(),
            });
        }
        EsStatusMeta {
            value: builtin_status_value_for_code(&code),
            is_closed: matches!(code.as_str(), "4" | "5"),
            is_custom: !matches!(code.as_str(), "0" | "1" | "2" | "3" | "4" | "5"),
            code,
            label: lbl,
            is_default: false,
            description: String::new(),
            rank: None,
        }
    };

    let from_code = resolve_status_code_for_policy(schema, current_status);
    let effective_roles = caller_roles_override.unwrap_or(&schema.caller_roles);

    if !schema.transitions_by_role.is_empty() && from_code.as_deref() != Some(target.code.as_str())
    {
        if effective_roles.is_empty() {
            return Err(EsWorkflowViolation::MissingCallerRoles);
        }
        let Some(ref src_code) = from_code else {
            return Err(EsWorkflowViolation::TransitionNotAllowed {
                from_status: current_status.trim().to_string(),
                target_status: target.label.clone(),
            });
        };
        let allowed = union_allowed_target_codes_for_code(schema, effective_roles, src_code);
        if !allowed.contains(&target.code) {
            return Err(EsWorkflowViolation::TransitionNotAllowed {
                from_status: current_status.trim().to_string(),
                target_status: target.label.clone(),
            });
        }
    }

    let disp_trimmed = disposition.trim();
    let (disposition_id, disposition_value, disposition_label) = if disp_trimmed.is_empty() {
        if target.is_closed && schema.comment_policy.require_disposition {
            return Err(EsWorkflowViolation::DispositionRequired {
                target_status: target.label.clone(),
            });
        }
        (None, None, None)
    } else if !schema.disposition_entries.is_empty() || schema.has_disposition_catalog {
        let found = schema.find_disposition(disp_trimmed).ok_or_else(|| {
            EsWorkflowViolation::UnknownDisposition {
                disposition: disp_trimmed.to_string(),
            }
        })?;
        if target.is_closed
            && schema.comment_policy.require_disposition
            && schema.is_default_disposition(&found.id)
        {
            return Err(EsWorkflowViolation::DefaultDispositionDisallowed {
                target_status: target.label.clone(),
                disposition: found.label.clone(),
            });
        }
        (
            Some(found.id.clone()),
            Some(found.value.clone()),
            Some(found.label.clone()),
        )
    } else {
        let (lbl, id) = resolve_builtin_disposition(disp_trimmed);
        if id.is_empty() {
            return Err(EsWorkflowViolation::UnknownDisposition {
                disposition: disp_trimmed.to_string(),
            });
        }
        if target.is_closed
            && schema.comment_policy.require_disposition
            && schema.is_default_disposition(&id)
        {
            return Err(EsWorkflowViolation::DefaultDispositionDisallowed {
                target_status: target.label.clone(),
                disposition: lbl,
            });
        }
        (
            Some(id.clone()),
            Some(builtin_disposition_value_for_id(&id)),
            Some(lbl),
        )
    };

    Ok(ValidatedEsTransition {
        from_code,
        target_code: target.code,
        target_value: target.value,
        target_label: target.label,
        target_is_closed: target.is_closed,
        disposition_id,
        disposition_value,
        disposition_label,
    })
}

impl EsClosingSchema {
    pub fn allowed_transitions_map(&self) -> BTreeMap<String, Vec<String>> {
        allowed_transitions_for_roles(self, &self.caller_roles)
    }

    pub fn allowed_target_statuses(&self, current_status: &str) -> Vec<&EsStatusMeta> {
        allowed_target_statuses_for_roles(self, &self.caller_roles, current_status)
    }

    pub fn validate_transition(
        &self,
        current_status: &str,
        target_status: &str,
        disposition: &str,
    ) -> Result<ValidatedEsTransition, EsWorkflowViolation> {
        validate_transition_and_disposition(self, None, current_status, target_status, disposition)
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
