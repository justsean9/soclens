//! Guarded Wazuh Active Response execution enforcing strict command allowlists,
//! multi-pointer IP validation, conflict detection, and minimal sanitized payloads.

use super::parser::{or_def, ptr};
use super::{Res, Tx, WazuhConnector, Wb};
use crate::containment_guard::{
    is_forbidden_invisible_unicode, parse_cidr, validate_containment_ip,
};
use crate::http_client::validate_and_encode_path_segment;
use crate::transport::HttpMethod;
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const DEFAULT_WAZUH_ALLOWED_COMMANDS: &[&str] = &["firewall-drop"];
pub const WAZUH_ALERT_IP_POINTERS: &[&str] =
    &["/data/srcip", "/data/src_ip", "/srcip", "/target_ip"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WazuhActiveResponseResult {
    pub agent_id: String,
    pub command: String,
    pub canonical_ip: String,
    pub writeback: Wb,
}

fn validate_wazuh_command_token(raw: &str, label: &str) -> Res<String> {
    if raw.chars().any(char::is_control) || raw.chars().any(is_forbidden_invisible_unicode) {
        return Err(ConnectorError::GuardBlocked(format!(
            "{label} contains forbidden control or invisible characters."
        )));
    }
    let trimmed = raw.trim();
    let body = trimmed.strip_prefix('!').unwrap_or(trimmed);
    let valid = !body.is_empty()
        && body.len() <= 64
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid {
        return Err(ConnectorError::GuardBlocked(format!(
            "{label} must match ^[!]?[A-Za-z0-9_-]{{1,64}}$."
        )));
    }
    Ok(trimmed.to_string())
}

/// Strictly validate `cmd` against `allowed_commands` (or `DEFAULT_WAZUH_ALLOWED_COMMANDS`
/// when empty). Every allowlist entry and `cmd` must match `^[!]?[A-Za-z0-9_-]{1,64}$`.
pub fn validate_wazuh_active_response_command(
    cmd: &str,
    allowed_commands: &[String],
) -> Res<String> {
    let effective: Vec<String> = if allowed_commands.is_empty() {
        DEFAULT_WAZUH_ALLOWED_COMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        let mut validated = Vec::with_capacity(allowed_commands.len());
        for entry in allowed_commands {
            validated.push(validate_wazuh_command_token(
                entry,
                "Wazuh allowed command",
            )?);
        }
        validated
    };
    let clean_cmd = validate_wazuh_command_token(cmd, "Wazuh active response command")?;
    if !effective.iter().any(|allowed| allowed == &clean_cmd) {
        return Err(ConnectorError::GuardBlocked(format!(
            "Wazuh active response command '{clean_cmd}' is not in the allowed command list."
        )));
    }
    Ok(clean_cmd)
}

/// Inspect ALL Wazuh alert IP pointer fields, failing closed on non-string values,
/// invalid/protected IPs, conflicting IPs across pointers, or missing target IP.
pub fn extract_and_validate_wazuh_target_ip(
    alert: Option<&Value>,
    protected_cidrs: &[String],
) -> Res<String> {
    for cidr in protected_cidrs {
        let _ = parse_cidr(cidr)?;
    }
    let Some(a) = alert else {
        return Err(ConnectorError::GuardBlocked(
            "Wazuh active response requires an alert payload with a valid containment IP.".into(),
        ));
    };
    if !a.is_object() {
        return Err(ConnectorError::GuardBlocked(
            "Wazuh alert payload must be a JSON object.".into(),
        ));
    }
    let mut canonical_ip: Option<String> = None;
    for ptr_path in WAZUH_ALERT_IP_POINTERS {
        if let Some(val) = a.pointer(ptr_path) {
            match val {
                Value::Null => {}
                Value::String(s) => {
                    if s.chars().any(char::is_control)
                        || s.chars().any(is_forbidden_invisible_unicode)
                    {
                        return Err(ConnectorError::GuardBlocked(format!(
                            "Wazuh alert IP field '{ptr_path}' contains forbidden control or invisible characters."
                        )));
                    }
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        let canon = validate_containment_ip(trimmed, protected_cidrs)?;
                        if let Some(prev) = &canonical_ip {
                            if prev != &canon {
                                return Err(ConnectorError::GuardBlocked(format!(
                                    "Wazuh alert contains conflicting target IPs across IP fields ('{prev}' vs '{canon}')."
                                )));
                            }
                        } else {
                            canonical_ip = Some(canon);
                        }
                    }
                }
                _ => {
                    return Err(ConnectorError::GuardBlocked(format!(
                        "Wazuh alert IP field '{ptr_path}' must be a string."
                    )));
                }
            }
        }
    }
    canonical_ip.ok_or_else(|| {
        ConnectorError::GuardBlocked(
            "Wazuh active response requires a valid source or target IP in alert.".into(),
        )
    })
}

impl WazuhConnector {
    pub async fn trigger_active_response(&self, id: &str, cmd: &str, a: Option<Value>) -> Res<Wb> {
        let t = self.transport();
        self.trigger_active_response_with_transport(id, cmd, a, &t)
            .await
    }

    pub async fn trigger_active_response_with_transport(
        &self,
        id: &str,
        cmd: &str,
        alert: Option<Value>,
        tx: Tx<'_>,
    ) -> Res<Wb> {
        self.trigger_active_response_guarded_with_transport(id, cmd, alert, &[], &[], tx)
            .await
            .map(|r| r.writeback)
    }

    pub async fn trigger_active_response_with_guard(
        &self,
        id: &str,
        cmd: &str,
        alert: Option<Value>,
        protected_cidrs: &[String],
    ) -> Res<Wb> {
        let t = self.transport();
        self.trigger_active_response_with_guard_and_transport(id, cmd, alert, protected_cidrs, &t)
            .await
    }

    pub async fn trigger_active_response_with_guard_and_transport(
        &self,
        id: &str,
        cmd: &str,
        alert: Option<Value>,
        protected_cidrs: &[String],
        tx: Tx<'_>,
    ) -> Res<Wb> {
        self.trigger_active_response_guarded_with_transport(
            id,
            cmd,
            alert,
            protected_cidrs,
            &[],
            tx,
        )
        .await
        .map(|r| r.writeback)
    }

    pub async fn trigger_active_response_guarded(
        &self,
        id: &str,
        cmd: &str,
        alert: Option<Value>,
        protected_cidrs: &[String],
        allowed_commands: &[String],
    ) -> Res<WazuhActiveResponseResult> {
        let t = self.transport();
        self.trigger_active_response_guarded_with_transport(
            id,
            cmd,
            alert,
            protected_cidrs,
            allowed_commands,
            &t,
        )
        .await
    }

    pub async fn trigger_active_response_guarded_with_transport(
        &self,
        id: &str,
        cmd: &str,
        alert: Option<Value>,
        protected_cidrs: &[String],
        allowed_commands: &[String],
        tx: Tx<'_>,
    ) -> Res<WazuhActiveResponseResult> {
        let enc = validate_and_encode_path_segment(id)?;
        let clean_cmd = validate_wazuh_active_response_command(cmd, allowed_commands)?;
        let canonical_ip = extract_and_validate_wazuh_target_ip(alert.as_ref(), protected_cidrs)?;
        let body = json!({
            "command": clean_cmd,
            "custom": clean_cmd.starts_with('!'),
            "alert": {
                "data": {
                    "srcip": canonical_ip,
                }
            }
        });
        let p = format!("/active-response?agents_list={enc}");
        let res = self.mgr(tx, HttpMethod::Put, &p, Some(body)).await?;
        let err = res.get("error").and_then(Value::as_i64).unwrap_or(0);
        let fail = ptr(&res, "/data/total_failed_items");
        if err != 0 || (!fail.is_empty() && fail != "0") {
            let detail = self.scrub(&or_def(ptr(&res, "/message"), "Active response failed"));
            return Err(ConnectorError::Upstream {
                status: 502,
                detail,
            });
        }
        let msg = self.scrub(&format!(
            "Wazuh Active Response '{clean_cmd}' dispatched to agent {enc} for {canonical_ip}"
        ));
        Ok(WazuhActiveResponseResult {
            agent_id: id.trim().to_string(),
            command: clean_cmd,
            canonical_ip,
            writeback: Wb {
                synced: true,
                message: msg,
                upstream_action: "active_response_block".into(),
            },
        })
    }
}
