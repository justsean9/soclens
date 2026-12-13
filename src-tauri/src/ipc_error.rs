use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", content = "message", rename_all = "snake_case")]
pub enum IpcError {
    Validation(String),
    PermissionDenied(String),
    NotFound(String),
    Conflict(String),
    Upstream(String),
    Internal(String),
}

impl IpcError {
    pub fn validation(msg: impl Into<String>) -> Self {
        Self::Validation(msg.into())
    }

    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self::PermissionDenied(msg.into())
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::NotFound(msg.into())
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::Conflict(msg.into())
    }

    pub fn upstream(msg: impl Into<String>) -> Self {
        Self::Upstream(msg.into())
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "validation",
            Self::PermissionDenied(_) => "permission_denied",
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::Upstream(_) => "upstream",
            Self::Internal(_) => "internal",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Validation(m)
            | Self::PermissionDenied(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::Upstream(m)
            | Self::Internal(m) => m.as_str(),
        }
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for IpcError {}

impl From<String> for IpcError {
    fn from(raw: String) -> Self {
        let lower = raw.trim_start().to_ascii_lowercase();
        if lower.starts_with("permission denied:") || lower.starts_with("unauthorized:") {
            Self::PermissionDenied(raw)
        } else if lower.starts_with("validation error:")
            || lower.starts_with("validation:")
            || lower.starts_with("disabling tls")
            || lower.starts_with("invalid ")
        {
            Self::Validation(raw)
        } else if lower.starts_with("not found:") {
            Self::NotFound(raw)
        } else if lower.starts_with("conflict:") {
            Self::Conflict(raw)
        } else if lower.starts_with("upstream error:") || lower.starts_with("upstream:") {
            Self::Upstream(raw)
        } else {
            Self::Internal(raw)
        }
    }
}

impl From<&str> for IpcError {
    fn from(raw: &str) -> Self {
        Self::from(raw.to_string())
    }
}

impl From<IpcError> for String {
    fn from(err: IpcError) -> Self {
        err.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::IpcError;
    use serde_json::json;

    #[test]
    fn ipc_error_serializes_with_code_and_message() {
        let cases = [
            (IpcError::validation("bad input"), "validation", "bad input"),
            (
                IpcError::permission_denied("admin only"),
                "permission_denied",
                "admin only",
            ),
            (
                IpcError::not_found("missing item"),
                "not_found",
                "missing item",
            ),
            (
                IpcError::conflict("already exists"),
                "conflict",
                "already exists",
            ),
            (IpcError::upstream("splunk 502"), "upstream", "splunk 502"),
            (IpcError::internal("db lock"), "internal", "db lock"),
        ];
        for (err, expected_code, expected_msg) in cases {
            let val = serde_json::to_value(&err).expect("serialize IpcError");
            assert_eq!(
                val,
                json!({ "code": expected_code, "message": expected_msg })
            );
            assert_eq!(err.code(), expected_code);
            assert_eq!(err.message(), expected_msg);
            assert_eq!(err.to_string(), expected_msg);
        }
    }

    #[test]
    fn ipc_error_from_string_maps_known_prefixes() {
        assert!(matches!(
            IpcError::from("Permission denied: admin required".to_string()),
            IpcError::PermissionDenied(_)
        ));
        assert!(matches!(
            IpcError::from("Validation error: empty alert_id".to_string()),
            IpcError::Validation(_)
        ));
        assert!(matches!(
            IpcError::from("Not found: alert missing".to_string()),
            IpcError::NotFound(_)
        ));
        assert!(matches!(
            IpcError::from("Conflict: duplicate key".to_string()),
            IpcError::Conflict(_)
        ));
        assert!(matches!(
            IpcError::from("Upstream error: timeout".to_string()),
            IpcError::Upstream(_)
        ));
        assert!(matches!(
            IpcError::from("unexpected failure".to_string()),
            IpcError::Internal(_)
        ));
    }
}
