use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalystIdentity {
    pub analyst_id: String,
    pub display_name: String,
    pub source: String,
}

/// Return the active OS username using native OS APIs (`whoami::username`),
/// falling back to `USERNAME`, `USER`, or `LOGNAME` only when unavailable or blank.
pub fn os_username() -> Option<String> {
    if let Ok(name) = whoami::username() {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    ["USERNAME", "USER", "LOGNAME"].into_iter().find_map(|key| {
        env::var(key)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    })
}

/// Detect the active analyst identity from native OS APIs and AD environment
/// variables, honoring an explicit manual override when configured.
pub fn resolve_analyst_identity(manual_override: Option<&str>) -> AnalystIdentity {
    if let Some(manual) = manual_override.map(str::trim).filter(|s| !s.is_empty()) {
        return AnalystIdentity {
            analyst_id: manual.to_string(),
            display_name: manual.to_string(),
            source: "manual".to_string(),
        };
    }

    let domain = env::var("USERDOMAIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let user = os_username().unwrap_or_else(|| "soc-analyst".to_string());

    let full = match domain {
        Some(dom) if !dom.eq_ignore_ascii_case(&user) => format!("{dom}\\{user}"),
        _ => user.clone(),
    };

    AnalystIdentity {
        analyst_id: full,
        display_name: user,
        source: "os_auto".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_override_wins() {
        let id = resolve_analyst_identity(Some("CORP\\alice"));
        assert_eq!(id.analyst_id, "CORP\\alice");
        assert_eq!(id.source, "manual");
    }

    #[test]
    fn auto_detects_non_empty() {
        let id = resolve_analyst_identity(None);
        assert!(!id.analyst_id.is_empty());
        assert_eq!(id.source, "os_auto");
    }

    #[test]
    fn os_username_returns_non_empty_native_user() {
        let user = os_username().expect("os_username should return a native username");
        assert!(!user.trim().is_empty());
        assert_eq!(user, user.trim());
    }
}
