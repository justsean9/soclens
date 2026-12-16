//! Native OS user verification via Touch ID / macOS LocalAuthentication,
//! Windows Hello / AD credentials, and Linux Polkit (`robius-authentication`).

use robius_authentication::{
    AndroidText, BiometricStrength, Context, Error as RobiusError, PolicyBuilder, Text, WindowsText,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;
use thiserror::Error;

pub const POLKIT_ACTION_ID: &str = "com.justsean9.soclens.unlock";
pub const POLKIT_POLICY_PATH: &str = "/usr/share/polkit-1/actions/com.justsean9.soclens.policy";
const DBUS_SYSTEM_SOCKET_PATHS: &[&str] = &[
    "/run/dbus/system_bus_socket",
    "/var/run/dbus/system_bus_socket",
];
const OS_AUTH_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsAuthMethod {
    MacosLocalAuth,
    WindowsHelloOrAd,
    LinuxPolkit,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsAuthAvailability {
    pub available: bool,
    pub method: OsAuthMethod,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OsAuthError {
    #[error("OS authentication was cancelled by the user")]
    Cancelled,
    #[error("OS authentication was denied")]
    Denied,
    #[error("OS authentication is unavailable: {0}")]
    Unavailable(String),
    #[error("OS authentication failed: {0}")]
    Failed(String),
}

pub trait OsAuthenticator: Send + Sync {
    fn availability(&self) -> OsAuthAvailability;
    fn verify_local_user(&self, reason: &str) -> Result<(), OsAuthError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NativeOsAuthenticator;

impl NativeOsAuthenticator {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_polkit_availability(policy_path: &Path, dbus_sockets: &[&str]) -> OsAuthAvailability {
    let policy_exists = policy_path.is_file();
    let dbus_exists = dbus_sockets.iter().any(|p| Path::new(p).exists());

    if policy_exists && dbus_exists {
        return OsAuthAvailability {
            available: true,
            method: OsAuthMethod::LinuxPolkit,
            detail: "Linux Polkit desktop authentication is available.".to_string(),
            install_hint: None,
        };
    }

    let mut missing = Vec::new();
    let mut install_hint = None;
    if !policy_exists {
        missing.push(format!("missing Polkit policy {}", policy_path.display()));
        install_hint = Some(format!(
            "sudo install -Dm644 src-tauri/packaging/com.justsean9.soclens.policy {}",
            policy_path.display()
        ));
    }
    if !dbus_exists {
        missing.push("D-Bus system bus socket not found".to_string());
    }

    OsAuthAvailability {
        available: false,
        method: OsAuthMethod::LinuxPolkit,
        detail: format!("Linux Polkit unavailable: {}", missing.join("; ")),
        install_hint,
    }
}

fn map_robius_error(err: RobiusError) -> OsAuthError {
    match err {
        RobiusError::UserCanceled | RobiusError::AppCanceled | RobiusError::SystemCanceled => {
            OsAuthError::Cancelled
        }
        RobiusError::Authentication | RobiusError::Exhausted => OsAuthError::Denied,
        RobiusError::Unavailable
        | RobiusError::NotEnrolled
        | RobiusError::PasscodeNotSet
        | RobiusError::NotConfigured
        | RobiusError::DisabledByPolicy
        | RobiusError::NotInteractive
        | RobiusError::BiometryDisconnected
        | RobiusError::NotPaired
        | RobiusError::CompanionNotAvailable => OsAuthError::Unavailable(err.to_string()),
        other => OsAuthError::Failed(other.to_string()),
    }
}

impl OsAuthenticator for NativeOsAuthenticator {
    fn availability(&self) -> OsAuthAvailability {
        #[cfg(target_os = "macos")]
        {
            OsAuthAvailability {
                available: true,
                method: OsAuthMethod::MacosLocalAuth,
                detail: "macOS LocalAuthentication (Touch ID / password) is available.".to_string(),
                install_hint: None,
            }
        }
        #[cfg(target_os = "windows")]
        {
            OsAuthAvailability {
                available: true,
                method: OsAuthMethod::WindowsHelloOrAd,
                detail: "Windows Hello / OS credential prompt is available.".to_string(),
                install_hint: None,
            }
        }
        #[cfg(target_os = "linux")]
        {
            linux_polkit_availability(Path::new(POLKIT_POLICY_PATH), DBUS_SYSTEM_SOCKET_PATHS)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            OsAuthAvailability {
                available: false,
                method: OsAuthMethod::Unavailable,
                detail: "Native OS authentication is not supported on this platform.".to_string(),
                install_hint: None,
            }
        }
    }

    fn verify_local_user(&self, reason: &str) -> Result<(), OsAuthError> {
        let avail = self.availability();
        if !avail.available {
            return Err(OsAuthError::Unavailable(avail.detail));
        }

        let trimmed = reason.trim();
        let prompt = if trimmed.is_empty() {
            "authenticate to unlock SOCLens"
        } else {
            trimmed
        };

        let policy = PolicyBuilder::new()
            .biometrics(Some(BiometricStrength::Strong))
            .password(true)
            .action_ids([POLKIT_ACTION_ID])
            .build()
            .ok_or_else(|| OsAuthError::Failed("Failed to build OS auth policy".to_string()))?;

        let text = Text {
            android: AndroidText {
                title: "SOCLens Authentication",
                subtitle: Some(prompt),
                description: None,
            },
            apple: prompt,
            windows: WindowsText::new_truncated("SOCLens Authentication", prompt),
        };

        let (tx, rx) = mpsc::sync_channel::<Result<(), OsAuthError>>(1);
        let ctx = Context::new(());
        ctx.authenticate(text, &policy, move |auth_res| {
            let mapped = auth_res.map_err(map_robius_error);
            let _ = tx.send(mapped);
        })
        .map_err(map_robius_error)?;

        match rx.recv_timeout(OS_AUTH_TIMEOUT) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(OsAuthError::Failed(
                "OS authentication timed out after 120s".to_string(),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(OsAuthError::Failed(
                "OS authentication callback disconnected".to_string(),
            )),
        }
    }
}

#[derive(Debug, Clone)]
enum StaticOsAuthOutcome {
    Ok,
    Denied,
    Cancelled,
    Unavailable(String),
}

#[derive(Debug, Clone)]
pub struct StaticOsAuthenticator {
    outcome: StaticOsAuthOutcome,
}

impl StaticOsAuthenticator {
    pub fn always_ok() -> Self {
        Self {
            outcome: StaticOsAuthOutcome::Ok,
        }
    }

    pub fn always_denied() -> Self {
        Self {
            outcome: StaticOsAuthOutcome::Denied,
        }
    }

    pub fn always_cancelled() -> Self {
        Self {
            outcome: StaticOsAuthOutcome::Cancelled,
        }
    }

    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            outcome: StaticOsAuthOutcome::Unavailable(reason.into()),
        }
    }
}

impl OsAuthenticator for StaticOsAuthenticator {
    fn availability(&self) -> OsAuthAvailability {
        match &self.outcome {
            StaticOsAuthOutcome::Unavailable(reason) => OsAuthAvailability {
                available: false,
                method: OsAuthMethod::Unavailable,
                detail: reason.clone(),
                install_hint: None,
            },
            _ => OsAuthAvailability {
                available: true,
                method: OsAuthMethod::LinuxPolkit,
                detail: "Static test OS authenticator".to_string(),
                install_hint: None,
            },
        }
    }

    fn verify_local_user(&self, _reason: &str) -> Result<(), OsAuthError> {
        match &self.outcome {
            StaticOsAuthOutcome::Ok => Ok(()),
            StaticOsAuthOutcome::Denied => Err(OsAuthError::Denied),
            StaticOsAuthOutcome::Cancelled => Err(OsAuthError::Cancelled),
            StaticOsAuthOutcome::Unavailable(reason) => {
                Err(OsAuthError::Unavailable(reason.clone()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn static_os_authenticator_outcomes_behave_as_configured() {
        let ok = StaticOsAuthenticator::always_ok();
        assert!(ok.availability().available);
        assert!(ok.verify_local_user("unlock").is_ok());

        let denied = StaticOsAuthenticator::always_denied();
        assert_eq!(denied.verify_local_user("unlock"), Err(OsAuthError::Denied));

        let cancelled = StaticOsAuthenticator::always_cancelled();
        assert_eq!(
            cancelled.verify_local_user("unlock"),
            Err(OsAuthError::Cancelled)
        );

        let unavail = StaticOsAuthenticator::unavailable("no polkit agent");
        assert!(!unavail.availability().available);
        assert_eq!(
            unavail.verify_local_user("unlock"),
            Err(OsAuthError::Unavailable("no polkit agent".to_string()))
        );
    }

    #[test]
    fn linux_polkit_availability_reports_install_hint_when_policy_missing() {
        let dir = tempdir().unwrap();
        let missing_policy = dir.path().join("com.justsean9.soclens.policy");
        let fake_dbus = dir.path().join("system_bus_socket");
        std::fs::write(&fake_dbus, "").unwrap();

        let avail = linux_polkit_availability(&missing_policy, &[fake_dbus.to_str().unwrap()]);
        assert!(!avail.available);
        assert_eq!(avail.method, OsAuthMethod::LinuxPolkit);
        assert!(avail
            .install_hint
            .as_deref()
            .unwrap_or("")
            .contains("sudo install -Dm644"));

        std::fs::write(&missing_policy, "<policyconfig/>").unwrap();
        let avail_ok = linux_polkit_availability(&missing_policy, &[fake_dbus.to_str().unwrap()]);
        assert!(avail_ok.available);
        assert!(avail_ok.install_hint.is_none());
    }

    #[test]
    fn polkit_policy_xml_uses_auth_self_and_never_auth_admin_or_keep() {
        let xml = include_str!("../../../src-tauri/packaging/com.justsean9.soclens.policy");
        assert!(xml.contains(POLKIT_ACTION_ID));
        assert!(xml.contains("<allow_any>auth_self</allow_any>"));
        assert!(xml.contains("<allow_inactive>auth_self</allow_inactive>"));
        assert!(xml.contains("<allow_active>auth_self</allow_active>"));
        assert!(!xml.contains("auth_self_keep"));
        assert!(!xml.contains("auth_admin"));
    }
}
