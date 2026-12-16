//! Outbound Notifications & Webhooks subsystem (Everbridge xMatters Flow/REST & generic HTTP webhooks).
//!
//! Provides multi-target configuration with encrypted/PAM secret key binding, SSRF-hardened URL
//! validation, safe JSON payload templating with mandatory secret redaction, RFC 2104 HMAC-SHA256
//! payload signing, bounded retry/backoff delivery over `HttpJsonTransport`, and policy-gated
//! notification routing rules with kill-switch and cooldown throttling.

mod dispatcher;
mod models;
mod rules;
mod ssrf;
mod template;

pub use dispatcher::*;
pub use models::*;
pub use rules::*;
pub use ssrf::*;
pub use template::*;
