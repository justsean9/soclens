//! Microsoft Graph Beta email threat block/unblock submissions
//! (`/beta/security/threatSubmission/emailThreats`).

use super::{guard, MsDefenderXdrConnector, Res, GRAPH_OAUTH_SCOPE};
use crate::containment_guard::{
    is_forbidden_invisible_unicode, resolve_block_duration_days,
    validate_email_or_domain_block_target,
};
use crate::email_util::json_str_at;
use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::provider::CloseoutWritebackResult;
use crate::tenable::scrub_secrets_text;
use crate::transport::{HttpJsonTransport, HttpMethod, TransportBody};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailThreatBlockResult {
    pub submission_id: String,
    pub target: String,
    pub category: String,
    pub expiration_days: u32,
    pub expires_at: String,
    pub writeback: CloseoutWritebackResult,
}

impl MsDefenderXdrConnector {
    pub async fn submit_email_threat_block(
        &self,
        target: &str,
        reason: &str,
        protected_domains: &[String],
        requested_days: Option<u32>,
        max_days_setting: Option<&str>,
    ) -> Res<EmailThreatBlockResult> {
        self.submit_email_threat_block_with_transport(
            target,
            reason,
            protected_domains,
            requested_days,
            max_days_setting,
            &self.tx(),
        )
        .await
    }

    pub async fn submit_email_threat_block_with_transport(
        &self,
        target: &str,
        reason: &str,
        protected_domains: &[String],
        requested_days: Option<u32>,
        max_days_setting: Option<&str>,
        tx: &dyn HttpJsonTransport,
    ) -> Res<EmailThreatBlockResult> {
        let canonical_target = validate_email_or_domain_block_target(target, protected_domains)?;
        let expiration_days = resolve_block_duration_days(requested_days, max_days_setting)?;
        let expires_at = (Utc::now() + ChronoDuration::days(i64::from(expiration_days)))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        let base = self.config.resolved_graph_base_url();
        validate_outbound_url(&base)?;
        let tok = self.token(GRAPH_OAUTH_SCOPE, tx).await?;
        let scrubbed_note = scrub_secrets_text(
            reason.trim(),
            &[self.config.client_secret.as_str(), tok.as_str()],
        );
        let note = if scrubbed_note.is_empty() {
            "SOCLens email threat block".to_string()
        } else {
            scrubbed_note
        };
        let category = "phishing";
        let mut payload = json!({
            "@odata.type": "#microsoft.graph.security.emailContentThreatSubmission",
            "category": category,
            "tenantAllowOrBlockListAction": {
                "action": "block",
                "expirationDateTime": expires_at,
                "note": note,
            }
        });
        if canonical_target.contains('@') {
            payload["senderEmailAddress"] = json!(canonical_target);
        } else {
            payload["senderDomain"] = json!(canonical_target);
        }
        let url = format!("{base}/beta/security/threatSubmission/emailThreats");
        let mut req = Self::bearer(HttpMethod::Post, url, &tok);
        req.body = Some(TransportBody::Json(payload));
        let body = self
            .send_ok_with_token(req, &tok, tx)
            .await?
            .json()
            .map_err(|e| self.scrub_err_with_token(e, &tok))?;
        let submission_id = json_str_at(&body, &["/id"]);
        let tail = if submission_id.is_empty() {
            String::new()
        } else {
            format!(" (submission_id={submission_id})")
        };
        let writeback = CloseoutWritebackResult {
            synced: true,
            message: format!(
                "Defender XDR email threat block submitted for {canonical_target}{tail}."
            ),
            upstream_action: "email_threat:block".into(),
        };
        Ok(EmailThreatBlockResult {
            submission_id,
            target: canonical_target,
            category: category.into(),
            expiration_days,
            expires_at,
            writeback,
        })
    }

    pub async fn delete_email_threat_block(
        &self,
        submission_id: &str,
    ) -> Res<CloseoutWritebackResult> {
        self.delete_email_threat_block_with_transport(submission_id, &self.tx())
            .await
    }

    pub async fn delete_email_threat_block_with_transport(
        &self,
        submission_id: &str,
        tx: &dyn HttpJsonTransport,
    ) -> Res<CloseoutWritebackResult> {
        if submission_id.chars().any(is_forbidden_invisible_unicode) {
            return Err(guard(
                "Defender XDR submission_id contains forbidden Unicode characters.",
            ));
        }
        let enc_id = validate_and_encode_path_segment(submission_id)?;
        let base = self.config.resolved_graph_base_url();
        validate_outbound_url(&base)?;
        let tok = self.token(GRAPH_OAUTH_SCOPE, tx).await?;
        let url = format!("{base}/beta/security/threatSubmission/emailThreats/{enc_id}");
        let req = Self::bearer(HttpMethod::Delete, url, &tok);
        let _ = self.send_ok_with_token(req, &tok, tx).await?;
        Ok(CloseoutWritebackResult {
            synced: true,
            message: format!("Defender XDR email threat block '{enc_id}' deleted."),
            upstream_action: "email_threat:delete".into(),
        })
    }
}
