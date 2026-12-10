//! Adaptive Card v1.4, Workflow Webhook, Legacy Connector, and Graph Channel message builders.
//! All untrusted alert metadata is redacted and escaped before serialization.

use super::models::TeamsNotificationRequest;
use crate::http_client::validate_public_https_url;
use crate::slack::truncate_chars;
use crate::ConnectorError;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;

const MAX_TITLE_CHARS: usize = 160;
const MAX_SUMMARY_CHARS: usize = 3500;
const MAX_FACTS: usize = 12;
const MAX_ENTITIES: usize = 12;
const MAX_ACTION_LINKS: usize = 5;
const MAX_ACTION_TITLE_CHARS: usize = 64;

/// Escape untrusted text for Adaptive Card markdown fields to prevent spoofed markdown links
/// or control-character injection.
pub fn escape_teams_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '[' => out.push_str(r"\["),
            ']' => out.push_str(r"\]"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if c.is_control() && !matches!(c, '\n' | '\t') => {}
            c => out.push(c),
        }
    }
    out
}

/// Escape untrusted text for HTML body fragments in Microsoft Graph channel messages.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c if c.is_control() && !matches!(c, '\n' | '\t') => {}
            c => out.push(c),
        }
    }
    out
}

fn severity_style(raw: &str) -> (&'static str, &'static str, &'static str) {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" | "SEV1" | "P1" => ("CRITICAL", "Attention", "D13438"),
        "HIGH" | "SEV2" | "P2" => ("HIGH", "Attention", "E74856"),
        "MEDIUM" | "SEV3" | "P3" => ("MEDIUM", "Warning", "FFB900"),
        "LOW" | "SEV4" | "P4" => ("LOW", "Accent", "0078D4"),
        _ => ("INFO", "Default", "605E5C"),
    }
}

fn validated_links(
    req: &TeamsNotificationRequest,
) -> Result<Vec<(String, String)>, ConnectorError> {
    let mut out = Vec::new();
    for link in req.links.iter().take(MAX_ACTION_LINKS) {
        let raw_url = link.url.trim();
        if raw_url.is_empty() {
            continue;
        }
        let parsed = validate_public_https_url(raw_url).map_err(|_| {
            ConnectorError::GuardBlocked(
                "Teams deep-link URL must be a valid public https:// URL without embedded credentials.".into(),
            )
        })?;
        let clean_lbl: String = redact_secrets(link.label.trim())
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        let label = if clean_lbl.is_empty() {
            "Open Link".to_string()
        } else {
            truncate_chars(&clean_lbl, MAX_ACTION_TITLE_CHARS)
        };
        out.push((label, parsed.as_str().to_string()));
    }
    Ok(out)
}

/// Build a redacted, escaped Microsoft Teams Adaptive Card v1.4 JSON object.
pub fn build_teams_adaptive_card(req: &TeamsNotificationRequest) -> Result<Value, ConnectorError> {
    if req.title.trim().is_empty() && req.summary.trim().is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "Microsoft Teams notification requires title or summary.".into(),
        ));
    }
    let (sev, color, _) = severity_style(&req.severity);
    let clean_title = escape_teams_text(&redact_secrets(req.title.trim()));
    let header = if clean_title.is_empty() {
        format!("[{sev}] SOCLens Notification")
    } else {
        truncate_chars(&format!("[{sev}] {clean_title}"), MAX_TITLE_CHARS)
    };

    let mut facts: Vec<Value> = vec![json!({ "title": "Severity", "value": sev })];
    for (label, raw) in [
        ("Source", req.source.as_str()),
        ("Tenant", req.tenant.as_str()),
        ("Status", req.status.as_str()),
        ("Verdict", req.verdict.as_str()),
    ] {
        if facts.len() >= MAX_FACTS {
            break;
        }
        let v = escape_teams_text(&redact_secrets(raw.trim()));
        if !v.is_empty() {
            facts.push(json!({ "title": label, "value": v }));
        }
    }
    let clean_entities: Vec<String> = req
        .entities
        .iter()
        .map(|e| escape_teams_text(&redact_secrets(e.trim())))
        .filter(|e| !e.is_empty())
        .take(MAX_ENTITIES)
        .collect();
    if !clean_entities.is_empty() && facts.len() < MAX_FACTS {
        facts.push(json!({
            "title": "Entities / IOCs",
            "value": clean_entities.join(", ")
        }));
    }
    for f in &req.facts {
        if facts.len() >= MAX_FACTS {
            break;
        }
        let t = escape_teams_text(&redact_secrets(f.title.trim()));
        let v = escape_teams_text(&redact_secrets(f.value.trim()));
        if !t.is_empty() && !v.is_empty() {
            facts.push(json!({ "title": t, "value": v }));
        }
    }

    let mut body = vec![
        json!({
            "type": "TextBlock",
            "size": "Large",
            "weight": "Bolder",
            "color": color,
            "wrap": true,
            "text": header
        }),
        json!({
            "type": "FactSet",
            "facts": facts
        }),
    ];

    let clean_summary = escape_teams_text(&redact_secrets(req.summary.trim()));
    if !clean_summary.is_empty() {
        body.push(json!({
            "type": "TextBlock",
            "wrap": true,
            "separator": true,
            "text": truncate_chars(&clean_summary, MAX_SUMMARY_CHARS)
        }));
    }

    body.push(json!({
        "type": "TextBlock",
        "size": "Small",
        "isSubtle": true,
        "wrap": true,
        "text": "Sent via SOCLens v4.0 (one-way outbound notification)"
    }));

    let links = validated_links(req)?;
    let mut card = json!({
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body
    });
    if !links.is_empty() {
        let actions: Vec<Value> = links
            .into_iter()
            .map(|(title, url)| {
                json!({
                    "type": "Action.OpenUrl",
                    "title": title,
                    "url": url
                })
            })
            .collect();
        card["actions"] = Value::Array(actions);
    }
    Ok(card)
}

/// Build the Power Automate / Teams Workflows Adaptive Card message envelope.
pub fn build_workflow_webhook_envelope(
    req: &TeamsNotificationRequest,
) -> Result<Value, ConnectorError> {
    let card = build_teams_adaptive_card(req)?;
    Ok(json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": card
        }]
    }))
}

/// Build a legacy Office 365 Connector MessageCard payload for compatibility.
pub fn build_legacy_connector_payload(
    req: &TeamsNotificationRequest,
) -> Result<Value, ConnectorError> {
    if req.title.trim().is_empty() && req.summary.trim().is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "Microsoft Teams notification requires title or summary.".into(),
        ));
    }
    let (sev, _, theme_color) = severity_style(&req.severity);
    let clean_title = escape_teams_text(&redact_secrets(req.title.trim()));
    let title = if clean_title.is_empty() {
        format!("[{sev}] SOCLens Notification")
    } else {
        truncate_chars(&format!("[{sev}] {clean_title}"), MAX_TITLE_CHARS)
    };
    let clean_summary = escape_teams_text(&redact_secrets(req.summary.trim()));
    let summary_text = if clean_summary.is_empty() {
        title.clone()
    } else {
        truncate_chars(&clean_summary, MAX_SUMMARY_CHARS)
    };

    let mut facts: Vec<Value> = vec![json!({ "name": "Severity", "value": sev })];
    for (label, raw) in [
        ("Source", req.source.as_str()),
        ("Tenant", req.tenant.as_str()),
        ("Status", req.status.as_str()),
        ("Verdict", req.verdict.as_str()),
    ] {
        let v = escape_teams_text(&redact_secrets(raw.trim()));
        if !v.is_empty() {
            facts.push(json!({ "name": label, "value": v }));
        }
    }
    for f in req.facts.iter().take(MAX_FACTS) {
        let t = escape_teams_text(&redact_secrets(f.title.trim()));
        let v = escape_teams_text(&redact_secrets(f.value.trim()));
        if !t.is_empty() && !v.is_empty() {
            facts.push(json!({ "name": t, "value": v }));
        }
    }
    let links = validated_links(req)?;
    let mut payload = json!({
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "themeColor": theme_color,
        "summary": title,
        "sections": [{
            "activityTitle": title,
            "facts": facts,
            "text": summary_text,
            "markdown": true
        }]
    });
    if !links.is_empty() {
        let actions: Vec<Value> = links
            .into_iter()
            .map(|(name, uri)| {
                json!({
                    "@type": "OpenUri",
                    "name": name,
                    "targets": [{ "os": "default", "uri": uri }]
                })
            })
            .collect();
        payload["potentialAction"] = Value::Array(actions);
    }
    Ok(payload)
}

/// Build a Microsoft Graph Channel Message payload with an Adaptive Card attachment.
pub fn build_graph_channel_message_payload(
    req: &TeamsNotificationRequest,
) -> Result<Value, ConnectorError> {
    let card = build_teams_adaptive_card(req)?;
    let card_json = serde_json::to_string(&card)
        .map_err(|e| ConnectorError::Http(redact_secrets(&format!("Card serialize error: {e}"))))?;
    let (sev, _, _) = severity_style(&req.severity);
    let safe_title = escape_html(&redact_secrets(req.title.trim()));
    let heading = if safe_title.is_empty() {
        format!("[{sev}] SOCLens Notification")
    } else {
        format!("[{sev}] {safe_title}")
    };
    let attachment_id = "soclens-card-1";
    Ok(json!({
        "body": {
            "contentType": "html",
            "content": format!("<p>{heading}</p><attachment id=\"{attachment_id}\"></attachment>")
        },
        "attachments": [{
            "id": attachment_id,
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": card_json
        }]
    }))
}
