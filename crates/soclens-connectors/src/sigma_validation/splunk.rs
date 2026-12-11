//! Bounded, read-only Splunk live SPL validation (`/services/search/parser`
//! and `/services/search/jobs/oneshot`).

use super::{
    failure_result, has_forbidden_invisible_char, sanitize_error, truncate_diagnostic,
    validate_validation_base_url, SigmaLiveTarget, SigmaLiveValidationRequest,
    SigmaLiveValidationResult, SigmaValidationTargetStatus, SplunkValidationConfig,
    DEFAULT_SPLUNK_EARLIEST, DEFAULT_SPLUNK_LATEST, LIVE_VALIDATION_TIMEOUT_SECS, MAX_DIAGNOSTICS,
    MAX_SAMPLE_EVENTS, MAX_VALIDATION_RESULTS,
};
use crate::http_client::TLS_VERIFICATION_REQUIRED_MSG;
use crate::splunk::{validate_readonly_spl, validate_spl_time_bound};
use crate::transport::{HttpJsonTransport, TransportBody, TransportRequest};
use crate::ConnectorError;
use serde_json::Value;
use std::time::Instant;

fn extract_splunk_messages(val: &Value, scrub: &dyn Fn(&str) -> String) -> Vec<String> {
    val.get("messages")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    let kind = m.get("type").and_then(Value::as_str).unwrap_or("INFO");
                    let text = m.get("text").and_then(Value::as_str)?.trim();
                    if text.is_empty() {
                        None
                    } else {
                        Some(truncate_diagnostic(scrub(&format!("[{kind}] {text}"))))
                    }
                })
                .take(MAX_DIAGNOSTICS)
                .collect()
        })
        .unwrap_or_default()
}

fn has_splunk_error_message(val: &Value) -> bool {
    val.get("messages")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|m| {
                m.get("type").and_then(Value::as_str).is_some_and(|t| {
                    t.eq_ignore_ascii_case("ERROR") || t.eq_ignore_ascii_case("FATAL")
                })
            })
        })
}

fn non_empty_bound<'a>(opt: Option<&'a str>, fallback: &'a str) -> &'a str {
    opt.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
}

pub async fn validate_splunk_live_with_transport(
    config: &SplunkValidationConfig,
    req: &SigmaLiveValidationRequest,
    tx: &dyn HttpJsonTransport,
) -> SigmaLiveValidationResult {
    let started = Instant::now();
    let scrub = |s: &str| config.scrub_text(s);
    let fail = |syntax_ok: bool, diags: Vec<String>, err: String| {
        failure_result(
            SigmaLiveTarget::Splunk,
            syntax_ok,
            started,
            diags,
            err,
            &scrub,
        )
    };

    if !config.is_configured() {
        return fail(
            false,
            vec![],
            "Splunk validation target is not configured.".into(),
        );
    }
    if !config.verify_ssl {
        return fail(false, vec![], TLS_VERIFICATION_REQUIRED_MSG.into());
    }
    let base = match validate_validation_base_url(&config.base_url, false, "Splunk") {
        Ok(b) => b,
        Err(e) => return fail(false, vec![], sanitize_error(&e, &scrub)),
    };
    if has_forbidden_invisible_char(&req.query) {
        return fail(
            false,
            vec![],
            "SPL query contains forbidden invisible or BiDi Unicode characters.".into(),
        );
    }
    let normalized_spl = match validate_readonly_spl(&req.query) {
        Ok(q) => q,
        Err(e) => return fail(false, vec![], sanitize_error(&e, &scrub)),
    };
    let earliest = match validate_spl_time_bound(
        non_empty_bound(req.earliest.as_deref(), DEFAULT_SPLUNK_EARLIEST),
        "earliest",
    ) {
        Ok(v) => v,
        Err(e) => return fail(false, vec![], sanitize_error(&e, &scrub)),
    };
    let latest = match validate_spl_time_bound(
        non_empty_bound(req.latest.as_deref(), DEFAULT_SPLUNK_LATEST),
        "latest",
    ) {
        Ok(v) => v,
        Err(e) => return fail(false, vec![], sanitize_error(&e, &scrub)),
    };

    let mut parser_req = match config.apply_auth(TransportRequest::post(format!(
        "{base}/services/search/parser"
    ))) {
        Ok(r) => r,
        Err(e) => return fail(false, vec![], sanitize_error(&e, &scrub)),
    };
    parser_req.body = Some(TransportBody::Form(vec![
        ("q".into(), normalized_spl.clone()),
        ("output_mode".into(), "json".into()),
        ("parse_only".into(), "t".into()),
    ]));

    let parser_resp = match tx.execute(parser_req).await {
        Ok(r) => r,
        Err(e) => return fail(false, vec![], sanitize_error(&e, &scrub)),
    };
    if parser_resp.status == 401 || parser_resp.status == 403 {
        return fail(
            false,
            vec![],
            "Splunk authentication failed (HTTP 401/403).".into(),
        );
    }
    if (300..400).contains(&parser_resp.status) {
        return fail(
            false,
            vec![],
            format!(
                "Splunk parser blocked unexpected redirect (HTTP {}).",
                parser_resp.status
            ),
        );
    }
    if parser_resp.status >= 400 {
        let parsed_msgs = parser_resp
            .json()
            .ok()
            .map(|v| extract_splunk_messages(&v, &scrub))
            .unwrap_or_default();
        let detail = if !parsed_msgs.is_empty() {
            parsed_msgs.join("; ")
        } else {
            config.scrub_text(&parser_resp.body)
        };
        let msg = if detail.trim().is_empty() {
            format!("Splunk syntax check failed (HTTP {}).", parser_resp.status)
        } else {
            format!(
                "Splunk syntax check failed (HTTP {}): {detail}",
                parser_resp.status
            )
        };
        let diags = if parsed_msgs.is_empty() {
            vec![msg.clone()]
        } else {
            parsed_msgs
        };
        return fail(false, diags, msg);
    }
    if !(200..300).contains(&parser_resp.status) {
        return fail(
            false,
            vec![],
            format!(
                "Splunk parser unexpected HTTP status {}.",
                parser_resp.status
            ),
        );
    }
    let parser_json = match parser_resp.json() {
        Ok(v) => v,
        Err(e) => {
            let msg = sanitize_error(&e, &scrub);
            return fail(false, vec![msg.clone()], msg);
        }
    };
    let mut diagnostics = extract_splunk_messages(&parser_json, &scrub);
    if has_splunk_error_message(&parser_json) {
        let err = diagnostics
            .first()
            .cloned()
            .unwrap_or_else(|| "Splunk reported a syntax error.".into());
        return fail(false, diagnostics, err);
    }

    let mut oneshot_req = match config.apply_auth(TransportRequest::post(format!(
        "{base}/services/search/jobs/oneshot"
    ))) {
        Ok(r) => r,
        Err(e) => return fail(true, diagnostics, sanitize_error(&e, &scrub)),
    };
    oneshot_req.body = Some(TransportBody::Form(vec![
        ("search".into(), normalized_spl),
        ("earliest_time".into(), earliest),
        ("latest_time".into(), latest),
        ("output_mode".into(), "json".into()),
        ("count".into(), MAX_VALIDATION_RESULTS.to_string()),
        ("max_count".into(), MAX_VALIDATION_RESULTS.to_string()),
        ("max_time".into(), LIVE_VALIDATION_TIMEOUT_SECS.to_string()),
    ]));

    let oneshot_resp = match tx.execute(oneshot_req).await {
        Ok(r) => r,
        Err(e) => return fail(true, diagnostics, sanitize_error(&e, &scrub)),
    };
    if oneshot_resp.status == 401 || oneshot_resp.status == 403 {
        return fail(
            true,
            diagnostics,
            "Splunk authentication failed (HTTP 401/403).".into(),
        );
    }
    if (300..400).contains(&oneshot_resp.status) {
        return fail(
            true,
            diagnostics,
            format!(
                "Splunk oneshot blocked unexpected redirect (HTTP {}).",
                oneshot_resp.status
            ),
        );
    }
    if oneshot_resp.status >= 400 {
        let parsed_msgs = oneshot_resp
            .json()
            .ok()
            .map(|v| extract_splunk_messages(&v, &scrub))
            .unwrap_or_default();
        if !parsed_msgs.is_empty() {
            let detail = parsed_msgs.join("; ");
            let msg = format!(
                "Splunk oneshot execution failed (HTTP {}): {detail}",
                oneshot_resp.status
            );
            diagnostics.extend(parsed_msgs);
            diagnostics.truncate(MAX_DIAGNOSTICS);
            return fail(true, diagnostics, msg);
        }
        let err = ConnectorError::Upstream {
            status: oneshot_resp.status,
            detail: config.scrub_text(&oneshot_resp.body),
        };
        return fail(true, diagnostics, sanitize_error(&err, &scrub));
    }
    if !(200..300).contains(&oneshot_resp.status) {
        return fail(
            true,
            diagnostics,
            format!(
                "Splunk oneshot unexpected HTTP status {}.",
                oneshot_resp.status
            ),
        );
    }
    let oneshot_json = match oneshot_resp.json() {
        Ok(v) => v,
        Err(e) => return fail(true, diagnostics, sanitize_error(&e, &scrub)),
    };
    let oneshot_msgs = extract_splunk_messages(&oneshot_json, &scrub);
    let oneshot_failed = has_splunk_error_message(&oneshot_json);
    if oneshot_failed {
        let err = oneshot_msgs
            .iter()
            .find(|m| m.starts_with("[ERROR]") || m.starts_with("[FATAL]"))
            .or_else(|| oneshot_msgs.last())
            .cloned()
            .unwrap_or_else(|| "Splunk oneshot execution error.".into());
        diagnostics.extend(oneshot_msgs);
        diagnostics.truncate(MAX_DIAGNOSTICS);
        if !diagnostics.iter().any(|d| d == &err) && !diagnostics.is_empty() {
            let last_idx = diagnostics.len() - 1;
            diagnostics[last_idx] = err.clone();
        }
        return fail(true, diagnostics, err);
    }
    diagnostics.extend(oneshot_msgs);
    diagnostics.truncate(MAX_DIAGNOSTICS);
    let results = oneshot_json
        .get("results")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let match_count = Some(results.len().min(MAX_VALIDATION_RESULTS));
    let sample_events = results
        .into_iter()
        .take(MAX_SAMPLE_EVENTS)
        .map(|ev| config.scrub_json(&ev))
        .collect();

    SigmaLiveValidationResult {
        target: SigmaLiveTarget::Splunk,
        valid: true,
        syntax_ok: true,
        execution_ms: started.elapsed().as_millis() as u64,
        match_count,
        sample_events,
        diagnostics,
        error: None,
    }
}

pub async fn check_splunk_health_with_transport(
    config: &SplunkValidationConfig,
    tx: &dyn HttpJsonTransport,
) -> SigmaValidationTargetStatus {
    let endpoint = config.display_endpoint();
    let label = "Splunk".to_string();
    let scrub = |s: &str| config.scrub_text(s);
    let status = |configured: bool, healthy: bool, msg: String| SigmaValidationTargetStatus {
        target: SigmaLiveTarget::Splunk,
        label: label.clone(),
        endpoint: endpoint.clone(),
        configured,
        healthy,
        message: Some(msg),
    };

    if !config.is_configured() {
        return status(
            false,
            false,
            "Splunk URL or credentials not configured.".into(),
        );
    }
    if !config.verify_ssl {
        return status(true, false, TLS_VERIFICATION_REQUIRED_MSG.into());
    }
    let base = match validate_validation_base_url(&config.base_url, false, "Splunk") {
        Ok(b) => b,
        Err(e) => return status(true, false, sanitize_error(&e, &scrub)),
    };
    let mut req = match config.apply_auth(TransportRequest::get(format!(
        "{base}/services/server/info"
    ))) {
        Ok(r) => r,
        Err(e) => return status(true, false, sanitize_error(&e, &scrub)),
    };
    req.query = vec![("output_mode".into(), "json".into())];
    match tx.execute(req).await {
        Ok(resp) if (200..300).contains(&resp.status) => {
            let parsed = match resp.json() {
                Ok(v) => v,
                Err(e) => return status(true, false, sanitize_error(&e, &scrub)),
            };
            let ver = parsed
                .get("entry")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|e| e.get("content"))
                .and_then(|c| c.get("version"))
                .and_then(Value::as_str)
                .map(|s| config.scrub_text(s))
                .unwrap_or_else(|| "ok".into());
            status(
                true,
                true,
                truncate_diagnostic(format!("Connected (Splunk {ver})")),
            )
        }
        Ok(resp) if resp.status == 401 || resp.status == 403 => status(
            true,
            false,
            "Splunk authentication failed (HTTP 401/403).".into(),
        ),
        Ok(resp) => status(
            true,
            false,
            format!("Splunk health check HTTP {}", resp.status),
        ),
        Err(e) => status(true, false, sanitize_error(&e, &scrub)),
    }
}
