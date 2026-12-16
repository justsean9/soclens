use crate::GuardError;
use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, Utc};
use regex::Regex;
use std::sync::LazyLock;

const MAX_SPL_LOOKBACK_DAYS: u64 = 365;

static INLINE_TIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(earliest|latest)\s*=\s*("[^"]*"|'[^']*'|[^\s),|\]]*)"#).unwrap()
});

pub(super) fn is_time_boundary(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '(' | ',' | ')' | ']' | '"' | '\'' | '`')
}

pub(super) fn has_trailing_time_key(cur: &str) -> bool {
    let trimmed = cur.trim_end();
    let Some(before_eq) = trimmed.strip_suffix('=') else {
        return false;
    };
    let head = before_eq.trim_end();
    let lower = head.to_ascii_lowercase();
    for kw in ["earliest", "latest"] {
        if let Some(prefix) = lower.strip_suffix(kw) {
            if prefix.chars().next_back().is_none_or(is_time_boundary) {
                return true;
            }
        }
    }
    false
}

fn is_valid_snap_unit(snap: &str) -> bool {
    matches!(
        snap,
        "s" | "sec"
            | "secs"
            | "second"
            | "seconds"
            | "m"
            | "min"
            | "mins"
            | "minute"
            | "minutes"
            | "h"
            | "hr"
            | "hrs"
            | "hour"
            | "hours"
            | "d"
            | "day"
            | "days"
            | "w"
            | "wk"
            | "wks"
            | "week"
            | "weeks"
            | "w0"
            | "w1"
            | "w2"
            | "w3"
            | "w4"
            | "w5"
            | "w6"
            | "mon"
            | "month"
            | "months"
            | "q"
            | "qtr"
            | "quarter"
            | "quarters"
            | "y"
            | "yr"
            | "yrs"
            | "year"
            | "years"
    )
}

fn validate_timestamp_within_window(dt: DateTime<Utc>, label: &str) -> Result<(), GuardError> {
    let now = Utc::now();
    let oldest = now - Duration::days(MAX_SPL_LOOKBACK_DAYS as i64);
    let newest = now + Duration::days(1);
    if dt < oldest {
        return Err(GuardError::QueryBlocked(format!(
            "Splunk {label} timestamp exceeds maximum lookback window ({MAX_SPL_LOOKBACK_DAYS} days)."
        )));
    }
    if dt > newest {
        return Err(GuardError::QueryBlocked(format!(
            "Splunk {label} timestamp is too far in the future."
        )));
    }
    Ok(())
}

/// Validate Splunk `earliest_time` / `latest_time` bounds (fail-closed against `0`/`00`,
/// small Unix epochs like `1`, ancient ISO/date timestamps, and >365d lookbacks).
pub fn validate_spl_time_bound(raw: &str, label: &str) -> Result<String, GuardError> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(GuardError::QueryBlocked(format!(
            "Invalid Splunk {label} bound."
        )));
    }
    if !trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'@' | b':' | b'.' | b'_' | b'/')
    }) {
        return Err(GuardError::QueryBlocked(format!(
            "Splunk {label} contains disallowed characters."
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "all" | "alltime" | "rt") {
        return Err(GuardError::QueryBlocked(format!(
            "Unbounded Splunk {label} ('{trimmed}') is blocked."
        )));
    }

    // Reject all-zero numeric forms ("0", "00", "-0", "+0", "0.0").
    let num_stripped = lower.trim_start_matches(['-', '+']);
    if !num_stripped.is_empty()
        && num_stripped.chars().all(|c| c == '0' || c == '.')
        && num_stripped.contains('0')
    {
        return Err(GuardError::QueryBlocked(format!(
            "Unbounded all-time Splunk {label} ('{trimmed}') is blocked."
        )));
    }

    if lower == "now" {
        return Ok(trimmed.to_string());
    }

    // Pure snap-to-unit modifier: e.g. "@d", "@h", "@w0"
    if let Some(snap) = lower.strip_prefix('@') {
        if is_valid_snap_unit(snap) {
            return Ok(trimmed.to_string());
        }
        return Err(GuardError::QueryBlocked(format!(
            "Unsupported Splunk {label} snap modifier '{trimmed}'."
        )));
    }

    // Relative offset modifier: e.g. "-24h", "-7d@d", "+5m"
    if let Some(rest) = lower.strip_prefix('-').or_else(|| lower.strip_prefix('+')) {
        let mut parts = rest.splitn(2, '@');
        let base = parts.next().unwrap_or("");
        if let Some(snap) = parts.next() {
            if !is_valid_snap_unit(snap) {
                return Err(GuardError::QueryBlocked(format!(
                    "Unsupported Splunk {label} snap unit '@{snap}'."
                )));
            }
        }
        let digits: String = base.chars().take_while(char::is_ascii_digit).collect();
        let unit = &base[digits.len()..];
        if !digits.is_empty() && !unit.is_empty() {
            let n = digits.parse::<u64>().map_err(|_| {
                GuardError::QueryBlocked(format!("Invalid Splunk {label} offset '{trimmed}'."))
            })?;
            let approx_days = match unit {
                "s" | "sec" | "secs" | "second" | "seconds" => n / 86_400,
                "m" | "min" | "mins" | "minute" | "minutes" => n / 1_440,
                "h" | "hr" | "hrs" | "hour" | "hours" => n / 24,
                "d" | "day" | "days" => n,
                "w" | "wk" | "wks" | "week" | "weeks" => n.saturating_mul(7),
                "mon" | "month" | "months" => n.saturating_mul(31),
                "q" | "qtr" | "quarter" | "quarters" => n.saturating_mul(92),
                "y" | "yr" | "yrs" | "year" | "years" => n.saturating_mul(366),
                _ => {
                    return Err(GuardError::QueryBlocked(format!(
                        "Unsupported Splunk {label} time unit '{unit}'."
                    )));
                }
            };
            if approx_days > MAX_SPL_LOOKBACK_DAYS {
                return Err(GuardError::QueryBlocked(format!(
                    "Splunk {label} '{trimmed}' exceeds maximum lookback window ({MAX_SPL_LOOKBACK_DAYS} days)."
                )));
            }
            return Ok(trimmed.to_string());
        }
    }

    // Numeric Unix epoch seconds (e.g. "1", "1733000000", "1733000000.5"): enforce bounded window.
    if num_stripped.chars().all(|c| c.is_ascii_digit() || c == '.')
        && num_stripped.chars().filter(|&c| c == '.').count() <= 1
    {
        let epoch = lower.parse::<f64>().map_err(|_| {
            GuardError::QueryBlocked(format!("Invalid Splunk {label} epoch '{trimmed}'."))
        })?;
        if !epoch.is_finite() || epoch <= 0.0 {
            return Err(GuardError::QueryBlocked(format!(
                "Invalid Splunk {label} epoch '{trimmed}'."
            )));
        }
        let dt = DateTime::<Utc>::from_timestamp(epoch.trunc() as i64, 0).ok_or_else(|| {
            GuardError::QueryBlocked(format!("Out-of-range Splunk {label} epoch '{trimmed}'."))
        })?;
        validate_timestamp_within_window(dt, label)?;
        return Ok(trimmed.to_string());
    }

    // Absolute ISO-8601 / RFC-3339 / Splunk date timestamps.
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        validate_timestamp_within_window(dt.with_timezone(&Utc), label)?;
        return Ok(trimmed.to_string());
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%m/%d/%Y:%H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            validate_timestamp_within_window(ndt.and_utc(), label)?;
            return Ok(trimmed.to_string());
        }
    }
    for fmt in ["%Y-%m-%d", "%m/%d/%Y"] {
        if let Ok(nd) = NaiveDate::parse_from_str(trimmed, fmt) {
            if let Some(ndt) = nd.and_hms_opt(0, 0, 0) {
                validate_timestamp_within_window(ndt.and_utc(), label)?;
                return Ok(trimmed.to_string());
            }
        }
    }

    Err(GuardError::QueryBlocked(format!(
        "Unrecognized or unbounded Splunk {label} bound '{trimmed}'."
    )))
}

pub(super) fn validate_inline_time_modifiers(stage: &str) -> Result<(), GuardError> {
    for cap in INLINE_TIME_RE.captures_iter(stage) {
        let full = cap.get(0).unwrap();
        if !stage[..full.start()]
            .chars()
            .next_back()
            .is_none_or(is_time_boundary)
        {
            continue;
        }
        let label = cap.get(1).map(|m| m.as_str()).unwrap_or("earliest");
        let val = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        validate_spl_time_bound(val, label)?;
    }
    Ok(())
}
