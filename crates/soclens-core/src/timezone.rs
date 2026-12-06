use chrono::{DateTime, Local, Utc};
use chrono_tz::Tz;

/// Format a UTC timestamp in the analyst's configured display timezone.
pub fn format_timestamp(ts: DateTime<Utc>, zone: &str) -> String {
    let trimmed = zone.trim();
    if trimmed.eq_ignore_ascii_case("local") {
        return ts
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S %Z")
            .to_string();
    }
    if let Ok(tz) = trimmed.parse::<Tz>() {
        return ts
            .with_timezone(&tz)
            .format("%Y-%m-%d %H:%M:%S %Z")
            .to_string();
    }
    ts.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

pub fn validate_timezone(zone: &str) -> bool {
    let trimmed = zone.trim();
    trimmed.eq_ignore_ascii_case("local") || trimmed.parse::<Tz>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_formats_iana_zones() {
        assert!(validate_timezone("America/New_York"));
        assert!(validate_timezone("UTC"));
        assert!(validate_timezone("local"));
        assert!(!validate_timezone("Mars/Olympus_Mons"));

        let now = Utc::now();
        let formatted = format_timestamp(now, "UTC");
        assert!(formatted.ends_with("UTC"));
    }
}
