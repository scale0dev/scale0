// SPDX-License-Identifier: Apache-2.0
//! Small, strict parsers for the string-typed fields of `scale0.toml`.

/// Parse a duration such as `30s`, `10m`, `2h` or `1d` into seconds.
///
/// Returns `None` for zero, unknown units, empty or overflowing input.
#[must_use]
pub fn parse_duration_secs(input: &str) -> Option<u64> {
    let s = input.trim();
    let unit_start = s.find(|c: char| !c.is_ascii_digit())?;
    let (num, unit) = s.split_at(unit_start);
    let n: u64 = num.parse().ok()?;
    let mult: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    let total = n.checked_mul(mult)?;
    (total > 0).then_some(total)
}

/// Parse a size such as `512MB`, `20GB` or `1TB` into mebibytes (decimal suffixes are treated as binary).
///
/// Returns `None` for zero, unknown units, empty or overflowing input.
#[must_use]
pub fn parse_size_mb(input: &str) -> Option<u64> {
    let s = input.trim();
    let unit_start = s.find(|c: char| !c.is_ascii_digit())?;
    let (num, unit) = s.split_at(unit_start);
    let n: u64 = num.parse().ok()?;
    let mult: u64 = match unit.to_ascii_uppercase().as_str() {
        "MB" => 1,
        "GB" => 1024,
        "TB" => 1024 * 1024,
        _ => return None,
    };
    let total = n.checked_mul(mult)?;
    (total > 0).then_some(total)
}

/// Whether `s` is a lowercase slug: `[a-z0-9-]`, no leading/trailing hyphen, length within bounds.
#[must_use]
pub fn is_slug(s: &str, min: usize, max: usize) -> bool {
    let len = s.len();
    len >= min
        && len <= max
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Whether `s` is a plausible lowercase DNS hostname with at least two labels.
#[must_use]
pub fn is_hostname(s: &str) -> bool {
    if s.len() > 253 || !s.contains('.') {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    })
}

/// Whether `s` is a 5-field cron expression made of the usual characters.
#[must_use]
pub fn is_cron(s: &str) -> bool {
    let fields: Vec<&str> = s.split_whitespace().collect();
    fields.len() == 5
        && fields.iter().all(|f| {
            !f.is_empty()
                && f.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '*' | '/' | ',' | '-' | '?'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration_secs("30s"), Some(30));
        assert_eq!(parse_duration_secs("10m"), Some(600));
        assert_eq!(parse_duration_secs("2h"), Some(7200));
        assert_eq!(parse_duration_secs("1d"), Some(86_400));
        for bad in [
            "",
            "m",
            "10",
            "0s",
            "10x",
            "-5m",
            "1.5h",
            "99999999999999999999s",
        ] {
            assert_eq!(parse_duration_secs(bad), None, "{bad}");
        }
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size_mb("512MB"), Some(512));
        assert_eq!(parse_size_mb("20gb"), Some(20 * 1024));
        assert_eq!(parse_size_mb("1TB"), Some(1024 * 1024));
        for bad in ["", "GB", "20", "0GB", "20PB", "1.5GB"] {
            assert_eq!(parse_size_mb(bad), None, "{bad}");
        }
    }

    #[test]
    fn slugs_hostnames_cron() {
        assert!(is_slug("acme-api", 2, 40));
        assert!(!is_slug("-acme", 2, 40));
        assert!(!is_slug("Acme", 2, 40));
        assert!(!is_slug("a", 2, 40));
        assert!(is_hostname("api.acme.com"));
        assert!(!is_hostname("localhost"));
        assert!(!is_hostname("https://api.acme.com"));
        assert!(is_cron("0 2 * * *"));
        assert!(!is_cron("0 2 * *"));
    }
}
