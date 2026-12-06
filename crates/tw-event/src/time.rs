//! Timestamps as the sources write them, to microseconds since the epoch.
//!
//! Formats accepted (date and time separated by `T` or a space, optional
//! fraction of up to 9 digits, optional zone):
//! - Suricata EVE: `2026-12-01T10:00:00.123456+0000`
//! - Wazuh alerts: `2026-12-01T10:00:00.123+0000`
//! - OpenCanary `utc_time`: `2026-12-01 10:00:00.123456` (no zone: UTC)
//! - RFC 3339: `...Z`, `...+00:00`, `...-05:00`
//!
//! Zeek JSON logs write `ts` as epoch seconds (a number) by default, or an
//! ISO 8601 string when configured; [`parse_zeek_ts`] takes both.

/// Days from 1970-01-01 to the given civil date (proleptic Gregorian).
/// Howard Hinnant's `days_from_civil`.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn num(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parses a timestamp to microseconds since the Unix epoch, UTC.
pub fn parse_timestamp(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || !b[..19].is_ascii() {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if b[10] != b'T' && b[10] != b' ' {
        return None;
    }
    let (y, mo, d) = (num(&s[0..4])?, num(&s[5..7])?, num(&s[8..10])?);
    let (h, mi, se) = (num(&s[11..13])?, num(&s[14..16])?, num(&s[17..19])?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    let mut micros = 0i64;
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || digits > 9 {
            return None;
        }
        let mut f = frac[..digits].to_string();
        while f.len() < 6 {
            f.push('0');
        }
        micros = num(&f[..6])?;
        rest = &frac[digits..];
    }
    let offset_secs = match rest {
        "" | "Z" | "z" => 0,
        zone => {
            let sign = match zone.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let z = zone[1..].replace(':', "");
            if z.len() != 4 || !z.is_ascii() {
                return None;
            }
            sign * (num(&z[0..2])? * 3600 + num(&z[2..4])? * 60)
        }
    };
    let days = days_from_civil(y, mo, d);
    let secs = days * 86_400 + h * 3600 + mi * 60 + se - offset_secs;
    Some(secs * 1_000_000 + micros)
}

/// Zeek's `ts`: epoch seconds as a JSON number, or an ISO 8601 string.
pub fn parse_zeek_ts(v: &serde_json::Value) -> Option<i64> {
    match v {
        serde_json::Value::Number(n) => {
            let f = n.as_f64()?;
            if !f.is_finite() {
                return None;
            }
            Some((f * 1_000_000.0).round() as i64)
        }
        serde_json::Value::String(s) => parse_timestamp(s),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_796_119_200_000_000; // 2026-12-01T10:00:00Z

    #[test]
    fn forms_agree() {
        assert_eq!(parse_timestamp("2026-12-01T10:00:00Z"), Some(T));
        assert_eq!(parse_timestamp("2026-12-01T10:00:00+0000"), Some(T));
        assert_eq!(parse_timestamp("2026-12-01T10:00:00+00:00"), Some(T));
        assert_eq!(parse_timestamp("2026-12-01 10:00:00"), Some(T));
        assert_eq!(parse_timestamp("2026-12-01T05:00:00-05:00"), Some(T));
        assert_eq!(
            parse_timestamp("2026-12-01T10:00:00.123456+0000"),
            Some(T + 123_456)
        );
        assert_eq!(
            parse_timestamp("2026-12-01T10:00:00.123+0000"),
            Some(T + 123_000)
        );
        assert_eq!(
            parse_timestamp("2026-12-01 10:00:00.123456789"),
            Some(T + 123_456)
        );
    }

    #[test]
    fn epoch_known_points() {
        assert_eq!(parse_timestamp("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_timestamp("2000-03-01T00:00:00Z"),
            Some(951_868_800_000_000)
        );
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "",
            "2026-12-01",
            "2026-13-01T10:00:00Z",
            "2026-12-01X10:00:00Z",
            "2026-12-01T10:00:00.Z",
            "2026-12-01T10:00:00+5",
            "2026-12-01T10:00:00 junk",
            "２026-12-01T10:00:00Z",
        ] {
            assert_eq!(parse_timestamp(bad), None, "{bad}");
        }
    }

    #[test]
    fn zeek_number_and_string() {
        let n: serde_json::Value = serde_json::from_str("1796119200.123456").unwrap();
        assert_eq!(parse_zeek_ts(&n), Some(T + 123_456));
        let s = serde_json::Value::String("2026-12-01T10:00:00.000000Z".into());
        assert_eq!(parse_zeek_ts(&s), Some(T));
        assert_eq!(parse_zeek_ts(&serde_json::Value::Null), None);
    }
}
