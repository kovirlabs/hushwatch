//! Dates the way OpenSearch reads and writes them: format lists such as
//! `strict_date_optional_time||epoch_millis`, Java-style patterns, date
//! math (`now-15m/d`, `2026-12-01||+1M`) and calendar rounding in a time
//! zone. Everything is epoch milliseconds, UTC.

use crate::error::{Error, Result};
use jiff::civil::{Date, DateTime, Time};
use jiff::tz::TimeZone;
use jiff::{Span, Timestamp, ToSpan, ZonedDateTime};

/// OpenSearch's default for `date` fields.
pub const DEFAULT_FORMAT: &str = "strict_date_optional_time||epoch_millis";

/// A time zone from `UTC`, `Z`, `+02:00`, `-0500` or an IANA name.
pub fn zone(name: &str) -> Result<TimeZone> {
    if name == "Z" || name.eq_ignore_ascii_case("utc") {
        return Ok(TimeZone::UTC);
    }
    if let Some(secs) = parse_offset(name) {
        let off = jiff::tz::Offset::from_seconds(secs)
            .map_err(|_| Error::illegal(format!("bad time zone [{name}]")))?;
        return Ok(TimeZone::fixed(off));
    }
    TimeZone::get(name).map_err(|_| Error::illegal(format!("unknown time zone [{name}]")))
}

fn parse_offset(s: &str) -> Option<i32> {
    let sign = match s.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let d: String = s[1..].chars().filter(|c| *c != ':').collect();
    if !d.bytes().all(|b| b.is_ascii_digit()) || !matches!(d.len(), 2 | 4 | 6) {
        return None;
    }
    let h: i32 = d[0..2].parse().ok()?;
    let m: i32 = if d.len() >= 4 {
        d[2..4].parse().ok()?
    } else {
        0
    };
    if h > 18 || m > 59 {
        return None;
    }
    Some(sign * (h * 3600 + m * 60))
}

fn digits(s: &str, n: usize) -> Option<(i64, &str)> {
    let b = s.as_bytes();
    if b.len() < n || !b[..n].iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some((s[..n].parse().ok()?, &s[n..]))
}

/// ISO 8601 with every part after the year optional. With `round_up`,
/// parts that are missing are filled with their largest value (what
/// OpenSearch does for `lte` and `gt`).
fn parse_iso(s: &str, tz: &TimeZone, round_up: bool) -> Option<i64> {
    let (y, mut rest) = digits(s, 4)?;
    let (mut mo, mut d) = (None, None);
    if let Some(r) = rest.strip_prefix('-') {
        let (m, r) = digits(r, 2)?;
        mo = Some(m);
        rest = r;
        if let Some(r) = rest.strip_prefix('-') {
            let (dd, r) = digits(r, 2)?;
            d = Some(dd);
            rest = r;
        }
    }
    let (mut h, mut mi, mut se, mut ms) = (None, None, None, None);
    let mut off = None;
    if let Some(r) = rest.strip_prefix('T') {
        rest = r;
        if !rest.is_empty() {
            let (x, r) = digits(rest, 2)?;
            h = Some(x);
            rest = r;
            if let Some(r) = rest.strip_prefix(':') {
                let (x, r) = digits(r, 2)?;
                mi = Some(x);
                rest = r;
                if let Some(r) = rest.strip_prefix(':') {
                    let (x, r) = digits(r, 2)?;
                    se = Some(x);
                    rest = r;
                    if let Some(r) = rest.strip_prefix('.').or(rest.strip_prefix(',')) {
                        let n = r.bytes().take_while(u8::is_ascii_digit).count();
                        if n == 0 || n > 9 {
                            return None;
                        }
                        let mut f = r[..n].to_string();
                        while f.len() < 3 {
                            f.push('0');
                        }
                        ms = Some(f[..3].parse::<i64>().ok()?);
                        rest = &r[n..];
                    }
                }
            }
            if !rest.is_empty() {
                off = Some(if rest == "Z" { 0 } else { parse_offset(rest)? });
                rest = "";
            }
        }
    }
    if !rest.is_empty() {
        return None;
    }
    let up = |v: Option<i64>, lo: i64, hi: i64| v.unwrap_or(if round_up { hi } else { lo });
    let year = i16::try_from(y).ok()?;
    let month = i8::try_from(up(mo, 1, 12)).ok()?;
    let first = Date::new(year, month, 1).ok()?;
    let day = i8::try_from(up(d, 1, first.days_in_month() as i64)).ok()?;
    let date = Date::new(year, month, day).ok()?;
    let sec = up(se, 0, 59).min(59);
    let t = Time::new(
        i8::try_from(up(h, 0, 23)).ok()?,
        i8::try_from(up(mi, 0, 59)).ok()?,
        i8::try_from(sec).ok()?,
        i32::try_from(up(ms, 0, 999) * 1_000_000).ok()?,
    )
    .ok()?;
    let dt = DateTime::from_parts(date, t);
    let tz = match off {
        Some(o) => TimeZone::fixed(jiff::tz::Offset::from_seconds(o).ok()?),
        None => tz.clone(),
    };
    Some(dt.to_zoned_datetime(tz).ok()?.timestamp().as_millisecond())
}

/// A Java date pattern broken into runs of one letter and literals.
fn pattern_parts(p: &str) -> Vec<(char, usize, String)> {
    let mut out: Vec<(char, usize, String)> = Vec::new();
    let mut it = p.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\'' {
            let mut lit = String::new();
            for x in it.by_ref() {
                if x == '\'' {
                    break;
                }
                lit.push(x);
            }
            if lit.is_empty() {
                lit.push('\'');
            }
            out.push(('\0', 0, lit));
        } else if c.is_ascii_alphabetic() {
            let mut n = 1;
            while it.peek() == Some(&c) {
                it.next();
                n += 1;
            }
            out.push((c, n, String::new()));
        } else {
            out.push(('\0', 0, c.to_string()));
        }
    }
    out
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn parse_pattern(p: &str, s: &str, tz: &TimeZone) -> Option<i64> {
    let (mut y, mut mo, mut d, mut h, mut mi, mut se, mut ms) = (1970, 1, 1, 0, 0, 0, 0);
    let mut off = None;
    let mut rest = s;
    for (c, n, lit) in pattern_parts(p) {
        let mut take = |width: usize| -> Option<i64> {
            let have = rest
                .bytes()
                .take(if width == 1 { 2 } else { width })
                .take_while(u8::is_ascii_digit)
                .count();
            if have == 0 || (width > 1 && have != width) {
                return None;
            }
            let (v, r) = rest.split_at(have);
            rest = r;
            v.parse().ok()
        };
        match c {
            '\0' => rest = rest.strip_prefix(lit.as_str())?,
            'y' | 'u' => y = take(if n == 1 { 4 } else { n })?,
            'M' if n == 3 => {
                let m = MONTHS.iter().position(|m| rest.starts_with(m))?;
                mo = m as i64 + 1;
                rest = &rest[3..];
            }
            'M' => mo = take(n)?,
            'd' => d = take(n)?,
            'H' => h = take(n)?,
            'm' => mi = take(n)?,
            's' => se = take(n)?,
            'S' => {
                let v = take(n)?;
                ms = if n >= 3 {
                    v / 10i64.pow(n as u32 - 3)
                } else {
                    v * 10i64.pow(3 - n as u32)
                };
            }
            'Z' | 'X' | 'x' => {
                if let Some(r) = rest.strip_prefix('Z') {
                    off = Some(0);
                    rest = r;
                } else {
                    let len = if rest.get(3..4) == Some(":") { 6 } else { 5 };
                    off = Some(parse_offset(rest.get(..len)?)?);
                    rest = &rest[len..];
                }
            }
            _ => return None,
        }
    }
    if !rest.is_empty() {
        return None;
    }
    let date = Date::new(y as i16, i8::try_from(mo).ok()?, i8::try_from(d).ok()?).ok()?;
    let t = Time::new(
        i8::try_from(h).ok()?,
        i8::try_from(mi).ok()?,
        i8::try_from(se).ok()?,
        (ms * 1_000_000) as i32,
    )
    .ok()?;
    let tz = match off {
        Some(o) => TimeZone::fixed(jiff::tz::Offset::from_seconds(o).ok()?),
        None => tz.clone(),
    };
    let z = DateTime::from_parts(date, t).to_zoned_datetime(tz).ok()?;
    Some(z.timestamp().as_millisecond())
}

/// Parses `s` with the first format in `formats` (`a||b`) that takes it.
pub fn parse(s: &str, formats: &str, tz: &TimeZone, round_up: bool) -> Result<i64> {
    for f in formats.split("||") {
        let r = match f {
            "epoch_millis" => s
                .parse::<i64>()
                .ok()
                .or_else(|| s.parse::<f64>().ok().map(|x| x as i64)),
            "epoch_second" => s.parse::<f64>().ok().map(|x| (x * 1000.0) as i64),
            "ISO8601"
            | "iso8601"
            | "date_optional_time"
            | "dateOptionalTime"
            | "strict_date_optional_time"
            | "strict_date_optional_time_nanos"
            | "date_time"
            | "strict_date_time"
            | "date_time_no_millis"
            | "strict_date_time_no_millis"
            | "date"
            | "strict_date" => parse_iso(s, tz, round_up),
            "UNIX_MS" => s.parse().ok(),
            "UNIX" => s.parse::<f64>().ok().map(|x| (x * 1000.0) as i64),
            p => parse_pattern(p, s, tz),
        };
        if let Some(ms) = r {
            return Ok(ms);
        }
    }
    Err(Error::new(
        400,
        "parse_exception",
        format!("failed to parse date field [{s}] with format [{formats}]"),
    ))
}

/// Writes `ms` in the first format of `formats`, in `tz`.
pub fn format(ms: i64, formats: &str, tz: &TimeZone) -> String {
    let f = formats.split("||").next().unwrap_or("");
    let Ok(ts) = Timestamp::from_millisecond(ms) else {
        return ms.to_string();
    };
    let z = ts.to_zoned_datetime(tz.clone());
    match f {
        "epoch_millis" => ms.to_string(),
        "epoch_second" => (ms / 1000).to_string(),
        ""
        | "date_optional_time"
        | "dateOptionalTime"
        | "strict_date_optional_time"
        | "date_time"
        | "strict_date_time"
        | "ISO8601"
        | "iso8601"
        | "strict_date_optional_time_nanos" => iso(&z, true),
        "date_time_no_millis" | "strict_date_time_no_millis" => iso(&z, false),
        "date" | "strict_date" => {
            format!("{:04}-{:02}-{:02}", z.year(), z.month(), z.day())
        }
        p => pattern(&z, p),
    }
}

fn offset_text(z: &ZonedDateTime, colon: bool) -> String {
    let o = z.offset().seconds();
    if o == 0 {
        return "Z".into();
    }
    let a = o.abs();
    format!(
        "{}{:02}{}{:02}",
        if o < 0 { '-' } else { '+' },
        a / 3600,
        if colon { ":" } else { "" },
        a % 3600 / 60
    )
}

fn iso(z: &ZonedDateTime, millis: bool) -> String {
    let mut s = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        z.year(),
        z.month(),
        z.day(),
        z.hour(),
        z.minute(),
        z.second()
    );
    if millis {
        s.push_str(&format!(".{:03}", z.millisecond()));
    }
    s + &offset_text(z, true)
}

fn pattern(z: &ZonedDateTime, p: &str) -> String {
    let mut out = String::new();
    for (c, n, lit) in pattern_parts(p) {
        let num = |v: i64| format!("{v:0n$}");
        match c {
            '\0' => out.push_str(&lit),
            'y' | 'u' | 'Y' if n == 2 => out.push_str(&format!("{:02}", z.year() % 100)),
            'Y' => out.push_str(&num(z.date().iso_week_date().year() as i64)),
            'y' | 'u' => out.push_str(&num(z.year() as i64)),
            'M' if n == 3 => out.push_str(MONTHS[z.month() as usize - 1]),
            'M' => out.push_str(&num(z.month() as i64)),
            'd' => out.push_str(&num(z.day() as i64)),
            'w' => out.push_str(&num(z.date().iso_week_date().week() as i64)),
            'D' => out.push_str(&num(z.day_of_year() as i64)),
            'H' => out.push_str(&num(z.hour() as i64)),
            'm' => out.push_str(&num(z.minute() as i64)),
            's' => out.push_str(&num(z.second() as i64)),
            'S' => {
                let f = format!("{:09}", z.subsec_nanosecond());
                out.push_str(&f[..n.min(9)]);
            }
            'X' | 'Z' | 'x' => out.push_str(&offset_text(z, n >= 3)),
            _ => out.push(c),
        }
    }
    out
}

/// A calendar unit, for rounding and `calendar_interval`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Second,
    Minute,
    Hour,
    Day,
    Week,
    Month,
    Quarter,
    Year,
}

impl Unit {
    /// `1d`, `day`, `d`, ... as `calendar_interval` and date math use them.
    pub fn parse(s: &str) -> Option<Unit> {
        Some(match s {
            "s" | "1s" | "second" => Unit::Second,
            "m" | "1m" | "minute" => Unit::Minute,
            "h" | "H" | "1h" | "hour" => Unit::Hour,
            "d" | "1d" | "day" => Unit::Day,
            "w" | "1w" | "week" => Unit::Week,
            "M" | "1M" | "month" => Unit::Month,
            "q" | "1q" | "quarter" => Unit::Quarter,
            "y" | "1y" | "year" => Unit::Year,
            _ => return None,
        })
    }
}

/// The start of the unit that holds `ms`, in `tz` (weeks start on Monday).
pub fn floor(ms: i64, unit: Unit, tz: &TimeZone) -> Option<i64> {
    let z = Timestamp::from_millisecond(ms)
        .ok()?
        .to_zoned_datetime(tz.clone());
    let d = z.date();
    let day = |d: Date| -> Option<i64> {
        let z = d.to_zoned_datetime(tz.clone()).ok()?;
        Some(z.timestamp().as_millisecond())
    };
    match unit {
        // Offsets are whole minutes, so these are the same in every zone.
        Unit::Second => Some(ms.div_euclid(1000) * 1000),
        Unit::Minute => Some(ms.div_euclid(60_000) * 60_000),
        Unit::Hour => {
            let off = z.offset().seconds() as i64 * 1000;
            Some((ms + off).div_euclid(3_600_000) * 3_600_000 - off)
        }
        Unit::Day => day(d),
        Unit::Week => {
            let back = d.weekday().to_monday_zero_offset() as i64;
            day(d.checked_sub(back.days()).ok()?)
        }
        Unit::Month => day(d.first_of_month()),
        Unit::Quarter => day(Date::new(d.year(), (d.month() - 1) / 3 * 3 + 1, 1).ok()?),
        Unit::Year => day(d.first_of_year()),
    }
}

/// The start of the next unit after the one that starts at `start`.
pub fn next(start: i64, unit: Unit, tz: &TimeZone) -> Option<i64> {
    let z = Timestamp::from_millisecond(start)
        .ok()?
        .to_zoned_datetime(tz.clone());
    let span: Span = match unit {
        Unit::Second => return Some(start + 1000),
        Unit::Minute => return Some(start + 60_000),
        Unit::Hour => return Some(start + 3_600_000),
        Unit::Day => 1.day(),
        Unit::Week => 7.days(),
        Unit::Month => 1.month(),
        Unit::Quarter => 3.months(),
        Unit::Year => 1.year(),
    };
    let d = z.date().checked_add(span).ok()?;
    let z = d.to_zoned_datetime(tz.clone()).ok()?;
    Some(z.timestamp().as_millisecond())
}

/// A fixed interval such as `30s`, `5m`, `12h`, `1d`, `500ms`.
pub fn fixed_interval(s: &str) -> Option<i64> {
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    let v: i64 = s[..n].parse().ok()?;
    let m = match &s[n..] {
        "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    v.checked_mul(m).filter(|v| *v > 0)
}

/// A date expression in a query: a plain date, `now`, or either with date
/// math after it (`now-1d/d`, `2026-12-01||/M`).
pub fn math(s: &str, formats: &str, tz: &TimeZone, now: i64, round_up: bool) -> Result<i64> {
    let (mut ms, ops) = if let Some(r) = s.strip_prefix("now") {
        (now, r)
    } else if let Some((d, r)) = s.split_once("||") {
        (parse(d, formats, tz, false)?, r)
    } else {
        return parse(s, formats, tz, round_up);
    };
    let bad = || {
        Error::new(
            400,
            "parse_exception",
            format!("bad date math expression [{s}]"),
        )
    };
    let mut rest = ops;
    while let Some(op) = rest.chars().next() {
        rest = &rest[1..];
        if op == '/' {
            let u = rest.get(..1).and_then(Unit::parse).ok_or_else(bad)?;
            rest = &rest[1..];
            ms = floor(ms, u, tz).ok_or_else(bad)?;
            if round_up {
                ms = next(ms, u, tz).ok_or_else(bad)? - 1;
            }
            continue;
        }
        let sign = match op {
            '+' => 1,
            '-' => -1,
            _ => return Err(bad()),
        };
        let n = rest.bytes().take_while(u8::is_ascii_digit).count();
        let v: i64 = if n == 0 {
            1
        } else {
            rest[..n].parse().map_err(|_| bad())?
        };
        let v = v * sign;
        let u = rest.get(n..n + 1).ok_or_else(bad)?;
        rest = &rest[n + 1..];
        let z = Timestamp::from_millisecond(ms)
            .map_err(|_| bad())?
            .to_zoned_datetime(tz.clone());
        let span = match u {
            "s" => Span::new().try_seconds(v),
            "m" => Span::new().try_minutes(v),
            "h" | "H" => Span::new().try_hours(v),
            "d" => Span::new().try_days(v),
            "w" => Span::new().try_weeks(v),
            "M" => Span::new().try_months(v),
            "y" => Span::new().try_years(v),
            _ => return Err(bad()),
        }
        .map_err(|_| bad())?;
        ms = z
            .checked_add(span)
            .map_err(|_| bad())?
            .timestamp()
            .as_millisecond();
    }
    Ok(ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_796_119_200_000; // 2026-12-01T10:00:00Z
    const UTC: TimeZone = TimeZone::UTC;

    #[test]
    fn iso_forms() {
        for s in [
            "2026-12-01T10:00:00.000Z",
            "2026-12-01T10:00:00.000+0000",
            "2026-12-01T05:00:00-05:00",
            "2026-12-01T10:00",
            "1796119200000",
        ] {
            assert_eq!(parse(s, DEFAULT_FORMAT, &UTC, false).unwrap(), T, "{s}");
        }
        assert!(parse("junk", DEFAULT_FORMAT, &UTC, false).is_err());
        assert!(parse("2026-13-01", DEFAULT_FORMAT, &UTC, false).is_err());
        let up = parse("2026-12-01", DEFAULT_FORMAT, &UTC, true).unwrap();
        assert_eq!(format(up, DEFAULT_FORMAT, &UTC), "2026-12-01T23:59:59.999Z");
    }

    #[test]
    fn patterns_round_trip() {
        let p = "yyyy/MM/dd HH:mm:ss";
        assert_eq!(format(T, p, &UTC), "2026/12/01 10:00:00");
        assert_eq!(parse("2026/12/01 10:00:00", p, &UTC, false).unwrap(), T);
        assert_eq!(format(T, "yyyy.MM.dd", &UTC), "2026.12.01");
    }

    #[test]
    fn rounding_in_a_zone() {
        let ny = zone("America/New_York").unwrap();
        let d = floor(T, Unit::Day, &ny).unwrap();
        assert_eq!(format(d, "", &ny), "2026-12-01T00:00:00.000-05:00");
        // The day the clocks go back has 25 hours.
        let nov1 = parse("2026-11-01", DEFAULT_FORMAT, &ny, false).unwrap();
        assert_eq!(next(nov1, Unit::Day, &ny).unwrap() - nov1, 25 * 3_600_000);
        let w = floor(T, Unit::Week, &UTC).unwrap();
        assert_eq!(format(w, "date", &UTC), "2026-11-30");
    }

    #[test]
    fn date_math() {
        let m = |s: &str, up| math(s, DEFAULT_FORMAT, &UTC, T, up).unwrap();
        assert_eq!(m("now", false), T);
        assert_eq!(m("now-15m", false), T - 900_000);
        assert_eq!(m("now/d", false), T - 36_000_000);
        assert_eq!(m("now/d", true), T - 36_000_000 + 86_400_000 - 1);
        assert_eq!(
            m("2026-12-01||+1M/M", false) - T,
            31 * 86_400_000 - 36_000_000
        );
        assert!(math("now-5x", DEFAULT_FORMAT, &UTC, T, false).is_err());
        assert!(math("now+99999999999999999d", DEFAULT_FORMAT, &UTC, T, false).is_err());
    }
}
