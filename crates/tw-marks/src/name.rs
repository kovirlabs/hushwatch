//! Domain names in one form, so that two spellings of a name are equal.

use std::borrow::Cow;

/// The name in lower case, without a dot at the end, and with other scripts as
/// `xn--`. `None` for what is no name with at least two parts.
pub fn domain(s: &str) -> Option<Cow<'_, str>> {
    let s = s.strip_suffix('.').unwrap_or(s);
    // The last test is for cost: most names are ready as they are.
    if s.len() > 253 || !s.contains('.') {
        return None;
    }
    let name = if !s.is_ascii() {
        let parts: Option<Vec<_>> = s.to_lowercase().split('.').map(ascii).collect();
        Cow::Owned(parts?.join("."))
    } else if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    };
    let good = |p: &str| {
        let b = p.as_bytes();
        (1..=63).contains(&b.len())
            && b.iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
    };
    let last = name.rsplit('.').next()?;
    // Digits at the end: a badly written address.
    let number = last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x");
    (name.len() <= 253 && name.split('.').all(good) && !number).then_some(name)
}

/// One part of a name as it goes over the wire. Forms that would first have to
/// be made equal (accents of their own, letters of double width) are refused.
fn ascii(part: &str) -> Option<String> {
    if part.is_ascii() {
        return Some(part.into());
    }
    let odd = |c: char| {
        !(c.is_alphanumeric() || c == '-')
            || matches!(c, '\u{ff00}'..='\u{ffef}' | '\u{fb00}'..='\u{fb4f}' | '\u{2070}'..='\u{218f}'
                | '\u{1d400}'..='\u{1d7ff}')
    };
    if part.chars().any(odd) {
        return None;
    }
    Some(format!("xn--{}", punycode(part)?))
}

/// RFC 3492, section 6.3.
fn punycode(s: &str) -> Option<String> {
    const BASE: u32 = 36;
    let digit = |d: u32| {
        char::from(if d < 26 {
            b'a' + d as u8
        } else {
            b'0' + (d - 26) as u8
        })
    };
    let mut out: String = s.chars().filter(char::is_ascii).collect();
    let basic = u32::try_from(out.len()).ok()?;
    if basic > 0 {
        out.push('-');
    }
    let total = u32::try_from(s.chars().count()).ok()?;
    let (mut n, mut delta, mut bias, mut done) = (128u32, 0u32, 72u32, basic);
    while done < total {
        let m = s.chars().map(u32::from).filter(|c| *c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(done + 1)?)?;
        n = m;
        for c in s.chars().map(u32::from) {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c != n {
                continue;
            }
            let (mut q, mut k) = (delta, BASE);
            loop {
                let t = k.saturating_sub(bias).clamp(1, 26);
                if q < t {
                    break;
                }
                out.push(digit(t + (q - t) % (BASE - t)));
                q = (q - t) / (BASE - t);
                k += BASE;
            }
            out.push(digit(q));
            // The bias for the next one.
            let mut d = if done == basic {
                delta / 700
            } else {
                delta / 2
            };
            d += d / (done + 1);
            let mut k = 0;
            while d > 455 {
                d /= BASE - 1;
                k += BASE;
            }
            bias = k + (BASE * d) / (d + 38);
            delta = 0;
            done += 1;
        }
        delta = delta.checked_add(1)?;
        n += 1;
    }
    Some(out)
}

/// Undoes the usual ways to write a mark so that nobody clicks on it:
/// `hxxp://`, `example[.]com`.
pub fn refang(s: &str) -> Cow<'_, str> {
    const WAYS: [(&str, &str); 6] = [
        ("[.]", "."),
        ("(.)", "."),
        ("{.}", "."),
        ("[dot]", "."),
        ("[:]", ":"),
        ("[://]", "://"),
    ];
    let mut out = Cow::Borrowed(s);
    for (a, b) in WAYS {
        if out.contains(a) {
            out = out.replace(a, b).into();
        }
    }
    let x = out.as_bytes();
    if x.len() > 4 && x[..4].eq_ignore_ascii_case(b"hxxp") {
        out = format!("http{}", &out[4..]).into();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_form() {
        for (a, b) in [
            ("WWW.Example.COM.", "www.example.com"),
            ("_x.example.com", "_x.example.com"),
            ("Bücher.example", "xn--bcher-kva.example"),
            ("BÜCHER.example", "xn--bcher-kva.example"),
            ("münchen.example", "xn--mnchen-3ya.example"),
            ("例え.example", "xn--r8jz45g.example"),
            ("пример.example", "xn--e1afmkfd.example"),
            ("XN--BCHER-KVA.example", "xn--bcher-kva.example"),
        ] {
            assert_eq!(domain(a).as_deref(), Some(b), "{a}");
        }
        let long = format!("{}.example", "a".repeat(64));
        for bad in [
            "",
            ".",
            "example",
            "example..com",
            ".example.com",
            "example.com..",
            "a b.example",
            "a\u{0}.example",
            "-a.example",
            "a-.example",
            "1.2.3",
            "1.2.3.999",
            "a.0x7f",
            "*.example.com",
            "ｅxample.example",
            "e\u{301}.example",
            "a\u{202e}b.example",
            "a/b.example",
            "a:80.example",
            &long,
        ] {
            assert_eq!(domain(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn made_harmless_and_back() {
        for (a, b) in [
            ("hxxps[://]a[.]example/x", "https://a.example/x"),
            ("hXXp://a(.)example", "http://a.example"),
            ("192[.]0[.]2[.]1[:]80", "192.0.2.1:80"),
            ("[2001:db8::1]:443", "[2001:db8::1]:443"),
            ("é", "é"),
        ] {
            assert_eq!(refang(a), b);
        }
    }
}
