//! What must not stand in a shipped file, wherever it is written.

use std::net::IpAddr;

/// Whether only somebody's own network uses it.
pub(crate) fn local(a: IpAddr) -> bool {
    match a.to_canonical() {
        IpAddr::V4(a) => {
            let [x, y, ..] = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || x == 0
                || (x == 100 && (64..128).contains(&y))
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            // The last ones are IPv4 addresses written into IPv6 ones.
            a.is_loopback()
                || a.is_unspecified()
                || s[0] & 0xfe00 == 0xfc00
                || s[0] & 0xffc0 == 0xfe80
                || s[0] & 0xffc0 == 0xfec0
                || (s[..6] == [0; 6] || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0])
                    && a.to_ipv4_mapped().is_none()
                    && local(IpAddr::from([
                        (s[6] >> 8) as u8,
                        s[6] as u8,
                        (s[7] >> 8) as u8,
                        s[7] as u8,
                    ]))
        }
    }
}

fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A hardware address: six pairs, three groups of four, or twelve digits in a row.
fn hardware(s: &str) -> bool {
    let run = |sep: char, n: usize, len: usize| {
        let parts: Vec<&str> = s
            .split(|c: char| !c.is_ascii_hexdigit() && c != sep)
            .flat_map(|w| w.split(sep).chain([""]))
            .collect();
        parts.windows(n).any(|w| w.iter().all(|p| hex(p, len)))
    };
    run(':', 6, 2) || run('-', 6, 2) || run('.', 3, 4)
}

/// What is wrong with a piece of text in a shipped file, if anything is.
pub(crate) fn private(s: &str, link: bool) -> Option<&'static str> {
    // With and without colons: there may be a port behind it.
    let v6 = |c: char| !c.is_ascii_hexdigit() && c != '.' && c != ':';
    let v4 = |c: char| !c.is_ascii_digit() && c != '.';
    let mut words = s.split(v6).chain(s.split(v4));
    let is = |w: &str| w.trim_matches('.').parse().is_ok_and(local);
    if words.any(|w| is(w) || is(w.trim_end_matches(':'))) {
        return Some("a private or local address");
    }
    let bare = |w: &str| hex(w, 12);
    // Links have long numbers of their own.
    if hardware(s) || !link && s.split(|c: char| !c.is_ascii_alphanumeric()).any(bare) {
        return Some("a hardware address");
    }
    None
}

/// Whether a part of a name looks like the number of one device.
pub(crate) fn numbered(name: &str) -> bool {
    name.split(['.', '-', '_']).any(|w| {
        let digits = w.bytes().filter(u8::is_ascii_digit).count();
        let row = w
            .split(|c: char| !c.is_ascii_digit())
            .map(str::len)
            .max()
            .unwrap_or(0);
        let all_hex = w.bytes().all(|b| b.is_ascii_hexdigit());
        row >= 5 || (w.len() >= 6 && all_hex && digits >= 2) || (w.len() >= 10 && digits >= 4)
    })
}

/// Small letters, digits and `-`, as names of rules, kinds, makers and models.
pub(crate) fn slug(s: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    let edge = !s.starts_with('-') && !s.ends_with('-') && !s.contains("--");
    (1..=80).contains(&s.len()) && s.bytes().all(ok) && edge
}

/// A label as somebody writes it, in the form of a file.
pub(crate) fn plain(s: &str) -> String {
    s.split(|c: char| c.is_whitespace() || c == '_' || c == '-')
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_lowercase()
}

/// A name in the DNS, in small letters and without a dot at the end.
pub(crate) fn domain(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn good_domain(s: &str) -> bool {
    let label = |l: &str| {
        let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
        (1..=63).contains(&l.len()) && l.bytes().all(ok)
    };
    s.len() <= 253 && s.contains('.') && s.split('.').all(label) && s.parse::<IpAddr>().is_err()
}

/// Year, month and day with `-` between them.
pub(crate) fn date(s: &str) -> bool {
    let p: Vec<&str> = s.split('-').collect();
    let n = |i: usize, len, lo, hi| {
        let w: &str = p[i];
        w.len() == len
            && w.bytes().all(|b| b.is_ascii_digit())
            && w.parse::<u32>().is_ok_and(|x| (lo..=hi).contains(&x))
    };
    p.len() == 3 && n(0, 4, 2000, 2999) && n(1, 2, 1, 12) && n(2, 2, 1, 31)
}

/// A page that everybody can open: `https`, and a host that has a name.
pub(crate) fn link(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    s.len() <= 500 && s.bytes().all(|b| b.is_ascii_graphic()) && good_domain(&domain(host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_of_somebody() {
        for bad in [
            "see 192.168.1.5",
            "http://10.0.0.1:80/x",
            "172.31.255.255.",
            "::ffff:192.168.1.5",
            "[::FFFF:C0A8:0105]:443",
            "::ffff:c0a8:105",
            "64:ff9b::10.0.0.1",
            "at fd00::1, say",
            "fe80::1%eth0",
            "127.0.0.1",
            "::1",
            "100.64.0.9",
            "169.254.1.1",
        ] {
            assert_eq!(
                private(bad, false),
                Some("a private or local address"),
                "{bad}"
            );
            assert!(private(bad, true).is_some(), "{bad}");
        }
        for bad in [
            "02:00:5e:10:00:ff",
            "cam-02-00-5E-10-00-FF.example.com",
            "0200.5e10.00ff",
            "id 02005e1000ff",
            "x02:00:5e:10:00:ffx",
        ] {
            assert_eq!(private(bad, false), Some("a hardware address"), "{bad}");
        }
        for good in [
            "192.0.2.10 and 2001:db8::5",
            "at 12:30:45 on 2026-12-25",
            "SSH, SMB: ports 22, 445; a file share.",
            "172.32.0.1",
            "decade of added cafe",
        ] {
            assert_eq!(private(good, false), None, "{good}");
        }
        let guid = "https://a.example/GUID-7D494A47-D5F2-4E4C-90EA-0FC0AEAFDC34_1.html";
        assert_eq!(private(guid, true), None);
    }

    #[test]
    fn numbers_of_devices() {
        for bad in [
            "cam-0012345.example.com",
            "a1b2c3.example.com",
            "sn12x34y56z.example.com",
        ] {
            assert!(numbered(bad), "{bad}");
        }
        for good in [
            "time2.example.com",
            "h264.example.com",
            "eu-west-1.example.com",
            "facade.example.com",
        ] {
            assert!(!numbered(good), "{good}");
        }
    }

    #[test]
    fn dates_and_links() {
        assert!(
            date("2026-12-25") && !date("2026-13-01") && !date("26-12-25") && !date("2026-12-+5")
        );
        assert!(link("https://a.example/x?y=z"));
        for bad in [
            "http://a.example",
            "https://192.0.2.1/",
            "https://host/",
            "https://u@a.example/",
            "https://a.example/ x",
        ] {
            assert!(!link(bad), "{bad}");
        }
        assert_eq!(plain("  Management_Port "), "management-port");
    }
}
