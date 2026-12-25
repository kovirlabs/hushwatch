//! What can be on a list, in one form each.

use crate::name;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// How something was recognised. The strength of a hit is set for each of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The address, but not the port that is on the list, or none is.
    Address,
    AddressPort,
    /// Address and port, on a port for the web, where one address serves many names.
    AddressWebPort,
    /// An address or address and port in a network that strangers share.
    SharedAddress,
    Domain,
    Url,
    /// Only the name or address of a link on the list.
    UrlHost,
    Certificate,
    Ja3,
    Ja4,
    File,
}

impl Kind {
    pub const ALL: [Kind; 11] = [
        Kind::Address,
        Kind::AddressPort,
        Kind::AddressWebPort,
        Kind::SharedAddress,
        Kind::Domain,
        Kind::Url,
        Kind::UrlHost,
        Kind::Certificate,
        Kind::Ja3,
        Kind::Ja4,
        Kind::File,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Address => "address",
            Kind::AddressPort => "address_port",
            Kind::AddressWebPort => "address_web_port",
            Kind::SharedAddress => "shared_address",
            Kind::Domain => "domain",
            Kind::Url => "url",
            Kind::UrlHost => "url_host",
            Kind::Certificate => "certificate",
            Kind::Ja3 => "ja3",
            Kind::Ja4 => "ja4",
            Kind::File => "file",
        }
    }
}

/// The host of a link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Name(String),
    Address(IpAddr),
}

/// A link of the web, without scheme, user and fragment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub tls: bool,
    pub host: Host,
    pub port: u16,
    /// Path and query as written.
    pub path: String,
}

impl Link {
    pub fn parse(s: &str) -> Option<Link> {
        let (scheme, rest) = s.split_once("://")?;
        let tls = if scheme.eq_ignore_ascii_case("http") {
            false
        } else if scheme.eq_ignore_ascii_case("https") {
            true
        } else {
            return None;
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (host, path) = rest.split_at(end);
        // Browsers take a backslash for a slash, others do not.
        if host.contains('\\') || s.chars().any(|c| c.is_control() || c == ' ') {
            return None;
        }
        let host = host.rsplit_once('@').map_or(host, |x| x.1);
        let (host, port) = host_port(host)?;
        let path = path.split('#').next().unwrap_or("");
        let slash = if path.starts_with('/') { "" } else { "/" };
        Some(Link {
            tls,
            host,
            port: port.unwrap_or(if tls { 443 } else { 80 }),
            path: format!("{slash}{path}"),
        })
    }

    /// Without the scheme, and always with the port.
    pub fn key(&self) -> String {
        match &self.host {
            Host::Name(n) => format!("{n}:{}{}", self.port, self.path),
            Host::Address(a) => format!("{}{}", SocketAddr::new(*a, self.port), self.path),
        }
    }
}

/// `name`, `name:port`, `address`, `address:port`, `[address]:port`.
pub fn host_port(s: &str) -> Option<(Host, Option<u16>)> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some((Host::Address(a.ip().to_canonical()), Some(a.port())));
    }
    let bare = s.strip_prefix('[').and_then(|x| x.strip_suffix(']'));
    if let Ok(a) = bare.unwrap_or(s).parse::<IpAddr>() {
        return Some((Host::Address(a.to_canonical()), None));
    }
    let (n, port) = match s.rsplit_once(':') {
        Some((n, "")) => (n, None),
        Some((n, p)) => (n, Some(number(p)?)),
        None => (s, None),
    };
    Some((Host::Name(name::domain(n)?.into_owned()), port))
}

/// A port, in digits only.
pub fn number(s: &str) -> Option<u16> {
    let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    s.parse().ok().filter(|p| digits && *p != 0)
}

/// One mark. As text: `192.0.2.1`, `192.0.2.1:443`, `[2001:db8::1]:443`,
/// `example.com`, `http://example.com/x`, `cert:` with a SHA1 or SHA256, `ja3:`,
/// `ja4:`, `file:` with an MD5, SHA1 or SHA256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mark {
    Address(IpAddr),
    AddressPort(IpAddr, u16),
    Domain(String),
    Url(Link),
    Certificate(Vec<u8>),
    Ja3(Vec<u8>),
    Ja4(String),
    File(Vec<u8>),
}

impl Mark {
    pub fn parse(s: &str) -> Option<Mark> {
        if let Some((what, x)) = s.split_once(':') {
            let hash = |sizes: &[usize]| hex(x).filter(|h| sizes.contains(&h.len()));
            match what {
                "cert" => return hash(&[20, 32]).map(Mark::Certificate),
                "file" => return hash(&[16, 20, 32]).map(Mark::File),
                "ja3" => return hash(&[16]).map(Mark::Ja3),
                "ja4" => return ja4(x).map(Mark::Ja4),
                _ => {}
            }
        }
        if s.contains("://") {
            return Link::parse(s).map(Mark::Url);
        }
        match host_port(s)? {
            (Host::Address(a), Some(p)) if p != 0 => Some(Mark::AddressPort(a, p)),
            (Host::Address(a), None) => Some(Mark::Address(a)),
            (Host::Name(n), None) => Some(Mark::Domain(n)),
            _ => None,
        }
    }
}

impl fmt::Display for Mark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mark::Address(a) => a.fmt(f),
            Mark::AddressPort(a, p) => SocketAddr::new(*a, *p).fmt(f),
            Mark::Domain(n) => f.write_str(n),
            Mark::Url(l) => {
                let s = if l.tls { "https" } else { "http" };
                write!(f, "{s}://{}", l.key())
            }
            Mark::Certificate(h) => write!(f, "cert:{}", text(h)),
            Mark::Ja3(h) => write!(f, "ja3:{}", text(h)),
            Mark::Ja4(h) => write!(f, "ja4:{h}"),
            Mark::File(h) => write!(f, "file:{}", text(h)),
        }
    }
}

/// Bytes from hexadecimal digits, with or without `:` between the pairs.
pub fn hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let step = if b.get(2) == Some(&b':') { 3 } else { 2 };
    if b.is_empty() || b.len() > 3 * 32 || !(b.len() + step - 2).is_multiple_of(step) {
        return None;
    }
    let digit = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(32);
    for p in b.chunks(step) {
        if p.len() == 3 && p[2] != b':' {
            return None;
        }
        out.push(digit(p[0])? << 4 | digit(p[1])?);
    }
    Some(out)
}

pub fn text(h: &[u8]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// JA4 of a TLS client: 10, 12 and 12 characters.
pub fn ja4(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.split('_').collect();
    let sizes: Vec<usize> = parts.iter().map(|p| p.len()).collect();
    let good = s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    (good && sizes == [10, 12, 12]).then(|| s.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_text_and_back() {
        let sha = "AB".repeat(20);
        let pairs = vec!["AB"; 20].join(":");
        for (a, b) in [
            ("192.0.2.1", "192.0.2.1"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("[::ffff:192.0.2.1]:80", "192.0.2.1:80"),
            ("2001:DB8::1", "2001:db8::1"),
            ("[2001:db8::1]:443", "[2001:db8::1]:443"),
            ("Example.com.", "example.com"),
            ("HTTP://U:p@Example.com#x", "http://example.com:80/"),
            ("http://a.example?q=1", "http://a.example:80/?q=1"),
            (
                "http://good.example@bad.example/A",
                "http://bad.example:80/A",
            ),
            ("https://192.0.2.1/x", "https://192.0.2.1:443/x"),
            (
                &format!("cert:{sha}"),
                &format!("cert:{}", sha.to_lowercase()),
            ),
            (
                &format!("cert:{pairs}"),
                &format!("cert:{}", sha.to_lowercase()),
            ),
            (
                "ja4:t13d1516h2_8daaf6152771_02713d6af862",
                "ja4:t13d1516h2_8daaf6152771_02713d6af862",
            ),
        ] {
            let m = Mark::parse(a).unwrap_or_else(|| panic!("{a}"));
            assert_eq!(m.to_string(), b);
            assert_eq!(Mark::parse(b), Some(m), "{b}");
        }
        for bad in [
            "",
            "*.example.com",
            "192.0.2.1:0",
            "192.0.2.1:70000",
            "192.0.2.0/24",
            "example.com:80",
            "http://",
            "http://3232235777/",
            "http://0x7f.1/",
            "http://a.example\\@b.example/",
            "ftp://a.example/",
            "http://a.example/\n",
            "cert:abcd",
            "cert:zz",
            "ja3:",
            "file:é",
            "ja4:t13d",
            "http://a.example:+80/",
        ] {
            assert_eq!(Mark::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn digits() {
        assert_eq!(hex("0aFF"), Some(vec![10, 255]));
        assert_eq!(hex("0a:ff"), Some(vec![10, 255]));
        for bad in ["", "0", "0a:", "0a:f", "0a-ff", "0a:ffff", "+1", "éé"] {
            assert_eq!(hex(bad), None, "{bad}");
        }
    }
}
