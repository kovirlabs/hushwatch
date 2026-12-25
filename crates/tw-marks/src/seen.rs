//! What an event shows that could be on a list, and whether the two ends really
//! talked to each other.

use crate::mark::{Host, Link, host_port};
use crate::name;
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::net::IpAddr;
use tw_event::{Event, FingerprintKind, Source, proto};

/// Longest path of a link that is compared.
const PATH: usize = 8 << 10;

/// What is known about the exchange behind an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Exchange {
    /// A TCP connection with a whole handshake in which the other side sent
    /// something. Who forges a sender gets no answer and cannot bring this about,
    /// unless he can also forge the other side.
    Completed,
    /// A TCP connection that nobody answered, or of which the beginning or the
    /// answer was not seen.
    Incomplete,
    /// UDP, ICMP and all else where one packet can carry any sender.
    Datagram,
    /// Only the question for a name.
    Asked,
    /// The source does not say.
    Unknown,
}

/// Who called whom.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Way {
    /// A machine of the home called one outside. Only this one chose what it asked for.
    Out,
    /// Somebody outside called a machine of the home, and can say to it what he likes.
    In,
    /// Both are inside.
    Within,
    /// Neither is.
    Beyond,
    /// The event does not say who began.
    Unknown,
}

/// One end of the traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    pub address: IpAddr,
    pub port: Option<u16>,
    /// It is the one that was called, so its port says which service it offers.
    pub server: bool,
}

pub struct Seen<'a> {
    pub exchange: Exchange,
    pub ends: Option<[End; 2]>,
    /// Which of `ends` began, if the event says it.
    pub began: Option<usize>,
    pub names: Vec<Cow<'a, str>>,
    /// Names in the event that are none, and names beyond the limit.
    pub odd_names: usize,
    pub names_over: usize,
    /// In the form of [`Link::key`].
    pub url: Option<String>,
    /// Certificates, as written.
    pub certificates: Vec<&'a str>,
    pub ja3: Option<&'a str>,
    pub ja4: Option<&'a str>,
    pub files: Vec<&'a str>,
}

fn text<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v[k].as_str().filter(|s| !s.is_empty() && *s != "-")
}

fn exchange(e: &Event) -> Exchange {
    let r = &e.raw;
    if e.kind == "dns" {
        return Exchange::Asked;
    }
    let Some(f) = e.flow else {
        return Exchange::Unknown;
    };
    if f.proto != proto::TCP {
        return Exchange::Datagram;
    }
    let yes = match (e.source, e.kind.as_str()) {
        (Source::Zeek, "conn") => {
            // Capital letters are the side that began; h is the answer to its first
            // packet, d is content from the other side. With ^ Zeek only guesses who began.
            let h = text(r, "history").unwrap_or("");
            !h.contains('^') && ['S', 'h', 'A', 'd'].iter().all(|c| h.contains(*c))
        }
        (Source::Zeek, "ssl") => {
            // Zeek writes DTLS and QUIC into the same log. The version tells the
            // first. QUIC is never `established` there.
            if text(r, "version").is_some_and(|v| v.starts_with("DTLS")) {
                return Exchange::Datagram;
            }
            r["established"] == Value::Bool(true)
        }
        (Source::Zeek, "http") => r["status_code"].as_u64().is_some(),
        (Source::Zeek, "ssh") => text(r, "server").is_some(),
        (Source::Suricata, "flow") => {
            let flags = |k: &str| {
                let x = text(&r["tcp"], k).unwrap_or("");
                u8::from_str_radix(x, 16).unwrap_or(0)
            };
            // SYN and ACK from both, and PSH, which goes with content, from the other.
            flags("tcp_flags_ts") & 0x12 == 0x12 && flags("tcp_flags_tc") & 0x1a == 0x1a
        }
        // Suricata looks for a protocol only in what it has put together of a
        // connection, and for that it has to see the whole handshake.
        (Source::Suricata, "tls") => {
            text(&r["tls"], "version").is_some_and(|v| v != "UNDETERMINED")
        }
        (Source::Suricata, "http" | "fileinfo") => r["http"]["status"].as_u64().is_some(),
        (Source::Suricata, "alert") => {
            let both = ["pkts_toserver", "pkts_toclient"];
            let both = both.iter().all(|k| r["flow"][*k].as_u64() > Some(0));
            both && text(r, "app_proto").is_some_and(|p| p != "failed")
        }
        _ => return Exchange::Unknown,
    };
    if yes {
        Exchange::Completed
    } else {
        Exchange::Incomplete
    }
}

/// Which end of the flow began: 0 for the source, 1 for the destination.
fn began(e: &Event) -> Option<usize> {
    let f = e.flow?;
    match (e.source, e.kind.as_str()) {
        // The source is who sent the file. That can be the server that was asked, or
        // somebody who puts a file on a server.
        (Source::Suricata, "fileinfo") => None,
        // Here the source is who sent the packet, and `flow` says who began.
        (Source::Suricata, "alert") => {
            let flow = &e.raw["flow"];
            let a = text(flow, "src_ip")?.parse::<IpAddr>().ok()?.to_canonical();
            let p = flow["src_port"].as_u64();
            let is =
                |ip: IpAddr, port: Option<u16>| ip.to_canonical() == a && port.map(u64::from) == p;
            match (is(f.src_ip, f.src_port), is(f.dst_ip, f.dst_port)) {
                (true, false) => Some(0),
                (false, true) => Some(1),
                _ => None,
            }
        }
        // Zeek and the other records of Suricata write a flow as it began.
        (Source::Zeek | Source::Suricata, _) => Some(0),
        _ => None,
    }
}

/// The link that was asked for, over plain HTTP.
fn url(e: &Event) -> Option<String> {
    let r = &e.raw;
    let (host, path) = match e.source {
        Source::Zeek if e.kind == "http" => (text(r, "host"), text(r, "uri")?),
        Source::Suricata => (text(&r["http"], "hostname"), text(&r["http"], "url")?),
        _ => return None,
    };
    if path.len() > PATH {
        return None;
    }
    // To a proxy the whole link is sent.
    if path.contains("://") && !path.starts_with('/') {
        return Link::parse(path).filter(|l| !l.tls).map(|l| l.key());
    }
    if !path.starts_with('/') {
        return None;
    }
    let f = e.flow?;
    // Suricata writes a file with who sent it as the source, mostly the server.
    let (to, port) = if began(e) == Some(1) || e.kind == "fileinfo" {
        (f.src_ip, f.src_port)
    } else {
        (f.dst_ip, f.dst_port)
    };
    let host = match host {
        Some(h) => host_port(h)?.0,
        None => Host::Address(to.to_canonical()),
    };
    let link = Link {
        tls: false,
        host,
        port: port?,
        path: path.split('#').next()?.into(),
    };
    Some(link.key())
}

impl<'a> Seen<'a> {
    pub fn of(e: &'a Event, max_names: usize) -> Seen<'a> {
        let r = &e.raw;
        let suricata = e.source == Source::Suricata;
        let mut s = Seen {
            exchange: exchange(e),
            ends: None,
            began: began(e),
            names: vec![],
            odd_names: 0,
            names_over: 0,
            url: url(e),
            certificates: vec![],
            ja3: text(&r["tls"]["ja3"], "hash").filter(|_| suricata),
            ja4: e.fingerprint(FingerprintKind::Ja4),
            files: vec![],
        };
        if let Some(f) = e.flow {
            // The one who was called. If that is not known it may be either.
            let called = |i: usize| s.began != Some(i);
            let end = |a: IpAddr, port, server| End {
                address: a.to_canonical(),
                port,
                server,
            };
            s.ends = Some([
                end(f.src_ip, f.src_port, called(0)),
                end(f.dst_ip, f.dst_port, called(1)),
            ]);
        }
        // A certificate names whom it was made for, also hundreds of customers of
        // one provider. That is no contact with any of them.
        if e.kind != "x509" {
            s.names_over = e.domains.len().saturating_sub(max_names);
            for n in e.domains.iter().take(max_names) {
                match name::domain(n) {
                    Some(n) if s.names.contains(&n) => {}
                    Some(n) => s.names.push(n),
                    None => s.odd_names += 1,
                }
            }
        }
        let own = e.fingerprints.iter();
        let own = own.filter(|f| f.kind == FingerprintKind::X509);
        s.certificates.extend(own.map(|f| f.value.as_str()));
        if suricata {
            // SHA1. The event has no field for it yet.
            s.certificates.extend(text(&r["tls"], "fingerprint"));
            let file = ["md5", "sha1", "sha256"];
            s.files
                .extend(file.iter().filter_map(|k| text(&r["fileinfo"], k)));
        }
        s
    }
}
