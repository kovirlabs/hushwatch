//! Which events are a device asking somebody outside, and when it began to.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;
use tw_event::{Event, FingerprintKind, Source, proto};

/// Longest fingerprint that is taken. A JA4 has 36.
const PRINT: usize = 48;

/// What contacts have in common. The order is that of the files.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    /// One address, protocol and port. The port is missing for ICMP.
    Address(IpAddr, u8, Option<u16>),
    /// One TLS client (JA4), whatever address it asks.
    Print(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Contact {
    pub from: IpAddr,
    pub to: IpAddr,
    pub vlan: Option<u16>,
    pub what: What,
    /// The sensor saw an answer. Somebody who only writes the device's address on
    /// his packets gets none, but one machine can send both sides.
    pub answered: bool,
    /// The sensor saw a whole TCP handshake. No proof that the device took part, for
    /// the same reason.
    pub proved: bool,
    /// When it began, in microseconds.
    pub at: i64,
}

/// Reads a contact out of an event, or says why it is none.
pub fn contact(e: &Event) -> Result<Contact, &'static str> {
    let r = &e.raw;
    let f = e.flow.ok_or("other_events")?;
    let tcp = f.proto == proto::TCP;
    let mut what = What::Address(f.dst_ip.to_canonical(), f.proto, f.dst_port);
    let (answered, proved);
    match (e.source, e.kind.as_str()) {
        (Source::Zeek, "conn") => {
            // Capital letters are the side that asked: S its opening packet, A an
            // acknowledgement; h and d are the other's answer.
            let h = r["history"].as_str().unwrap_or("");
            // After a long silence Zeek writes a connection a second time. That
            // is no new one.
            if tcp && !h.contains('S') {
                return Err("no_beginning");
            }
            proved = tcp && h.contains('h') && h.contains('A');
            answered = proved || !tcp && h.contains('d');
        }
        (Source::Suricata, "flow") => {
            let flags = |k: &str| {
                let x = r["tcp"][k].as_str().unwrap_or("");
                u8::from_str_radix(x, 16).unwrap_or(0)
            };
            let (a, b) = (flags("tcp_flags_ts"), flags("tcp_flags_tc"));
            if tcp && a & 0x02 == 0 {
                return Err("no_beginning");
            }
            proved = tcp && a & 0x12 == 0x12 && b & 0x12 == 0x12;
            let back = r["flow"]["pkts_toclient"].as_u64().unwrap_or(0);
            answered = proved || !tcp && back > 0;
        }
        (Source::Zeek, "ssl") | (Source::Suricata, "tls") => {
            let ja4 = e.fingerprint(FingerprintKind::Ja4).ok_or("no_ja4")?;
            let good = |c: char| c.is_ascii_alphanumeric() || c == '_';
            if ja4.len() > PRINT || !ja4.chars().all(good) {
                return Err("odd_ja4");
            }
            what = What::Print(ja4.into());
            // The version is the server's choice.
            answered = match e.source {
                Source::Zeek => r["established"] == Value::Bool(true),
                _ => {
                    let v = r["tls"]["version"].as_str();
                    v.is_some_and(|v| v != "UNDETERMINED")
                }
            };
            proved = false;
        }
        // The gateway writes long connections in several records, by its own timers.
        _ => return Err("other_events"),
    }
    Ok(Contact {
        from: f.src_ip.to_canonical(),
        to: f.dst_ip.to_canonical(),
        vlan: e.link.and_then(|l| l.vlan),
        what,
        answered,
        proved,
        at: e.ts_micros.ok_or("no_time")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tw_ingest::{Format, read_line};

    fn read(f: Format, v: Value) -> Result<Contact, &'static str> {
        contact(&read_line(f, &v.to_string()).unwrap())
    }

    #[test]
    fn zeek() {
        let conn = |proto: &str, h: &str| {
            let v = json!({"ts": 5.25, "uid": "C", "id.orig_h": "::ffff:10.0.0.1", "id.orig_p": 5,
                "id.resp_h": "::ffff:192.0.2.1", "id.resp_p": 443, "proto": proto, "history": h,
                "duration": 900.0});
            let c = read(Format::ZeekConn, v)?;
            assert_eq!((c.at, c.from.is_ipv4()), (5_250_000, true));
            Ok((c.answered, c.proved))
        };
        assert_eq!(conn("tcp", "ShADad"), Ok((true, true)));
        // Refused, not answered, only the answer of somebody who asked nothing.
        assert_eq!(conn("tcp", "Sr"), Ok((false, false)));
        assert_eq!(conn("tcp", "S"), Ok((false, false)));
        assert_eq!(conn("tcp", "Sh"), Ok((false, false)));
        assert_eq!(conn("udp", "Dd"), Ok((true, false)));
        assert_eq!(conn("udp", "D"), Ok((false, false)));
        assert_eq!(conn("tcp", "DadA"), Err("no_beginning"));
        let ssl = |ja4: &str, yes: bool| {
            let v = json!({"ts": 1.0, "uid": "C", "id.orig_h": "10.0.0.1", "id.orig_p": 5,
                "id.resp_h": "192.0.2.1", "id.resp_p": 443, "ja4": ja4, "established": yes});
            read(Format::ZeekSsl, v).map(|c| (c.what, c.answered))
        };
        assert_eq!(
            ssl("t13d_a", true),
            Ok((What::Print("t13d_a".into()), true))
        );
        assert_eq!(ssl("t13d_a", false).map(|x| x.1), Ok(false));
        assert_eq!(ssl("", true), Err("no_ja4"));
        assert_eq!(ssl("a b", true), Err("odd_ja4"));
        assert_eq!(ssl(&"a".repeat(49), true), Err("odd_ja4"));
    }

    #[test]
    fn suricata() {
        let eve = |kind: &str, proto: &str, more: Value| {
            let mut v = json!({"timestamp": "2026-12-01T10:00:09.000000+0000", "event_type": kind,
                "src_ip": "10.0.0.1", "src_port": 5, "dest_ip": "192.0.2.1", "dest_port": 443,
                "proto": proto});
            let more = more.as_object().unwrap().clone();
            v.as_object_mut().unwrap().extend(more);
            read(Format::SuricataEve, v)
        };
        let flow = |proto: &str, a: &str, b: &str, back: u64| {
            let more = json!({"flow": {"pkts_toclient": back, "start": "2026-12-01T09:00:00.500000+0000"},
                "tcp": {"tcp_flags_ts": a, "tcp_flags_tc": b}});
            let c = eve("flow", proto, more)?;
            // When it began, not when it was written.
            assert_eq!(c.at % 3_600_000_000, 500_000);
            Ok((c.answered, c.proved))
        };
        assert_eq!(flow("TCP", "1b", "1b", 9), Ok((true, true)));
        assert_eq!(flow("TCP", "02", "14", 1), Ok((false, false)));
        assert_eq!(flow("TCP", "18", "18", 9), Err("no_beginning"));
        assert_eq!(flow("UDP", "", "", 1), Ok((true, false)));
        assert_eq!(flow("UDP", "", "", 0), Ok((false, false)));
        let tls = |v: &str| eve("tls", "TCP", json!({"tls": {"ja4": "x", "version": v}}));
        assert!(tls("TLS 1.3").unwrap().answered);
        assert!(!tls("UNDETERMINED").unwrap().answered);
        assert_eq!(eve("dns", "UDP", json!({})), Err("other_events"));
    }
}
