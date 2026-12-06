//! Zeek JSON logs (`LogAscii::use_json=T`, flat `id.orig_h` keys).

use crate::Reject;
use crate::util::{addr, flat, flow, id_string, port, proto_by_name, s, uint};
use serde_json::Value;
use tw_event::{Event, FingerprintKind, ServerHello, Source, parse_zeek_ts, proto};

/// Fields every connection-scoped Zeek log has: `ts`, `uid`, `id.*`.
fn base(kind: &str, v: Value, p: u8) -> Result<Event, Reject> {
    let ts = parse_zeek_ts(flat(&v, "ts").ok_or(Reject::MissingField("ts"))?)
        .ok_or(Reject::BadValue("ts"))?;
    let src = addr(flat(&v, "id.orig_h"), "id.orig_h")?;
    let dst = addr(flat(&v, "id.resp_h"), "id.resp_h")?;
    let sp = port(flat(&v, "id.orig_p"), "id.orig_p")?;
    let dp = port(flat(&v, "id.resp_p"), "id.resp_p")?;
    let f = flow(src, dst, p, sp, dp)?;
    let uid = s(flat(&v, "uid")).map(str::to_string);
    let mut e = Event::new(Source::Zeek, kind, v);
    e.ts_micros = Some(ts);
    e.flow = Some(f);
    e.source_id = uid;
    take_ja4_fields(&mut e);
    Ok(e)
}

/// Fields written by FoxIO's Zeek `ja4` package, when an operator has
/// installed it (hushwatch does not). `ssl.log` `ja4` is the TLS client
/// method (BSD-3-Clause) and becomes the JA4 fingerprint; every other
/// `ja4*` field (`ja4s`, `ja4s_r`, `ja4h`, `ja4l`, `ja4t`, `ja4ts`, ...)
/// is a FoxIO-licensed method and is only kept as an optional field.
fn take_ja4_fields(e: &mut Event) {
    let mut ja4 = None;
    let mut extra = Vec::new();
    if let Some(o) = e.raw.as_object() {
        for (k, val) in o {
            let Some(x) = val.as_str().filter(|x| !x.is_empty() && *x != "-") else {
                continue;
            };
            if k == "ja4" && e.kind == "ssl" {
                ja4 = Some(x.to_string());
            } else if k.starts_with("ja4") {
                extra.push((k.clone(), x.to_string()));
            }
        }
    }
    e.push_fingerprint(FingerprintKind::Ja4, ja4.as_deref());
    e.optional_fields.extend(extra);
}

pub fn conn(v: Value) -> Result<Event, Reject> {
    let p = proto_by_name(flat(&v, "proto"), "proto")?;
    let cid = s(flat(&v, "community_id")).map(str::to_string);
    let summary = format!(
        "{} {} {}",
        s(flat(&v, "proto")).unwrap_or("?"),
        s(flat(&v, "service")).unwrap_or("-"),
        s(flat(&v, "conn_state")).unwrap_or("-"),
    );
    let mut e = base("conn", v, p)?;
    e.reported_community_id = cid;
    e.summary = Some(summary);
    Ok(e)
}

pub fn dns(v: Value) -> Result<Event, Reject> {
    // dns.log carries its transport (`udp` or `tcp`).
    let p = match flat(&v, "proto") {
        None => proto::UDP,
        some => proto_by_name(some, "proto")?,
    };
    let query = s(flat(&v, "query")).map(str::to_string);
    let summary = format!(
        "{} {} {}",
        s(flat(&v, "qtype_name")).unwrap_or("?"),
        query.as_deref().unwrap_or("-"),
        s(flat(&v, "rcode_name")).unwrap_or("-")
    );
    let mut e = base("dns", v, p)?;
    e.push_domain(query.as_deref());
    e.summary = Some(summary);
    Ok(e)
}

fn u16_list(v: Option<&Value>) -> Option<Vec<u16>> {
    v.and_then(Value::as_array).map(|a| {
        a.iter()
            .filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok()))
            .collect()
    })
}

fn u16_field(v: Option<&Value>) -> Option<u16> {
    uint(v).and_then(|n| u16::try_from(n).ok())
}

pub fn ssl(v: Value) -> Result<Event, Reject> {
    let sni = s(flat(&v, "server_name")).map(str::to_string);
    let hello = ServerHello {
        version: s(flat(&v, "version")).map(str::to_string),
        cipher: s(flat(&v, "cipher")).map(str::to_string),
        curve: s(flat(&v, "curve")).map(str::to_string),
        alpn: s(flat(&v, "next_protocol")).map(str::to_string),
        legacy_version: u16_field(flat(&v, "server_version")),
        extensions: u16_list(flat(&v, "ssl_server_exts")),
        supported_version: u16_field(flat(&v, "server_supported_version")),
        key_share_group: u16_field(flat(&v, "server_key_share_group")),
    };
    // `cert_chain_fps` (base ssl.log, when certificates were seen: TLS 1.2
    // and below) starts with the server's own certificate.
    let leaf = flat(&v, "cert_chain_fps")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .map(str::to_string);
    let summary = format!(
        "{} {}",
        hello.version.as_deref().unwrap_or("?"),
        sni.as_deref().unwrap_or("-")
    );
    let mut e = base("ssl", v, proto::TCP)?;
    e.push_domain(sni.as_deref());
    e.push_fingerprint(FingerprintKind::X509, leaf.as_deref());
    if !hello.is_empty() {
        e.server_hello = Some(hello);
    }
    e.summary = Some(summary);
    Ok(e)
}

pub fn http(v: Value) -> Result<Event, Reject> {
    let host = s(flat(&v, "host")).map(str::to_string);
    let summary = format!(
        "{} {}",
        s(flat(&v, "method")).unwrap_or("?"),
        s(flat(&v, "uri")).unwrap_or("-")
    );
    let mut e = base("http", v, proto::TCP)?;
    // A Host header can carry a port or be an address; keep names only.
    if let Some(h) = host.as_deref() {
        let name = h.rsplit_once(':').map_or(h, |(n, p)| {
            if p.bytes().all(|b| b.is_ascii_digit()) && !n.contains(':') {
                n
            } else {
                h
            }
        });
        if name.parse::<std::net::IpAddr>().is_err() {
            e.push_domain(Some(name));
        }
    }
    e.summary = Some(summary);
    Ok(e)
}

pub fn ssh(v: Value) -> Result<Event, Reject> {
    let summary = format!(
        "{} -> {}",
        s(flat(&v, "client")).unwrap_or("?"),
        s(flat(&v, "server")).unwrap_or("?")
    );
    let mut e = base("ssh", v, proto::TCP)?;
    e.summary = Some(summary);
    Ok(e)
}

/// `x509.log`: one certificate, not a connection (Zeek links it to
/// connections through `ssl.log` `cert_chain_fps` and `files.log`).
pub fn x509(v: Value) -> Result<Event, Reject> {
    let ts = parse_zeek_ts(flat(&v, "ts").ok_or(Reject::MissingField("ts"))?)
        .ok_or(Reject::BadValue("ts"))?;
    let fp = s(flat(&v, "fingerprint"))
        .ok_or(Reject::MissingField("fingerprint"))?
        .to_string();
    let subject = s(flat(&v, "certificate.subject")).map(str::to_string);
    let sans: Vec<String> = flat(&v, "san.dns")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let id = id_string(flat(&v, "id"));
    let mut e = Event::new(Source::Zeek, "x509", v);
    e.ts_micros = Some(ts);
    e.source_id = id;
    e.push_fingerprint(FingerprintKind::X509, Some(&fp));
    for d in &sans {
        // Wildcard names are patterns, not domains.
        if !d.starts_with('*') {
            e.push_domain(Some(d));
        }
    }
    take_ja4_fields(&mut e);
    e.summary = subject;
    Ok(e)
}

#[cfg(test)]
mod tests {
    use crate::{Format, read_line};
    use tw_event::FingerprintKind;

    #[test]
    fn conn_icmp_uses_type_and_code() {
        let line = r#"{"ts":1796119205.0,"uid":"C1","id.orig_h":"192.0.2.10","id.orig_p":8,"id.resp_h":"198.51.100.1","id.resp_p":0,"proto":"icmp","community_id":"1:x"}"#;
        let e = read_line(Format::ZeekConn, line).unwrap();
        let f = e.flow.unwrap();
        assert_eq!(f.icmp.unwrap().icmp_type, 8);
        assert_eq!(f.src_port, None);
        assert_eq!(e.reported_community_id.as_deref(), Some("1:x"));
    }

    #[test]
    fn ssl_without_ext_fields_keeps_defaults_only() {
        let line = r#"{"ts":1.5,"uid":"C2","id.orig_h":"192.0.2.10","id.orig_p":1,"id.resp_h":"192.0.2.20","id.resp_p":443,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"x25519","server_name":"a.example"}"#;
        let e = read_line(Format::ZeekSsl, line).unwrap();
        let h = e.server_hello.unwrap();
        assert_eq!(h.version.as_deref(), Some("TLSv13"));
        assert_eq!(h.extensions, None);
        assert_eq!(e.domains, ["a.example"]);
    }

    #[test]
    fn foxio_package_fields_are_optional_only() {
        let line = r#"{"ts":1.5,"uid":"C2","id.orig_h":"192.0.2.10","id.orig_p":1,"id.resp_h":"192.0.2.20","id.resp_p":443,"ja4":"t13d","ja4s":"t130200_1301_x","ja4s_r":""}"#;
        let e = read_line(Format::ZeekSsl, line).unwrap();
        assert_eq!(e.fingerprint(FingerprintKind::Ja4), Some("t13d"));
        assert_eq!(e.fingerprints.len(), 1);
        assert_eq!(e.optional_fields.len(), 1);
        assert_eq!(e.optional_fields["ja4s"], "t130200_1301_x");
    }

    #[test]
    fn x509_fingerprint_is_taken_as_written() {
        let line = r#"{"ts":1.0,"fingerprint":"ABCD","certificate.subject":"CN=a.example","san.dns":["a.example","*.a.example"]}"#;
        let e = read_line(Format::ZeekX509, line).unwrap();
        assert_eq!(e.fingerprint(FingerprintKind::X509), Some("ABCD"));
        assert_eq!(e.domains, ["a.example"]);
        assert!(e.flow.is_none());
    }

    #[test]
    fn http_host_port_and_address_hosts() {
        let mk = |h: &str| {
            format!(
                r#"{{"ts":1.0,"uid":"C","id.orig_h":"192.0.2.1","id.orig_p":1,"id.resp_h":"192.0.2.2","id.resp_p":80,"host":"{h}"}}"#
            )
        };
        let e = read_line(Format::ZeekHttp, &mk("a.example:8080")).unwrap();
        assert_eq!(e.domains, ["a.example"]);
        let e = read_line(Format::ZeekHttp, &mk("192.0.2.2")).unwrap();
        assert!(e.domains.is_empty());
    }

    #[test]
    fn bad_address_is_a_counted_reject() {
        let line = r#"{"ts":1.0,"uid":"C","id.orig_h":"999.1.1.1","id.orig_p":1,"id.resp_h":"192.0.2.2","id.resp_p":80,"proto":"tcp"}"#;
        assert_eq!(
            read_line(Format::ZeekConn, line).unwrap_err().reason(),
            "bad_value:id.orig_h"
        );
    }
}
