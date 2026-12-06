//! Suricata EVE JSON.

use crate::Reject;
use crate::util::{addr, flow, id_string, path, port, proto_by_name, s};
use serde_json::Value;
use tw_event::{Event, FingerprintKind, ServerHello, Source, parse_timestamp};

/// A fingerprint written either as an object with a `hash` member
/// (Suricata 7 and 8) or as a plain string.
fn hash_of(v: Option<&Value>) -> Option<&str> {
    match v? {
        Value::String(x) => Some(x.as_str()),
        o @ Value::Object(_) => o.get("hash").and_then(Value::as_str),
        _ => None,
    }
}

pub fn read(v: Value) -> Result<Event, Reject> {
    let kind = s(v.get("event_type"))
        .ok_or(Reject::MissingField("event_type"))?
        .to_string();
    if kind == "stats" {
        return Err(Reject::Skipped("stats".into()));
    }
    let ts = parse_timestamp(s(v.get("timestamp")).ok_or(Reject::MissingField("timestamp"))?)
        .ok_or(Reject::BadValue("timestamp"))?;

    let flow = if v.get("src_ip").is_some() {
        let src = addr(v.get("src_ip"), "src_ip")?;
        let dst = addr(v.get("dest_ip"), "dest_ip")?;
        let p = proto_by_name(v.get("proto"), "proto")?;
        let (a, b) = if p == tw_event::proto::ICMP || p == tw_event::proto::ICMP6 {
            (
                port(v.get("icmp_type"), "icmp_type")?,
                port(v.get("icmp_code"), "icmp_code")?,
            )
        } else {
            (
                port(v.get("src_port"), "src_port")?,
                port(v.get("dest_port"), "dest_port")?,
            )
        };
        Some(flow(src, dst, p, a, b)?)
    } else {
        None
    };

    let cid = s(v.get("community_id")).map(str::to_string);
    let flow_id = id_string(v.get("flow_id"));

    let mut domains: Vec<String> = Vec::new();
    let mut fps: Vec<(FingerprintKind, String)> = Vec::new();
    let mut hello = None;
    let mut summary = None;

    if let Some(t) = v.get("tls") {
        domains.extend(s(t.get("sni")).map(str::to_string));
        if let Some(j) = s(t.get("ja4")) {
            fps.push((FingerprintKind::Ja4, j.to_string()));
        }
        if let Some(j) = hash_of(t.get("ja3s")) {
            fps.push((FingerprintKind::Ja3s, j.to_string()));
        }
        // `tls.ja3` (client) is not in the fingerprint set; it stays in raw.
        let h = ServerHello {
            version: s(t.get("version")).map(str::to_string),
            alpn: t
                .get("server_alpns")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .map(str::to_string),
            ..ServerHello::default()
        };
        if !h.is_empty() {
            hello = Some(h);
        }
        summary = Some(format!(
            "tls {} {}",
            s(t.get("version")).unwrap_or("?"),
            s(t.get("sni")).unwrap_or("-")
        ));
    }
    if let Some(sh) = v.get("ssh") {
        if let Some(h) = hash_of(path(sh, "client.hassh")) {
            fps.push((FingerprintKind::Hassh, h.to_string()));
        }
        if let Some(h) = hash_of(path(sh, "server.hassh")) {
            fps.push((FingerprintKind::HasshServer, h.to_string()));
        }
        summary = Some(format!(
            "ssh {} -> {}",
            s(path(sh, "client.software_version")).unwrap_or("?"),
            s(path(sh, "server.software_version")).unwrap_or("?")
        ));
    }
    if let Some(d) = v.get("dns") {
        // EVE v3 (`queries[]`) and v2 (`rrname`).
        if let Some(qs) = d.get("queries").and_then(Value::as_array) {
            domains.extend(
                qs.iter()
                    .filter_map(|q| s(q.get("rrname")))
                    .map(str::to_string),
            );
        }
        domains.extend(s(d.get("rrname")).map(str::to_string));
        summary = Some(format!("dns {}", s(d.get("type")).unwrap_or("?")));
    }
    if let Some(h) = v.get("http") {
        let host = s(h.get("hostname"));
        if host.is_some_and(|x| x.parse::<std::net::IpAddr>().is_err()) {
            domains.extend(host.map(str::to_string));
        }
        summary = Some(format!(
            "http {} {}",
            s(h.get("http_method")).unwrap_or("?"),
            s(h.get("url")).unwrap_or("-")
        ));
    }
    if let Some(a) = v.get("alert") {
        summary = Some(
            s(a.get("signature"))
                .map(|x| format!("alert {x}"))
                .unwrap_or_else(|| "alert".into()),
        );
    }

    let mut e = Event::new(Source::Suricata, kind, v);
    e.ts_micros = Some(ts);
    e.flow = flow;
    e.reported_community_id = cid;
    e.source_id = flow_id;
    for d in &domains {
        e.push_domain(Some(d));
    }
    e.domains.dedup();
    for (k, val) in &fps {
        e.push_fingerprint(*k, Some(val));
    }
    e.server_hello = hello;
    e.summary = summary;
    Ok(e)
}

#[cfg(test)]
mod tests {
    use crate::{Format, read_line};
    use tw_event::FingerprintKind;

    #[test]
    fn tls_fingerprints_from_fields() {
        let line = r#"{"timestamp":"2026-12-01T10:00:03.009000+0000","flow_id":1,"event_type":"tls","src_ip":"192.0.2.10","src_port":49153,"dest_ip":"203.0.113.44","dest_port":443,"proto":"TCP","community_id":"1:q","tls":{"sni":"secure.example.com","version":"TLS 1.2","ja3":{"hash":"aa"},"ja3s":{"hash":"bb"},"ja4":"t13d","server_alpns":["http/1.1"]}}"#;
        let e = read_line(Format::SuricataEve, line).unwrap();
        assert_eq!(e.fingerprint(FingerprintKind::Ja4), Some("t13d"));
        assert_eq!(e.fingerprint(FingerprintKind::Ja3s), Some("bb"));
        assert_eq!(e.fingerprints.len(), 2);
        assert_eq!(e.server_hello.unwrap().alpn.as_deref(), Some("http/1.1"));
        assert_eq!(e.source_id.as_deref(), Some("1"));
    }

    #[test]
    fn icmp_takes_type_and_code() {
        let line = r#"{"timestamp":"2026-12-01T10:00:05+0000","event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.1","proto":"ICMP","icmp_type":8,"icmp_code":0}"#;
        let e = read_line(Format::SuricataEve, line).unwrap();
        assert_eq!(e.flow.unwrap().icmp.unwrap().icmp_type, 8);
    }

    #[test]
    fn plain_string_hassh() {
        let line = r#"{"timestamp":"2026-12-01T10:00:05+0000","event_type":"ssh","src_ip":"192.0.2.10","src_port":1,"dest_ip":"198.51.100.1","dest_port":22,"proto":"TCP","ssh":{"client":{"hassh":"cc"},"server":{"hassh":{"hash":"dd"}}}}"#;
        let e = read_line(Format::SuricataEve, line).unwrap();
        assert_eq!(e.fingerprint(FingerprintKind::Hassh), Some("cc"));
        assert_eq!(e.fingerprint(FingerprintKind::HasshServer), Some("dd"));
    }
}
