//! Wazuh alerts (`alerts.json` lines, Wazuh 4.x shape).
//!
//! Network fields come from the Windows event channel decoder
//! (`data.win.eventdata.sourceIp` ... as in Sysmon event 3) or from the
//! generic decoder fields (`data.srcip`, `data.dstip`, `data.srcport`,
//! `data.dstport`, `data.protocol`). Alerts without them (file integrity,
//! rootcheck, ...) become events without a flow, and so do those whose network
//! fields cannot be read.

use crate::Reject;
use crate::util::{flow, id_string, opt_addr, path, port, s};
use serde_json::Value;
use tw_event::{Client, Event, Flow, Mac, Source, came_from, parse_timestamp, proto};

/// The client that a UniFi event is about. `unifi_device_*` is the gateway or
/// access point that reports it, never the client. What cannot be read is left
/// out: the event still counts.
fn client(v: &Value) -> Option<Client> {
    let get = |k: &str| {
        let t = s(v.get("data")?.get(k))?.trim();
        (!t.is_empty()).then_some(t)
    };
    let mac = get("unifi_client_mac").and_then(|t| t.parse::<Mac>().ok());
    Client {
        mac: mac.filter(|m| !m.is_group() && m.0 != [0; 6]),
        addr: get(came_from::UNIFI_CLIENT).and_then(|t| t.parse().ok()),
        host_name: get("unifi_client_hostname").map(str::to_string),
        alias: get("unifi_client_alias").map(str::to_string),
    }
    .known()
}

/// The connection an alert is about, if it names one.
fn network(v: &Value) -> Result<Option<Flow>, Reject> {
    let ed = path(v, "data.win.eventdata");
    let (src, dst, sp, dp, pname) = if let Some(ed) = ed.filter(|ed| ed.get("sourceIp").is_some()) {
        (
            opt_addr(ed.get("sourceIp"), "data.win.eventdata.sourceIp")?,
            opt_addr(ed.get("destinationIp"), "data.win.eventdata.destinationIp")?,
            port(ed.get("sourcePort"), "data.win.eventdata.sourcePort")?,
            port(
                ed.get("destinationPort"),
                "data.win.eventdata.destinationPort",
            )?,
            s(ed.get("protocol")),
        )
    } else {
        (
            opt_addr(path(v, "data.srcip"), "data.srcip")?,
            opt_addr(path(v, "data.dstip"), "data.dstip")?,
            port(path(v, "data.srcport"), "data.srcport")?,
            port(path(v, "data.dstport"), "data.dstport")?,
            s(path(v, "data.protocol")),
        )
    };
    Ok(match (src, dst, pname) {
        (Some(a), Some(b), Some(p)) => {
            let p = proto::from_name(p).ok_or(Reject::BadValue("protocol"))?;
            Some(flow(a, b, p, sp, dp)?)
        }
        _ => None,
    })
}

pub fn read(v: Value) -> Result<Event, Reject> {
    let rule = v.get("rule").ok_or(Reject::MissingField("rule"))?;
    let summary = s(rule.get("description")).map(str::to_string);
    let ts = parse_timestamp(s(v.get("timestamp")).ok_or(Reject::MissingField("timestamp"))?)
        .ok_or(Reject::BadValue("timestamp"))?;

    // Decoders take these from the message, so whoever writes that can make
    // them odd. The alert counts all the same, only not as a connection.
    let flow = network(&v).unwrap_or(None);
    let ed = path(&v, "data.win.eventdata");

    let host = s(path(&v, "agent.name")).map(str::to_string);
    let account = ed
        .and_then(|ed| s(ed.get("user")).or(s(ed.get("targetUserName"))))
        .or(s(path(&v, "data.dstuser")))
        .or(s(path(&v, "data.srcuser")))
        .map(str::to_string);
    let dest_name = ed
        .and_then(|ed| s(ed.get("destinationHostname")))
        .map(str::to_string);
    let id = id_string(v.get("id"));
    let client = client(&v);

    let mut e = Event::new(Source::Wazuh, "alert", v);
    e.ts_micros = Some(ts);
    e.flow = flow;
    e.source_id = id;
    e.host = host;
    e.client = client;
    e.account = account;
    e.push_domain(dest_name.as_deref());
    e.summary = summary;
    Ok(e)
}

#[cfg(test)]
mod tests {
    use crate::{Format, read_line};

    #[test]
    fn generic_decoder_fields() {
        let line = r#"{"timestamp":"2026-12-01T10:00:00.000+0000","rule":{"id":"100700","description":"x"},"agent":{"name":"gw"},"id":"1.2","data":{"srcip":"192.0.2.10","dstip":"198.51.100.1","srcport":"1234","dstport":"22","protocol":"TCP","srcuser":"bob"}}"#;
        let e = read_line(Format::WazuhAlerts, line).unwrap();
        let f = e.flow.unwrap();
        assert_eq!((f.src_port, f.dst_port, f.proto), (Some(1234), Some(22), 6));
        assert_eq!(e.account.as_deref(), Some("bob"));
    }

    #[test]
    fn alert_without_network_fields_has_no_flow() {
        let line = r#"{"timestamp":"2026-12-01T10:00:00.000+0000","rule":{"id":"550","description":"Integrity checksum changed."},"agent":{"name":"ws"},"syscheck":{"path":"C:\\x"}}"#;
        let e = read_line(Format::WazuhAlerts, line).unwrap();
        assert!(e.flow.is_none());
        assert_eq!(e.host.as_deref(), Some("ws"));
    }

    #[test]
    fn a_unifi_event_names_its_client_and_not_the_gateway() {
        let read = |data: &str| {
            let line = format!(
                r#"{{"timestamp":"2026-12-01T10:00:00.000+0000","rule":{{"id":"100102"}},"data":{{{data}}}}}"#
            );
            read_line(Format::WazuhAlerts, &line).unwrap()
        };
        let gateway = r#""unifi_device_ip":"192.0.2.1","unifi_device_mac":"02:00:5e:00:00:01","unifi_device_name":"gw""#;
        assert_eq!(read(gateway).client, None);
        let c = read(&format!(
            r#"{gateway},"unifi_client_mac":"02:00:5e:00:00:10","unifi_client_ip":"192.0.2.50","unifi_client_hostname":"tablet-1""#
        ));
        let c = c.client.unwrap();
        assert_eq!(c.mac.unwrap().to_string(), "02:00:5e:00:00:10");
        assert_eq!(c.addr.unwrap().to_string(), "192.0.2.50");
        assert_eq!((c.host_name.as_deref(), c.alias), (Some("tablet-1"), None));
        // Unreadable values do not cost the event.
        let odd = r#""unifi_client_mac":"ff:ff:ff:ff:ff:ff","unifi_client_ip":"none","unifi_client_alias":"""#;
        assert_eq!(read(odd).client, None);
    }

    /// Whoever writes the message can choose what a decoder takes for an address
    /// or a port, and must not be able to hide the alert with it.
    #[test]
    fn odd_network_fields_do_not_cost_the_alert() {
        for data in [
            r#""srcip":"none""#,
            r#""srcip":"192.0.2.10","dstip":"192.0.2.300""#,
            r#""srcip":"192.0.2.10","dstip":"192.0.2.1","srcport":"99999","protocol":"TCP""#,
            r#""srcip":"192.0.2.10","dstip":"192.0.2.1","protocol":"no-such""#,
            r#""srcip":"192.0.2.10","dstip":"2001:db8::1","protocol":"TCP""#,
            r#""win":{"eventdata":{"sourceIp":"x","user":"bob"}}"#,
        ] {
            let line = format!(
                r#"{{"timestamp":"2026-12-01T10:00:00.000+0000","rule":{{"id":"100102"}},"data":{{{data},"srcuser":"bob"}}}}"#
            );
            let e = read_line(Format::WazuhAlerts, &line).unwrap();
            assert!(e.flow.is_none(), "{data}");
            assert_eq!(e.account.as_deref(), Some("bob"));
            assert_eq!(e.raw["rule"]["id"], "100102");
        }
    }

    #[test]
    fn missing_rule_is_rejected() {
        let r = read_line(Format::WazuhAlerts, r#"{"timestamp":"x"}"#);
        assert_eq!(r.unwrap_err().reason(), "missing:rule");
    }
}
