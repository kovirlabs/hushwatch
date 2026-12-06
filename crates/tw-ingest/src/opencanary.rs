//! OpenCanary JSON log lines (`opencanary/logger.py`: `dst_host`,
//! `dst_port`, `local_time`, `local_time_adjusted`, `logdata`, `logtype`,
//! `node_id`, `src_host`, `src_port`, `utc_time`; ports default to -1).

use crate::Reject;
use crate::util::{flow, int, opt_addr, s};
use serde_json::Value;
use tw_event::{Event, Source, parse_timestamp, proto};

/// Transport of a log type. OpenCanary does not log the protocol; it
/// follows from the module that wrote the line. TFTP, NTP, SNMP, SIP and
/// LLMNR modules listen on UDP; the other network modules on TCP. Log
/// types without a network peer (1000s: boot, messages) and user-defined
/// ones (99000s) get no protocol, so no flow.
fn transport(logtype: i64) -> Option<u8> {
    match logtype {
        10001 | 11001 | 13001 | 15001 | 19001 => Some(proto::UDP),
        2000..=9999 | 12001 | 14001 | 16001..=18999 | 20001 => Some(proto::TCP),
        _ => None,
    }
}

fn port_of(v: Option<&Value>) -> Option<u16> {
    int(v).and_then(|p| u16::try_from(p).ok())
}

pub fn read(v: Value) -> Result<Event, Reject> {
    let logtype = int(v.get("logtype")).ok_or(Reject::MissingField("logtype"))?;
    let ts = s(v.get("utc_time"))
        .ok_or(Reject::MissingField("utc_time"))
        .and_then(|t| parse_timestamp(t).ok_or(Reject::BadValue("utc_time")))?;
    let src = opt_addr(v.get("src_host"), "src_host")?;
    let dst = opt_addr(v.get("dst_host"), "dst_host")?;
    let fl = match (src, dst, transport(logtype)) {
        (Some(a), Some(b), Some(p)) => Some(flow(
            a,
            b,
            p,
            port_of(v.get("src_port")),
            port_of(v.get("dst_port")),
        )?),
        _ => None,
    };
    let node = s(v.get("node_id")).map(str::to_string);
    let ld = v.get("logdata");
    let user = ld.and_then(|l| s(l.get("USERNAME"))).map(str::to_string);
    let hostname = ld.and_then(|l| s(l.get("HOSTNAME"))).map(str::to_string);
    let summary = match ld.and_then(|l| s(l.get("PATH"))) {
        Some(p) => format!("opencanary {logtype} {p}"),
        None => format!("opencanary {logtype}"),
    };
    let mut e = Event::new(Source::Opencanary, format!("opencanary.{logtype}"), v);
    e.ts_micros = Some(ts);
    e.flow = fl;
    e.host = node;
    e.account = user;
    if hostname
        .as_deref()
        .is_some_and(|h| h.parse::<std::net::IpAddr>().is_err())
    {
        e.push_domain(hostname.as_deref());
    }
    e.summary = Some(summary);
    Ok(e)
}

#[cfg(test)]
mod tests {
    use crate::{Format, read_line};

    #[test]
    fn boot_message_has_no_flow() {
        let line = r#"{"dst_host":"","dst_port":-1,"local_time":"2026-12-01 10:00:00.000000","logdata":{"msg":{"logdata":"Canary running!!!"}},"logtype":1001,"node_id":"c1","src_host":"","src_port":-1,"utc_time":"2026-12-01 10:00:00.000000"}"#;
        let e = read_line(Format::Opencanary, line).unwrap();
        assert!(e.flow.is_none());
        assert_eq!(e.kind, "opencanary.1001");
    }

    #[test]
    fn ssh_login_has_account_and_flow() {
        let line = r#"{"dst_host":"192.0.2.50","dst_port":22,"logdata":{"USERNAME":"root","PASSWORD":"x"},"logtype":4002,"node_id":"c1","src_host":"192.0.2.10","src_port":50000,"utc_time":"2026-12-01 10:00:00.000000"}"#;
        let e = read_line(Format::Opencanary, line).unwrap();
        assert_eq!(e.account.as_deref(), Some("root"));
        assert_eq!(e.flow.unwrap().dst_port, Some(22));
    }
}
