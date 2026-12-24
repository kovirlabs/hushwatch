//! flowlanes JSON output (its `docs/SPEC.md` event format): `flow` events
//! carry IPFIX information elements by IANA name under `fields`.

use crate::Reject;
use crate::util::{flow, int, opt_addr, port, s, uint};
use serde_json::Value;
use tw_event::{Event, Source, proto};

pub fn read(v: Value) -> Result<Event, Reject> {
    let kind = s(v.get("event"))
        .ok_or(Reject::MissingField("event"))?
        .to_string();
    if kind != "flow" {
        return Err(Reject::Skipped(kind));
    }
    // Data about the exporter itself, not a flow.
    if v.get("options") == Some(&Value::Bool(true)) {
        return Err(Reject::Skipped("options".into()));
    }
    let f = v.get("fields").ok_or(Reject::MissingField("fields"))?;
    let src = opt_addr(f.get("sourceIPv4Address"), "sourceIPv4Address")?
        .or(opt_addr(f.get("sourceIPv6Address"), "sourceIPv6Address")?)
        .ok_or(Reject::MissingField("sourceIPv4Address"))?;
    let dst = opt_addr(f.get("destinationIPv4Address"), "destinationIPv4Address")?
        .or(opt_addr(
            f.get("destinationIPv6Address"),
            "destinationIPv6Address",
        )?)
        .ok_or(Reject::MissingField("destinationIPv4Address"))?;
    let p = uint(f.get("protocolIdentifier"))
        .ok_or(Reject::MissingField("protocolIdentifier"))
        .and_then(|n| u8::try_from(n).map_err(|_| Reject::BadValue("protocolIdentifier")))?;
    let (a, b) = if p == proto::ICMP || p == proto::ICMP6 {
        // icmpTypeCodeIPv4 / IPv6 (IANA IE 32 / 139): type * 256 + code.
        let tc = uint(f.get("icmpTypeCodeIPv4")).or(uint(f.get("icmpTypeCodeIPv6")));
        match tc {
            Some(tc) if tc <= 0xffff => (Some((tc >> 8) as u16), Some((tc & 0xff) as u16)),
            Some(_) => return Err(Reject::BadValue("icmpTypeCode")),
            None => (None, None),
        }
    } else {
        (
            port(f.get("sourceTransportPort"), "sourceTransportPort")?,
            port(
                f.get("destinationTransportPort"),
                "destinationTransportPort",
            )?,
        )
    };
    let fl = flow(src, dst, p, a, b)?;
    let micros = |v: Option<&Value>, name, unit: i64| match int(v) {
        Some(n) => n.checked_mul(unit).map(Some).ok_or(Reject::BadValue(name)),
        None => Ok(None),
    };
    let ts = micros(
        f.get("flowStartMilliseconds"),
        "flowStartMilliseconds",
        1000,
    )?
    .or(micros(
        f.get("flowStartSeconds"),
        "flowStartSeconds",
        1_000_000,
    )?)
    .or(micros(v.get("export_time"), "export_time", 1_000_000)?);
    let end = micros(f.get("flowEndMilliseconds"), "flowEndMilliseconds", 1000)?.or(micros(
        f.get("flowEndSeconds"),
        "flowEndSeconds",
        1_000_000,
    )?);
    let exporter = s(v.get("exporter")).map(str::to_string);
    let summary = format!(
        "flow {} pkts {} bytes",
        uint(f.get("packetDeltaCount")).unwrap_or(0),
        uint(f.get("octetDeltaCount")).unwrap_or(0)
    );
    let mut e = Event::new(Source::Flowlanes, "flow", v);
    e.ts_micros = ts;
    e.end_micros = end.or(ts);
    e.flow = Some(fl);
    e.host = exporter;
    e.summary = Some(summary);
    Ok(e)
}

#[cfg(test)]
mod tests {
    use crate::{Format, read_line};

    #[test]
    fn ipv6_and_icmp_type_code() {
        let line = r#"{"event":"flow","exporter":"192.0.2.1","fields":{"sourceIPv6Address":"2001:db8::1","destinationIPv6Address":"2001:db8::2","protocolIdentifier":58,"icmpTypeCodeIPv6":32768}}"#;
        let e = read_line(Format::Flowlanes, line).unwrap();
        let f = e.flow.unwrap();
        assert_eq!(f.icmp.unwrap().icmp_type, 128);
        assert_eq!(e.host.as_deref(), Some("192.0.2.1"));
    }

    #[test]
    fn other_events_are_counted_skips() {
        let r = read_line(Format::Flowlanes, r#"{"event":"counters"}"#);
        assert_eq!(r.unwrap_err().reason(), "skipped:counters");
        let r = read_line(
            Format::Flowlanes,
            r#"{"event":"flow","options":true,"fields":{"samplingInterval":1}}"#,
        );
        assert_eq!(r.unwrap_err().reason(), "skipped:options");
    }

    #[test]
    fn f10_a_time_too_large_to_convert_is_refused() {
        for (field, unit) in [
            ("flowStartMilliseconds", 1000),
            ("flowStartSeconds", 1_000_000),
        ] {
            let line = |n: i64| {
                format!(
                    r#"{{"event":"flow","fields":{{"sourceIPv4Address":"192.0.2.1","destinationIPv4Address":"192.0.2.2","protocolIdentifier":6,"sourceTransportPort":1,"destinationTransportPort":2,"{field}":{n}}}}}"#
                )
            };
            let max = i64::MAX / unit;
            assert!(read_line(Format::Flowlanes, &line(max)).is_ok());
            let r = read_line(Format::Flowlanes, &line(max + 1));
            assert!(r.unwrap_err().reason().contains(field));
        }
    }
}
