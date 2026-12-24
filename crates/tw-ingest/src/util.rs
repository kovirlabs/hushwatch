//! Field access helpers shared by the readers.

use crate::Reject;
use serde_json::Value;
use std::net::IpAddr;
use tw_event::{Flow, Icmp, Mac, proto};

/// A value by a dotted path through nested objects (`a.b.c`). A key that
/// itself contains dots (Zeek's flat `id.orig_h`) is looked up with
/// [`flat`] instead.
pub fn path<'a>(v: &'a Value, p: &str) -> Option<&'a Value> {
    p.split('.').try_fold(v, |cur, k| cur.get(k))
}

pub fn flat<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key)
}

/// A string, or `None` for absent, null, empty and `-`.
pub fn s(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
        .filter(|x| !x.is_empty() && *x != "-")
}

/// An unsigned number written as a number or a decimal string.
pub fn uint(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::Number(n) => n.as_u64(),
        Value::String(x) => x.trim().parse().ok(),
        _ => None,
    }
}

/// A signed number written as a number or a decimal string.
pub fn int(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64(),
        Value::String(x) => x.trim().parse().ok(),
        _ => None,
    }
}

/// A number or string as a string (record IDs).
pub fn id_string(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::Number(n) => Some(n.to_string()),
        Value::String(x) if !x.is_empty() && x != "-" => Some(x.clone()),
        _ => None,
    }
}

/// A port: absent is `Ok(None)`, out of range is a reject.
pub fn port(v: Option<&Value>, field: &'static str) -> Result<Option<u16>, Reject> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(x)) if x.is_empty() || x == "-" => Ok(None),
        Some(x) => uint(Some(x))
            .and_then(|n| u16::try_from(n).ok())
            .map(Some)
            .ok_or(Reject::BadValue(field)),
    }
}

pub fn addr(v: Option<&Value>, field: &'static str) -> Result<IpAddr, Reject> {
    let x = s(v).ok_or(Reject::MissingField(field))?;
    x.trim().parse().map_err(|_| Reject::BadValue(field))
}

pub fn opt_addr(v: Option<&Value>, field: &'static str) -> Result<Option<IpAddr>, Reject> {
    match s(v) {
        None => Ok(None),
        Some(x) => x
            .trim()
            .parse()
            .map(Some)
            .map_err(|_| Reject::BadValue(field)),
    }
}

/// A hardware address, or `None` for anything else. It adds to an event and
/// is no reason to refuse one; what was written stays in the original record.
pub fn mac(v: Option<&Value>) -> Option<Mac> {
    s(v)?.parse().ok()
}

/// A VLAN number. 0 marks a priority and no VLAN; 4095 is reserved.
pub fn vlan(v: Option<&Value>) -> Option<u16> {
    let n = u16::try_from(uint(v)?).ok()?;
    (1..4095).contains(&n).then_some(n)
}

/// A flow from a protocol number and two ports. For ICMP and ICMPv6 the
/// "ports" are the type and code, as Zeek, Suricata's flow keys and IPFIX
/// readers give them.
pub fn flow(
    src: IpAddr,
    dst: IpAddr,
    p: u8,
    a: Option<u16>,
    b: Option<u16>,
) -> Result<Flow, Reject> {
    if src.is_ipv4() != dst.is_ipv4() {
        return Err(Reject::BadValue("address_family"));
    }
    // Zeek writes `icmp` for both.
    let p = if p == proto::ICMP && src.is_ipv6() {
        proto::ICMP6
    } else {
        p
    };
    if p == proto::ICMP || p == proto::ICMP6 {
        let icmp = match (a, b) {
            (Some(t), Some(c)) => Some(Icmp {
                icmp_type: u8::try_from(t).map_err(|_| Reject::BadValue("icmp_type"))?,
                code: u8::try_from(c).map_err(|_| Reject::BadValue("icmp_code"))?,
            }),
            _ => None,
        };
        Ok(Flow {
            src_ip: src,
            dst_ip: dst,
            proto: p,
            src_port: None,
            dst_port: None,
            icmp,
        })
    } else {
        Ok(Flow {
            src_ip: src,
            dst_ip: dst,
            proto: p,
            src_port: a,
            dst_port: b,
            icmp: None,
        })
    }
}

pub fn proto_by_name(v: Option<&Value>, field: &'static str) -> Result<u8, Reject> {
    match v {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(Reject::BadValue(field)),
        Some(Value::String(x)) => proto::from_name(x).ok_or(Reject::BadValue(field)),
        _ => Err(Reject::MissingField(field)),
    }
}
