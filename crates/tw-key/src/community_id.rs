//! Community ID flow hashing, version 1.
//!
//! Follows the specification at
//! <https://github.com/corelight/community-id-spec> (README and the
//! reference `community-id.py`, commit b1fe530): SHA-1 over
//! `seed (2 bytes, network order) . saddr . daddr . proto (1 byte) .
//! 0 (1 byte pad) [. sport (2 bytes) . dport (2 bytes)]`, with the
//! endpoints ordered so that the smaller `(address, port)` comes first,
//! then `"1:"` and the base64 (or hex) digest.
//!
//! ICMP and ICMPv6 use the type as the source port and the "counterpart"
//! type (for request/reply pairs) or the code (one-way messages) as the
//! destination port; one-way messages are never reordered. The mapping
//! tables are the reference implementation's (taken from Zeek).

use base64::Engine;
use sha1::{Digest, Sha1};
use std::net::IpAddr;
use tw_event::{Flow, proto};

/// Hashing options. The defaults (seed 0, base64) are what Zeek and
/// Suricata use unless configured otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub seed: u16,
    pub base64: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            seed: 0,
            base64: true,
        }
    }
}

/// Why a flow has no Community ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoId {
    /// Source and destination are of different address families.
    MixedFamilies,
    /// TCP, UDP or SCTP without both ports.
    MissingPorts,
    /// ICMP or ICMPv6 without a type and code.
    MissingIcmp,
}

/// ICMPv4 request/reply counterparts (reference: `ICMPHelper`).
fn icmp4_counterpart(t: u8) -> Option<u8> {
    Some(match t {
        8 => 0,   // echo request -> echo reply
        0 => 8,   // echo reply -> echo request
        13 => 14, // timestamp
        14 => 13,
        15 => 16, // information
        16 => 15,
        10 => 9, // router solicitation -> advertisement
        9 => 10,
        17 => 18, // address mask
        18 => 17,
        _ => return None,
    })
}

/// ICMPv6 request/reply counterparts (reference: `ICMPHelper`).
fn icmp6_counterpart(t: u8) -> Option<u8> {
    Some(match t {
        128 => 129, // echo request -> echo reply
        129 => 128,
        133 => 134, // router solicitation -> advertisement
        134 => 133,
        135 => 136, // neighbor solicitation -> advertisement
        136 => 135,
        130 => 131, // multicast listener query -> report
        131 => 130,
        139 => 140, // node information ("who are you") query -> reply
        140 => 139,
        144 => 145, // home agent address discovery request -> reply
        145 => 144,
        _ => return None,
    })
}

fn addr_bytes(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}

/// The tuple that is hashed, already ordered.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Key {
    src: Vec<u8>,
    dst: Vec<u8>,
    proto: u8,
    ports: Option<(u16, u16)>,
}

fn is_lt(a1: &[u8], a2: &[u8], p1: u16, p2: u16) -> bool {
    a1 < a2 || (a1 == a2 && p1 < p2)
}

fn key(flow: &Flow) -> Result<Key, NoId> {
    let (src, dst) = (addr_bytes(flow.src_ip), addr_bytes(flow.dst_ip));
    if src.len() != dst.len() {
        return Err(NoId::MixedFamilies);
    }
    let ordered = |src: Vec<u8>, dst: Vec<u8>, p1: u16, p2: u16, keep: bool| {
        if keep || is_lt(&src, &dst, p1, p2) {
            Key {
                src,
                dst,
                proto: flow.proto,
                ports: Some((p1, p2)),
            }
        } else {
            Key {
                src: dst,
                dst: src,
                proto: flow.proto,
                ports: Some((p2, p1)),
            }
        }
    };
    match flow.proto {
        proto::TCP | proto::UDP | proto::SCTP => match (flow.src_port, flow.dst_port) {
            (Some(sp), Some(dp)) => Ok(ordered(src, dst, sp, dp, false)),
            _ => Err(NoId::MissingPorts),
        },
        proto::ICMP | proto::ICMP6 => {
            let icmp = flow.icmp.ok_or(NoId::MissingIcmp)?;
            let counterpart = if flow.proto == proto::ICMP {
                icmp4_counterpart(icmp.icmp_type)
            } else {
                icmp6_counterpart(icmp.icmp_type)
            };
            let (p1, p2, one_way) = match counterpart {
                Some(c) => (u16::from(icmp.icmp_type), u16::from(c), false),
                None => (u16::from(icmp.icmp_type), u16::from(icmp.code), true),
            };
            Ok(ordered(src, dst, p1, p2, one_way))
        }
        _ => {
            if is_lt(&src, &dst, 0, 0) {
                Ok(Key {
                    src,
                    dst,
                    proto: flow.proto,
                    ports: None,
                })
            } else {
                Ok(Key {
                    src: dst,
                    dst: src,
                    proto: flow.proto,
                    ports: None,
                })
            }
        }
    }
}

fn hash(k: &Key, cfg: Config) -> String {
    let mut h = Sha1::new();
    h.update(cfg.seed.to_be_bytes());
    h.update(&k.src);
    h.update(&k.dst);
    h.update([k.proto, 0]);
    if let Some((sp, dp)) = k.ports {
        h.update(sp.to_be_bytes());
        h.update(dp.to_be_bytes());
    }
    let digest = h.finalize();
    if cfg.base64 {
        format!(
            "1:{}",
            base64::engine::general_purpose::STANDARD.encode(digest.as_slice())
        )
    } else {
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        format!("1:{hex}")
    }
}

/// Community ID v1 of a flow with the given options.
pub fn community_id_with(flow: &Flow, cfg: Config) -> Result<String, NoId> {
    key(flow).map(|k| hash(&k, cfg))
}

/// Community ID v1 with the default options (seed 0, base64).
pub fn community_id(flow: &Flow) -> Result<String, NoId> {
    community_id_with(flow, Config::default())
}

/// Community ID v1 of a tuple whose ports are already final: the ports are
/// hashed as given, ordered with the addresses, with no ICMP mapping. This
/// is the form of the spec's baseline JSON files, whose ICMP entries carry
/// the mapped type and counterpart (see the tests).
pub fn community_id_of_ports(
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    ports: Option<(u16, u16)>,
    cfg: Config,
) -> Result<String, NoId> {
    let (s, d) = (addr_bytes(src), addr_bytes(dst));
    if s.len() != d.len() {
        return Err(NoId::MixedFamilies);
    }
    let (p1, p2) = ports.unwrap_or((0, 0));
    let k = if is_lt(&s, &d, p1, p2) {
        Key {
            src: s,
            dst: d,
            proto,
            ports,
        }
    } else {
        Key {
            src: d,
            dst: s,
            proto,
            ports: ports.map(|(a, b)| (b, a)),
        }
    };
    Ok(hash(&k, cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tw_event::Icmp;

    fn flow(src: &str, dst: &str, proto: u8, sp: Option<u16>, dp: Option<u16>) -> Flow {
        Flow {
            src_ip: src.parse().unwrap(),
            dst_ip: dst.parse().unwrap(),
            proto,
            src_port: sp,
            dst_port: dp,
            icmp: None,
        }
    }

    fn icmp(src: &str, dst: &str, proto: u8, t: u8, c: u8) -> Flow {
        Flow {
            icmp: Some(Icmp {
                icmp_type: t,
                code: c,
            }),
            ..flow(src, dst, proto, None, None)
        }
    }

    const V6A: &str = "fe80:0001:0203:0405:0607:0809:0A0B:0C0D";
    const V6B: &str = "fe80:1011:1213:1415:1617:1819:1A1B:1C1D";

    /// The three README tables of the spec's `baseline/` directory:
    /// (flow, default, seed 1, no base64).
    fn tables() -> Vec<(Flow, &'static str, &'static str, &'static str)> {
        let tcp = |a, b, sp, dp| flow(a, b, 6, Some(sp), Some(dp));
        let udp = |a, b, sp, dp| flow(a, b, 17, Some(sp), Some(dp));
        let sctp = |a, b, sp, dp| flow(a, b, 132, Some(sp), Some(dp));
        vec![
            (
                tcp("1.2.3.4", "5.6.7.8", 1122, 3344),
                "1:wCb3OG7yAFWelaUydu0D+125CLM=",
                "1:HhA1B+6CoLbiKPEs5nhNYN4XWfk=",
                "1:c026f7386ef200559e95a53276ed03fb5db908b3",
            ),
            (
                tcp("5.6.7.8", "1.2.3.4", 3344, 1122),
                "1:wCb3OG7yAFWelaUydu0D+125CLM=",
                "1:HhA1B+6CoLbiKPEs5nhNYN4XWfk=",
                "1:c026f7386ef200559e95a53276ed03fb5db908b3",
            ),
            (
                udp("1.2.3.4", "5.6.7.8", 1122, 3344),
                "1:0Mu9InQx6z4ZiCZM/7HXi2WMhOg=",
                "1:OShq+iKDAMVouh/4bMxB9Sz4amw=",
                "1:d0cbbd227431eb3e1988264cffb1d78b658c84e8",
            ),
            (
                udp("5.6.7.8", "1.2.3.4", 3344, 1122),
                "1:0Mu9InQx6z4ZiCZM/7HXi2WMhOg=",
                "1:OShq+iKDAMVouh/4bMxB9Sz4amw=",
                "1:d0cbbd227431eb3e1988264cffb1d78b658c84e8",
            ),
            (
                sctp("1.2.3.4", "5.6.7.8", 1122, 3344),
                "1:EKt4MsxuyaE6mL+hmrEkQ9csDD8=",
                "1:uitchpn5MMGAQKBJh7bIr/bAr7s=",
                "1:10ab7832cc6ec9a13a98bfa19ab12443d72c0c3f",
            ),
            (
                sctp("5.6.7.8", "1.2.3.4", 3344, 1122),
                "1:EKt4MsxuyaE6mL+hmrEkQ9csDD8=",
                "1:uitchpn5MMGAQKBJh7bIr/bAr7s=",
                "1:10ab7832cc6ec9a13a98bfa19ab12443d72c0c3f",
            ),
            (
                icmp("1.2.3.4", "5.6.7.8", 1, 8, 0),
                "1:crodRHL2FEsHjbv3UkRrfbs4bZ0=",
                "1:9pr4ZGTICiuZoIh90RRYE2RyXpU=",
                "1:72ba1d4472f6144b078dbbf752446b7dbb386d9d",
            ),
            (
                icmp("5.6.7.8", "1.2.3.4", 1, 0, 0),
                "1:crodRHL2FEsHjbv3UkRrfbs4bZ0=",
                "1:9pr4ZGTICiuZoIh90RRYE2RyXpU=",
                "1:72ba1d4472f6144b078dbbf752446b7dbb386d9d",
            ),
            (
                icmp("1.2.3.4", "5.6.7.8", 1, 11, 0),
                "1:f/YiSyWqczrTgfUCZlBUnvHRcPk=",
                "1:1DD7cWGC/Yg91YGsQeni8du3pIA=",
                "1:7ff6224b25aa733ad381f5026650549ef1d170f9",
            ),
            (
                icmp(V6A, V6B, 58, 128, 0),
                "1:0bf7hyMJUwt3fMED7z8LIfRpBeo=",
                "1:IO27GQzPuCtNnwFvjWALMHu5tJE=",
                "1:d1b7fb872309530b777cc103ef3f0b21f46905ea",
            ),
            (
                icmp(V6B, V6A, 58, 129, 0),
                "1:0bf7hyMJUwt3fMED7z8LIfRpBeo=",
                "1:IO27GQzPuCtNnwFvjWALMHu5tJE=",
                "1:d1b7fb872309530b777cc103ef3f0b21f46905ea",
            ),
            (
                icmp(V6A, V6B, 58, 146, 0),
                "1:fYC8+pz24E+EhANP1EZhpX0Dw10=",
                "1:Cv4IKJe56BNkF0MBW2YxQ3Nwc3s=",
                "1:7d80bcfa9cf6e04f8484034fd44661a57d03c35d",
            ),
            (
                flow("1.2.3.4", "5.6.7.8", 46, None, None),
                "1:ikv3kmf89luf73WPz1jOs49S768=",
                "1:/buhqeOmaRCopOZFy9HnoJd5XW8=",
                "1:8a4bf79267fcf65b9fef758fcf58ceb38f52efaf",
            ),
            (
                flow("5.6.7.8", "1.2.3.4", 46, None, None),
                "1:ikv3kmf89luf73WPz1jOs49S768=",
                "1:/buhqeOmaRCopOZFy9HnoJd5XW8=",
                "1:8a4bf79267fcf65b9fef758fcf58ceb38f52efaf",
            ),
            (
                flow(V6A, V6B, 46, None, None),
                "1:wQ/2mwrnXP4lmJcHdGL5ePjR+e0=",
                "1:j6EyyfBzL4vWKHFXgUqb5Az3OxM=",
                "1:c10ff69b0ae75cfe259897077462f978f8d1f9ed",
            ),
            (
                flow(V6B, V6A, 46, None, None),
                "1:wQ/2mwrnXP4lmJcHdGL5ePjR+e0=",
                "1:j6EyyfBzL4vWKHFXgUqb5Az3OxM=",
                "1:c10ff69b0ae75cfe259897077462f978f8d1f9ed",
            ),
        ]
    }

    #[test]
    fn spec_readme_tables() {
        for (f, deflt, seed1, nob64) in tables() {
            assert_eq!(community_id(&f).unwrap(), deflt, "{f:?}");
            let s1 = Config {
                seed: 1,
                base64: true,
            };
            assert_eq!(community_id_with(&f, s1).unwrap(), seed1, "{f:?}");
            let hex = Config {
                seed: 0,
                base64: false,
            };
            assert_eq!(community_id_with(&f, hex).unwrap(), nob64, "{f:?}");
        }
    }

    #[test]
    fn flows_that_have_no_id() {
        let mixed = flow("1.2.3.4", "::1", 6, Some(1), Some(2));
        assert_eq!(community_id(&mixed), Err(NoId::MixedFamilies));
        let no_ports = flow("1.2.3.4", "5.6.7.8", 6, Some(1), None);
        assert_eq!(community_id(&no_ports), Err(NoId::MissingPorts));
        let no_icmp = flow("1.2.3.4", "5.6.7.8", 1, None, None);
        assert_eq!(community_id(&no_icmp), Err(NoId::MissingIcmp));
    }

    #[test]
    fn equal_addresses_order_by_port() {
        let a = flow("10.0.0.1", "10.0.0.1", 6, Some(5000), Some(80));
        let b = flow("10.0.0.1", "10.0.0.1", 6, Some(80), Some(5000));
        assert_eq!(community_id(&a), community_id(&b));
    }
}
