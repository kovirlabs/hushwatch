//! Community ID against the specification's baseline JSON files
//! (`tests/data/`, copied from corelight/community-id-spec, BSD-3-Clause).
//!
//! The baseline files were produced by the spec's `community-id-pcap` tool
//! from the spec's sample pcaps. For ICMP and ICMPv6 entries their `sport`
//! and `dport` are the values after the type mapping (type and
//! counterpart type, or type and code), so those entries are checked with
//! the ports as given ([`community_id_of_ports`]); TCP, UDP and SCTP
//! entries are checked through the normal flow path as well. The README
//! tables, which give raw ICMP type and code, are unit tests in
//! `src/community_id.rs` and cover the mapping itself.

use serde_json::Value;
use std::net::IpAddr;
use tw_event::{Flow, proto};
use tw_key::community_id::{Config, community_id_of_ports, community_id_with};

fn load(name: &str) -> Vec<Value> {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("baseline file");
    serde_json::from_str::<Vec<Value>>(&text).expect("baseline JSON")
}

fn check(name: &str, cfg: Config) -> usize {
    let entries = load(name);
    assert!(!entries.is_empty());
    let mut through_flow = 0;
    for e in &entries {
        let p = u8::try_from(e["proto"].as_u64().unwrap()).unwrap();
        let src: IpAddr = e["saddr"].as_str().unwrap().parse().unwrap();
        let dst: IpAddr = e["daddr"].as_str().unwrap().parse().unwrap();
        let ports = match (e["sport"].as_u64(), e["dport"].as_u64()) {
            (Some(s), Some(d)) => Some((u16::try_from(s).unwrap(), u16::try_from(d).unwrap())),
            _ => None,
        };
        let want = e["communityid"].as_str().unwrap();
        let got = community_id_of_ports(src, dst, p, ports, cfg).unwrap();
        assert_eq!(got, want, "{name}: {e}");
        if matches!(p, proto::TCP | proto::UDP | proto::SCTP) {
            let (sp, dp) = ports.unwrap();
            let f = Flow {
                src_ip: src,
                dst_ip: dst,
                proto: p,
                src_port: Some(sp),
                dst_port: Some(dp),
                icmp: None,
            };
            assert_eq!(community_id_with(&f, cfg).unwrap(), want, "{name}: {e}");
            through_flow += 1;
        }
    }
    through_flow
}

#[test]
fn baseline_default() {
    assert!(check("baseline_deflt.json", Config::default()) > 0);
}

#[test]
fn baseline_seed_1() {
    let cfg = Config {
        seed: 1,
        base64: true,
    };
    assert!(check("baseline_seed1.json", cfg) > 0);
}

#[test]
fn baseline_no_base64() {
    let cfg = Config {
        seed: 0,
        base64: false,
    };
    assert!(check("baseline_nob64.json", cfg) > 0);
}
