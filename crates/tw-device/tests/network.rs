//! A generated network behind a router, as its mirror port shows it.

mod common;
use common::*;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use tw_device::{How, Settings, To};
use tw_event::Mac;
use tw_ingest::Format;
use tw_testgen::message::Rng;

const CABLED: u32 = 40;
const PHONES: u32 = 20;
/// In the other network, with fixed addresses nobody tells about.
const FIXED: u32 = 12;

/// The addresses each device had.
type Had = BTreeMap<Mac, BTreeSet<IpAddr>>;

/// A name that only this device asks for.
fn name_of(m: Mac) -> String {
    format!("of-{}.example", m.to_string().replace(':', "-"))
}

/// Three days, each with new leases. Every device talks; those in different
/// networks through the router. Lines come in a different order each time.
/// Leased devices also ask for a name of their own.
fn network(set: Settings, seed: u64) -> (Sim, Mac, Had, BTreeSet<(Mac, Mac)>) {
    let mut s = Sim::new(set);
    let mut r = Rng::new(seed);
    let router = mac(false, 1);
    let cabled = (0..CABLED).map(|i| mac(false, 100 + i));
    let leased: Vec<Mac> = cabled.chain((0..PHONES).map(|i| mac(true, i))).collect();
    let fixed: Vec<Mac> = (0..FIXED).map(|i| mac(false, 1000 + i)).collect();
    let mut had: Had = BTreeMap::new();
    let mut met = BTreeSet::new();
    for day in 0..3u32 {
        let n = leased.len() as u32;
        let of = |i: u32| format!("10.20.0.{}", 10 + (i * 7 + day * 13) % n);
        for (i, m) in leased.iter().enumerate() {
            let ip = of(i as u32);
            had.entry(*m).or_default().insert(ip.parse().unwrap());
            s.dhcp(*m, &ip, &format!("host-{i}"));
        }
        let mut lines = Vec::new();
        for (i, m) in fixed.iter().enumerate() {
            let ip = format!("10.30.0.{}", 10 + i);
            had.entry(*m).or_default().insert(ip.parse().unwrap());
            // A frame of its own in its network, seen on the way out.
            let ts = s.ts() + 60.0;
            lines.push((
                Format::ZeekConn,
                conn(ts, (*m, &ip), (router, "203.0.113.7"), 443, 30),
            ));
        }
        for i in 0..n {
            let v = json!({"ts": s.ts() + 70.0, "uid": "C", "id.orig_h": of(i),
                "id.orig_p": 50000, "id.resp_h": "203.0.113.80", "id.resp_p": 443,
                "server_name": name_of(leased[i as usize])});
            lines.push((Format::ZeekSsl, v));
        }
        for k in 0..400u32 {
            let i = r.range(0, u64::from(n) - 1) as u32;
            let (a, from) = (leased[i as usize], of(i));
            let ts = s.ts() + 60.0 + f64::from(k);
            if k % 2 == 0 {
                let out = format!("198.51.100.{}", r.range(1, 250));
                lines.push((
                    Format::ZeekConn,
                    conn(ts, (a, &from), (router, &out), 443, 20),
                ));
                continue;
            }
            // Into the other network: Zeek reports it once with the addresses of
            // the first frame, Suricata once for each side of the router.
            let j = r.range(0, u64::from(FIXED) - 1) as usize;
            let (b, to) = (fixed[j], format!("10.30.0.{}", 10 + j));
            lines.push((
                Format::ZeekConn,
                conn(ts, (a, &from), (router, &to), 22, 20),
            ));
            for (x, y, vlan) in [(a, router, 20), (router, b, 30)] {
                let t = jiff::Timestamp::from_microsecond((ts * 1e6) as i64).unwrap();
                let t = t.strftime("%Y-%m-%dT%H:%M:%S%.6f+0000").to_string();
                lines.push((
                    Format::SuricataEve,
                    json!({"timestamp": t, "event_type": "flow",
                    "src_ip": from, "src_port": 50000, "dest_ip": to, "dest_port": 22,
                    "proto": "TCP", "vlan": [vlan],
                    "ether": {"src_macs": [x], "dest_macs": [y]},
                    "flow": {"start": t, "end": t, "pkts_toserver": 5, "pkts_toclient": 5},
                    "tcp": {"tcp_flags_ts": "1b", "tcp_flags_tc": "1b"}}),
                ));
            }
            met.insert((a, b));
        }
        // Any order at all, within the day.
        for i in (1..lines.len()).rev() {
            lines.swap(i, r.range(0, i as u64) as usize);
        }
        s.secs += 3600;
        for (f, l) in lines {
            s.say(f, l);
        }
        s.wait(DAY - 3600);
    }
    (s, router, had, met)
}

#[test]
fn every_device_is_found_and_none_is_merged() {
    // With the router in the settings, and without.
    for seed in 0..12 {
        let named = seed % 2 == 0;
        let set = Settings {
            routers: if named { vec![mac(false, 1)] } else { vec![] },
            ..Settings::default()
        };
        let (s, router, had, met) = network(set, seed);
        let r = s.b().register();
        let all: BTreeSet<Mac> = r.devices().map(|d| d.mac).collect();
        let mut expected: BTreeSet<Mac> = had.keys().copied().collect();
        expected.insert(router);
        assert_eq!(all, expected);
        for d in r.devices() {
            let passes_on = r.passes_on(d.mac);
            assert_eq!(passes_on, d.mac == router, "{}", d.mac);
            let own = d
                .addresses
                .iter()
                .filter(|a| a.how == How::Given || !passes_on);
            let own: BTreeSet<IpAddr> = own.map(|a| a.addr).collect();
            if d.mac == router {
                assert!(own.is_empty(), "{own:?}");
                assert!(d.talks.iter().all(|t| !t.days.given));
                assert!(d.services.iter().all(|t| !t.days.given));
                continue;
            }
            assert_eq!(own, had[&d.mac], "{}", d.mac);
            // Those in the second network are the only ones with a service.
            let fixed = !d.mac.is_local() && d.mac.0[4] == 3 && d.mac.0[5] >= 0xe8;
            assert_eq!(d.services.is_empty(), !fixed, "{:?}", d.services);
            assert!(d.services.iter().all(|o| (o.proto, o.port) == (6, 22)));
            for t in &d.talks {
                if let To::Device(m) = t.to {
                    // Before it is recognised, the router stands for what is
                    // behind it. The list says so.
                    let ok = m == router && !named || met.contains(&(d.mac, m));
                    assert!(ok, "{} to {m}", d.mac);
                }
            }
        }
        // Nobody's name is with somebody else. If the router is not named, those
        // it was seen with are in doubt, and then there is none.
        let mut names = 0;
        for d in r.devices() {
            for t in &d.talks {
                if let To::Name(n) = &t.to {
                    assert_eq!(*n, name_of(d.mac));
                    names += 1;
                }
            }
        }
        let disputed = r.status()["disputed_addresses"].as_u64();
        if named {
            assert_eq!((names, disputed), (CABLED + PHONES, Some(0)));
        }
        // What passes a router that is not named counts for it too, as uncertain.
        let others = r.devices().filter(|d| d.mac != router);
        let found = others.flat_map(|d| {
            d.talks.iter().filter_map(|t| match t.to {
                To::Device(m) if m != router => Some((d.mac, m)),
                _ => None,
            })
        });
        let found: BTreeSet<_> = found.collect();
        if named {
            // Before the other one has said anything, only its address is known.
            let as_address = |(a, b): &(Mac, Mac)| {
                let to = *had[b].first().unwrap();
                r.get(*a)
                    .unwrap()
                    .talks
                    .iter()
                    .any(|t| t.to == To::Address(to))
            };
            assert!(found.is_subset(&met));
            let wrong: Vec<_> = met.difference(&found).filter(|x| !as_address(x)).collect();
            assert!(wrong.is_empty(), "seed {seed}: {wrong:?}");
        } else {
            assert!(found.is_subset(&met));
        }
    }
}

/// Servers in the other network that never speak first: only Suricata's record
/// of the second side of the router has their addresses.
#[test]
fn a_real_tool_shows_those_who_only_answer() {
    let f = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/r2/suricata/eve.json"
    );
    let nets = ["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"];
    let t = std::time::Instant::now();
    let nets = nets.map(|n| n.parse().unwrap()).to_vec();
    let mut r = tw_device::Register::new(Settings::default(), nets, t);
    let text = std::fs::read_to_string(f).unwrap();
    for (i, e) in tw_ingest::read_str(Format::SuricataEve, &text)
        .0
        .iter()
        .enumerate()
    {
        r.see(("eve", i as u64 + 1), e, 1_796_119_300_000_000, t);
    }
    let sweeper = r.get(Mac([0x02, 0, 0, 0, 1, 66])).unwrap();
    assert_eq!(sweeper.addresses[0].addr.to_string(), "192.0.2.66");
    // They refused the connection, so nobody offers anything.
    assert!(sweeper.talks.is_empty());
    for h in 1..=tw_testgen::mirror::HOSTS {
        let d = r.get(Mac([0x02, 0, 0, 0, 1, h])).unwrap();
        // The web server in the first network has the hardware address of the
        // second host; both are generated.
        let ips: Vec<_> = d.addresses.iter().map(|a| a.addr.to_string()).collect();
        assert!(ips.contains(&format!("198.51.100.{h}")), "{h}: {ips:?}");
        assert!(!r.passes_on(d.mac));
        assert!(d.services.is_empty() || h == 2);
    }
    assert!(r.passes_on(Mac(tw_testgen::packet::GATEWAY_MAC)));
}

/// What the pinned Zeek and Suricata wrote about the generated mirror port.
#[test]
fn a_real_tools_view_of_a_mirror_port() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/r1");
    let nets = ["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"];
    let nets = nets.map(|n| n.parse().unwrap()).to_vec();
    let t = std::time::Instant::now();
    let mut r = tw_device::Register::new(Settings::default(), nets, t);
    let files = [
        "zeek/dhcp.log",
        "zeek/conn.log",
        "zeek/dns.log",
        "suricata/eve.json",
    ];
    for f in files {
        let format = Format::for_path(std::path::Path::new(f)).unwrap();
        let text = std::fs::read_to_string(dir.join(f)).unwrap();
        for (i, e) in tw_ingest::read_str(format, &text).0.iter().enumerate() {
            r.see((f, i as u64 + 1), e, 1_796_119_300_000_000, t);
        }
    }
    let router = Mac(tw_testgen::packet::GATEWAY_MAC);
    let lamp = r.get(Mac(tw_testgen::mirror::LAMP_MAC)).unwrap();
    assert_eq!(lamp.names[0].text, "lamp");
    assert_eq!(lamp.addresses[0].addr.to_string(), "192.0.2.40");
    assert!(r.passes_on(router));
    // The sweeper and the web server. Of the others nobody saw a frame with
    // their own address as the sender, or no tool wrote it down.
    assert_eq!(r.devices().count(), 4);
    for (host, ip) in [(66, "192.0.2.66"), (2, "192.0.2.2")] {
        let d = r.get(Mac([0x02, 0, 0, 0, 1, host])).unwrap();
        assert_eq!(d.addresses.len(), 1);
        assert_eq!(d.addresses[0].addr.to_string(), ip);
    }
    for d in r.devices().filter(|d| d.mac != router) {
        let mut ips: Vec<_> = d.addresses.iter().map(|a| a.addr).collect();
        ips.dedup();
        assert!(ips.len() <= 1, "{}: {ips:?}", d.mac);
    }
}
