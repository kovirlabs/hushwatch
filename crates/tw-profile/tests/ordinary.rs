//! A week in an ordinary home and in a small office, with all twelve kinds and what
//! they may do besides their main job: no notice. Written from what the devices are for,
//! with services by name, and not from the rules. Generated days prove little
//! about real ones: what nobody thought of here is missing here, too.

mod common;
use common::device;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use tw_ingest::{Format, read_line};
use tw_profile::{Contact, Counts, Place, Plan, Profiles, Settings, Side, Site};
use tw_rules::{Config, Rules};
use tw_testgen::message::Rng;

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// A Monday.
const START: u64 = 1_797_811_200;

/// The usual port of a service.
fn service(name: &str) -> (&'static str, u16) {
    match name {
        "ssh" | "sftp" | "scp" => ("tcp", 22),
        "telnet" => ("tcp", 23),
        "mail" => ("tcp", 25),
        "submission" => ("tcp", 587),
        "dns" => ("udp", 53),
        "dhcp" => ("udp", 67),
        "tftp" => ("udp", 69),
        "http" => ("tcp", 80),
        "rpc" => ("tcp", 111),
        "ntp" => ("udp", 123),
        "smb" => ("tcp", 445),
        "snmp" => ("udp", 161),
        "trap" => ("udp", 162),
        "https" => ("tcp", 443),
        "syslog" => ("udp", 514),
        "ipp" => ("tcp", 631),
        "rtsp" => ("tcp", 554),
        "rsync" => ("tcp", 873),
        "iscsi" => ("tcp", 3260),
        "nfs" => ("tcp", 2049),
        "rdp" => ("tcp", 3389),
        "mdns" => ("udp", 5353),
        "ssdp" => ("udp", 1900),
        "ws-discovery" => ("udp", 3702),
        "vnc" => ("tcp", 5901),
        "winrm" => ("tcp", 5985),
        "mqtt" => ("tcp", 8883),
        "cast" => ("tcp", 8009),
        "hypervisor-web" => ("tcp", 8006),
        "nas-web" => ("tcp", 5001),
        "camera-app" => ("tcp", 8000),
        "raw-print" => ("tcp", 9100),
        "quic" => ("udp", 443),
        "radius" => ("udp", 1812),
        "ups-agent" => ("udp", 3052),
        n => panic!("{n}"),
    }
}

struct Week {
    r: Rng,
    at: HashMap<&'static str, IpAddr>,
    lines: Vec<(u64, String)>,
}

impl Week {
    fn new(seed: u64, who: &[(&'static str, &str)]) -> Week {
        let at = who.iter().map(|(n, a)| (*n, a.parse().unwrap())).collect();
        Week {
            r: Rng::new(seed),
            at,
            lines: vec![],
        }
    }

    fn addr(&self, who: &str) -> IpAddr {
        let known = self.at.get(who).copied();
        known.unwrap_or_else(|| who.parse().unwrap_or_else(|_| panic!("{who}")))
    }

    /// One connection. Some are cut short, some are only seen from the middle, and of
    /// some the tool has turned the direction around.
    fn ask(&mut self, t: u64, from: &str, to: &str, what: &str) {
        let (proto, port) = service(what);
        let (from, to) = (self.addr(from), self.addr(to));
        let group = to.is_multicast();
        let h = match (proto, self.r.range(0, 99)) {
            ("tcp", 0..=2) => "S",
            ("tcp", 3..=4) => "Sr",
            ("tcp", 5..=6) => "ShAFf",
            ("tcp", 7) => "DadA",
            ("tcp", _) => "ShADadFf",
            (_, _) if group => "D",
            ("udp", 0..=3) => "D",
            (_, _) => "Dd",
        };
        let sp = match what {
            "dhcp" => 68,
            "ntp" if self.r.range(0, 1) == 0 => 123,
            _ => self.r.range(32_768, 60_999),
        };
        let mut v = json!({"ts": t as f64, "uid": format!("C{}", self.lines.len()),
            "id.orig_h": from.to_string(), "id.orig_p": sp, "id.resp_h": to.to_string(),
            "id.resp_p": port, "proto": proto, "history": h, "duration": 1.0,
            "orig_ip_bytes": self.r.range(60, 1_000_000), "resp_ip_bytes": self.r.range(60, 1_000_000)});
        // The answer to a question that was missed.
        if self.r.range(0, 199) == 0 && !group {
            v["id.orig_h"] = json!(to.to_string());
            v["id.resp_h"] = json!(from.to_string());
            (v["id.orig_p"], v["id.resp_p"]) = (json!(port), json!(sp));
            v["history"] = json!(if proto == "tcp" { "DadA" } else { "D" });
            v["orig_pkts"] = json!(1);
        }
        self.lines.push((t, v.to_string()));
    }

    /// Again and again, all week.
    fn every(&mut self, secs: u64, from: &str, to: &str, what: &str) {
        let mut t = START + self.r.range(0, secs - 1);
        while t < START + 7 * DAY {
            self.ask(t, from, to, what);
            t += secs + self.r.range(0, secs / 10);
        }
    }

    /// Some times a day, between two hours.
    fn daily(&mut self, times: u64, hours: (u64, u64), from: &str, to: &str, what: &str) {
        for d in 0..7 {
            for _ in 0..times {
                let t = START + d * DAY + self.r.range(hours.0 * HOUR, hours.1 * HOUR - 1);
                self.ask(t, from, to, what);
            }
        }
    }

    /// What nearly everything on a network does.
    fn lives(&mut self, who: &str, dns: &str) {
        self.every(20 * MINUTE, who, dns, "dns");
        self.every(6 * HOUR, who, "198.51.100.123", "ntp");
        self.every(12 * HOUR, who, dns, "dhcp");
    }

    /// Goes through all addresses of a network, as somebody who looks for devices.
    fn search(&mut self, t: u64, from: &str, net: &str, what: &str) {
        for n in 1..=254 {
            self.ask(t + n / 10, from, &format!("{net}.{n}"), what);
        }
    }
}

fn home(seed: u64) -> (Week, Vec<(&'static str, Vec<&'static str>)>) {
    let mut w = Week::new(
        seed,
        &[
            ("router", "192.0.2.1"),
            ("plug", "192.0.2.10"),
            ("camera", "192.0.2.11"),
            ("tv", "192.0.2.12"),
            ("speaker", "192.0.2.13"),
            ("printer", "192.0.2.14"),
            ("thermostat", "192.0.2.15"),
            ("box", "192.0.2.16"),
            ("phone", "192.0.2.30"),
            ("laptop", "192.0.2.31"),
            ("hub", "192.0.2.32"),
            ("receiver", "192.0.2.33"),
            ("tv6", "2001:db8:1:1::12"),
            ("camera6", "2001:db8:1:1::11"),
            ("laptop6", "2001:db8:1:1::31"),
            ("cloud", "198.51.100.10"),
            ("films", "198.51.100.20"),
            ("films6", "2001:db8:ffff::20"),
            ("post", "198.51.100.25"),
            ("groups", "224.0.0.251"),
            ("groups-too", "239.255.255.250"),
        ],
    );
    for d in [
        "plug",
        "camera",
        "tv",
        "speaker",
        "printer",
        "thermostat",
        "box",
        "phone",
        "laptop",
        "hub",
    ] {
        w.lives(d, "router");
        w.every(2 * HOUR, d, "groups", "mdns");
    }
    // Small things call their makers, and are switched from phone and hub.
    for d in ["plug", "thermostat"] {
        w.every(30 * MINUTE, d, "cloud", "mqtt");
        w.daily(1, (3, 4), d, "cloud", "https");
        w.daily(6, (7, 23), "phone", d, "http");
        w.every(15 * MINUTE, "hub", d, "http");
        w.every(HOUR, d, "hub", "mqtt");
    }
    // The camera: pictures to the maker, the file share and a server; mail when
    // something moves; watched from the sofa, also with IPv6.
    w.every(10 * MINUTE, "camera", "cloud", "https");
    w.every(HOUR, "camera", "box", "smb");
    w.daily(3, (0, 24), "camera", "box", "sftp");
    w.daily(2, (8, 18), "camera", "post", "mail");
    w.daily(4, (8, 23), "camera", "post", "submission");
    w.daily(8, (8, 23), "phone", "camera", "rtsp");
    w.daily(4, (8, 23), "laptop6", "camera6", "https");
    w.every(3 * HOUR, "camera", "groups-too", "ws-discovery");
    // The television: films from outside, inside and the laptop's screen.
    for (d, f) in [("tv", "films"), ("tv6", "films6")] {
        w.daily(40, (17, 23), d, f, "https");
        w.daily(20, (17, 23), d, f, "quic");
    }
    w.daily(5, (17, 23), "tv", "box", "smb");
    w.daily(2, (17, 23), "tv", "box", "nfs");
    w.daily(1, (17, 23), "tv", "box", "sftp");
    w.daily(1, (9, 17), "tv", "laptop", "rdp");
    w.daily(6, (17, 23), "phone", "tv", "cast");
    w.every(4 * HOUR, "tv", "groups-too", "ssdp");
    // The speaker: music from a service and from the share; other speakers.
    w.daily(30, (7, 22), "speaker", "films", "https");
    w.daily(6, (7, 22), "speaker", "box", "smb");
    w.daily(6, (7, 22), "phone", "speaker", "http");
    w.daily(6, (7, 22), "speaker", "tv", "cast");
    // The printer: paper from everybody, scans to everywhere.
    for d in ["phone", "laptop"] {
        w.daily(2, (8, 20), d, "printer", "ipp");
    }
    w.daily(2, (8, 20), "printer", "laptop", "smb");
    w.daily(1, (8, 20), "printer", "box", "sftp");
    w.daily(1, (8, 20), "printer", "post", "mail");
    w.daily(3, (0, 24), "printer", "cloud", "https");
    // A box that stores files, plays films and runs a program for the whole home, which
    // also turns the receiver up and down.
    w.daily(1, (2, 3), "box", "198.51.100.40", "rsync");
    w.daily(1, (2, 3), "box", "198.51.100.40", "ssh");
    w.daily(1, (6, 7), "box", "post", "mail");
    w.daily(9, (17, 23), "box", "films", "https");
    w.daily(20, (7, 23), "box", "camera", "rtsp");
    w.daily(9, (7, 23), "hub", "receiver", "telnet");
    // It answers questions for names, too, and sometimes too late.
    for d in ["phone", "laptop", "hub", "tv", "speaker"] {
        w.every(20 * MINUTE, d, "box", "dns");
    }
    // Its owner opened its web page to the outside, and works on all of it.
    w.daily(3, (8, 22), "203.0.113.77", "box", "nas-web");
    w.daily(2, (19, 22), "laptop", "box", "ssh");
    w.daily(5, (8, 22), "laptop", "box", "smb");
    w.daily(1, (19, 22), "laptop", "camera", "telnet");
    w.search(START + 2 * DAY, "laptop", "192.0.2", "http");
    // Strangers knock, and nobody opens.
    for n in 0..200 {
        let t = START + w.r.range(0, 7 * DAY - 1);
        let v = json!({"ts": t as f64, "uid": format!("X{n}"), "id.orig_h": "203.0.113.200",
            "id.orig_p": 40_000, "id.resp_h": "192.0.2.11", "id.resp_p": 23, "proto": "tcp",
            "history": "S", "orig_ip_bytes": 60, "resp_ip_bytes": 0});
        w.lines.push((t, v.to_string()));
    }
    let labels = vec![
        ("plug", vec!["plug"]),
        ("camera", vec!["camera"]),
        ("camera6", vec!["camera"]),
        ("tv", vec!["tv"]),
        ("tv6", vec!["tv"]),
        ("speaker", vec!["speaker"]),
        ("printer", vec!["printer"]),
        ("thermostat", vec!["thermostat"]),
        ("box", vec!["nas", "streaming-box"]),
    ];
    (w, labels)
}

fn office(seed: u64) -> (Week, Vec<(&'static str, Vec<&'static str>)>) {
    let mut w = Week::new(
        seed,
        &[
            ("router", "192.0.2.1"),
            ("switch", "192.0.2.2"),
            ("access-point", "192.0.2.3"),
            ("nas", "192.0.2.4"),
            ("nas2", "192.0.2.5"),
            ("host-a", "192.0.2.6"),
            ("host-b", "192.0.2.7"),
            ("idrac", "192.0.2.8"),
            ("recorder", "192.0.2.9"),
            ("ups", "192.0.2.10"),
            ("printer", "192.0.2.11"),
            ("camera-1", "192.0.2.21"),
            ("camera-2", "192.0.2.22"),
            ("admin", "192.0.2.50"),
            ("desk-1", "192.0.2.51"),
            ("desk-2", "192.0.2.52"),
            ("receiver", "192.0.2.60"),
            ("post", "192.0.2.61"),
            ("maker", "198.51.100.10"),
            ("away", "198.51.100.40"),
            ("mail-out", "198.51.100.25"),
        ],
    );
    let ours = [
        "switch",
        "access-point",
        "nas",
        "nas2",
        "host-a",
        "host-b",
        "idrac",
        "recorder",
        "ups",
        "printer",
        "camera-1",
        "camera-2",
    ];
    for d in ours {
        w.lives(d, "router");
        w.every(HOUR, d, "nas", "syslog");
        w.daily(1, (4, 5), d, "maker", "https");
        w.daily(1, (6, 8), d, "post", "mail");
        // The administrator looks after everything.
        w.daily(1, (9, 17), "admin", d, "https");
        w.daily(1, (9, 17), "admin", d, "ssh");
        w.every(5 * MINUTE, "host-a", d, "snmp");
    }
    // Copies of the settings, and a hop from one device to the next.
    w.daily(1, (1, 2), "switch", "nas", "scp");
    w.daily(1, (1, 2), "switch", "nas", "tftp");
    w.daily(1, (10, 12), "switch", "access-point", "ssh");
    w.daily(1, (10, 12), "switch", "access-point", "telnet");
    w.every(20 * MINUTE, "access-point", "host-a", "radius");
    // Storage: copies to each other and to the other office, and shares of others.
    for s in ["ssh", "rsync", "smb", "nfs"] {
        w.daily(2, (0, 6), "nas", "nas2", s);
    }
    w.daily(1, (0, 6), "nas", "away", "ssh");
    w.daily(2, (0, 6), "nas", "desk-1", "smb");
    w.daily(1, (7, 8), "nas", "mail-out", "mail");
    w.daily(4, (9, 17), "nas", "receiver", "telnet");
    w.daily(9, (6, 22), "203.0.113.9", "nas", "https");
    for d in ["desk-1", "desk-2"] {
        w.daily(30, (8, 18), d, "nas", "smb");
        w.daily(4, (8, 18), d, "printer", "raw-print");
        w.daily(3, (8, 18), "printer", d, "smb");
    }
    w.daily(2, (8, 18), "printer", "nas", "sftp");
    // Hosts move machines, keep their disks elsewhere, and are worked at.
    for (a, b) in [("host-a", "host-b"), ("host-b", "host-a")] {
        for s in ["ssh", "winrm", "hypervisor-web", "vnc", "smb"] {
            w.daily(5, (0, 24), a, b, s);
        }
        for s in ["nfs", "iscsi", "smb"] {
            w.every(HOUR, a, "nas", s);
        }
        w.daily(1, (9, 17), a, "switch", "telnet");
        w.daily(1, (9, 17), a, "desk-1", "rdp");
        w.daily(4, (9, 17), "admin", a, "hypervisor-web");
        w.daily(1, (5, 6), a, "mail-out", "mail");
    }
    // The management port: images and new firmware from the share, warnings.
    for s in ["smb", "nfs", "sftp", "tftp"] {
        w.daily(1, (9, 17), "idrac", "nas", s);
    }
    w.every(2 * HOUR, "idrac", "host-a", "trap");
    w.daily(1, (9, 17), "admin", "idrac", "vnc");
    // The recorder looks for cameras, fetches pictures, stores them, and is watched.
    for c in ["camera-1", "camera-2"] {
        w.every(30 * MINUTE, "recorder", c, "rtsp");
        w.every(HOUR, "recorder", c, "camera-app");
        w.daily(1, (0, 24), "recorder", c, "ssh");
        w.daily(2, (0, 24), c, "nas", "smb");
    }
    for d in 0..7 {
        w.search(
            START + d * DAY + 3 * HOUR,
            "recorder",
            "192.0.2",
            "camera-app",
        );
    }
    w.every(HOUR, "recorder", "nas", "nfs");
    w.daily(2, (0, 24), "recorder", "nas", "sftp");
    w.daily(9, (7, 23), "198.51.100.200", "recorder", "camera-app");
    w.daily(9, (7, 23), "198.51.100.200", "recorder", "https");
    // The power supply warns the hosts, whose agents ask back.
    for h in ["host-a", "host-b"] {
        w.every(10 * MINUTE, "ups", h, "ups-agent");
        w.every(10 * MINUTE, h, "ups", "https");
    }
    w.every(6 * HOUR, "ups", "host-a", "trap");
    let labels = vec![
        ("switch", vec!["switch"]),
        ("access-point", vec!["Access Point"]),
        ("nas", vec!["nas"]),
        ("nas2", vec!["nas"]),
        ("host-a", vec!["hypervisor"]),
        ("host-b", vec!["hypervisor"]),
        ("idrac", vec!["iDRAC"]),
        ("recorder", vec!["recorder"]),
        ("ups", vec!["ups"]),
        ("printer", vec!["printer"]),
        ("camera-1", vec!["camera"]),
        ("camera-2", vec!["camera"]),
    ];
    (w, labels)
}

struct Seen {
    /// Device and rule.
    notices: BTreeMap<(String, String), u64>,
    counts: Counts,
    sweeps: u64,
    kinds: BTreeSet<String>,
    events: usize,
}

/// As the engine would do it: readers, detectors, then the rules of each side.
fn run(mut w: Week, labels: &[(&'static str, Vec<&'static str>)]) -> Seen {
    let p = Profiles::shipped(None, &Settings::default()).unwrap();
    let site = Site {
        internal: vec!["192.0.2.0/24".parse().unwrap()],
    };
    let mut plans: HashMap<IpAddr, (&str, Plan)> = HashMap::new();
    let mut s = Seen {
        notices: BTreeMap::new(),
        counts: Counts::default(),
        sweeps: 0,
        kinds: BTreeSet::new(),
        events: w.lines.len(),
    };
    for (name, kinds) in labels {
        let plan = p.plan(&device(name, kinds));
        assert!(plan.unknown_kinds.is_empty(), "{name}");
        let of = |r: &tw_profile::Rule| {
            p.rules()
                .find(|(_, o)| o.name == r.name)
                .unwrap()
                .0
                .to_string()
        };
        s.kinds.extend(plan.rules().map(of));
        plans.insert(w.addr(name), (name, plan));
    }
    let mut rules = Rules::new(Config {
        internal: site.internal.clone(),
        ..Config::default()
    });
    w.lines.sort();
    for (t, line) in &w.lines {
        let e = read_line(Format::ZeekConn, line).unwrap();
        for d in rules.see(&e, *t as i64 * 1_000_000) {
            let who = d
                .entity
                .split_once(':')
                .and_then(|(_, a)| a.parse::<IpAddr>().ok());
            let who = who.unwrap_or_else(|| panic!("{}", d.entity));
            s.sweeps += 1;
            if let Some((name, plan)) = plans.get(&who) {
                for n in plan.look_at_finding(d.rule, Place::Inside, true, &mut s.counts) {
                    *s.notices
                        .entry((name.to_string(), n.rule.into()))
                        .or_default() += 1;
                }
            }
        }
        let Some(c) = Contact::read(&e, &site, &mut s.counts) else {
            continue;
        };
        for (a, side) in [(c.ends[0], Side::Began), (c.ends[1], Side::Asked)] {
            if let Some((name, plan)) = plans.get(&a) {
                for n in plan.look(&c, side, true, &mut s.counts) {
                    *s.notices
                        .entry((name.to_string(), n.rule.into()))
                        .or_default() += 1;
                }
            }
        }
    }
    s
}

type Make = fn(u64) -> (Week, Vec<(&'static str, Vec<&'static str>)>);

#[test]
fn a_week_without_a_notice() {
    let mut kinds = BTreeSet::new();
    for (name, make) in [("home", home as Make), ("office", office)] {
        for seed in 0..2 {
            let (w, labels) = make(seed);
            let s = run(w, &labels);
            println!(
                "{name} {seed}: {} events, {} sweeps, {:?}",
                s.events, s.sweeps, s.counts
            );
            assert!(s.notices.is_empty(), "{name}: {:?}", s.notices);
            assert!(s.counts.looked_at > 1_000 && s.sweeps > 0);
            // What is told apart does occur.
            let c = &s.counts;
            assert!(c.direction_unknown > 0 && c.fits > 0);
            if name == "home" {
                assert!(c.maybe_a_late_answer.get(&53).is_some_and(|n| *n > 0));
                assert!(
                    c.not_answered > 0 && c.no_single_machine > 0 && c.allowed_by_other_kind > 0
                );
            }
            kinds.extend(s.kinds);
        }
    }
    assert_eq!(kinds.len(), 12, "{kinds:?}");
}

/// The same weeks, in which each kind once does what it never does.
#[test]
fn the_same_week_with_one_bad_moment_each() {
    let bad = [
        ("plug", "laptop", "smb"),
        ("camera", "hub", "telnet"),
        ("tv", "198.51.100.99", "mail"),
        ("speaker", "laptop", "ssh"),
        ("printer", "laptop", "rdp"),
        ("thermostat", "198.51.100.99", "telnet"),
        ("box", "198.51.100.99", "telnet"),
    ];
    let office_bad = [
        ("switch", "desk-1", "smb"),
        ("nas", "198.51.100.99", "telnet"),
        ("host-a", "198.51.100.99", "telnet"),
        ("idrac", "desk-1", "rdp"),
        ("recorder", "198.51.100.99", "telnet"),
        ("ups", "desk-1", "smb"),
    ];
    for (make, bad) in [(home as Make, &bad[..]), (office, &office_bad)] {
        let (mut w, labels) = make(7);
        for (from, to, what) in bad {
            // Some attempts fail; a few of them make sure of one that does not.
            for n in 0..10 {
                w.ask(START + 3 * DAY + n * HOUR, from, to, what);
            }
        }
        let s = run(w, &labels);
        let who: BTreeSet<&str> = s.notices.keys().map(|(d, _)| d.as_str()).collect();
        assert_eq!(who, bad.iter().map(|b| b.0).collect(), "{:?}", s.notices);
        assert!(s.counts.notices_full >= bad.len() as u64);
    }
    // A plug that goes through the network.
    let (mut w, labels) = home(8);
    w.search(START + 4 * DAY, "plug", "192.0.2", "http");
    let s = run(w, &labels);
    let all: Vec<_> = s.notices.keys().map(|(d, r)| format!("{d} {r}")).collect();
    assert_eq!(all, ["plug plug-no-search-of-the-network"]);
    assert_eq!(s.counts.notices_full, 0);
}
