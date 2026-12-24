//! Guests are not followed, whatever they send, and what was written about them
//! before anybody said who they are goes.

use serde_json::{Value, json};
use std::path::Path;
use std::time::Instant;
use tw_device::Guests;
use tw_event::{Event, Source};
use tw_ingest::{Format, read_line};
use tw_signal::{Book, Feature, Key, Settings, Site, Store, Witness};
use tw_testgen::message::Rng;

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
const DAY: i64 = 24 * HOUR;
/// 2026-06-01T00:00:00Z
const START: i64 = 1_780_272_000 * SECOND;
const V6: &str = "2001:db8:";

fn site(networks: &[&str], vlans: &[u16]) -> Site {
    let internal = vec![
        "10.0.0.0/8".parse().unwrap(),
        "2001:db8::/32".parse().unwrap(),
    ];
    let set = tw_device::Settings {
        enabled: false,
        guest_networks: networks.iter().map(|n| n.parse().unwrap()).collect(),
        guest_vlans: vlans.to_vec(),
        ..Default::default()
    };
    set.check().unwrap();
    let w = |name: &str, tool| Witness {
        name: name.into(),
        tools: vec![tool],
        silent_secs: 900,
    };
    Site {
        guests: Guests::new(&set, &internal),
        internal,
        failed_sign_in_groups: vec!["authentication_failed".into()],
        witnesses: vec![
            w("zeek", Source::Zeek),
            w("suricata", Source::Suricata),
            w("wazuh", Source::Wazuh),
        ],
    }
}

fn conn(t: i64, src: &str, dst: &str, vlan: Option<u16>) -> (&'static str, Event) {
    let mut v = json!({"ts": t as f64 / 1e6, "uid": "C", "id.orig_h": src, "id.orig_p": 5000,
        "id.resp_h": dst, "id.resp_p": 443, "proto": "tcp", "duration": 0.1,
        "history": "ShADad", "orig_ip_bytes": 100, "resp_ip_bytes": 200});
    if let Some(n) = vlan {
        v["vlan"] = json!(n);
    }
    ("zeek", read_line(Format::ZeekConn, &v.to_string()).unwrap())
}

fn dns(t: i64, src: &str) -> (&'static str, Event) {
    let v = json!({"ts": t as f64 / 1e6, "uid": "C", "id.orig_h": src, "id.orig_p": 5,
        "id.resp_h": if src.contains(':') { "2001:db8:1::1" } else { "10.0.0.1" },
        "id.resp_p": 53, "proto": "udp", "query": "a.example"});
    ("zeek", read_line(Format::ZeekDns, &v.to_string()).unwrap())
}

fn time(t: i64) -> String {
    jiff::Timestamp::from_microsecond(t).unwrap().to_string()
}

fn tls(t: i64, src: &str, dst: &str, ja4: &str, vlan: Option<u16>) -> (&'static str, Event) {
    let mut v = json!({"timestamp": time(t), "event_type": "tls", "src_ip": src, "src_port": 5,
        "dest_ip": dst, "dest_port": 443, "proto": "TCP", "tls": {"ja4": ja4}});
    if let Some(n) = vlan {
        v["vlan"] = json!([n]);
    }
    let e = read_line(Format::SuricataEve, &v.to_string()).unwrap();
    ("suricata", e)
}

/// An alert about an account; `data` tells from where.
fn alert(t: i64, user: &str, mut data: Value) -> (&'static str, Event) {
    data["dstuser"] = json!(user);
    let v = json!({"timestamp": time(t), "agent": {"name": "server"},
        "rule": {"id": "1", "groups": ["x"]}, "data": data});
    let e = read_line(Format::WazuhAlerts, &v.to_string()).unwrap();
    ("wazuh", e)
}

/// Where an address can stand in an alert.
fn places(a: &Value) -> [Value; 6] {
    [
        json!({"srcip": a}),
        json!({"src": a}),
        json!({"unifi_src_client_ip": a}),
        json!({"unifi_client_ip": a}),
        json!({"win": {"eventdata": {"ipAddress": a}}}),
        json!({"win": {"eventdata": {"sourceIp": a}}}),
    ]
}

/// What a guest does, by an address of its network or by its VLAN.
fn guest(t: i64) -> Vec<(&'static str, Event)> {
    vec![
        conn(t, "10.50.0.7", "192.0.2.1", None),
        conn(t, "10.50.0.7", "192.0.2.1", Some(50)),
        conn(t, "10.50.0.7", "192.0.2.1", Some(10)),
        // From home, and from outside, to one.
        conn(t, "10.0.0.2", "10.50.0.8", None),
        conn(t, "192.0.2.1", "10.50.0.9", None),
        dns(t, "10.50.0.7"),
        tls(t, "10.50.0.7", "192.0.2.1", "guestja4", None),
        tls(t, "10.0.0.2", "10.50.0.7", "guestja4", None),
        alert(t, "guestname", json!({"srcip": "10.50.0.7"})),
        alert(t, "guestname", json!({"unifi_client_ip": "10.50.0.7"})),
        alert(
            t,
            "guestname",
            json!({"win": {"eventdata": {"ipAddress": "10.50.0.7"}}}),
        ),
    ]
}

/// The same with addresses that only the VLAN gives away.
fn guest_by_vlan(t: i64) -> Vec<(&'static str, Event)> {
    vec![
        conn(t, "10.0.0.77", "192.0.2.1", Some(50)),
        conn(t, "2001:db8:50::7", "3fff::1", Some(50)),
        conn(t, "192.0.2.1", "10.0.0.77", Some(50)),
        tls(t, "10.0.0.77", "192.0.2.1", "guestja4", Some(50)),
    ]
}

/// Without a VLAN, nobody can say whose these are.
fn unsure(t: i64) -> Vec<(&'static str, Event)> {
    vec![
        conn(t, "2001:db8:50::7", "2001:db8:51::7", None),
        dns(t, "2001:db8:50::7"),
        conn(t, "2001:db8:1::2", "2001:db8:50::7", None),
        tls(t, "2001:db8:50::7", "3fff::1", "guestja4", None),
        tls(t, "2001:db8:1::2", "2001:db8:50::7", "guestja4", None),
        alert(t, "guestname", json!({"srcip": "2001:db8:50::7"})),
        alert(t, "guestname", json!({"srcip": "fe80::7"})),
    ]
}

fn home(t: i64, vlan: Option<u16>) -> Vec<(&'static str, Event)> {
    vec![
        conn(t, "10.0.0.2", "192.0.2.1", vlan),
        conn(t, "10.0.0.2", "10.0.0.3", vlan),
        tls(t, "10.0.0.2", "192.0.2.1", "homeja4", vlan),
        alert(t, "bob", json!({"srcip": "10.0.0.2"})),
        alert(t, "carol", json!({})),
        alert(t, "dave", json!({"srcip": "::1"})),
    ]
}

const HOME: [&str; 7] = [
    "10.0.0.2", "10.0.0.3", "homeja4", "bob", "carol", "dave", "server",
];

/// Reads events on several days, and returns what the files say.
fn write(dir: &Path, site: &Site, from: i64, events: &dyn Fn(i64) -> Vec<(&'static str, Event)>) {
    let now = Instant::now();
    let b = Book::open(dir, Settings::default(), site.clone(), now).unwrap();
    let mut n = from as u64 * 1000;
    for d in from..from + 3 {
        for (source, e) in events(START + d * DAY + HOUR) {
            n += 1;
            b.see((source, n), source, &e, START + 9 * DAY, now);
        }
    }
    b.work(now, true);
}

/// All that is in the folder, damaged files and all.
fn text(dir: &Path) -> String {
    let all = std::fs::read_dir(dir.join("series")).unwrap();
    all.map(|f| std::fs::read_to_string(f.unwrap().path()).unwrap())
        .collect()
}

/// Records only: the rules a day was written under name the networks, too.
fn records(dir: &Path, site: &Site) -> String {
    let b = Book::open(dir, Settings::default(), site.clone(), Instant::now()).unwrap();
    let s = b.store();
    s.dump().to_string()
}

fn no_guest(what: &str, where_: &str) {
    for x in ["10.50.0.", "guestja4", "guestname", "10.0.0.77", V6] {
        assert!(!what.contains(x), "{where_}: {x} in {what}");
    }
}

#[test]
fn guests_are_not_followed_however_they_show_themselves() {
    // Networks only, with the VLANs, and with a network for IPv6.
    let by_net = site(&["10.50.0.0/24"], &[]);
    let by_vlan = site(&["10.50.0.0/24"], &[50]);
    let by_v6 = site(&["10.50.0.0/24", "2001:db8:50::/48"], &[]);
    for (name, site) in [("net", &by_net), ("vlan", &by_vlan), ("v6", &by_v6)] {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), site, 0, &|t| {
            let mut all = guest(t);
            match name {
                "vlan" => {
                    all.extend(guest_by_vlan(t));
                    all.extend(unsure(t));
                }
                "net" => all.extend(unsure(t)),
                _ => {}
            }
            all.extend(home(t, None));
            all
        });
        let r = records(d.path(), site);
        no_guest(&r, name);
        for x in HOME {
            assert!(r.contains(x), "{name}: {x}");
        }
    }
}

/// Not being able to read an address is no proof that there is none.
#[test]
fn an_address_that_cannot_be_read_may_be_a_guests() {
    let guests = site(&["10.50.0.0/24", "2001:db8:50::/48"], &[]);
    let named = |site: &Site, a: &Value| {
        places(a).map(|data| {
            let mut s = Store::new(Settings::default(), site.clone());
            let (source, e) = alert(START, "guestname", data);
            s.see(("a", 1), source, &e, START, Instant::now());
            s.dump().to_string().contains("guestname")
        })
    };
    for a in [
        "fe80::7%12",
        "2001:db8:50::7%eth0",
        "::ffff:10.50.0.7%3",
        "10.50.0.7:5000",
        "[2001:db8:50::7]:5000",
        "[2001:db8:50::7]",
        "10.50.0.7/32",
        "010.050.000.007",
        "10.50.0.7, 192.0.2.1",
        "tablet.example",
        "none",
        "%",
        "::1%",
        "- 10.50.0.7",
    ] {
        assert_eq!(named(&guests, &json!(a)), [false; 6], "{a}");
        // Without guests there is nobody to leave out.
        assert_eq!(named(&site(&[], &[]), &json!(a)), [true; 6], "{a}");
    }
    for a in [json!(170_000_007), json!(["10.50.0.7"]), json!({"ip": "x"})] {
        assert_eq!(named(&guests, &a), [false; 6], "{a}");
    }
    // These say that there is no address, or that it is the machine itself.
    for a in [
        "",
        " ",
        "-",
        " - ",
        "LOCAL",
        "local",
        "localhost",
        "LocalHost",
        "::1",
        "127.0.0.1",
        "::1%1",
    ] {
        assert_eq!(named(&guests, &json!(a)), [true; 6], "{a:?}");
    }
    assert_eq!(named(&guests, &Value::Null), [true; 6]);
    // One that can be read, in a network that is no guest's.
    for a in ["10.0.0.2", " 10.0.0.2 ", "2001:db8:1::2%eth0"] {
        assert_eq!(named(&guests, &json!(a)), [true; 6], "{a}");
    }
}

/// A field that nobody listed can be the one that tells where it came from.
#[test]
fn a_guests_address_in_any_field_counts_when_no_other_tells() {
    let guests = site(&["10.50.0.0/24", "2001:db8:50::/48"], &[]);
    let named = |data: &Value| {
        let mut s = Store::new(Settings::default(), guests.clone());
        let (source, e) = alert(START, "guestname", data.clone());
        s.see(("a", 1), source, &e, START, Instant::now());
        let d = s.dump().to_string();
        assert!(d.contains("agent server"), "{data}");
        d.contains("guestname")
    };
    for data in [
        json!({"src_ip": "10.50.0.7"}),
        json!({"src_ip": "10.50.0.7:5000"}),
        json!({"src_ip": "[2001:db8:50::7]:5000"}),
        json!({"src_ip": "::ffff:10.50.0.7"}),
        json!({"cloud": {"calls": [{"from": "2001:db8:50::7%3"}]}}),
        json!({"text": "accepted for guestname from 10.50.0.7, port 22"}),
        json!({"text": "from=10.50.0.7."}),
        json!({"text": "IP:10.50.0.7"}),
        json!({"src_ip": "::ffff:a32:7"}),
        json!({"src_ip": "2001:db8:50:0:0:0:0:7:5000"}),
        json!({"text": "ip:2001:db8:50::7"}),
        json!({"text": "ip:2001:db8:50:0:0:0:0:7:5000"}),
        json!({"text": "face:2001:db8:50:0:0:0:0:7:5000"}),
        json!({"text": "from:[2001:db8:50::7]:5000"}),
        json!({"text": "10.50.0.7.5000 > 10.0.0.2.22"}),
        json!({"text": "2001:db8:50::7.5000 > 2001:db8:1::1.22"}),
        json!({"text": "2001:db8:50:0:0:0:0:7.5000 > 2001:db8:1::1.22"}),
        json!({"srcip": "-", "src_ip": "10.50.0.7"}),
        json!({"win": {"eventdata": {"ipAddress": "::1", "clientAddress": "10.50.0.7"}}}),
    ] {
        assert!(!named(&data), "{data}");
    }
    for data in [
        json!({}),
        json!({"text": "10:50:07 std::x 1.2.3 02:00:5e:00:00:01 10.50.0.700", "n": 7}),
        json!({"src_ip": "10.0.0.2"}),
        // Somebody at home did something to a guest.
        json!({"srcip": "10.0.0.2", "dstip": "10.50.0.7"}),
    ] {
        assert!(named(&data), "{data}");
    }
}

/// A decoder that does not know a message leaves it in the original line only.
#[test]
fn a_guests_address_in_the_original_line_counts_when_no_field_tells() {
    let guests = site(&["10.50.0.0/24"], &[]);
    let named = |srcip: Value, line: &str| {
        let mut s = Store::new(Settings::default(), guests.clone());
        let (source, mut e) = alert(START, "guestname", json!({ "srcip": srcip }));
        e.raw["full_log"] = line.into();
        s.see(("a", 1), source, &e, START, Instant::now());
        s.dump().to_string().contains("guestname")
    };
    let guest = "sshd[1]: Failed password for guestname from 10.50.0.7 port 22";
    assert!(!named(Value::Null, guest));
    assert!(!named(json!("-"), guest));
    assert!(named(json!("10.0.0.2"), guest));
    assert!(named(
        Value::Null,
        "sudo: guestname : TTY=pts/0 ; PWD=/ ; 10:50:07"
    ));
}

/// A sender can write what he likes, and it must not take long to look through.
#[test]
fn a_long_line_is_soon_looked_through() {
    let guests = site(&["10.50.0.0/24"], &[]);
    let mut s = Store::new(Settings::default(), guests);
    let begin = Instant::now();
    for (n, line) in [":", ".", "1:", "1.", ":a."].into_iter().enumerate() {
        let text = line.repeat(1_000_000 / line.len());
        let (source, e) = alert(START, "resident", json!({ "text": text }));
        s.see(("a", n as u64 + 1), source, &e, START, Instant::now());
    }
    assert!(begin.elapsed().as_secs() < 30, "{:?}", begin.elapsed());
    assert!(s.dump().to_string().contains("resident"));
}

/// However a guest's address is written and wherever it stands.
#[test]
fn no_way_to_write_a_guests_address_gets_an_account_in() {
    let guests = site(&["10.50.0.0/24", "2001:db8:50::/48"], &[]);
    let mut r = Rng::new(3);
    let mut s = Store::new(Settings::default(), guests);
    for n in 1..=5000 {
        let i = r.range(1, 250);
        let mut a = match r.range(0, 3) {
            0 => format!("10.50.0.{i}"),
            1 => format!("2001:db8:50::{i:x}"),
            2 => format!("::ffff:10.50.0.{i}"),
            _ => format!("fe80::{i:x}"),
        };
        for _ in 0..r.range(0, 3) {
            a = match r.range(0, 6) {
                0 => format!("{a}%{i}"),
                1 => format!("[{a}]"),
                2 => format!("{a}:{i}"),
                3 => format!(" {a}\t"),
                4 => format!("{a}/128"),
                5 => a.to_uppercase(),
                _ => format!("{a},-"),
            };
        }
        // Another field may name a good one.
        let mut data = places(&json!(a))[r.range(0, 5) as usize].clone();
        if data.get("srcip").is_none() && r.range(0, 1) == 0 {
            data["srcip"] = json!(*r.pick(&[&"10.0.0.2", &"-", &"LOCAL"]));
        }
        // Or it stands where nobody looks for one, but can be read.
        if r.range(0, 3) == 0 {
            let field = *r.pick(&[&"src_ip", &"ClientIP", &"text"]);
            data = json!({"more": [{field: format!("from {} to", a.trim())}]});
        }
        let (source, e) = alert(START, "guestname", data);
        s.see(("a", n), source, &e, START, Instant::now());
        let d = s.dump().to_string();
        assert!(!d.contains("guestname"), "{a}");
    }
}

#[test]
fn a_vlan_that_is_not_for_guests_tells_who_is_at_home() {
    let site = site(&["10.50.0.0/24"], &[50]);
    let d = tempfile::tempdir().unwrap();
    write(d.path(), &site, 0, &|t| {
        vec![conn(t, "2001:db8:1::7", "3fff::1", Some(10))]
    });
    let r = records(d.path(), &site);
    assert!(r.contains("host 2001:db8:1::7"), "{r}");
}

#[test]
fn what_was_written_about_guests_goes_at_the_next_start() {
    let before = site(&[], &[]);
    for (name, after) in [
        ("net", site(&["10.50.0.0/24"], &[])),
        ("vlan", site(&["10.50.0.0/24"], &[50])),
    ] {
        let d = tempfile::tempdir().unwrap();
        let events = |t: i64| {
            let mut all = guest(t);
            all.extend(unsure(t));
            if name == "vlan" {
                all.extend(guest_by_vlan(t));
            }
            all.extend(home(t, Some(10)));
            all
        };
        write(d.path(), &before, 0, &events);
        let old = text(d.path());
        assert!(old.contains("10.50.0.7") && old.contains("guestname"));
        // A file that nobody can read can hold anything.
        let bad = d.path().join("series").join("5.json");
        std::fs::write(&bad, "10.50.0.7").unwrap();
        std::fs::write(bad.with_extension("bad"), "10.50.0.7").unwrap();
        std::fs::write(bad.with_extension("new"), "10.50.0.7").unwrap();

        let now = Instant::now();
        let b = Book::open(d.path(), Settings::default(), after.clone(), now).unwrap();
        // Soon, not in five minutes.
        b.work(now, false);
        drop(b);
        // The rules are named in the files, and are no guest.
        let rules = ["10.50.0.0/24", "2001:db8::/32"];
        let left = rules.iter().fold(text(d.path()), |t, r| t.replace(r, ""));
        no_guest(&left, name);
        let r = records(d.path(), &after);
        assert!(r.contains("host 10.0.0.2") && r.contains("pair 10.0.0.2 > 192.0.2.1"));
        assert!(r.contains("server"));

        // It can be used on, and nothing goes a second time.
        write(d.path(), &after, 3, &events);
        let r = records(d.path(), &after);
        no_guest(&r, name);
        for x in HOME {
            assert!(r.contains(x), "{name}: {x}");
        }
        assert_eq!(records(d.path(), &after), r);
    }
}

#[test]
fn what_was_forgotten_is_unknown_and_not_zero() {
    let d = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let open = |s: &Site| Book::open(d.path(), Settings::default(), s.clone(), now).unwrap();
    let b = open(&site(&[], &[]));
    // Heard at all times, and a server that guests use on the second day.
    for m in 0..4 * 24 * 12 {
        let t = START + m * 300 * SECOND;
        b.said(("stats", m as u64 + 1), "zeek", (t, Some(1)), t, now);
    }
    for (i, vlan) in [10, 50, 10].into_iter().enumerate() {
        let t = START + i as i64 * DAY;
        let e = conn(t, "10.0.0.2", "192.0.2.1", Some(vlan)).1;
        b.see(("conn", i as u64 + 1), "zeek", &e, START + 4 * DAY, now);
    }
    b.work(now, true);
    drop(b);
    let b = open(&site(&["10.50.0.0/24"], &[50]));
    let k = Key::Host("10.0.0.2".parse().unwrap());
    let v = b.store().hours(&k, Feature::Connections).unwrap().values;
    assert_eq!((v[0], v[1]), (Some(1), Some(0)));
    assert!(v[24..48].iter().all(Option::is_none), "{:?}", &v[24..48]);
    assert_eq!((v[48], v[49]), (Some(1), Some(0)));
}

#[test]
fn an_address_in_more_vlans_than_are_remembered_goes_too() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), &site(&[], &[]), 0, &|t| {
        let one = |v| conn(t, "10.0.0.77", "192.0.2.1", Some(v));
        let mut all: Vec<_> = (1..=40).map(one).collect();
        all.push(conn(t, "10.0.0.2", "192.0.2.1", Some(1)));
        all
    });
    let r = records(d.path(), &site(&["10.50.0.0/24"], &[40]));
    assert!(!r.contains("10.0.0.77") && r.contains("10.0.0.2"), "{r}");
}

#[test]
fn networks_to_ignore_are_forgotten_too() {
    let d = tempfile::tempdir().unwrap();
    let plain = site(&[], &[]);
    write(d.path(), &plain, 0, &|t| {
        vec![
            conn(t, "10.60.0.1", "192.0.2.1", None),
            conn(t, "10.0.0.2", "192.0.2.1", None),
        ]
    });
    let set = Settings {
        ignore: vec!["10.60.0.0/16".parse().unwrap()],
        ..Settings::default()
    };
    let now = Instant::now();
    let b = Book::open(d.path(), set, plain, now).unwrap();
    b.work(now, false);
    let t = text(d.path());
    assert!(!t.contains("10.60.0.1") && t.contains("10.0.0.2"), "{t}");
}

/// Whatever is left of a device or pair after forgetting is what would have been
/// written if the guests had been named from the start.
#[test]
fn forgetting_later_leaves_nothing_that_naming_them_first_would_not_have() {
    for seed in 1..=30 {
        let mut r = Rng::new(seed);
        let mut events = vec![];
        for _ in 0..1500 {
            let t = START + r.range(0, 5 * 24 * 3600) as i64 * SECOND;
            let ip = |r: &mut Rng| match r.range(0, 4) {
                0 => format!("10.50.0.{}", r.range(1, 4)),
                1 => format!("2001:db8:{}::{}", r.range(50, 51), r.range(1, 3)),
                2 => format!("192.0.2.{}", r.range(1, 4)),
                _ => format!("10.0.0.{}", r.range(1, 4)),
            };
            let (a, mut b) = (ip(&mut r), ip(&mut r));
            if a.contains(':') != b.contains(':') {
                b = a.clone();
            }
            // More VLANs than are remembered one by one, now and then.
            let vlan = match r.range(0, 9) {
                0..=4 => Some(10),
                5 => Some(50),
                6 => Some(r.range(1, 60) as u16),
                _ => None,
            };
            events.push(conn(t, &a, &b, vlan).1);
        }
        for (nets, vlans) in [
            (&["10.50.0.0/24"][..], &[][..]),
            (&["10.50.0.0/24"], &[50]),
            (&["10.50.0.0/24", "2001:db8:50::/48"], &[]),
        ] {
            let named = site(nets, vlans);
            let now = Instant::now();
            let mut first = Store::new(Settings::default(), named.clone());
            let d = tempfile::tempdir().unwrap();
            let b = Book::open(d.path(), Settings::default(), site(&[], &[]), now).unwrap();
            for (i, e) in events.iter().enumerate() {
                let line = ("a", i as u64 + 1);
                first.see(line, "zeek", e, START + 9 * DAY, now);
                b.see(line, "zeek", e, START + 9 * DAY, now);
            }
            b.work(now, true);
            drop(b);
            let b = Book::open(d.path(), Settings::default(), named, now).unwrap();
            let (first, later) = (first.dump(), b.store().dump());
            let mut left = 0;
            for (day, v) in later.as_object().unwrap() {
                let all = first[day]["all"].as_array().unwrap();
                for x in v["all"].as_array().unwrap() {
                    left += 1;
                    assert!(all.contains(x), "seed {seed}, {nets:?} {vlans:?}: {x}");
                }
            }
            assert!(left > 5, "{left}");
        }
    }
}
