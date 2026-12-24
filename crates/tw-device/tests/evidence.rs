//! What a single forged packet, a guest or a second DHCP server can do.

mod common;
use common::*;
use serde_json::{Value, json};
use tw_device::{How, Settings, To, list};
use tw_event::Mac;
use tw_ingest::Format;

const OUT: &str = "203.0.113.9";

fn router() -> Mac {
    mac(false, 1)
}

/// Everything in the files, as one text.
fn files(s: &Sim) -> String {
    s.work(true);
    let mut all = String::new();
    for f in std::fs::read_dir(s.dir.path().join("devices")).unwrap() {
        let p = f.unwrap().path();
        if p.is_file() {
            all += p.file_name().unwrap().to_str().unwrap();
            all += &std::fs::read_to_string(&p).unwrap();
        }
    }
    all
}

/// An exchange with the server named.
fn ack(s: &mut Sim, m: Mac, ip: &str, server: &str, lease: u32) {
    let v = json!({"ts": s.ts(), "uids": ["C"], "mac": m, "host_name": "x",
        "assigned_addr": ip, "server_addr": server, "lease_time": lease,
        "msg_types": ["REQUEST", "ACK"]});
    s.say(Format::ZeekDhcp, v);
}

fn release(s: &mut Sim, m: Mac, ip: &str) {
    let v = json!({"ts": s.ts(), "uids": ["C"], "mac": m, "client_addr": ip,
        "server_addr": "10.20.0.1", "msg_types": ["RELEASE"]});
    s.say(Format::ZeekDhcp, v);
}

/// What the device is known to talk to, and whether as the one it was given to.
fn talks(s: &Sim, m: Mac) -> Vec<(String, bool)> {
    let d = s.get(m).unwrap();
    let all = d.talks.iter().map(|t| match &t.to {
        To::Name(n) => (n.clone(), t.days.given),
        To::Address(a) => (a.to_string(), t.days.given),
        To::Device(m) => (m.to_string(), t.days.given),
    });
    all.collect()
}

fn has(s: &Sim, m: Mac, to: &str, given: bool) -> bool {
    talks(s, m).contains(&(to.to_string(), given))
}

fn disputed(s: &Sim) -> Value {
    s.work(false);
    s.b().status()["disputed_addresses"].clone()
}

#[test]
fn one_forged_frame_marks_a_silent_lease_for_a_week_at_most() {
    let mut s = Sim::new(Settings::default());
    let cam = mac(false, 5);
    for _ in 0..3 {
        s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
        s.wait(3600);
    }
    s.conn((cam, "198.51.100.7"), (router(), OUT), 443, 20);
    assert!(s.b().register().passes_on(cam));
    for day in 0..12 {
        assert_eq!(s.b().register().passes_on(cam), day < 7, "day {day}");
        // What it does in that time is still written down, as uncertain.
        let to = format!("203.0.113.{}", 100 + day);
        s.conn((cam, "10.20.0.5"), (router(), &to), 443, 20);
        s.tls("10.20.0.5", &format!("d{day}.example"));
        assert!(has(&s, cam, &to, false), "day {day}");
        assert!(has(&s, cam, &format!("d{day}.example"), false), "day {day}");
        s.wait(DAY);
    }
    // One period, without a gap.
    let d = s.get(cam).unwrap();
    assert_eq!(d.addresses.len(), 1);
    assert!(d.addresses[0].to > s.wall() - 2 * DAY as i64 * SECOND);
}

/// The mark, and then a false lease for the address it has: its own traffic
/// must not look like that of others for ever.
#[test]
fn a_false_lease_does_not_renew_the_mark() {
    let mut s = Sim::new(Settings::default());
    let (cam, thief) = (mac(false, 5), mac(false, 66));
    s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
    s.wait(60);
    s.conn((cam, "198.51.100.7"), (router(), OUT), 443, 20);
    ack(&mut s, thief, "10.20.0.5", "10.20.0.66", 86400 * 30);
    for i in 0..100 {
        s.wait(DAY / 10);
        s.conn(
            (cam, "10.20.0.5"),
            (router(), &format!("203.0.113.{i}")),
            443,
            20,
        );
    }
    assert!(!s.b().register().passes_on(cam));
    assert!(has(&s, cam, "203.0.113.99", false));
    // Nothing the camera did is written down as the other one's.
    assert!(talks(&s, thief).is_empty(), "{:?}", talks(&s, thief));
}

/// Forged addresses that look like ours do not last either.
#[test]
fn a_burst_of_forged_inside_addresses_ends_too() {
    let mut s = Sim::new(Settings::default());
    let cam = mac(false, 5);
    s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
    s.wait(60);
    for i in 0..30 {
        s.conn(
            (cam, &format!("10.99.0.{}", i + 1)),
            (router(), OUT),
            443,
            20,
        );
    }
    assert!(s.b().register().passes_on(cam));
    for _ in 0..90 {
        s.wait(DAY / 10);
        s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
    }
    assert!(!s.b().register().passes_on(cam));
}

#[test]
fn a_real_router_stays_one() {
    for inside_only in [false, true] {
        let mut s = Sim::new(Settings::default());
        let server = mac(false, 9);
        for day in 0..20 {
            for i in 1..=12 {
                let from = if inside_only {
                    format!("10.40.0.{i}")
                } else {
                    format!("198.51.100.{i}")
                };
                s.conn((router(), &from), (server, "10.20.0.9"), 22, 20);
            }
            assert!(s.b().register().passes_on(router()), "day {day}");
            s.wait(DAY);
        }
        // Whatever is behind it is not its own.
        let r = s.b().register();
        let d = r.get(router()).unwrap();
        assert!(d.talks.iter().all(|t| !t.days.given));
        assert!(d.addresses.iter().all(|a| a.how == How::Seen));
        assert!(!r.passes_on(server));
    }
}

fn with_guests() -> Settings {
    Settings {
        guest_networks: vec!["10.50.0.0/24".parse().unwrap()],
        ..Settings::default()
    }
}

/// Frames of a guest that do not say that it is one.
fn guest_frames(s: &mut Sim, g: Mac, vlan: Option<u16>) {
    let udp = |s: &Sim, from: &str, to: &str, port: u16| {
        let mut v = conn(s.ts(), (g, from), (Mac([0xff; 6]), to), port, 0);
        v["proto"] = json!("udp");
        v["history"] = json!("D");
        v["resp_pkts"] = json!(0);
        match vlan {
            Some(n) => v["vlan"] = json!(n),
            None => drop(v.as_object_mut().unwrap().remove("vlan")),
        }
        v
    };
    for (from, to, port) in [
        ("0.0.0.0", "255.255.255.255", 67),
        ("::", "ff02::16", 0),
        ("fe80::1234", "ff02::fb", 5353),
        ("fe80::1234", "fe80::1", 53),
        ("169.254.7.7", "169.254.255.255", 137),
        // Its IPv6 network is not in the settings, and here not even known to
        // be another one.
        ("fd00:50::1234", "fd00:50::1", 443),
        ("2001:db8:50::1234", "2001:db8:ffff::1", 443),
        // An address it brought along.
        ("198.51.100.77", OUT, 443),
    ] {
        let v = udp(s, from, to, port);
        s.say(Format::ZeekConn, v);
    }
    let v = json!({"ts": s.ts(), "uids": [], "mac": g, "host_name": "guest-name",
        "msg_types": ["DISCOVER"]});
    s.say(Format::ZeekDhcp, v);
    let v = json!({"ts": s.ts(), "uid": "C", "id.orig_h": "fe80::1234", "id.orig_p": 5353,
        "id.resp_h": "ff02::fb", "id.resp_p": 5353, "query": "guest-name.local"});
    s.say(Format::ZeekDns, v);
}

#[test]
fn a_guest_is_not_described_through_the_side_door() {
    let g = mac(true, 0x1234);
    let clean = |s: &Sim, m: Mac| {
        let all = files(s).to_lowercase();
        let hex: String = m.0.iter().map(|b| format!("{b:02x}")).collect();
        let traces = ["guest-name", "1234", "169.254", "198.51.100.77", "10.50.0."];
        for x in traces.iter().chain([&&*m.to_string(), &&*hex]) {
            assert!(!all.contains(x), "{x} in {all}");
        }
    };
    let mut s = Sim::new(with_guests());
    guest_frames(&mut s, g, None);
    guest_frames(&mut s, g, Some(50));
    s.dhcp(g, "10.50.0.7", "guest-name");
    guest_frames(&mut s, g, None);
    assert!(s.get(g).is_none());
    assert_eq!(s.b().status()["guests_today"], 1);
    assert!(s.b().status()["without_address"].as_u64() > Some(20));
    clean(&s, g);
    // The VLAN tells who is none. A guest's does the opposite.
    let vlans = Settings {
        guest_vlans: vec![50],
        ..with_guests()
    };
    let mut s = Sim::new(vlans);
    guest_frames(&mut s, g, Some(50));
    assert!(s.get(g).is_none());
    clean(&s, g);
    let home = mac(false, 8);
    let v = conn(s.ts(), (home, "fe80::8"), (router(), "fe80::1"), 53, 20);
    s.say(Format::ZeekConn, v);
    assert_eq!(s.get(home).unwrap().addresses.len(), 1);
}

#[test]
fn a_known_device_that_visits_as_a_guest_is_not_followed_there() {
    let mut s = Sim::new(with_guests());
    let m = mac(false, 0x1234);
    s.dhcp(m, "10.20.0.7", "laptop");
    s.conn((m, "10.20.0.7"), (router(), OUT), 443, 20);
    let before = s.get(m).unwrap();
    s.dhcp(m, "10.50.0.7", "guest-name");
    guest_frames(&mut s, m, Some(50));
    s.conn((m, "10.50.0.7"), (router(), "203.0.113.77"), 443, 50);
    s.tls("10.50.0.7", "private.example");
    let d = s.get(m).unwrap();
    assert_eq!((&d.names, &d.talks), (&before.names, &before.talks));
    assert_eq!(d.addresses, before.addresses);
    let all = files(&s);
    for x in [
        "guest-name",
        "10.50.0",
        "private",
        "fe80",
        "2001:db8",
        "203.0.113.77",
    ] {
        assert!(!all.contains(x), "{x}");
    }
}

/// The networks are often written down after the first days.
#[test]
fn guests_described_before_the_setting_are_forgotten() {
    let mut s = Sim::new(Settings::default());
    let (g, h, both, sure) = (mac(true, 1), mac(false, 2), mac(false, 3), mac(true, 4));
    s.dhcp(g, "10.50.0.7", "guest-name");
    s.dhcp(h, "10.20.0.8", "home");
    s.conn((h, "10.20.0.8"), (g, "10.50.0.7"), 80, 20);
    s.dhcp(both, "10.50.0.9", "both");
    s.dhcp(both, "10.20.0.9", "both");
    s.dhcp(sure, "10.50.0.10", "sure");
    s.conn((router(), OUT), (h, "10.20.0.8"), 22, 20);
    s.b().register().confirm(sure, None, 0, s.now()).unwrap();
    s.work(true);
    s.set = with_guests();
    s.restart();
    assert!(s.get(g).is_none() && s.get(sure).is_some());
    assert!(s.get(router()).is_some());
    let addresses = |m| s.get(m).unwrap().addresses.len();
    assert_eq!((addresses(h), addresses(both)), (1, 1));
    let all = files(&s);
    for x in ["guest-name", "10.50.0.7", "10.50.0.9", &g.to_string()] {
        assert!(!all.contains(x), "{x}");
    }
}

#[test]
fn a_second_server_cannot_take_an_address_that_is_in_use() {
    let mut s = Sim::new(Settings::default());
    let (cam, thief) = (mac(false, 5), mac(false, 66));
    ack(&mut s, cam, "10.20.0.5", "10.20.0.1", 86400);
    s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
    s.wait(600);
    ack(&mut s, thief, "10.20.0.5", "10.20.0.66", 86400 * 30);
    s.wait(10);
    s.tls("10.20.0.5", "bank.example");
    s.conn((cam, "10.20.0.5"), (router(), "203.0.113.20"), 443, 20);
    s.conn((thief, "10.20.0.5"), (router(), "203.0.113.66"), 443, 20);
    // Without a hardware address nobody can say whose it was.
    for m in [cam, thief] {
        assert!(!talks(&s, m).iter().any(|t| t.0 == "bank.example"));
        assert!(!s.b().register().passes_on(m));
    }
    assert!(has(&s, cam, "203.0.113.20", false));
    assert!(has(&s, thief, "203.0.113.66", false));
    assert_eq!(disputed(&s), 1);
    s.work(true);
    let text = list(s.dir.path(), &s.set, s.wall(), "10.20.0.5").unwrap();
    assert_eq!(text.matches("disputed").count(), 2, "{text}");
    // It holds over a restart, and ends a day after one of them is gone.
    s.restart();
    assert_eq!(disputed(&s), 1);
    for _ in 0..30 {
        s.wait(3600);
        s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
    }
    assert_eq!(disputed(&s), 0);
    s.tls("10.20.0.5", "after.example");
    assert!(has(&s, cam, "after.example", true));
}

#[test]
fn a_quiet_device_that_comes_back_objects() {
    let mut s = Sim::new(Settings::default());
    let (cam, thief) = (mac(false, 5), mac(false, 66));
    ack(&mut s, cam, "10.20.0.5", "10.20.0.1", 86400 * 7);
    s.wait(2 * DAY);
    ack(&mut s, thief, "10.20.0.5", "10.20.0.66", 86400);
    assert_eq!(disputed(&s), 0);
    s.wait(60);
    s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
    assert_eq!(disputed(&s), 1);
    assert!(!s.b().register().passes_on(cam));
    // The same for one whose address was never leased.
    let (fixed, ip) = (mac(false, 7), "10.20.0.7");
    s.conn((fixed, ip), (router(), OUT), 443, 20);
    s.wait(60);
    ack(&mut s, thief, ip, "10.20.0.66", 86400);
    s.wait(60);
    s.tls(ip, "bank.example");
    s.conn((fixed, ip), (router(), "203.0.113.20"), 443, 20);
    assert_eq!(disputed(&s), 2);
    assert!(!s.b().register().passes_on(fixed));
    assert!(has(&s, fixed, "203.0.113.20", false));
    assert!(!talks(&s, thief).iter().any(|t| t.0 == "bank.example"));
}

/// First a false lease that seems to move the owner elsewhere.
#[test]
fn a_device_said_to_have_moved_objects_too() {
    let mut s = Sim::new(Settings::default());
    let (cam, thief) = (mac(false, 5), mac(false, 66));
    ack(&mut s, cam, "10.20.0.5", "10.20.0.1", 86400);
    s.wait(10);
    ack(&mut s, cam, "10.20.0.99", "10.20.0.66", 86400);
    s.wait(10);
    ack(&mut s, thief, "10.20.0.5", "10.20.0.66", 86400);
    s.wait(10);
    s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
    assert_eq!(disputed(&s), 1);
}

#[test]
fn an_address_that_is_free_goes_to_the_next() {
    let (a, b, ip) = (mac(false, 5), mac(false, 6), "10.20.0.5");
    // Released, expired, gone for long, or moved to another address.
    for case in 0..4 {
        let mut s = Sim::new(Settings::default());
        ack(
            &mut s,
            a,
            ip,
            "10.20.0.1",
            if case == 1 { 600 } else { 86400 * 8 },
        );
        s.conn((a, ip), (router(), OUT), 443, 20);
        s.wait(300);
        match case {
            0 => release(&mut s, a, ip),
            1 => s.wait(400),
            2 => s.wait(DAY),
            _ => ack(&mut s, a, "10.20.0.77", "10.20.0.1", 86400),
        }
        s.wait(100);
        ack(&mut s, b, ip, "10.20.0.1", 86400);
        s.wait(5);
        s.tls(ip, "b.example");
        s.conn((b, ip), (router(), "203.0.113.20"), 443, 20);
        assert_eq!(disputed(&s), 0, "case {case}");
        assert!(has(&s, b, "b.example", true), "case {case}");
        assert!(has(&s, b, "203.0.113.20", true), "case {case}");
        assert_eq!(talks(&s, a).len(), 1, "case {case}");
    }
    // Who releases it and goes on using it has not left. Anybody can send a
    // release in the name of another.
    let mut s = Sim::new(Settings::default());
    ack(&mut s, a, ip, "10.20.0.1", 86400);
    release(&mut s, a, ip);
    s.wait(100);
    ack(&mut s, b, ip, "10.20.0.66", 86400);
    s.wait(100);
    s.conn((a, ip), (router(), OUT), 443, 20);
    assert_eq!(disputed(&s), 1);
}

#[test]
fn only_the_named_servers_give_addresses() {
    let set = Settings {
        dhcp_servers: vec!["10.20.0.1".parse().unwrap()],
        ..with_guests()
    };
    let mut s = Sim::new(set);
    let (cam, thief) = (mac(false, 5), mac(false, 66));
    ack(&mut s, cam, "10.20.0.5", "10.20.0.1", 86400);
    s.conn((thief, "10.20.0.66"), (router(), OUT), 443, 20);
    for _ in 0..3 {
        ack(&mut s, thief, "10.20.0.5", "10.20.0.66", 86400);
    }
    s.tls("10.20.0.5", "bank.example");
    assert!(has(&s, cam, "bank.example", true));
    assert_eq!(disputed(&s), 0);
    assert_eq!(s.b().status()["leases_from_other_servers"], 3);
    let d = s.get(thief).unwrap();
    assert!(d.addresses.iter().all(|a| a.how == How::Seen));
    // The guests' server need not be named.
    ack(&mut s, mac(true, 1), "10.50.0.7", "10.50.0.1", 600);
    assert_eq!(s.b().status()["guests_today"], 1);
    assert_eq!(s.b().status()["leases_from_other_servers"], 3);
    // Read again, it is not counted again.
    s.work(true);
    s.restart();
    for i in 0..s.log.len() {
        s.read(i);
    }
    assert_eq!(s.b().status()["leases_from_other_servers"], 3);
}
