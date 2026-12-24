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
        ("fe80::c0de", "ff02::fb", 5353),
        ("fe80::c0de", "fe80::1", 53),
        ("169.254.7.7", "169.254.255.255", 137),
        // Its IPv6 network is not in the settings, and here not even known to
        // be another one.
        ("fd00:50::c0de", "fd00:50::1", 443),
        ("2001:db8:50::c0de", "2001:db8:ffff::1", 443),
        // An address it brought along.
        ("198.51.100.77", OUT, 443),
    ] {
        let v = udp(s, from, to, port);
        s.say(Format::ZeekConn, v);
    }
    let v = json!({"ts": s.ts(), "uids": [], "mac": g, "host_name": "guest-name",
        "msg_types": ["DISCOVER"]});
    s.say(Format::ZeekDhcp, v);
    let v = json!({"ts": s.ts(), "uid": "C", "id.orig_h": "fe80::c0de", "id.orig_p": 5353,
        "id.resp_h": "ff02::fb", "id.resp_p": 5353, "query": "guest-name.local"});
    s.say(Format::ZeekDns, v);
}

#[test]
fn a_guest_is_not_described_through_the_side_door() {
    let g = mac(true, 0xc0de);
    let clean = |s: &Sim, m: Mac| {
        let all = files(s).to_lowercase();
        let hex: String = m.0.iter().map(|b| format!("{b:02x}")).collect();
        let traces = ["guest-name", "c0de", "169.254", "198.51.100.77", "10.50.0."];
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
    let m = mac(false, 0xc0de);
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
    s.conn((router(), "10.20.0.1"), (h, "10.20.0.8"), 22, 20);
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
    ack(&mut s, thief, "10.20.0.5", "10.20.0.66", 86400);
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
    // It holds over a restart, and ends with the lease of the one that is gone.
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
    // Its lease runs, so nobody needs to wait until it says something.
    assert_eq!(disputed(&s), 1);
    s.tls("10.20.0.5", "bank.example");
    assert!(talks(&s, thief).is_empty());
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
    // Saying it again does not settle it.
    s.wait(10);
    ack(&mut s, cam, "10.20.0.98", "10.20.0.66", 86400);
    assert_eq!(disputed(&s), 1);
}

#[test]
fn an_address_that_is_free_goes_to_the_next() {
    let (a, b, ip) = (mac(false, 5), mac(false, 6), "10.20.0.5");
    let mut s = Sim::new(Settings::default());
    ack(&mut s, a, ip, "10.20.0.1", 600);
    s.conn((a, ip), (router(), OUT), 443, 20);
    s.wait(700);
    ack(&mut s, b, ip, "10.20.0.1", 600);
    s.wait(5);
    s.tls(ip, "b.example");
    s.conn((b, ip), (router(), "203.0.113.20"), 443, 20);
    assert_eq!(disputed(&s), 0);
    assert!(has(&s, b, "b.example", true) && has(&s, b, "203.0.113.20", true));
    assert_eq!(talks(&s, a).len(), 1);
}

/// That somebody gave an address back, or has another one, can be said by
/// anybody. So the lease has to end.
#[test]
fn an_address_that_was_left_early_goes_to_the_next_when_the_lease_ends() {
    let (a, b, ip) = (mac(false, 5), mac(false, 6), "10.20.0.5");
    for released in [true, false] {
        let mut s = Sim::new(Settings::default());
        ack(&mut s, a, ip, "10.20.0.1", 86400);
        s.wait(300);
        if released {
            release(&mut s, a, ip);
        } else {
            ack(&mut s, a, "10.20.0.77", "10.20.0.1", 86400);
        }
        for hour in 0..30 {
            ack(&mut s, b, ip, "10.20.0.1", 7200);
            let name = format!("h{hour}.example");
            s.tls(ip, &name);
            let over = hour >= 24;
            assert_eq!(has(&s, b, &name, true), over, "{hour}");
            assert_eq!(disputed(&s), u64::from(!over), "{hour}");
            s.wait(3600);
        }
        assert!(talks(&s, a).is_empty());
        assert_eq!(s.b().status()["events_in_dispute"], 24);
    }
}

/// Nor can anybody cut a lease short by a second answer.
#[test]
fn a_lease_does_not_get_shorter() {
    let mut s = Sim::new(Settings::default());
    let (cam, thief, ip) = (mac(false, 5), mac(false, 66), "10.20.0.5");
    ack(&mut s, cam, ip, "10.20.0.1", 86400);
    s.wait(10);
    ack(&mut s, cam, ip, "10.20.0.1", 1);
    s.wait(10);
    ack(&mut s, thief, ip, "10.20.0.1", 86400);
    s.tls(ip, "bank.example");
    assert!(talks(&s, thief).is_empty());
}

/// Nor push the address out of the record with many others.
#[test]
fn a_burst_does_not_push_out_the_address_in_use() {
    let mut s = Sim::new(Settings::default());
    let (cam, thief, ip) = (mac(false, 5), mac(false, 66), "10.20.0.5");
    s.conn((cam, ip), (router(), OUT), 443, 20);
    for i in 0..60 {
        s.wait(1);
        let other = format!("10.21.0.{}", i + 1);
        if i % 2 == 0 {
            s.conn((cam, &other), (router(), OUT), 443, 20);
        } else {
            ack(&mut s, cam, &other, "10.20.0.66", 86400);
        }
    }
    ack(&mut s, thief, ip, "10.20.0.66", 86400);
    s.tls(ip, "bank.example");
    assert!(talks(&s, thief).is_empty());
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

#[test]
fn a_release_says_nothing_while_the_address_is_used() {
    let mut s = Sim::new(Settings::default());
    let (cam, thief, ip) = (mac(false, 5), mac(false, 66), "10.20.0.5");
    ack(&mut s, cam, ip, "10.20.0.1", 86400);
    for _ in 0..5 {
        s.wait(100);
        s.conn((cam, ip), (router(), OUT), 443, 20);
        s.wait(10);
        release(&mut s, cam, ip);
    }
    ack(&mut s, thief, ip, "10.20.0.66", 86400);
    s.tls(ip, "bank.example");
    assert!(!talks(&s, thief).iter().any(|t| t.0 == "bank.example"));
}

#[test]
fn a_forged_frame_and_then_a_false_lease_give_nothing_away() {
    // Whether the device was known before the forged frame or not.
    for known in [true, false] {
        let mut s = Sim::new(Settings::default());
        let (cam, thief, ip) = (mac(false, 5), mac(false, 66), "10.20.0.5");
        if known {
            s.conn((cam, ip), (router(), OUT), 443, 20);
            s.wait(60);
        }
        s.conn((cam, "198.51.100.7"), (router(), OUT), 443, 20);
        s.wait(60);
        s.conn((cam, ip), (router(), OUT), 443, 20);
        ack(&mut s, thief, ip, "10.20.0.66", 86400);
        s.wait(60);
        s.tls(ip, "bank.example");
        assert!(talks(&s, thief).is_empty(), "known: {known}");
        assert_eq!(disputed(&s), 1);
    }
}

#[test]
fn the_whole_record_forgets_what_may_be_a_guests() {
    let mut s = Sim::new(Settings::default());
    let m = mac(false, 5);
    s.dhcp(m, "10.20.0.5", "both");
    s.wait(10);
    // The last lease was the guests', on their VLAN and from their server.
    ack(&mut s, m, "10.50.0.7", "10.50.0.1", 600);
    let v = json!({"ts": s.ts(), "uids": ["C"], "mac": m, "requested_addr": "10.50.0.7",
        "server_addr": "10.50.0.1", "msg_types": ["REQUEST"]});
    s.say(Format::ZeekDhcp, v);
    s.conn((m, "10.50.0.7"), (router(), OUT), 443, 50);
    s.conn((m, "10.20.0.5"), (router(), OUT), 443, 20);
    s.work(true);
    s.set = Settings {
        guest_vlans: vec![50],
        ..with_guests()
    };
    s.restart();
    assert!(!s.b().saved_up_to(s.now()));
    let d = s.get(m).unwrap();
    assert_eq!(d.vlans.iter().map(|v| v.0).collect::<Vec<_>>(), [20]);
    assert!(!files(&s).contains("10.50.0"));
}

#[test]
fn a_named_router_does_not_bring_guests_in() {
    let set = Settings {
        routers: vec![router()],
        ..with_guests()
    };
    let mut s = Sim::new(set);
    for from in [
        "fe80::c0de",
        "fd00:50::c0de",
        "10.50.0.7",
        "2001:db8:50::c0de",
    ] {
        let to = if from.contains(':') {
            "fd00:20::5"
        } else {
            "10.20.0.5"
        };
        s.conn((router(), from), (mac(false, 5), to), 22, 20);
    }
    assert!(s.get(router()).is_some());
    let all = files(&s);
    for x in ["c0de", "10.50.0", "fe80"] {
        assert!(!all.contains(x), "{x} in {all}");
    }
}

/// Its own address is no sign, also if it was given it after the burst.
#[test]
fn what_it_was_given_does_not_renew_the_mark() {
    let mut s = Sim::new(Settings::default());
    let cam = mac(false, 5);
    for i in 0..10 {
        let from = format!("10.21.0.{}", i + 1);
        s.conn((cam, &from), (router(), OUT), 443, 20);
    }
    assert!(s.b().register().passes_on(cam));
    s.wait(3600);
    ack(&mut s, cam, "10.20.0.5", "10.20.0.1", 86400);
    s.wait(DAY - 7200);
    s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
    s.wait(6 * DAY + 3700);
    assert!(!s.b().register().passes_on(cam));
}

/// The same for a device that was only seen with its address.
#[test]
fn what_it_had_before_does_not_renew_the_mark() {
    let mut s = Sim::new(Settings::default());
    let cam = mac(false, 5);
    s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
    s.wait(60);
    for i in 0..10 {
        let from = format!("10.21.0.{}", i + 1);
        s.conn((cam, &from), (router(), OUT), 443, 20);
    }
    s.wait(DAY - 3600);
    s.conn((cam, "10.20.0.5"), (router(), OUT), 443, 20);
    assert!(s.b().register().passes_on(cam));
    s.wait(6 * DAY + 3700);
    assert!(!s.b().register().passes_on(cam));
}

#[test]
fn a_new_lease_finds_room_after_a_burst() {
    let mut s = Sim::new(Settings::default());
    let (cam, thief, ip) = (mac(false, 5), mac(false, 66), "10.20.0.5");
    for i in 0..30 {
        let from = format!("10.21.0.{}", i + 1);
        s.conn((cam, &from), (router(), OUT), 443, 20);
    }
    ack(&mut s, cam, ip, "10.20.0.1", 86400);
    s.wait(10);
    ack(&mut s, thief, ip, "10.20.0.66", 86400);
    s.tls(ip, "bank.example");
    assert!(talks(&s, thief).is_empty());
    assert_eq!(disputed(&s), 1);
}

#[test]
fn an_address_asked_for_as_a_guest_is_not_kept() {
    let mut s = Sim::new(with_guests());
    let v = json!({"ts": s.ts(), "uids": ["C"], "mac": mac(false, 5),
        "requested_addr": "10.50.0.7", "assigned_addr": "10.20.0.5",
        "server_addr": "10.50.0.1", "lease_time": 600, "msg_types": ["REQUEST", "ACK"]});
    s.say(Format::ZeekDhcp, v);
    assert!(has_address(&s, mac(false, 5), "10.20.0.5"));
    assert!(!files(&s).contains("10.50.0"));
}

fn has_address(s: &Sim, m: Mac, a: &str) -> bool {
    let a = a.parse::<std::net::IpAddr>().unwrap();
    s.get(m).unwrap().addresses.iter().any(|x| x.addr == a)
}

/// The names kept of a device at home that asks for these hosts.
fn asked_for(hosts: &[String]) -> Vec<String> {
    let mut s = Sim::new(with_guests());
    ack(&mut s, mac(false, 5), "10.20.0.5", "10.20.0.1", 86400);
    let t = jiff::Timestamp::from_microsecond(s.wall()).unwrap();
    let t = t.strftime("%Y-%m-%dT%H:%M:%S%.6f+0000").to_string();
    for host in hosts {
        let v = json!({"timestamp": t, "event_type": "http", "src_ip": "10.20.0.5",
            "src_port": 50000, "dest_ip": OUT, "dest_port": 8080, "proto": "TCP",
            "http": {"hostname": host}});
        s.say(Format::SuricataEve, v);
    }
    let all = talks(&s, mac(false, 5)).into_iter();
    all.map(|t| t.0).collect()
}

/// A device at home asks a guest's by its address, however that is written.
#[test]
fn what_is_no_host_name_is_not_kept_as_one() {
    for host in [
        "10.50.0.7",
        "10.50.0.7.",
        "10.50.0.7:8080",
        "10.50.0.7.:8080",
        "[10.50.0.7.]:8080",
        "[::ffff:10.50.0.7]",
        "[::ffff:10.50.0.7]:8080",
        "::ffff:10.50.0.7%3",
        "fe80::10.50.0.7%3",
        "010.050.000.007",
        "0x0a.50.0.7",
        "10.50.0.0x7",
        "10.50.0.0X7.",
        "10.50.0.0x",
        "10.50.7",
        "a.example.7",
        "user@10.50.0.7",
        "user:word@10.50.0.7:80",
        "http://10.50.0.7/x",
        "10.50.0.7/x.example",
        "10.50.0.7?a.example",
        "10.50.0.7#a.example",
        "10.50.0.7\\a.example",
        "10%2e50%2e0%2e7.example",
        "10.50.0.%37",
        "\u{ff11}\u{ff10}.50.0.\u{ff17}",
        "10\u{3002}50\u{3002}0\u{3002}7",
        "10.50.0.7\u{ff0e}",
        "10.50.0.\u{0667}",
        "10.50.0.7, a.example",
        "10.50.0.7..example",
        " 10.50.0.7 :80",
        "10.50.0.7:80:80",
        "a.example:10.50.0.7",
    ] {
        assert_eq!(asked_for(&[host.into()]), [""; 0], "{host}");
    }
    for (host, name) in [
        ("home.example", "home.example"),
        (" Home.Example. ", "home.example"),
        ("home.example:8080", "home.example"),
        ("home.example.:8080", "home.example"),
        ("home.example:", "home.example"),
        ("_ldap._tcp.home.example", "_ldap._tcp.home.example"),
        ("7.example", "7.example"),
        ("a.7up", "a.7up"),
        ("a.0xyz", "a.0xyz"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
    ] {
        assert_eq!(asked_for(&[host.into()]), [name], "{host}");
    }
}

#[test]
fn no_way_to_write_an_address_makes_it_a_name() {
    let mut r = tw_testgen::message::Rng::new(7);
    let mut hosts = vec![];
    for _ in 0..5000 {
        let part = |r: &mut tw_testgen::message::Rng, n: u64| match r.range(0, 4) {
            0 => format!("{n:03}"),
            1 => format!("0x{n:x}"),
            2 => format!("0{n:o}"),
            _ => n.to_string(),
        };
        let i = r.range(1, 250);
        let mut a = [10, 50, 0, i].map(|n| part(&mut r, n)).join(".");
        for _ in 0..r.range(0, 4) {
            a = match r.range(0, 12) {
                0 => format!("{a}."),
                1 => format!("{a}:{i}"),
                2 => format!("[{a}]"),
                3 => format!("::ffff:{a}"),
                4 => format!("{a}%{i}"),
                5 => format!("user@{a}"),
                6 => format!("http://{a}"),
                7 => format!("{a}/index.html"),
                8 => format!(" {a}\t"),
                9 => a.replacen('.', "%2e", 1),
                10 => a.replacen('.', "\u{3002}", 1),
                11 => a.replacen('0', "\u{ff10}", 1),
                _ => a.to_uppercase(),
            };
        }
        hosts.push(a);
    }
    assert_eq!(asked_for(&hosts), [""; 0]);
}

/// A guest may bring along an address that a device at home has.
#[test]
fn names_from_a_guest_vlan_are_not_the_home_devices() {
    let mut s = Sim::new(Settings {
        guest_vlans: vec![50],
        ..with_guests()
    });
    ack(&mut s, mac(false, 5), "10.20.0.5", "10.20.0.1", 86400);
    let t = jiff::Timestamp::from_microsecond(s.wall()).unwrap();
    let t = t.strftime("%Y-%m-%dT%H:%M:%S%.6f+0000").to_string();
    for (vlan, name) in [(50, "guest.example"), (20, "home.example")] {
        let v = json!({"timestamp": t, "event_type": "tls", "src_ip": "10.20.0.5",
            "src_port": 50000, "dest_ip": OUT, "dest_port": 443, "proto": "TCP",
            "vlan": [vlan], "tls": {"sni": name}});
        s.say(Format::SuricataEve, v);
    }
    let all = files(&s);
    assert!(all.contains("home.example") && !all.contains("guest.example"));
}
