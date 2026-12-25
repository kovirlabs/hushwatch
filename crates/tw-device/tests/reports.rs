//! What is told about devices, and above all what is not. All data is made up.

mod common;
use common::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use tw_device::{Settings, list};
use tw_event::Mac;
use tw_ingest::Format;
use tw_rules::{Confidence, Detection};
use tw_testgen::message::Rng;

const HOUR: u64 = 3600;

/// Some things that are always there, by number and address.
const NAS: (u32, &str) = (10, "10.20.0.10");
const CAMERA: (u32, &str) = (11, "10.20.0.11");
const PC: (u32, &str) = (12, "10.20.0.12");
const TV: (u32, &str) = (13, "10.20.0.13");
const PHONE: &str = "10.20.0.50";

fn dev(x: (u32, &'static str)) -> (Mac, &'static str) {
    (mac(false, x.0), x.1)
}
fn phone() -> (Mac, &'static str) {
    (mac(true, 1), PHONE)
}
fn router() -> Mac {
    mac(false, 1)
}

/// A quarter of a day in which nothing new happens.
fn usual(s: &mut Sim) {
    for (x, name) in [(NAS, "nas"), (CAMERA, "cam"), (PC, "pc"), (TV, "tv")] {
        let (m, ip) = dev(x);
        s.dhcp(m, ip, name);
        s.conn((m, ip), (router(), "203.0.113.7"), 443, 20);
        s.tls(ip, &format!("{name}.example"));
    }
    s.dhcp(phone().0, PHONE, "phone");
    s.conn(phone(), (router(), "203.0.113.8"), 443, 20);
    s.conn(dev(PC), dev(NAS), 445, 20);
}

fn days(s: &mut Sim, n: u64) {
    for _ in 0..4 * n {
        usual(s);
        s.pass(6 * HOUR);
    }
}

/// A home after its learning, with an empty index.
fn home(set: Settings) -> Sim {
    let mut s = Sim::new(set);
    days(&mut s, 15);
    let rules: Vec<_> = s.index.values().map(|d| d.0.rule).collect();
    assert_eq!(rules, ["devices_learned"], "{:?}", s.index);
    s.index.clear();
    s
}

fn plain() -> Sim {
    home(Settings::default())
}

/// All of the reports as text.
fn text(s: &Sim) -> String {
    let all: Vec<Value> = s.index.values().map(|d| json!(d.0)).collect();
    json!(all).to_string()
}

fn only(s: &Sim, rule: &str) -> Detection {
    let all = s.found(rule);
    assert!(all.len() == 1 && s.index.len() == 1, "{:#?}", s.index);
    all[0].clone()
}

fn quiet(s: &Sim) {
    assert!(s.index.is_empty(), "{:#?}", s.index);
}

/// One packet that nobody answers, with any sender.
fn packet(s: &mut Sim, a: (Mac, &str), b: (Mac, &str), port: u16) {
    let mut v = conn(s.ts(), a, b, port, 20);
    v["history"] = "S".into();
    v["conn_state"] = "S0".into();
    v["orig_pkts"] = 1.into();
    v["resp_pkts"] = 0.into();
    s.say(Format::ZeekConn, v);
}

#[test]
fn the_end_of_learning_is_told_once_with_what_was_learned() {
    let mut s = Sim::new(Settings::default());
    days(&mut s, 13);
    quiet(&s);
    days(&mut s, 20);
    let d = only(&s, "devices_learned");
    // The router, four with a cable and the phone.
    assert_eq!(d.observed, 6);
    let all = d.values.join("\n");
    for x in ["\"nas\"", "offers tcp/445", "has reached one other device"] {
        assert!(all.contains(x), "{all}");
    }
    assert!(!json!(d).to_string().contains(".example"));
}

#[test]
fn a_new_device_is_told_once() {
    let mut s = plain();
    let new = (mac(false, 77), "10.20.0.77");
    s.conn(new, (router(), "203.0.113.9"), 443, 20);
    s.pass(60);
    s.dhcp(new.0, new.1, "newcomer");
    s.pass(300);
    quiet(&s);
    for _ in 0..12 {
        s.conn(new, (router(), "203.0.113.9"), 443, 20);
        // It is being learned: what it does is not new.
        s.conn(new, dev(NAS), 22, 20);
        usual(&mut s);
        s.pass(6 * HOUR);
    }
    // The other side is known for long, and has a new service.
    assert_eq!(s.found("new_service").len(), 1);
    assert_eq!(s.index.len(), 2, "{:#?}", s.index);
    let d = s.found("new_device").remove(0);
    assert_eq!(d.entity, format!("mac:{}", new.0));
    assert!(d.summary.contains("newcomer"), "{}", d.summary);
    assert!(d.summary.contains("completed TCP connection"));
}

#[test]
fn a_first_contact_inside_is_told_once() {
    let mut s = plain();
    for _ in 0..10 {
        s.conn(dev(CAMERA), dev(NAS), 445, 20);
        usual(&mut s);
        s.pass(6 * HOUR);
    }
    let d = only(&s, "new_contact");
    assert_eq!(d.entity, format!("mac:{}", dev(CAMERA).0));
    assert!(d.summary.contains("tcp/445") && d.summary.contains("\"nas\""));
    assert_eq!((d.observed, d.confidence), (1, Confidence::Low));
}

#[test]
fn a_new_service_is_told_once() {
    let mut s = plain();
    // Who asks has done so before.
    for _ in 0..10 {
        s.conn(dev(PC), dev(NAS), 8080, 20);
        usual(&mut s);
        s.pass(6 * HOUR);
    }
    let d = only(&s, "new_service");
    assert_eq!(d.entity, format!("mac:{}", dev(NAS).0));
    assert!(d.summary.contains("tcp/8080"), "{}", d.summary);
}

/// However a tool writes it, a name is the same one, and what is no host name
/// is not reported as one.
#[test]
fn a_name_that_is_written_in_another_way_is_not_new() {
    let mut s = plain();
    let now = s.now();
    s.tls(CAMERA.1, "before.example");
    let r = s.b().register().single(dev(CAMERA).0, true, now);
    r.unwrap();
    for n in ["Before.Example", "before.example.", "before.example:8443"] {
        s.tls(CAMERA.1, n);
    }
    for n in [
        "203.0.113.9:443",
        "[2001:db8::1]:443",
        "printer",
        "a b.example",
    ] {
        s.tls(CAMERA.1, n);
    }
    s.pass(2 * HOUR);
    quiet(&s);
    s.tls(CAMERA.1, "NEW.example:443");
    s.tls(CAMERA.1, "new.example");
    s.pass(2 * HOUR);
    let d = only(&s, "new_destination");
    assert_eq!((d.observed, d.values.len()), (1, 1), "{d:#?}");
    assert!(d.summary.contains("new.example") && !d.summary.contains("443"));
}

#[test]
fn one_new_name_of_a_device_with_a_single_purpose() {
    let mut s = plain();
    let camera = dev(CAMERA).0;
    s.tls(CAMERA.1, "before.example");
    s.pass(60);
    let now = s.now();
    s.b().register().single(camera, true, now).unwrap();
    s.tls(CAMERA.1, "before.example");
    s.tls(PC.1, "pc-only.example");
    s.pass(60);
    quiet(&s);
    s.work(true);
    s.restart();
    assert!(s.get(camera).unwrap().single);
    for _ in 0..8 {
        s.tls(CAMERA.1, "new.example");
        usual(&mut s);
        s.pass(6 * HOUR);
    }
    let d = only(&s, "new_destination");
    assert_eq!(d.values, ["new.example"]);
    let now = s.now();
    s.b().register().single(camera, false, now).unwrap();
    s.tls(CAMERA.1, "another.example");
    s.pass(HOUR);
    assert_eq!(s.index.len(), 1);
}

#[test]
fn an_address_with_another_device_behind_it() {
    let mut s = plain();
    let thief = (mac(false, 66), NAS.1);
    // Without a lease, and the server is gone by then.
    s.pass(HOUR);
    for _ in 0..8 {
        s.conn(thief, (router(), "203.0.113.9"), 443, 20);
        s.pass(HOUR);
    }
    let all = s.found("device_conflict");
    assert_eq!(all.len(), 1, "{:#?}", s.index);
    let d = &all[0];
    assert_eq!((d.observed, d.confidence), (1, Confidence::Medium));
    for m in [thief.0, dev(NAS).0] {
        assert!(d.values[0].contains(&m.to_string()));
    }
    assert!(
        d.summary
            .contains("Which of the two is the right one is not known")
    );
    assert_eq!(s.index.len(), 2, "and that it is new: {:#?}", s.index);
}

/// The files of the tools are read in turn, so the first connection from an
/// address can come before the lease for it.
#[test]
fn a_lease_that_is_read_late_explains_an_address() {
    let mut s = plain();
    s.conn((phone().0, PC.1), (router(), "203.0.113.8"), 443, 20);
    s.pass(60);
    s.dhcp(phone().0, PC.1, "phone");
    // The one that had it got another one, or it would still be in use.
    s.dhcp(dev(PC).0, "10.20.0.60", "pc");
    s.pass(20 * HOUR);
    quiet(&s);
    // But not that the one before goes on using it.
    for _ in 0..3 {
        s.conn(dev(PC), (router(), "203.0.113.7"), 443, 20);
        s.pass(300);
        s.conn((phone().0, PC.1), (router(), "203.0.113.8"), 443, 20);
        s.pass(300);
    }
    s.pass(DAY);
    let d = only(&s, "device_conflict");
    assert_eq!((d.observed, d.confidence), (1, Confidence::Medium));
}

#[test]
fn one_identity_in_two_places() {
    let mut s = plain();
    let camera = dev(CAMERA).0;
    for i in 0..12 {
        let ip = [CAMERA.1, "10.30.0.11"][i % 2];
        let v = [20, 30][i % 2];
        s.conn((camera, ip), (router(), "203.0.113.7"), 443, v);
        s.pass(600);
    }
    let d = only(&s, "device_conflict");
    assert_eq!(d.entity, format!("mac:{camera}"));
    assert_eq!(d.confidence, Confidence::Medium);
    assert!(d.summary.contains("at the same time"), "{}", d.summary);
}

/// What a home sees every week.
#[test]
fn an_ordinary_fortnight_is_quiet() {
    let mut s = plain();
    for day in 0..14u32 {
        // The phone is away for some days, and the television on holiday.
        let (m, ip) = dev(TV);
        if !(3..12).contains(&day) {
            s.dhcp(m, ip, "tv");
            s.conn((m, ip), (router(), "203.0.113.7"), 443, 20);
        }
        for (x, name) in [(NAS, "nas"), (CAMERA, "cam")] {
            let (m, ip) = dev(x);
            s.dhcp(m, ip, name);
            s.conn((m, ip), (router(), "203.0.113.7"), 443, 20);
        }
        // The server has restarted and hands out everything anew: the laptop
        // and the phone change places, and once more later.
        let pc = [PC.1, PHONE][(day / 5 % 2) as usize];
        let ph = [PHONE, PC.1][(day / 5 % 2) as usize];
        s.dhcp(dev(PC).0, pc, "pc");
        s.dhcp(phone().0, ph, "phone");
        s.pass(30);
        s.conn((dev(PC).0, pc), dev(NAS), 445, 20);
        s.conn((phone().0, ph), (router(), "203.0.113.8"), 443, 20);
        // Somebody outside is asked by all, and one packet goes astray.
        s.tls(pc, &format!("page-{day}.example"));
        packet(&mut s, dev(CAMERA), dev(TV), 5000 + day as u16);
        // The laptop changes to the other radio network and back.
        s.pass(HOUR);
        s.dhcp(dev(PC).0, "10.30.0.12", "pc");
        s.conn(
            (dev(PC).0, "10.30.0.12"),
            (router(), "203.0.113.7"),
            443,
            30,
        );
        s.pass(300);
        s.dhcp(dev(PC).0, pc, "pc");
        s.conn((dev(PC).0, pc), (router(), "203.0.113.7"), 443, 20);
        s.pass(22 * HOUR);
    }
    quiet(&s);
}

#[test]
fn a_program_that_answers_on_changing_ports_is_told_once() {
    let mut s = plain();
    for i in 0..30 {
        s.conn(dev(PC), dev(NAS), 40000 + i * 7, 20);
        s.pass(4 * HOUR);
        if i % 2 == 0 {
            usual(&mut s);
        }
    }
    assert_eq!(only(&s, "new_service").observed, 1);
}

#[test]
fn phones_that_change_their_address_are_one_report_a_week() {
    let mut s = plain();
    for week in 0..3u32 {
        s.index.clear();
        for i in 0..5u32 {
            let m = mac(true, 100 + week * 10 + i);
            let ip = format!("10.20.0.{}", 100 + i);
            for _ in 0..3 {
                s.dhcp(m, &ip, "phone");
                s.conn((m, &ip), (router(), "203.0.113.8"), 443, 20);
                s.pass(8 * HOUR);
            }
            usual(&mut s);
        }
        assert!(s.found("new_device").len() <= 2, "{:#?}", s.index);
        let known = ["new_device", "devices_learned"];
        assert!(s.index.values().all(|d| known.contains(&d.0.rule)));
        assert!(text(&s).contains("anybody can choose a name"));
        days(&mut s, 2);
    }
}

#[test]
fn a_flood_of_invented_devices_is_one_report_and_hides_nothing() {
    let set = Settings {
        devices: 60,
        made_up: 40,
        ..Settings::default()
    };
    for sure in [false, true] {
        for made_up in [false, true] {
            let mut s = home(set.clone());
            let kept = s.b().register().devices().count();
            for i in 0..400u32 {
                let a = (
                    mac(made_up, 5000 + i),
                    &*format!("10.20.{}.{}", 1 + i / 200, i % 200 + 1),
                );
                if sure {
                    s.conn(a, (router(), "203.0.113.9"), 443, 20);
                } else {
                    packet(&mut s, a, (router(), "203.0.113.9"), 443);
                }
                if i % 20 == 0 {
                    s.pass(60);
                }
            }
            // In the midst of it, what matters.
            s.conn(dev(CAMERA), dev(NAS), 445, 20);
            // A few files are written each time.
            for _ in 0..40 {
                s.pass(300);
            }
            assert_eq!(s.found("new_contact").len(), 1);
            let full = s.found("devices_full");
            assert_eq!(full.len(), 1);
            assert!(full[0].observed >= 256, "{}", full[0].observed);
            let new = s.found("new_device");
            let most = if sure && !made_up { 6 } else { 1 };
            assert_eq!(new.len(), most, "{sure} {made_up} {new:#?}");
            assert!(new.iter().map(|d| d.observed).sum::<usize>() > 30);
            assert_eq!(s.index.len(), most + 2);
            let d = s.b().register().devices().count();
            assert!(d > kept);
        }
    }
}

#[test]
fn a_forged_packet_uses_up_no_chance_and_blames_nobody() {
    let mut s = plain();
    // While it is learned or later: a lone packet is no contact at all.
    packet(&mut s, dev(CAMERA), dev(NAS), 445);
    s.pass(HOUR);
    quiet(&s);
    // Answered packets without a connection are told as what they are.
    let mut v = conn(s.ts(), dev(CAMERA), dev(NAS), 161, 20);
    v["proto"] = "udp".into();
    v["history"] = "Dd".into();
    s.say(Format::ZeekConn, v);
    s.pass(HOUR);
    // The other side: it answers on a new port.
    assert_eq!((s.found("new_service").len(), s.index.len()), (1, 2));
    let d = s.found("new_contact").remove(0);
    assert!(d.summary.contains("can be forged"), "{}", d.summary);
    assert_eq!(d.weight[0], 0);
    // The connection is still told, in the same report.
    s.conn(dev(CAMERA), dev(NAS), 445, 20);
    s.pass(HOUR);
    assert_eq!(s.index.len(), 2);
    let d = s.found("new_contact").remove(0);
    assert_eq!((d.observed, d.weight[0]), (1, 1));
    assert!(d.summary.contains("completed TCP connection"));
}

#[test]
fn an_invented_device_that_turns_out_to_be_real_is_told_as_such() {
    let mut s = plain();
    let a = (mac(false, 88), "10.20.0.88");
    packet(&mut s, a, (router(), "203.0.113.9"), 443);
    s.pass(3 * HOUR);
    let d = only(&s, "new_device");
    assert_eq!(d.entity, "devices:faint");
    assert!(d.summary.contains("forge"));
    s.conn(a, (router(), "203.0.113.9"), 443, 20);
    s.pass(3 * HOUR);
    let own: Vec<_> = s.found("new_device");
    assert_eq!(own.len(), 2, "{own:#?}");
    assert!(own.iter().any(|d| d.entity == format!("mac:{}", a.0)));
}

/// A frame that makes the camera look like a router, or puts its address in
/// dispute, must not hide what it does.
#[test]
fn forged_frames_do_not_silence_a_report() {
    let mut s = plain();
    let (camera, ip) = dev(CAMERA);
    let now = s.now();
    s.b().register().single(camera, true, now).unwrap();
    packet(
        &mut s,
        (camera, "198.51.100.66"),
        (router(), "203.0.113.9"),
        443,
    );
    packet(&mut s, (mac(false, 66), ip), (router(), "203.0.113.9"), 443);
    s.conn((camera, ip), dev(NAS), 445, 20);
    s.tls(ip, "secret-of-somebody.example");
    s.pass(2 * HOUR);
    let c = s.found("new_contact");
    assert_eq!(c.len(), 1, "{:#?}", s.index);
    assert!(c[0].summary.contains("may be that one"), "{}", c[0].summary);
    let n = s.found("new_destination");
    assert_eq!(n.len(), 1);
    // It may be somebody else's.
    assert!(!text(&s).contains("secret-of-somebody"));
    assert!(n[0].summary.contains("another device uses too"));
    let r = s.found("device_conflict");
    let r: Vec<_> = r.iter().map(|d| (d.confidence, &d.summary)).collect();
    assert!(
        r.len() == 2
            && r.iter()
                .all(|r| r.0 == Confidence::Low && r.1.contains("forge")),
        "{r:#?}"
    );
}

#[test]
fn a_contact_is_the_same_one_when_the_address_gets_an_owner() {
    let mut s = plain();
    let late = (mac(false, 90), "10.20.0.90");
    // Its side was not seen, so only the address is known.
    let mut v = conn(s.ts(), dev(CAMERA), late, 80, 20);
    v.as_object_mut().unwrap().remove("resp_l2_addr");
    s.say(Format::ZeekConn, v);
    s.pass(HOUR);
    assert!(
        only(&s, "new_contact")
            .summary
            .contains("of no known device")
    );
    s.dhcp(late.0, late.1, "late");
    s.conn(dev(CAMERA), late, 80, 20);
    s.pass(2 * DAY);
    assert_eq!(s.found("new_contact").len(), 1, "{:#?}", s.index);
    // And the other way round: in dispute it is no new destination.
    packet(
        &mut s,
        (mac(false, 91), NAS.1),
        (router(), "203.0.113.9"),
        443,
    );
    let mut v = conn(s.ts(), dev(PC), dev(NAS), 445, 20);
    v.as_object_mut().unwrap().remove("resp_l2_addr");
    s.say(Format::ZeekConn, v);
    s.pass(HOUR);
    assert_eq!(s.found("new_contact").len(), 1, "{:#?}", s.index);
}

#[test]
fn a_source_that_was_away_or_is_new_makes_nothing_new() {
    let mut s = plain();
    // Nothing is heard for nine days, and the engine runs.
    s.pass(9 * DAY);
    let new = (mac(false, 77), "10.20.0.77");
    s.dhcp(new.0, new.1, "came-meanwhile");
    s.conn(new, (router(), "203.0.113.9"), 443, 20);
    s.conn(dev(CAMERA), dev(NAS), 445, 20);
    s.conn(dev(PC), dev(NAS), 8080, 20);
    s.pass(2 * HOUR);
    assert!(s.found("new_contact").is_empty() && s.found("new_service").is_empty());
    s.index.clear();
    // Heard for long enough again, all of it is known.
    days(&mut s, 10);
    s.conn(dev(CAMERA), dev(NAS), 445, 20);
    s.conn(dev(PC), dev(NAS), 8080, 20);
    s.pass(HOUR);
    quiet(&s);
    s.conn(dev(TV), dev(NAS), 445, 20);
    s.pass(HOUR);
    only(&s, "new_contact");
    s.index.clear();
    // Another tool begins, and sees what the first one never did.
    let flow = json!({"timestamp": "2026-12-01T10:00:00.000000+0000", "event_type": "flow",
        "src_ip": TV.1, "src_port": 50000, "dest_ip": PC.1, "dest_port": 22, "proto": "TCP",
        "ether": {"src_macs": [dev(TV).0], "dest_macs": [dev(PC).0]},
        "flow": {"pkts_toserver": 5, "pkts_toclient": 5, "start": "2026-12-01T10:00:00.000000+0000",
            "end": "2026-12-01T10:00:00.000000+0000"},
        "tcp": {"tcp_flags_ts": "1b", "tcp_flags_tc": "1b"}});
    s.say(Format::SuricataEve, flow);
    s.pass(HOUR);
    quiet(&s);
}

#[test]
fn guests_are_in_no_report() {
    let set = Settings {
        guest_networks: vec!["10.40.0.0/16".parse().unwrap()],
        guest_vlans: vec![40],
        ..Settings::default()
    };
    let mut s = home(set);
    let guest = (mac(true, 900), "10.40.0.9");
    let other = (mac(false, 901), "10.40.0.10");
    for _ in 0..4 {
        for (m, ip) in [guest, other] {
            s.dhcp(m, ip, "guest-name");
            s.conn((m, ip), (router(), "203.0.113.9"), 443, 40);
            s.conn((m, ip), dev(NAS), 445, 40);
            s.conn(dev(CAMERA), (m, ip), 80, 40);
            // Seen on this side of the router.
            s.conn(dev(CAMERA), (m, ip), 80, 20);
            s.tls(ip, "guest-site.example");
        }
        s.pass(6 * HOUR);
    }
    s.pass(DAY);
    let t = text(&s);
    for x in [
        "guest-",
        "10.40.",
        &guest.0.to_string(),
        &other.0.to_string(),
    ] {
        assert!(!t.contains(x), "{t}");
    }
    quiet(&s);
}

#[test]
fn what_is_named_later_as_guests_or_deleted_leaves_the_reports() {
    let mut s = plain();
    let g = (mac(false, 70), "10.40.0.9");
    s.dhcp(g.0, g.1, "visitor");
    s.conn(dev(CAMERA), g, 80, 20);
    s.conn(dev(CAMERA), dev(NAS), 445, 20);
    // The camera itself was in that network, too.
    s.conn((dev(CAMERA).0, "10.40.0.77"), dev(TV), 554, 20);
    // The index is away: nothing is stored, and it waits in the files.
    s.work(true);
    let file = |s: &Sim| {
        let f = s.dir.path().join("devices/00005e00000b.json");
        std::fs::read_to_string(f).unwrap()
    };
    assert!(file(&s).contains("10.40.0.9"));
    s.set.guest_networks = vec!["10.40.0.0/16".parse().unwrap()];
    s.restart();
    s.work(true);
    assert!(!file(&s).contains("10.40.0.") && !file(&s).contains(&g.0.to_string()));
    let nas = dev(NAS).0;
    let now = s.now();
    s.b().register().delete(nas, now).unwrap();
    s.work(true);
    assert!(!file(&s).contains(&nas.to_string()));
}

#[test]
fn switched_off_it_only_records() {
    let mut s = Sim::new(Settings {
        reports: false,
        ..Settings::default()
    });
    days(&mut s, 16);
    s.conn(dev(CAMERA), dev(NAS), 445, 20);
    s.pass(DAY);
    quiet(&s);
    let d = json!(s.get(dev(CAMERA).0).unwrap());
    assert!(
        d.get("news").is_none() && !d.to_string().contains("known"),
        "{d}"
    );
    // Switched on later it learns first.
    s.set.reports = true;
    s.restart();
    days(&mut s, 13);
    s.conn(dev(TV), dev(NAS), 445, 20);
    s.pass(HOUR);
    quiet(&s);
}

#[test]
fn a_record_from_before_the_reports_is_read() {
    let mut s = plain();
    s.work(true);
    s.book = None;
    for f in std::fs::read_dir(s.dir.path().join("devices")).unwrap() {
        let p = f.unwrap().path();
        if p.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let mut v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        let o = v.as_object_mut().unwrap();
        for k in ["news", "single", "ears", "full"] {
            o.remove(k);
        }
        for k in ["services", "talks"] {
            for x in o
                .get_mut(k)
                .and_then(|x| x.as_array_mut())
                .into_iter()
                .flatten()
            {
                x.as_object_mut().unwrap().remove("known");
            }
        }
        std::fs::write(p, v.to_string()).unwrap();
    }
    s.restart();
    assert_eq!(s.b().register().devices().count(), 6);
    assert_eq!(s.b().status()["unreadable_files"], 0);
    usual(&mut s);
    s.conn(dev(CAMERA), dev(NAS), 445, 20);
    s.pass(DAY);
    quiet(&s);
}

#[test]
fn a_device_back_after_months_is_learned_again() {
    let mut s = plain();
    let run = |s: &mut Sim, n: u64| {
        for _ in 0..4 * n {
            for x in [NAS, CAMERA, PC] {
                let (m, ip) = dev(x);
                s.dhcp(m, ip, "x");
                s.conn((m, ip), (router(), "203.0.113.7"), 443, 20);
            }
            s.pass(6 * HOUR);
        }
    };
    run(&mut s, 40);
    s.index.clear();
    // Its destinations were forgotten after 30 days, so they are not new.
    s.conn(dev(TV), dev(NAS), 445, 20);
    s.pass(HOUR);
    only(&s, "device_returned");
    s.index.clear();
    // What it offers is not forgotten.
    s.conn(dev(PC), dev(TV), 8009, 20);
    s.pass(HOUR);
    assert_eq!(s.found("new_service").len(), 1);
}

/// Everybody but the television goes on for so many days.
fn without_tv(s: &mut Sim, days: u64) {
    for _ in 0..4 * days {
        for x in [NAS, CAMERA, PC] {
            let (m, ip) = dev(x);
            s.dhcp(m, ip, "x");
            s.conn((m, ip), (router(), "203.0.113.7"), 443, 20);
        }
        // So that what tells of names is heard all the time, too.
        s.tls(PC.1, "pc.example");
        s.pass(6 * HOUR);
    }
}

fn tv_is_back(s: &mut Sim) {
    for _ in 0..3 {
        s.conn(dev(TV), (router(), "203.0.113.7"), 443, 20);
        s.pass(HOUR);
    }
}

#[test]
fn a_device_that_was_away_for_long_is_told_once() {
    for (away, gone, told) in [
        (30, 28, false),
        (30, 31, true),
        (7, 8, true),
        (7, 5, false),
        (0, 40, false),
    ] {
        let mut s = home(Settings {
            back_days: away,
            ..Settings::default()
        });
        without_tv(&mut s, gone);
        s.index.clear();
        tv_is_back(&mut s);
        let what = format!("{away} {gone}: {:#?}", s.index);
        assert_eq!(
            s.found("device_returned").len(),
            usize::from(told),
            "{what}"
        );
        if told {
            let d = only(&s, "device_returned");
            assert_eq!(d.entity, format!("mac:{}", dev(TV).0));
            assert!(d.summary.contains(&format!("{gone} days")), "{}", d.summary);
            assert!(d.summary.contains(TV.1), "{}", d.summary);
            assert!(d.summary.contains("completed TCP connection"));
            assert_eq!((d.observed, d.confidence), (1, Confidence::Low));
        }
        // It goes on, and is told again only after another absence. The phone was
        // away, too, but its address is made up: it was forgotten, and is never
        // back, but new.
        s.index.clear();
        days(&mut s, 3);
        let back = s.found("device_returned");
        assert!(back.is_empty(), "{back:#?}");
    }
}

/// A sensor that was off has not seen that anybody was away.
#[test]
fn a_silent_source_brings_nobody_back() {
    let mut s = plain();
    s.pass(40 * DAY);
    days(&mut s, 3);
    assert!(s.found("device_returned").is_empty(), "{:#?}", s.index);
}

/// A connection is told when it ends. Its device was there all the time.
#[test]
fn a_connection_of_many_weeks_is_no_absence() {
    let mut s = plain();
    tv_is_back(&mut s);
    let mut v = conn(s.ts(), dev(TV), (router(), "203.0.113.7"), 443, 20);
    v["duration"] = (35 * DAY).into();
    without_tv(&mut s, 35);
    s.index.clear();
    s.say(Format::ZeekConn, v);
    s.pass(HOUR);
    quiet(&s);
}

/// A connection as another tool tells it.
fn by_suricata(s: &mut Sim, a: (Mac, &str)) {
    suricata(s, a, "TCP");
}

fn suricata(s: &mut Sim, a: (Mac, &str), proto: &str) {
    let now = tw_time(s.wall());
    let flow = json!({"timestamp": now, "event_type": "flow",
        "src_ip": a.1, "src_port": 50000, "dest_ip": "203.0.113.7", "dest_port": 443, "proto": proto,
        "ether": {"src_macs": [a.0], "dest_macs": [router()]},
        "flow": {"pkts_toserver": 5, "pkts_toclient": 5, "start": now, "end": now},
        "tcp": {"tcp_flags_ts": "1b", "tcp_flags_tc": "1b"}});
    s.say(Format::SuricataEve, flow);
}

/// A new tool, which is still being learned, may be the first to see it, and for
/// days the only one.
#[test]
fn a_new_source_does_not_use_up_that_a_device_is_back() {
    for later in [0, 3] {
        let mut s = plain();
        without_tv(&mut s, 35);
        s.index.clear();
        by_suricata(&mut s, dev(TV));
        s.pass(60);
        quiet(&s);
        without_tv(&mut s, later);
        tv_is_back(&mut s);
        let d = only(&s, "device_returned");
        assert!(d.summary.contains("35 days"), "{}", d.summary);
    }
}

/// It was silent, and tells nothing of who was away. Nobody else can say it then.
#[test]
fn what_only_a_silent_source_knew_was_not_away() {
    let mut s = Sim::new(Settings::default());
    let other = (mac(false, 78), "10.20.0.78");
    for _ in 0..4 * 20 {
        usual(&mut s);
        by_suricata(&mut s, other);
        s.pass(6 * HOUR);
    }
    days(&mut s, 35);
    s.index.clear();
    by_suricata(&mut s, other);
    s.pass(60);
    s.conn(other, (router(), "203.0.113.7"), 443, 20);
    s.pass(HOUR);
    assert!(s.found("device_returned").is_empty(), "{:#?}", s.index);
}

/// The one that was silent is the first to see it, and uses nothing up: the other
/// one listened all the time and knew the device.
#[test]
fn a_silent_source_does_not_hide_a_return_from_the_others() {
    for (forged, proto) in [(false, "TCP"), (true, "TCP"), (false, "UDP")] {
        let mut s = Sim::new(Settings::default());
        for _ in 0..4 * 20 {
            usual(&mut s);
            by_suricata(&mut s, dev(TV));
            s.pass(6 * HOUR);
        }
        for _ in 0..35 {
            without_tv(&mut s, 1);
            if forged {
                packet(&mut s, dev(TV), (router(), "203.0.113.7"), 443);
            }
        }
        s.index.clear();
        suricata(&mut s, dev(TV), proto);
        s.pass(60);
        quiet(&s);
        if proto == "UDP" {
            let (m, ip) = dev(TV);
            s.dhcp(m, ip, "tv");
        } else {
            tv_is_back(&mut s);
        }
        s.pass(HOUR);
        let d = only(&s, "device_returned");
        assert!(d.summary.contains("35 days"), "{}", d.summary);
        assert_eq!(d.summary.contains("in between"), forged, "{}", d.summary);
    }
}

/// A third tool, which has listened all the time and hardly ever sees the television.
struct Third(u64);

impl Third {
    fn sees(&mut self, s: &Sim, a: (Mac, &str), how: &str) {
        let mut v = conn(s.ts(), a, (router(), "203.0.113.7"), 443, 20);
        match how {
            "packet" => {
                v["history"] = "S".into();
                v["conn_state"] = "S0".into();
                v["resp_pkts"] = 0.into();
            }
            "UDP" => {
                v["proto"] = "udp".into();
                v["history"] = "Dd".into();
            }
            _ => {}
        }
        self.0 += 1;
        let e = tw_ingest::read_line(Format::ZeekConn, &v.to_string()).unwrap();
        s.b().see(("third", self.0), &e, s.wall(), s.now());
    }
}

fn without_tv_once(s: &mut Sim) {
    for x in [NAS, CAMERA, PC] {
        let (m, ip) = dev(x);
        s.dhcp(m, ip, "x");
        s.conn((m, ip), (router(), "203.0.113.7"), 443, 20);
    }
}

/// Suricata and Zeek know the television, the third tool does not. Suricata is silent
/// for as long as the television is away.
fn away_with_a_third(third: &mut Third) -> Sim {
    let mut s = Sim::new(Settings::default());
    for _ in 0..4 * 20 {
        usual(&mut s);
        by_suricata(&mut s, dev(TV));
        third.sees(&s, dev(PC), "connection");
        s.pass(6 * HOUR);
    }
    for _ in 0..4 * 35 {
        without_tv_once(&mut s);
        third.sees(&s, dev(PC), "connection");
        s.pass(6 * HOUR);
    }
    s.index.clear();
    s
}

const HOW: [&str; 3] = ["connection", "packet", "UDP"];

fn silent_one_sees(s: &mut Sim, how: &str) {
    match how {
        "connection" => suricata(s, dev(TV), "TCP"),
        "UDP" => suricata(s, dev(TV), "UDP"),
        _ => {
            let now = tw_time(s.wall());
            let flow = json!({"timestamp": now, "event_type": "flow",
                "src_ip": TV.1, "src_port": 50000, "dest_ip": "203.0.113.7", "dest_port": 443, "proto": "TCP",
                "ether": {"src_macs": [dev(TV).0], "dest_macs": [router()]},
                "flow": {"pkts_toserver": 1, "pkts_toclient": 0, "start": now, "end": now},
                "tcp": {"tcp_flags_ts": "02", "tcp_flags_tc": "00"}});
            s.say(Format::SuricataEve, flow);
        }
    }
}

/// The silent one shows it first, then one that did not know it, and only then one
/// that knew it and has listened: that one tells it, whatever the others saw, how
/// often, and over a restart.
#[test]
fn a_source_that_did_not_know_it_does_not_use_up_a_return() {
    for first in HOW {
        for second in HOW {
            let mut third = Third(0);
            let mut s = away_with_a_third(&mut third);
            silent_one_sees(&mut s, first);
            s.pass(60);
            quiet(&s);
            for n in 0..4 {
                third.sees(&s, dev(TV), second);
                s.pass(HOUR);
                assert!(
                    s.found("device_returned").is_empty(),
                    "{first} {second} {n}"
                );
                if n == 1 {
                    s.work(true);
                    s.restart();
                }
            }
            s.conn(dev(TV), (router(), "203.0.113.7"), 443, 20);
            s.pass(HOUR);
            let d = &s.found("device_returned");
            assert_eq!(d.len(), 1, "{first} {second}: {:#?}", s.index);
            assert!(d[0].summary.contains("35 days"), "{}", d[0].summary);
        }
    }
}

/// Nobody who listened knew it. That the others see it, for weeks, says nothing about
/// an absence, and neither does the silent one when it has been heard again for long.
#[test]
fn neither_the_silent_source_nor_a_stranger_tells_it_later() {
    for (days, stranger) in [(1, true), (10, true), (1, false), (10, false)] {
        let mut s = Sim::new(Settings {
            back_days: days,
            ..Settings::default()
        });
        let mut third = Third(0);
        let other = (mac(false, 78), "10.20.0.78");
        for _ in 0..4 * 20 {
            usual(&mut s);
            by_suricata(&mut s, other);
            third.sees(&s, dev(PC), "connection");
            s.pass(6 * HOUR);
        }
        let silent = u64::from(days) + 2;
        for n in 0..4 * (silent + 25) {
            usual(&mut s);
            third.sees(&s, dev(PC), "connection");
            if n >= 4 * silent {
                by_suricata(&mut s, other);
                if stranger {
                    third.sees(&s, other, "connection");
                }
            }
            s.pass(6 * HOUR);
        }
        assert!(
            s.found("device_returned").is_empty(),
            "{days}: {:#?}",
            s.index
        );
    }
}

/// Somebody forges packets while it is away, and the third tool sees only those. So it
/// did not know it from before, either.
#[test]
fn who_knows_it_only_from_forged_packets_did_not_know_it() {
    let mut s = Sim::new(Settings::default());
    let mut third = Third(0);
    let other = (mac(false, 78), "10.20.0.78");
    for _ in 0..4 * 20 {
        usual(&mut s);
        by_suricata(&mut s, other);
        third.sees(&s, dev(PC), "connection");
        s.pass(6 * HOUR);
    }
    for _ in 0..4 * 35 {
        usual(&mut s);
        third.sees(&s, dev(PC), "connection");
        third.sees(&s, other, "packet");
        s.pass(6 * HOUR);
    }
    s.index.clear();
    by_suricata(&mut s, other);
    s.pass(60);
    third.sees(&s, other, "connection");
    s.pass(HOUR);
    assert!(s.found("device_returned").is_empty(), "{:#?}", s.index);
}

/// A tool that is new knows nothing of an absence, so it does not cast doubt on one:
/// whoever has listened for long and never saw the device may tell it.
#[test]
fn a_new_source_casts_no_doubt_on_a_return() {
    let mut s = Sim::new(Settings::default());
    let mut third = Third(0);
    for n in 0..4 * 55 {
        if n < 4 * 20 {
            usual(&mut s);
        } else {
            without_tv_once(&mut s);
        }
        third.sees(&s, dev(PC), "connection");
        s.pass(6 * HOUR);
    }
    s.index.clear();
    by_suricata(&mut s, dev(TV));
    s.pass(60);
    quiet(&s);
    third.sees(&s, dev(TV), "connection");
    s.pass(HOUR);
    let d = only(&s, "device_returned");
    assert!(d.summary.contains("35 days"), "{}", d.summary);
}

fn tls_by_suricata(s: &mut Sim, a: (Mac, &str)) {
    let v = json!({"timestamp": tw_time(s.wall()), "event_type": "tls",
        "src_ip": a.1, "src_port": 50000, "dest_ip": "203.0.113.7", "dest_port": 443, "proto": "TCP",
        "ether": {"src_mac": a.0, "dest_mac": router()},
        "tls": {"sni": "a.example", "version": "TLS 1.3"}});
    s.say(Format::SuricataEve, v);
}

/// Suricata is all there is, with names and connections in one file. While the
/// television is away for 20 days, only one of the two goes on. It keeps its address, or
/// a name would not be laid to it.
fn away_with_one_file(names_go_on: bool) -> Sim {
    let mut s = Sim::new(ten_days());
    for n in 0..4 * 40 {
        let here = n < 4 * 20;
        if n == 4 * 20 - 1 {
            long_lease(&mut s);
        }
        for x in [NAS, CAMERA, PC, TV] {
            if x == TV && !here {
                continue;
            }
            if here || !names_go_on {
                by_suricata(&mut s, dev(x));
            }
            if here || names_go_on {
                tls_by_suricata(&mut s, dev(x));
            }
        }
        s.pass(6 * HOUR);
    }
    s.index.clear();
    s
}

/// That a file was silent about names says nothing about its connections, whichever
/// of the two comes first.
#[test]
fn one_kind_of_line_that_was_silent_does_not_silence_the_other() {
    for names_first in [true, false] {
        let mut s = away_with_one_file(false);
        for names in [names_first, !names_first] {
            if names {
                tls_by_suricata(&mut s, dev(TV));
            } else {
                by_suricata(&mut s, dev(TV));
            }
            s.pass(60);
            s.work(true);
            s.restart();
        }
        s.pass(HOUR);
        by_suricata(&mut s, dev(TV));
        s.pass(HOUR);
        let all = s.found("device_returned");
        assert_eq!(all.len(), 1, "{names_first}: {:#?}", s.index);
        assert!(all[0].summary.contains("20 days"), "{}", all[0].summary);
    }
}

#[test]
fn a_file_that_was_silent_about_connections_tells_nothing_by_one() {
    let mut s = away_with_one_file(true);
    for _ in 0..3 {
        by_suricata(&mut s, dev(TV));
        s.pass(HOUR);
    }
    assert!(s.found("device_returned").is_empty(), "{:#?}", s.index);
}

/// The file knew it by one kind of line only, and has been silent about that. The
/// other kind goes on, but never had anything to do with it.
#[test]
fn who_knew_it_by_another_kind_of_line_did_not_know_it() {
    for by_name in [true, false] {
        let own = if by_name {
            tls_by_suricata
        } else {
            by_suricata
        };
        let other = if by_name {
            by_suricata
        } else {
            tls_by_suricata
        };
        let mut s = Sim::new(ten_days());
        for n in 0..4 * 40 {
            let before = n < 4 * 20;
            if before || by_name {
                by_suricata(&mut s, dev(PC));
            }
            if before || !by_name {
                tls_by_suricata(&mut s, dev(PC));
            }
            if before {
                if by_name {
                    long_lease(&mut s);
                }
                own(&mut s, dev(TV));
                long_lease(&mut s);
            }
            s.pass(6 * HOUR);
        }
        s.index.clear();
        own(&mut s, dev(TV));
        s.pass(60);
        for _ in 0..3 {
            other(&mut s, dev(TV));
            s.pass(HOUR);
        }
        assert!(
            s.found("device_returned").is_empty(),
            "{by_name}: {:#?}",
            s.index
        );
    }
}

/// Files from before it was noted who showed a device first: all of them knew it.
#[test]
fn a_record_from_before_knows_its_sources() {
    let mut third = Third(0);
    let mut s = away_with_a_third(&mut third);
    s.work(true);
    let mut changed = 0;
    let mut dirs = vec![s.dir.path().to_path_buf()];
    while let Some(d) = dirs.pop() {
        for f in std::fs::read_dir(d).unwrap() {
            let f = f.unwrap().path();
            if f.is_dir() {
                dirs.push(f);
                continue;
            }
            // The lock is empty.
            let Ok(mut v) = serde_json::from_slice::<Value>(&std::fs::read(&f).unwrap()) else {
                continue;
            };
            if let Some(n) = v.get_mut("news").and_then(Value::as_object_mut) {
                changed += usize::from(n.remove("first").is_some());
                std::fs::write(&f, v.to_string()).unwrap();
            }
        }
    }
    assert_eq!(changed, 5);
    s.restart();
    silent_one_sees(&mut s, "connection");
    s.pass(60);
    third.sees(&s, dev(TV), "connection");
    s.pass(HOUR);
    quiet(&s);
    s.conn(dev(TV), (router(), "203.0.113.7"), 443, 20);
    s.pass(HOUR);
    let d = only(&s, "device_returned");
    assert!(d.summary.contains("35 days"), "{}", d.summary);
}

/// What was seen a week ago is no news.
#[test]
fn a_return_that_nobody_could_tell_is_forgotten_after_a_week() {
    for (days, told) in [(6, 1), (8, 0)] {
        let mut s = away_with_a_third(&mut Third(0));
        silent_one_sees(&mut s, "connection");
        without_tv(&mut s, days);
        s.index.clear();
        s.conn(dev(TV), (router(), "203.0.113.7"), 443, 20);
        s.pass(HOUR);
        assert_eq!(s.found("device_returned").len(), told, "{days}");
    }
}

/// A line without a hardware address is laid to whoever had the address last. So
/// somebody who takes the address of a device that is away is not its return, and
/// does not hide it.
#[test]
fn who_takes_the_address_of_an_absent_device_is_not_its_return() {
    let mut s = home(ten_days());
    long_lease(&mut s);
    for _ in 0..20 {
        without_tv(&mut s, 1);
        s.tls(TV.1, "tv.example");
    }
    s.pass(HOUR);
    assert!(s.found("device_returned").is_empty(), "{:#?}", s.index);
    s.tls(TV.1, "tv.example");
    s.pass(HOUR);
    assert!(s.found("device_returned").is_empty(), "{:#?}", s.index);
    s.index.clear();
    tv_is_back(&mut s);
    let all = s.found("device_returned");
    assert_eq!(all.len(), 1, "{:#?}", s.index);
    assert!(all[0].summary.contains("20 days"), "{}", all[0].summary);
}

/// As every day: the line about TLS comes before the one about the connection.
#[test]
fn the_name_comes_before_the_connection() {
    let mut s = home(ten_days());
    long_lease(&mut s);
    without_tv(&mut s, 20);
    s.index.clear();
    s.tls(TV.1, "tv.example");
    s.pass(HOUR);
    quiet(&s);
    s.conn(dev(TV), (router(), "203.0.113.7"), 443, 20);
    s.pass(HOUR);
    let d = only(&s, "device_returned");
    assert_eq!(d.weight[0], 1);
    assert!(!d.summary.contains("in between"), "{}", d.summary);
}

/// The television keeps its address for 30 days, also while it is away.
fn long_lease(s: &mut Sim) {
    let (m, ip) = dev(TV);
    let v = json!({"ts": s.ts(), "uids": ["C"], "mac": m, "host_name": "tv",
        "assigned_addr": ip, "requested_addr": ip, "server_addr": "10.20.0.1",
        "lease_time": 2_592_000.0, "msg_types": ["REQUEST", "ACK"]});
    s.say(Format::ZeekDhcp, v);
}

fn ten_days() -> Settings {
    Settings {
        back_days: 10,
        ..Settings::default()
    }
}

/// Packets that anybody can send come first, then a connection: one report, and
/// it says the better of the two. After a day it is no news any more.
#[test]
fn a_connection_makes_the_return_certain() {
    let mut s = plain();
    without_tv(&mut s, 35);
    s.index.clear();
    let (m, ip) = dev(TV);
    s.dhcp(m, ip, "tv");
    s.pass(HOUR);
    let d = only(&s, "device_returned");
    assert_eq!(d.weight[0], 0, "{d:#?}");
    s.conn((m, ip), (router(), "203.0.113.7"), 443, 20);
    s.pass(HOUR);
    let d = only(&s, "device_returned");
    assert_eq!(d.weight[0], 1, "{d:#?}");
    assert!(d.summary.contains("35 days"), "{}", d.summary);
    assert!(!d.summary.contains("in between"), "{}", d.summary);
    s.index.clear();
    for _ in 0..4 {
        s.dhcp(m, ip, "tv");
        s.pass(DAY);
    }
    quiet(&s);
}

fn tw_time(micros: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(micros).unwrap();
    t.strftime("%Y-%m-%dT%H:%M:%S.000000+0000").to_string()
}

/// Killed at any moment, with lines read again: the same reports under the same
/// ids, and none is lost.
#[test]
fn killed_at_any_moment_it_tells_the_same() {
    let story = |s: &mut Sim, step: &mut dyn FnMut(&mut Sim)| {
        let new = (mac(false, 77), "10.20.0.77");
        for i in 0..40u32 {
            match i {
                3 => s.conn(dev(CAMERA), dev(NAS), 445, 20),
                5 => s.conn(new, (router(), "203.0.113.9"), 443, 20),
                9 => s.conn(dev(PC), dev(NAS), 8080, 20),
                12 => s.conn(dev(TV), dev(CAMERA), 554, 20),
                15 => s.conn((mac(false, 66), NAS.1), (router(), "203.0.113.9"), 443, 20),
                _ => s.conn(dev(PC), dev(NAS), 445, 20),
            }
            step(s);
        }
    };
    let ids = |s: &Sim| s.index.keys().cloned().collect::<BTreeSet<_>>();
    let mut whole = plain();
    story(&mut whole, &mut |s| s.pass(300));
    whole.pass(2 * HOUR);
    assert!(whole.index.len() >= 5, "{:#?}", whole.index);
    let mut r = Rng::new(7);
    for _ in 0..12 {
        let mut s = plain();
        let mut from = s.log.len();
        story(&mut s, &mut |s| {
            let (until, end) = (s.log.len(), s.secs + 300);
            match r.range(0, 5) {
                // Before the files, before the index, and before the note.
                0 => {}
                1 => s.work(false),
                2 => {
                    s.work(false);
                    let h = s.b().reports(s.now(), false);
                    s.store(&h);
                }
                _ => {
                    s.secs = end;
                    s.deliver();
                    if s.b().saved_up_to(s.now()) {
                        from = until;
                    }
                    return;
                }
            }
            s.restart();
            for i in from.saturating_sub(5)..until {
                s.read(i);
            }
            s.secs = end;
            s.deliver();
        });
        s.pass(2 * HOUR);
        assert_eq!(ids(&s), ids(&whole));
        for (k, (d, _)) in &s.index {
            assert_eq!(d.observed, whole.index[k].0.observed, "{k:?}");
        }
    }
}

#[test]
fn a_report_is_in_the_file_before_it_is_in_the_index() {
    let mut s = plain();
    s.conn(dev(CAMERA), dev(NAS), 445, 20);
    assert!(s.b().reports(s.now(), true).reports.is_empty());
    s.work(false);
    let h = s.b().reports(s.now(), true);
    assert_eq!(h.reports.len(), 1);
    // Never said to be stored, so it comes again, also after a restart.
    s.restart();
    let h2 = s.b().reports(s.now(), true);
    assert_eq!(h2.reports, h.reports);
    s.b().stored(&h2, s.now());
    assert!(s.b().reports(s.now(), true).reports.is_empty());
    s.work(true);
    s.restart();
    assert!(s.b().reports(s.now(), true).reports.is_empty());
}

#[test]
fn the_list_says_what_is_learned_and_what_has_one_purpose() {
    let mut s = plain();
    let now = s.now();
    s.b().register().single(dev(CAMERA).0, true, now).unwrap();
    s.dhcp(mac(false, 77), "10.20.0.77", "newcomer");
    s.work(true);
    let l = list(s.dir.path(), &s.set, s.wall(), "").unwrap();
    let line = |x: &str| l.lines().find(|l| l.contains(x)).unwrap().to_string();
    assert!(line("\"cam\"").contains("single purpose"), "{l}");
    assert!(line("newcomer").contains("being learned") && !line("\"nas\"").contains("learned"));
}

/// Anything may happen in any order, with a thief who forges packets. Each thing
/// is told once, nothing of a guest is, and nothing that only the thief has
/// shown is told as certain.
#[test]
fn anything_at_all() {
    let seeds: u64 = std::env::var("SEEDS").map_or(6, |s| s.parse().unwrap());
    for seed in 0..seeds {
        let mut r = Rng::new(seed);
        let mut s = home(Settings {
            guest_networks: vec!["10.40.0.0/16".parse().unwrap()],
            guest_vlans: vec![40],
            routers: vec![router()],
            ..Settings::default()
        });
        let own = [NAS, CAMERA, PC, TV].map(dev);
        let mut contacts = BTreeSet::from([(own[2].0, own[0].0)]);
        let mut services = BTreeSet::from([(own[0].0, 445u16)]);
        let mut real = Vec::new();
        let of: std::collections::BTreeMap<Mac, &str> = own.into_iter().collect();
        for _ in 0..150 {
            let a = own[r.range(0, 3) as usize];
            let b = own[r.range(0, 3) as usize];
            let port = [22u16, 80, 445, 8080][r.range(0, 3) as usize];
            match r.range(0, 9) {
                0 | 1 if a != b => {
                    s.conn(a, b, port, 20);
                    contacts.insert((a.0, b.0));
                    services.insert((b.0, port));
                }
                2 => {
                    let m = mac(false, 200 + real.len() as u32);
                    let ip = format!("10.20.1.{}", real.len() + 1);
                    s.dhcp(m, &ip, "real");
                    s.conn((m, &ip), (router(), "203.0.113.9"), 443, 20);
                    real.push(m);
                }
                // The thief: any sender, nobody answers.
                3 => packet(&mut s, (a.0, b.1), (router(), "203.0.113.9"), port),
                4 => packet(&mut s, (a.0, "198.51.100.1"), b, port),
                5 => {
                    let m = mac(r.range(0, 1) == 0, 7000 + r.range(0, 500) as u32);
                    packet(&mut s, (m, a.1), b, port);
                }
                6 => packet(&mut s, a, b, port),
                7 => {
                    let g = (mac(true, 900), "10.40.0.9");
                    s.dhcp(g.0, g.1, "guest-name");
                    s.conn(g, a, port, 40);
                    s.conn(a, g, port, 40);
                    s.tls(g.1, "guest-site.example");
                }
                8 => {
                    s.work(false);
                    let h = s.b().reports(s.now(), false);
                    s.store(&h);
                    s.work(true);
                    s.restart();
                    for i in s.log.len().saturating_sub(20)..s.log.len() {
                        s.read(i);
                    }
                }
                _ => usual(&mut s),
            }
            s.pass(r.range(1, 3000));
        }
        s.pass(DAY);
        let t = text(&s);
        assert!(
            !t.contains("guest-")
                && !t.contains("10.40.")
                && !t.contains(&mac(true, 900).to_string())
        );
        let all = |rule: &str| {
            let mut v = Vec::new();
            for d in s.found(rule) {
                assert!(d.observed <= 20, "all of it is in the values");
                v.extend(d.values.iter().map(|x| (d.entity.clone(), x.clone())));
            }
            v
        };
        let once = |v: &[(String, String)], who: Mac, what: &str| {
            let who = format!("mac:{who}");
            v.iter()
                .filter(|x| x.0 == who && x.1.contains(what))
                .count()
        };
        let v = all("new_contact");
        contacts.remove(&(own[2].0, own[0].0));
        for (a, b) in &contacts {
            assert_eq!(
                once(&v, *a, &format!("{},", of[b])),
                1,
                "seed {seed}: {a} {b} {v:#?}"
            );
        }
        assert_eq!(v.len(), contacts.len(), "seed {seed}: {v:#?} {contacts:#?}");
        let v = all("new_service");
        services.remove(&(own[0].0, 445));
        for (b, port) in &services {
            assert_eq!(
                once(&v, *b, &format!("tcp/{port} at")),
                1,
                "seed {seed}: {v:#?}"
            );
        }
        assert_eq!(v.len(), services.len(), "seed {seed}");
        for m in &real {
            let v: Vec<_> = (s.found("new_device").into_iter())
                .filter(|d| d.weight != [0] && json!(d).to_string().contains(&m.to_string()))
                .collect();
            assert!(
                v.len() == 1
                    || v.is_empty() && s.found("new_device").iter().any(|d| d.observed > 20),
                "seed {seed}: {m} {v:#?}"
            );
        }
        // Whatever rests on forged packets alone says so.
        for d in s.index.values().map(|d| &d.0) {
            let forged = d.rule == "device_conflict" || d.entity == "devices:faint";
            if forged {
                assert!(
                    d.confidence == Confidence::Low && d.summary.contains("forge"),
                    "seed {seed}: {d:#?}"
                );
            }
        }
    }
}
