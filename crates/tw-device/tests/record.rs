//! Single cases: routers, guests, limits, crashes and orders.

mod common;
use common::*;
use serde_json::json;
use tw_device::{How, Order, Settings, To, carry_out, list};
use tw_ingest::Format;

const OUT: &str = "203.0.113.9";

fn small() -> Settings {
    Settings {
        devices: 10,
        made_up: 5,
        destinations: 10,
        ..Settings::default()
    }
}

#[test]
fn an_address_is_never_the_identity() {
    let mut s = Sim::new(Settings::default());
    let (a, b, gw) = (mac(false, 5), mac(false, 6), mac(false, 1));
    s.dhcp(a, "10.20.0.5", "first");
    s.conn((a, "10.20.0.5"), (gw, OUT), 443, 20);
    s.tls("10.20.0.5", "a.example");
    s.wait(2 * DAY);
    s.dhcp(b, "10.20.0.5", "second");
    s.tls("10.20.0.5", "b.example");
    s.wait(DAY);
    s.dhcp(a, "10.20.0.5", "first");
    s.tls("10.20.0.5", "c.example");
    let names = |m| {
        let d = s.get(m).unwrap();
        let n = d.talks.iter().filter_map(|t| match &t.to {
            To::Name(n) => Some(n.clone()),
            _ => None,
        });
        n.collect::<Vec<_>>()
    };
    assert_eq!(names(a), ["a.example", "c.example"]);
    assert_eq!(names(b), ["b.example"]);
    // Two periods, with somebody else in between.
    let d = s.get(a).unwrap();
    let given = d.addresses.iter().filter(|x| x.how == How::Given);
    assert_eq!(given.count(), 2);
}

#[test]
fn a_forged_sender_does_not_blind_the_record_of_a_leased_device() {
    let mut s = Sim::new(Settings::default());
    let (cam, gw) = (mac(false, 5), mac(false, 1));
    s.dhcp(cam, "10.20.0.5", "camera");
    // One packet with an address from outside, and then many.
    for i in 1..30 {
        s.conn((cam, &format!("198.51.100.{i}")), (gw, OUT), 443, 20);
    }
    assert!(s.b().register().passes_on(cam));
    s.conn((cam, "10.20.0.5"), (gw, OUT), 443, 20);
    s.tls("10.20.0.5", "new.example");
    let d = s.get(cam).unwrap();
    assert_eq!(d.addresses.len(), 1);
    let own: Vec<_> = d
        .talks
        .iter()
        .filter(|t| t.days.given)
        .map(|t| &t.to)
        .collect();
    assert_eq!(
        own,
        [
            &To::Address(OUT.parse().unwrap()),
            &To::Name("new.example".into())
        ]
    );
}

#[test]
fn a_router_is_known_by_its_many_addresses_too() {
    let (gw, a) = (mac(false, 1), mac(false, 5));
    for v6 in [false, true] {
        let mut s = Sim::new(Settings::default());
        for i in 1..=8 {
            let from = if v6 {
                format!("2001:db8:{i}::1")
            } else {
                format!("10.40.0.{i}")
            };
            let to = if v6 { "2001:db8::5" } else { "10.20.0.5" };
            s.conn((gw, &from), (a, to), 22, 20);
        }
        let r = s.b().register();
        assert!(r.passes_on(gw) && !r.passes_on(a));
        assert_eq!(r.get(a).unwrap().addresses.len(), 1);
    }
    // One network with addresses that change is an ordinary computer.
    let mut s = Sim::new(Settings::default());
    for i in 1..=40 {
        s.conn(
            (a, &format!("2001:db8::{i}")),
            (gw, "2001:db8:9::1"),
            443,
            20,
        );
    }
    let r = s.b().register();
    assert!(!r.passes_on(a));
    assert_eq!(r.get(a).unwrap().addresses.len(), 16);
}

#[test]
fn a_frame_that_nobody_answers_makes_no_device() {
    let mut s = Sim::new(Settings::default());
    let mut v = conn(
        s.ts(),
        (mac(false, 5), "10.20.0.5"),
        (mac(false, 6), "10.20.0.6"),
        22,
        20,
    );
    (v["history"], v["resp_pkts"]) = (json!("S"), json!(0));
    s.say(Format::ZeekConn, v);
    assert!(s.get(mac(false, 5)).is_some_and(|d| d.talks.is_empty()));
    assert!(s.get(mac(false, 6)).is_none());
}

#[test]
fn guests_are_counted_and_not_described() {
    let set = Settings {
        guest_networks: vec!["10.50.0.0/24".parse().unwrap()],
        guest_vlans: vec![50],
        ..Settings::default()
    };
    let mut s = Sim::new(set);
    let gw = mac(false, 1);
    s.conn((mac(false, 5), "10.20.0.5"), (gw, OUT), 443, 20);
    for _ in 0..2 {
        for i in 0..7 {
            let (m, ip) = (mac(true, i), format!("10.50.0.{}", 10 + i));
            s.dhcp(m, &ip, "private-name");
            s.conn((m, &ip), (gw, OUT), 443, 50);
            // The router answers for itself.
            s.conn((m, &ip), (gw, "10.50.0.1"), 53, 50);
            s.tls(&ip, "private.example");
        }
        // Nobody can tell yet whose network this one is in.
        s.say(
            Format::ZeekDhcp,
            json!({"ts": s.ts(), "uids": [], "mac": mac(true, 9), "host_name": "private-name",
                "msg_types": ["DISCOVER"]}),
        );
        s.work(true);
        s.restart();
    }
    let st = s.b().status();
    assert_eq!(
        (&st["guests_today"], &st["devices"], &st["made_up"]),
        (&json!(7), &json!(2), &json!(0))
    );
    assert_eq!(st["without_address"], 2);
    for f in std::fs::read_dir(s.dir.path().join("devices")).unwrap() {
        let p = f.unwrap().path();
        if p.is_file() {
            let t = std::fs::read_to_string(&p).unwrap();
            assert!(!t.contains("private") && !t.contains(&mac(true, 3).to_string()));
        }
    }
    s.wait(DAY);
    s.wait(1);
    let st = s.b().status();
    assert_eq!(
        (&st["guests_today"], &st["guests_the_day_before"]),
        (&json!(0), &json!(7))
    );
}

#[test]
fn made_up_addresses_go_after_a_week_unless_confirmed() {
    let mut s = Sim::new(Settings::default());
    for m in [mac(true, 1), mac(true, 2), mac(false, 3)] {
        s.dhcp(m, "10.20.0.5", "x");
    }
    let confirm = |m| {
        s.b()
            .register()
            .confirm(m, Some("Evan's\u{202e} phone\n"), 0, s.now())
    };
    confirm(mac(true, 2)).unwrap();
    s.wait(6 * DAY);
    assert_eq!(s.b().status()["made_up"], 2);
    // While nothing is read, not being seen says nothing.
    let old = s.now();
    s.secs += 10 * DAY;
    s.b().work(old, s.wall(), s.now(), false);
    assert_eq!(s.b().status()["made_up"], 2);
    s.wait(2 * DAY);
    assert!(s.get(mac(true, 1)).is_none());
    let label = s.get(mac(true, 2)).unwrap().label.unwrap();
    assert!(!label.contains(['\u{202e}', '\n']) && label.starts_with("Evan's"));
    assert!(s.get(mac(false, 3)).is_some());
}

#[test]
fn a_flood_pushes_out_nobody_who_is_known() {
    let mut s = Sim::new(small());
    let (old, sure, brief) = (mac(false, 1), mac(false, 2), mac(false, 3));
    let phone = mac(true, 1);
    for _ in 0..15 {
        s.dhcp(old, "10.20.0.1", "old");
        s.dhcp(phone, "10.20.0.4", "phone");
        s.wait(DAY);
    }
    s.dhcp(sure, "10.20.0.2", "sure");
    s.b().register().confirm(sure, None, 0, s.now()).unwrap();
    s.dhcp(brief, "10.20.0.3", "brief");
    // The known ones are silent, and the flood goes on for longer than a new
    // device keeps its place.
    let mut said = 0;
    for day in 0..5u32 {
        for i in 0..200 {
            s.dhcp(mac(i % 2 == 0, 1000 + day * 1000 + i), "10.20.0.9", "flood");
            said += 1;
        }
        s.wait(DAY + 10);
    }
    for m in [old, sure, phone] {
        assert!(s.get(m).is_some(), "{m}");
    }
    let st = s.b().status();
    assert!(
        st["devices"].as_u64() <= Some(10) && st["made_up"].as_u64() <= Some(5),
        "{st}"
    );
    let refused = st["events_without_room"].as_u64().unwrap();
    let refused = refused + st["events_without_room_made_up"].as_u64().unwrap();
    // Each was refused, or got a place and may have been dropped later.
    let flood = s
        .b()
        .register()
        .devices()
        .filter(|d| d.names[0].text == "flood")
        .count() as u64;
    let dropped = st["dropped"].as_u64().unwrap() - u64::from(s.get(brief).is_none());
    assert_eq!(refused + flood + dropped, said);
    let files = std::fs::read_dir(s.dir.path().join("devices")).unwrap();
    assert!(files.count() <= 15 + 4);
}

#[test]
fn a_device_has_limits_and_a_burst_hides_nothing() {
    let mut s = Sim::new(small());
    let (a, gw) = (mac(false, 5), mac(false, 1));
    s.dhcp(a, "10.20.0.5", "a");
    s.tls("10.20.0.5", "regular.example");
    s.wait(DAY);
    s.dhcp(a, "10.20.0.5", "a");
    s.tls("10.20.0.5", "regular.example");
    s.tls("10.20.0.5", "hide-me.example");
    for i in 0..500 {
        s.tls("10.20.0.5", &format!("n{i}.example"));
        s.dhcp(
            a,
            "10.20.0.5",
            &format!("name {i} {}", "\u{1b}[2J".repeat(50)),
        );
        s.conn(
            (a, "10.20.0.5"),
            (gw, &format!("203.0.113.{}", i % 250)),
            443,
            i % 100 + 1,
        );
    }
    let d = s.get(a).unwrap();
    let has = |n: &str| d.talks.iter().any(|t| t.to == To::Name(n.into()));
    assert!(has("regular.example") && has("hide-me.example"));
    assert_eq!(d.talks.len(), 20);
    assert_eq!(d.not_kept, 492 + 480, "{}", d.not_kept);
    assert_eq!((d.names.len(), d.vlans.len()), (8, 8));
    assert!(
        d.names
            .iter()
            .all(|n| n.text.len() < 80 && !n.text.contains('\u{1b}'))
    );
    // Gone 30 days after the last contact, on disk too.
    s.wait(32 * DAY);
    s.work(true);
    assert!(s.get(a).unwrap().talks.is_empty());
    let text = list(s.dir.path(), &s.set, s.wall(), "10.20.0.5").unwrap();
    assert!(
        !text.contains("example") && text.contains("calls itself \"name 499"),
        "{text}"
    );
}

/// Everything about all devices, but for the engine's own clock.
fn facts(s: &Sim) -> Vec<String> {
    let r = s.b().register();
    let mut v: Vec<String> = r
        .devices()
        .map(|d| {
            let mut d = json!(d);
            let o = d.as_object_mut().unwrap();
            for k in ["watched", "watched_first", "watched_last"] {
                o.remove(k);
            }
            o["news"].as_object_mut().unwrap().remove("since");
            if let Some(p) = o["passing"].as_object_mut() {
                p.remove("watched_last");
            }
            o["vlans"]
                .as_array_mut()
                .unwrap()
                .sort_by_key(|v| v.to_string());
            d.to_string()
        })
        .collect();
    v.sort();
    v
}

/// Lines are read, and at some point the program is gone and starts again with
/// lines it has read before.
#[test]
fn a_crash_loses_nothing_and_counts_nothing_twice() {
    let mut whole = Sim::new(Settings::default());
    let gw = mac(false, 1);
    for i in 0..120u32 {
        let (m, ip) = (
            mac(i % 3 == 0, i % 9 + 10),
            format!("10.20.0.{}", i % 9 + 10),
        );
        match i % 4 {
            0 => whole.dhcp(m, &ip, &format!("n{i}")),
            1 => whole.conn((m, &ip), (gw, &format!("198.51.100.{i}")), 443, 20),
            2 => whole.conn((m, &ip), (mac(false, 50), "10.20.0.50"), 80, 20),
            _ => whole.tls(&ip, &format!("s{i}.example")),
        }
        whole.wait(40);
    }
    for crash in (5..120).step_by(7) {
        let mut s = Sim::new(Settings::default());
        s.log = whole.log.clone();
        // The oldest line that is not in the files is where it reads on. Several
        // files are written at different times.
        let mut from = 0;
        for i in 0..crash {
            s.secs = s.log[i].2;
            s.read(i);
            s.secs += 40;
            s.work(false);
            let t = s.now() - std::time::Duration::from_secs(400);
            if s.b().saved_up_to(t) {
                from = (i + 1).saturating_sub(10);
            }
        }
        s.restart();
        for i in from..s.log.len() {
            s.secs = s.secs.max(s.log[i].2);
            s.read(i);
            s.wait(1);
        }
        for (a, b) in facts(&s).iter().zip(facts(&whole)) {
            assert_eq!(*a, b, "crash at {crash}");
        }
        assert_eq!(facts(&s).len(), facts(&whole).len());
    }
}

#[test]
fn what_is_deleted_does_not_come_back_from_old_lines() {
    let mut s = Sim::new(Settings::default());
    let (a, b) = (mac(false, 5), mac(false, 6));
    s.dhcp(a, "10.20.0.5", "secret");
    s.dhcp(b, "10.20.0.6", "other");
    s.conn((b, "10.20.0.6"), (a, "10.20.0.5"), 22, 20);
    s.work(true);
    std::fs::write(s.dir.path().join("devices/00005e000005.bad"), "secret").unwrap();
    s.dhcp(b, "10.20.0.6", "unsaved");
    s.b().register().delete(a, s.now()).unwrap();
    // As the order does: everything is written with it.
    s.work(true);
    s.restart();
    for i in 0..s.log.len() {
        s.read(i);
    }
    s.work(true);
    assert!(s.get(a).is_none());
    let d = s.get(b).unwrap();
    assert_eq!((d.events, d.names.len()), (3, 2));
    assert!(d.talks.is_empty());
    for f in std::fs::read_dir(s.dir.path().join("devices")).unwrap() {
        let p = f.unwrap().path();
        let t = std::fs::read_to_string(&p).unwrap_or_default();
        assert!(
            !t.contains("secret") && !t.contains(&a.to_string()),
            "{}",
            p.display()
        );
    }
    // When it speaks again it is there again, as new.
    s.dhcp(a, "10.20.0.5", "back");
    assert_eq!(s.get(a).unwrap().events, 1);
}

#[test]
fn orders_work_with_and_without_an_engine() {
    let mut s = Sim::new(Settings::default());
    let a = mac(false, 5);
    s.dhcp(a, "10.20.0.5", "lamp");
    let order = |s: &Sim, o: Order| {
        let (dir, set) = (s.dir.path().to_path_buf(), s.set.clone());
        std::thread::spawn(move || carry_out(&dir, &set, &inside(), &o))
    };
    let confirm = |m, n: &str| Order::Confirm {
        mac: m,
        name: Some(n.into()),
    };
    // The engine runs, and does it when it comes round.
    let t = order(&s, confirm(a, "Hall lamp"));
    while !t.is_finished() {
        s.work(false);
    }
    assert!(t.join().unwrap().unwrap().contains("Hall lamp"));
    assert_eq!(s.get(a).unwrap().label.as_deref(), Some("Hall lamp"));
    let text = list(s.dir.path(), &s.set, s.wall(), "").unwrap();
    assert!(
        text.contains("Hall lamp  confirmed  calls itself \"lamp\""),
        "{text}"
    );
    // Nonsense in the folder harms nobody.
    let orders = s.dir.path().join("devices/orders");
    std::fs::write(orders.join("0.order"), "{}").unwrap();
    s.work(false);
    assert!(!orders.join("0.order").exists());
    // No engine.
    s.book = None;
    let r = order(&s, confirm(mac(false, 77), "x")).join().unwrap();
    assert_eq!(r.unwrap_err(), "no such device");
    order(&s, Order::Delete { mac: a }).join().unwrap().unwrap();
    s.restart();
    assert!(s.get(a).is_none());
    // An order nobody has got to yet is carried out at the next start.
    s.dhcp(a, "10.20.0.5", "lamp");
    s.work(true);
    let o = json!(confirm(a, "Later")).to_string();
    std::fs::write(orders.join("1.order"), o).unwrap();
    s.restart();
    s.work(false);
    s.restart();
    assert_eq!(s.get(a).unwrap().label.as_deref(), Some("Later"));
}

#[test]
fn it_only_suggests_that_two_are_one() {
    let mut s = Sim::new(Settings::default());
    s.dhcp(mac(true, 1), "10.20.0.5", "Tablet");
    s.wait(DAY);
    s.dhcp(mac(true, 2), "10.20.0.6", "tablet");
    for i in 10..16 {
        s.dhcp(mac(true, i), "10.20.0.7", "iPhone");
    }
    s.work(true);
    assert_eq!(s.b().register().devices().count(), 8);
    let text = list(s.dir.path(), &s.set, s.wall(), "").unwrap();
    assert_eq!(text.matches("both call themselves").count(), 1, "{text}");
    assert!(text.contains("one came after the other was gone"));
}

#[test]
fn a_damaged_file_and_a_full_disk() {
    let mut s = Sim::new(Settings::default());
    let (a, b) = (mac(false, 5), mac(false, 6));
    s.dhcp(a, "10.20.0.5", "a");
    s.dhcp(b, "10.20.0.6", "b");
    s.work(true);
    let dir = s.dir.path().join("devices");
    std::fs::write(dir.join("00005e000005.json"), "{").unwrap();
    s.restart();
    assert!(s.get(a).is_none() && s.get(b).is_some());
    assert_eq!(s.b().status()["unreadable_files"], 1);
    // A folder in the way of the file: it cannot be written, and is not
    // taken for saved.
    std::fs::create_dir(dir.join("00005e000006.json.new")).unwrap();
    s.dhcp(b, "10.20.0.6", "c");
    s.work(true);
    assert!(!s.b().saved_up_to(s.now()));
    std::fs::remove_dir(dir.join("00005e000006.json.new")).unwrap();
    s.work(false);
    assert!(s.b().saved_up_to(s.now()));
}
