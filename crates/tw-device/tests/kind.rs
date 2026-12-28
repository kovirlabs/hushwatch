//! What kind of device it is, as the owner says, and whose an address is for those who
//! judge what a device does. All data is made up.

mod common;

use common::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Instant;
use tw_device::{Book, Order, Request, Settings, User, list, time_of};
use tw_event::Mac;

const OUT: &str = "203.0.113.80";
const GATEWAY: Mac = Mac([0, 0, 0x5e, 0, 0x53, 1]);

fn give(s: &mut Sim, id: &str, order: Order) -> (bool, String) {
    let v = json!({"id": id, "by": "owner", "order": order});
    s.b().ask(serde_json::from_value::<Request>(v).unwrap());
    s.work(false);
    let (d, _) = s.b().done();
    s.b().told(&d);
    (d[0].done, d[0].text.clone())
}

fn kind(mac: Mac, k: Option<&str>) -> Order {
    let kind = k.map(Into::into);
    Order::Kind { mac, kind }
}

#[test]
fn the_owner_sets_changes_and_takes_away_a_kind() {
    let mut s = Sim::new(Settings::default());
    let a = mac(false, 5);
    s.dhcp(a, "10.20.0.5", "camera");
    // What a device calls itself says nothing.
    assert_eq!(s.get(a).unwrap().kind, None);
    let v = s.b().snapshot().unwrap().view(s.wall());
    assert_eq!(v.head["devices"][0]["kind"], Value::Null);
    let kinds = v.head["kinds"].as_array().unwrap();
    assert!(kinds.contains(&json!({"name": "camera", "title": "Camera"})));
    assert_eq!(kinds.len(), 12);

    let version = s.b().version();
    assert!(give(&mut s, "1", kind(a, Some("camera"))).0);
    assert!(s.b().version() > version, "the page is told at once");
    s.restart();
    let d = s.get(a).unwrap();
    // It is no confirmation, and no name.
    assert_eq!(
        (d.kind.as_deref(), d.confirmed, d.label),
        (Some("camera"), None, None)
    );
    // Another name for a kind is kept as the kind itself.
    s.secs += 60;
    assert!(give(&mut s, "2", kind(a, Some(" DVR "))).0);
    assert_eq!(s.get(a).unwrap().kind.as_deref(), Some("recorder"));
    // One that there is not changes nothing, and is not noted.
    let (done, text) = give(&mut s, "3", kind(a, Some("\u{1b}[31mboat")));
    assert!(
        !done && text.contains("there is no kind") && text.contains("camera, "),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'));
    assert_eq!(s.get(a).unwrap().kind.as_deref(), Some("recorder"));
    assert_eq!(
        give(&mut s, "4", kind(mac(false, 9), Some("nas"))).1,
        "no such device"
    );
    s.secs += 60;
    assert!(give(&mut s, "5", kind(a, None)).0);
    s.restart();
    assert_eq!(s.get(a).unwrap().kind, None);
    let v = s.b().snapshot().unwrap().view(s.wall());
    let c = v.devices[0]["changes"].as_array().unwrap();
    let c: Vec<_> = c
        .iter()
        .map(|c| (&c["what"], &c["by"], &c["kind"]))
        .collect();
    let (what, by) = (json!("kind"), json!("owner"));
    let k = [json!("camera"), json!("recorder"), Value::Null];
    assert_eq!(
        c,
        [
            (&what, &by, &k[0]),
            (&what, &by, &k[1]),
            (&what, &by, &k[2])
        ]
    );
    // Not carried out again when it comes again.
    assert!(
        give(&mut s, "1", kind(a, Some("camera")))
            .1
            .contains("already")
    );
    assert_eq!(s.get(a).unwrap().kind, None);
}

#[test]
fn changes_stay_in_order_and_a_deleted_device_takes_its_kind_along() {
    let mut s = Sim::new(Settings::default());
    let a = mac(false, 5);
    s.dhcp(a, "10.20.0.5", "x");
    for (i, o) in [
        Order::Confirm { mac: a, name: None },
        kind(a, Some("thermostat")),
        Order::Single { mac: a, yes: true },
        Order::Delete { mac: a },
    ]
    .into_iter()
    .enumerate()
    {
        s.secs += 60;
        assert!(give(&mut s, &i.to_string(), o).0);
    }
    let v = s.b().snapshot().unwrap().view(s.wall());
    let c = v.head["changes"].as_array().unwrap();
    let what: Vec<_> = c.iter().map(|c| c["what"].as_str().unwrap()).collect();
    assert_eq!(what, ["confirmed", "kind", "single", "deleted"]);
    assert!(c.iter().all(|c| c["mac"].is_null() && c["kind"].is_null()));
    let dir = s.dir.path().join("devices");
    for f in std::fs::read_dir(dir).unwrap() {
        let p = f.unwrap().path();
        let text = std::fs::read_to_string(&p).unwrap_or_default();
        assert!(!text.contains("thermostat"), "{}", p.display());
    }
}

/// Files that the engine wrote before there were kinds (commit 32205ee), with made-up
/// devices.
#[test]
fn a_record_from_before_loads_without_loss() {
    let old = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/before-kinds");
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("devices");
    std::fs::create_dir(&dir).unwrap();
    let mut before = vec![];
    for f in std::fs::read_dir(old).unwrap() {
        let p = f.unwrap().path();
        let name = p.file_name().unwrap().to_owned();
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(dir.join(&name), &text).unwrap();
        before.push((name, serde_json::from_str::<Value>(&text).unwrap()));
    }
    assert_eq!(before.len(), 3);
    let now = Instant::now();
    let open = || Book::open(d.path(), Settings::default(), inside(), now).unwrap();
    let b = open();
    assert_eq!(b.status()["unreadable_files"], 0);
    assert_eq!(b.last_line("dhcp.log"), 3);
    let wall = 1_798_297_400_000_000;
    let a = mac(false, 0x5305);
    assert_eq!(a.to_string(), "00:00:5e:00:53:05");
    let v = json!({"id": "9", "by": "owner", "order": kind(a, Some("plug"))});
    b.ask(serde_json::from_value(v).unwrap());
    b.work(now, wall, now, true);
    assert!(b.done().0[0].done);
    drop(b);
    // Everything that was there is there, and the one new thing.
    for (name, mut old) in before {
        let text = std::fs::read_to_string(dir.join(&name)).unwrap();
        let mut new: Value = serde_json::from_str(&text).unwrap();
        if name == "general.json" {
            // Where an older version finds what it knows, and nothing it does not.
            assert_eq!(new["changes"], old["changes"]);
            assert_eq!(new["kinds"][0]["what"], "kind");
            new.as_object_mut().unwrap().shift_remove("kinds");
        } else if name.to_str().unwrap().contains("5305") {
            assert_eq!(new["kind"], "plug");
            new.as_object_mut().unwrap().shift_remove("kind");
        } else {
            assert!(new.get("kind").is_none(), "{new}");
        }
        // The clock goes on.
        new["watched"] = old["watched"].take();
        old["watched"] = new["watched"].clone();
        assert_eq!(new, old, "{name:?}");
    }
    let d = open().register().get(a).cloned().unwrap();
    assert_eq!(d.label.as_deref(), Some("Hall lamp"));
    assert!(d.single && d.confirmed.is_some());
}

#[test]
fn the_command_shows_it() {
    let mut s = Sim::new(Settings::default());
    let a = mac(false, 5);
    s.dhcp(a, "10.20.0.5", "x");
    give(&mut s, "1", kind(a, Some("nas")));
    let set = Settings::default();
    let text = list(s.dir.path(), &set, s.wall(), "").unwrap();
    assert!(text.contains("  is of the kind nas"), "{text}");
}

fn who(s: &Sim, a: &str) -> String {
    let r = s.b().register();
    match r.user_of(a.parse().unwrap(), None, s.wall()) {
        User::Sure(d) => format!("sure {}", d.mac.0[5]),
        User::Seen(d) => format!("seen {}", d.mac.0[5]),
        User::PassesOn(d) => format!("passes on {}", d.mac.0[5]),
        User::Disputed => "disputed".into(),
        User::Guest => "guest".into(),
        User::Unknown => "unknown".into(),
    }
}

#[test]
fn only_a_given_and_undisputed_address_is_surely_a_devices_own() {
    let set = Settings {
        guest_networks: vec!["10.50.0.0/24".parse().unwrap()],
        routers: vec![GATEWAY],
        ..Settings::default()
    };
    let mut s = Sim::new(set);
    let (a, b, c) = (mac(false, 5), mac(false, 6), mac(false, 7));
    s.dhcp(a, "10.20.0.5", "a");
    s.conn((b, "10.20.0.6"), (a, "10.20.0.5"), 80, 10);
    s.conn((GATEWAY, "10.20.0.9"), (a, "10.20.0.5"), 80, 10);
    assert_eq!(who(&s, "10.20.0.5"), "sure 5");
    assert_eq!(who(&s, "::ffff:10.20.0.5"), "sure 5");
    assert_eq!(who(&s, "10.20.0.6"), "seen 6");
    // What a router of the settings passes on is not its own.
    assert_eq!(who(&s, "10.20.0.9"), "unknown");
    assert_eq!(who(&s, "10.50.0.3"), "guest");
    // Nobody can tell without an IPv6 network of the guests.
    assert_eq!(who(&s, "fd00::5"), "guest");
    assert_eq!(who(&s, OUT), "guest");
    // Somebody else uses it.
    s.conn((c, "10.20.0.5"), (b, "10.20.0.6"), 80, 10);
    assert_eq!(who(&s, "10.20.0.5"), "disputed");
    // Who may be using an address, for saying so.
    let users = |s: &Sim, a: &str| {
        let r = s.b().register();
        let all = r.users_of(a.parse().unwrap(), s.wall());
        all.map(|d| d.mac).collect::<BTreeSet<_>>()
    };
    assert_eq!(users(&s, "::ffff:10.20.0.5"), [a, c].into());
    assert!(users(&s, "10.20.0.77").is_empty());
    // The lease is over.
    s.dhcp(c, "10.20.0.8", "c");
    assert_eq!(who(&s, "10.20.0.8"), "sure 7");
    s.wait(3 * DAY);
    assert_eq!(who(&s, "10.20.0.8"), "unknown");
}

#[test]
fn a_device_that_passes_on_traffic_is_told_apart() {
    let mut s = Sim::new(Settings::default());
    let hub = mac(false, 8);
    s.dhcp(hub, "10.20.0.8", "hub");
    assert_eq!(who(&s, "10.20.0.8"), "sure 8");
    s.conn((hub, "198.51.100.9"), (mac(false, 5), "10.20.0.5"), 80, 10);
    assert_eq!(who(&s, "10.20.0.8"), "passes on 8");
}

#[test]
fn a_time_that_cannot_be_is_now() {
    let v = conn(
        WALL as f64 / 1e6,
        (mac(false, 5), "10.20.0.5"),
        (mac(false, 6), OUT),
        80,
        1,
    );
    let e = tw_ingest::read_line(tw_ingest::Format::ZeekConn, &v.to_string()).unwrap();
    let hour = 3600 * SECOND;
    assert_eq!(time_of(&e, WALL + hour), WALL);
    assert_eq!(time_of(&e, WALL - hour), WALL - hour);
    assert_eq!(time_of(&e, WALL + 24 * 30 * hour), WALL + 24 * 30 * hour);
}

/// Whose an address was at a time that is over, as far as the periods tell.
#[test]
fn who_had_an_address_is_known_for_the_time_that_it_was_theirs() {
    let set = Settings {
        guest_networks: vec!["10.50.0.0/24".parse().unwrap()],
        routers: vec![GATEWAY],
        ..Settings::default()
    };
    let mut s = Sim::new(set);
    let (a, b) = (mac(false, 5), mac(false, 6));
    let had = |s: &Sim, ip: &str, from: i64, to: i64| -> Vec<u8> {
        let r = s.b().register();
        let all = r.had(ip.parse().unwrap(), from, to);
        let mut all: Vec<u8> = all.iter().map(|d| d.0.mac.0[5]).collect();
        all.sort_unstable();
        all
    };
    let hour = 3600 * SECOND;
    let before = s.wall() - hour;
    s.dhcp(a, "10.20.0.5", "a");
    s.wait(3600);
    let first = s.wall();
    // Its lease ends, and two days later another one gets the address.
    s.wait(3 * DAY);
    let gap = s.wall();
    s.dhcp(b, "10.20.0.5", "b");
    s.wait(3600);
    let now = s.wall();
    assert_eq!(had(&s, "10.20.0.5", first, first), [5]);
    assert_eq!(had(&s, "::ffff:10.20.0.5", now, now), [6]);
    // Something that went on all the time was of both.
    assert_eq!(had(&s, "10.20.0.5", first, now), [5, 6]);
    // Nobody is known for the time before and between.
    assert!(had(&s, "10.20.0.5", before, before).is_empty());
    assert!(had(&s, "10.20.0.5", gap - hour, gap - hour).is_empty());
    // While a lease runs that may have been given back, it may be either.
    s.wait(60);
    s.dhcp(a, "10.20.0.5", "a");
    s.wait(60);
    assert_eq!(had(&s, "10.20.0.5", s.wall(), s.wall()), [5, 6]);
    // It says the same as the other question where that has an answer.
    assert_eq!(who(&s, "10.20.0.5"), "disputed");
    // Guests, and what a router of the settings passes on, are nobody's.
    s.conn((GATEWAY, "10.20.0.9"), (a, "10.20.0.5"), 80, 10);
    for ip in ["10.20.0.9", "10.50.0.3", OUT] {
        assert!(had(&s, ip, before, s.wall()).is_empty(), "{ip}");
    }
    // One that is deleted has no past either.
    assert!(give(&mut s, "1", Order::Delete { mac: b }).0);
    assert_eq!(had(&s, "10.20.0.5", now, now), Vec::<u8>::new());
}

/// A public IPv6 address that the settings do not name. The record cannot tell one of the home
/// from one far away, which comes with the hardware address of the router.
#[test]
fn a_public_ipv6_address_may_only_be_that_of_a_stranger_behind_the_router() {
    let (own, far) = ("2001:db8:1::5", "2001:db8:ffff::7");
    let a = mac(false, 5);
    let had = |s: &Sim, ip: &str| -> Vec<(u8, bool)> {
        let r = s.b().register();
        let all = r.had(ip.parse().unwrap(), s.wall(), s.wall());
        all.iter().map(|d| (d.0.mac.0[5], d.1)).collect()
    };
    let mut s = Sim::new(Settings::default());
    s.conn((a, own), (GATEWAY, far), 443, 10);
    assert_eq!(had(&s, own), [(5, false)]);
    assert_eq!(had(&s, far), [(1, false)]);
    for n in 1..100 {
        s.conn(
            (a, own),
            (GATEWAY, &format!("2001:db8:ffff:{n:x}::7")),
            443,
            10,
        );
    }
    // Only after many it is clear that this is a router.
    assert_eq!(had(&s, far), [(1, true)]);
    let guests = Settings {
        guest_networks: vec!["10.50.0.0/24".parse().unwrap()],
        ..Settings::default()
    };
    let mut s = Sim::new(guests);
    s.conn((a, own), (GATEWAY, far), 443, 10);
    assert!(had(&s, own).is_empty());
}

/// There is room for 16 addresses. Whoever used more may have had any other, so nobody else is
/// the only one who can have had it.
#[test]
fn one_that_had_more_addresses_than_are_kept_may_have_had_any() {
    let had = |s: &Sim, ip: &str, from, to| {
        let r = s.b().register();
        let all = r.had(ip.parse().unwrap(), from, to);
        let mut all: Vec<_> = all.iter().map(|d| d.0.mac.0[5]).collect();
        all.sort();
        all
    };
    let (a, b) = (mac(false, 5), mac(false, 6));
    let ip = "10.20.0.5";
    // Its list is full when it takes the address of another one.
    let mut s = Sim::new(Settings::default());
    s.dhcp(b, ip, "b");
    s.wait(60);
    for n in 1..=16 {
        s.dhcp(a, &format!("10.20.1.{n}"), "a");
        s.wait(1);
    }
    let before = s.wall();
    assert_eq!(had(&s, ip, before, before), [6]);
    s.wait(10);
    s.conn((a, ip), (GATEWAY, OUT), 443, 10);
    s.wait(5);
    let t = s.wall();
    assert_eq!(had(&s, ip, t, t), [5, 6]);
    // Where nobody is known, it is not named for that alone. IPv6 addresses change all the
    // time in any home, so nothing is said of these.
    assert!(had(&s, "10.20.0.77", t, t).is_empty());
    s.dhcp(b, "2001:db8:1::5", "b");
    assert_eq!(had(&s, "2001:db8:1::5", t, t), [6]);
    // It is over a day after the last one that found no room.
    s.wait(DAY + 3600);
    s.dhcp(b, ip, "b");
    assert_eq!(had(&s, ip, s.wall(), s.wall()), [6]);
    assert_eq!(had(&s, ip, t, t), [5, 6]);

    // It had the address first, and that made way for later ones.
    let mut s = Sim::new(Settings::default());
    s.dhcp(b, ip, "b");
    s.wait(60);
    let t = s.wall();
    s.conn((a, ip), (GATEWAY, OUT), 443, 10);
    for n in 1..=40 {
        s.dhcp(a, &format!("10.20.1.{n}"), "a");
        s.wait(1);
    }
    assert_eq!(had(&s, ip, t, t), [5, 6]);

    // Limit: many that nobody gave it look like those behind a gateway.
    let mut s = Sim::new(Settings::default());
    s.dhcp(b, ip, "b");
    s.wait(60);
    for n in 1..=16 {
        s.conn((a, &format!("10.20.1.{n}")), (GATEWAY, OUT), 443, 10);
        s.wait(1);
    }
    s.wait(10);
    s.conn((a, ip), (GATEWAY, OUT), 443, 10);
    assert_eq!(had(&s, ip, s.wall(), s.wall()), [6]);
}

/// A visitor who comes every week for years, and gets another address each time.
#[test]
fn whoever_comes_again_and_again_takes_nobody_away() {
    let mut s = Sim::new(Settings::default());
    let (a, b) = (mac(false, 5), mac(false, 6));
    for week in 0..40 {
        s.dhcp(b, "10.20.0.5", "b");
        s.dhcp(a, &format!("10.20.1.{}", week + 1), "a");
        s.wait(7 * DAY);
    }
    s.dhcp(b, "10.20.0.5", "b");
    let t = s.wall();
    let r = s.b().register();
    let all = r.had("10.20.0.5".parse().unwrap(), t - 3_600_000_000, t);
    let all: Vec<_> = all.iter().map(|d| d.0.mac.0[5]).collect();
    assert_eq!(all, [6]);
}

/// A gateway between the networks of a home shows the addresses of them all as its own, and
/// needs no name in the settings. No title in such a home would be left.
#[test]
fn a_gateway_that_nobody_named_takes_nobody_away() {
    for n in [10, 16, 17, 18, 20, 40] {
        let mut s = Sim::new(Settings::default());
        let (gateway, b) = (mac(false, 1), mac(false, 6));
        s.dhcp(b, "10.20.0.5", "b");
        s.wait(60);
        for i in 0..n {
            let from = (gateway, &*format!("10.30.1.{}", i + 1));
            s.conn(from, (b, "10.20.0.5"), 443, 10);
            s.wait(1);
        }
        let t = s.wall();
        s.conn((b, "10.20.0.5"), (gateway, "203.0.113.80"), 443, 10);
        s.wait(5);
        let r = s.b().register();
        let all = r.had("10.20.0.5".parse().unwrap(), t, t);
        let all: Vec<_> = all.iter().map(|d| d.0.mac.0[5]).collect();
        assert_eq!(all, [6], "{n}");
    }
}
