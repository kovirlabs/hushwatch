//! A forged packet can add a report, never take one away. Each test does
//! something real, after somebody has forged packets to hide it.

mod common;
use common::*;
use serde_json::json;
use std::collections::BTreeSet;
use tw_device::Settings;
use tw_event::Mac;
use tw_ingest::Format;
use tw_testgen::message::Rng;

const HOUR: u64 = 3600;
type Dev = (Mac, &'static str);
type During<'a> = &'a dyn Fn(&mut Sim);

fn dev(n: u32) -> Dev {
    let ip = ["10.20.0.10", "10.20.0.11", "10.20.0.12", "10.20.0.13"];
    (mac(false, n), ip[n as usize - 10])
}
/// All have a fixed address: there is no lease that could help.
const NAS: u32 = 10;
const CAMERA: u32 = 11;
const PC: u32 = 12;
const TV: u32 = 13;

fn thief() -> Mac {
    mac(false, 66)
}
fn router() -> Mac {
    mac(false, 1)
}
fn web() -> (Mac, &'static str) {
    (router(), "203.0.113.7")
}

fn usual(s: &mut Sim) {
    for n in [NAS, CAMERA, PC, TV] {
        s.conn(dev(n), web(), 443, 20);
    }
    s.conn(dev(PC), dev(NAS), 445, 20);
    // Somebody has a lease, so that leases are heard.
    s.dhcp(mac(false, 20), "10.20.0.20", "printer");
}

fn days(s: &mut Sim, n: u64) {
    for _ in 0..4 * n {
        usual(s);
        s.pass(6 * HOUR);
    }
}

/// After the learning, with something that happens in its midst.
fn home(during: impl Fn(&mut Sim)) -> Sim {
    let mut s = Sim::new(Settings::default());
    days(&mut s, 8);
    during(&mut s);
    days(&mut s, 8);
    s.index.clear();
    s
}

/// One packet that nobody answers.
fn lone(s: &mut Sim, a: (Mac, &str), b: (Mac, &str)) {
    let mut v = conn(s.ts(), a, b, 443, 20);
    v["history"] = "S".into();
    v["conn_state"] = "S0".into();
    v["resp_pkts"] = 0.into();
    s.say(Format::ZeekConn, v);
}

/// Packets both ways. One machine can send them all.
fn both_ways(s: &mut Sim, a: (Mac, &str), b: (Mac, &str), port: u16, vlan: u16) {
    let mut v = conn(s.ts(), a, b, port, vlan);
    v["proto"] = "udp".into();
    v["history"] = "Dd".into();
    s.say(Format::ZeekConn, v);
}

/// A real connection of which the tool noted no hardware addresses.
fn without_mac(s: &mut Sim, a: &str, b: &str, port: u16) {
    let mut v = conn(s.ts(), (router(), a), (router(), b), port, 20);
    for k in ["orig_l2_addr", "resp_l2_addr"] {
        v.as_object_mut().unwrap().remove(k);
    }
    s.say(Format::ZeekConn, v);
}

const OUTSIDE: &str = "198.51.100.9";

fn takes(s: &Sim, by: Mac, a: &str) -> bool {
    let all = s.found("device_conflict");
    all.iter().any(|d| {
        d.entity == "devices:address-in-use"
            && (d.evidence.iter()).any(|e| {
                e["address"] == a && (e["device"] == json!(by) || e["before"] == json!(by))
            })
    })
}

fn certain(s: &Sim, by: Mac, a: &str) -> bool {
    s.found("device_conflict").iter().any(|d| {
        (d.evidence.iter())
            .any(|e| e["address"] == a && e["device"] == json!(by) && e["sure"] == true)
    })
}

fn copied(s: &Sim, m: Mac) -> bool {
    let all = s.found("device_conflict");
    let own = all.iter().filter(|d| d.entity == format!("mac:{m}"));
    let mut lines = own.flat_map(|d| &d.values);
    lines.any(|v| v.contains("VLAN 20") && v.contains("VLAN 30") && v.contains("same time"))
}

fn takeover(s: &mut Sim, by: Mac, a: &'static str) {
    s.pass(2 * HOUR);
    s.conn((by, a), web(), 443, 20);
    s.pass(2 * HOUR);
}

/// Somebody uses the hardware address of a device on another network.
fn copy(s: &mut Sim, d: Dev) {
    for i in 0..8 {
        let (ip, vlan) = [(d.1, 20), ("10.30.0.99", 30)][i % 2];
        s.conn((d.0, ip), web(), 443, vlan);
        s.pass(600);
    }
}

#[test]
fn a_thief_who_looks_like_a_router_is_told() {
    // A new one, and one that is known.
    for by in [thief(), dev(TV).0] {
        let mut s = home(|_| ());
        lone(&mut s, (by, OUTSIDE), web());
        takeover(&mut s, by, dev(NAS).1);
        assert!(certain(&s, by, dev(NAS).1), "{:#?}", s.index);
    }
}

#[test]
fn a_copy_of_a_device_that_looks_like_a_router_is_told() {
    let mut s = home(|_| ());
    lone(&mut s, (dev(CAMERA).0, OUTSIDE), web());
    copy(&mut s, dev(CAMERA));
    assert!(copied(&s, dev(CAMERA).0), "{:#?}", s.index);
}

#[test]
fn the_address_of_a_victim_that_looks_like_a_router_is_told() {
    let mut s = home(|_| ());
    lone(&mut s, (dev(NAS).0, OUTSIDE), web());
    takeover(&mut s, thief(), dev(NAS).1);
    assert!(certain(&s, thief(), dev(NAS).1), "{:#?}", s.index);
}

/// While it was learned: one lone packet, or packets both ways, or many.
#[test]
fn what_was_forged_during_the_learning_makes_nobody_a_router() {
    let nothing = |_: &mut Sim| ();
    let once = |s: &mut Sim| lone(s, (dev(CAMERA).0, OUTSIDE), web());
    let both = |s: &mut Sim| both_ways(s, (dev(CAMERA).0, OUTSIDE), web(), 53, 20);
    let often = |s: &mut Sim| {
        for _ in 0..5 {
            both_ways(s, (dev(CAMERA).0, OUTSIDE), web(), 53, 20);
            lone(s, (dev(CAMERA).0, OUTSIDE), web());
            days(s, 1);
        }
    };
    let all: [(&str, During); 4] = [
        ("nothing", &nothing),
        ("once", &once),
        ("both", &both),
        ("often", &often),
    ];
    let mut bad = vec![];
    for (name, f) in all {
        let mut s = home(f);
        // And it goes on.
        lone(&mut s, (dev(CAMERA).0, OUTSIDE), web());
        s.conn(dev(CAMERA), dev(NAS), 445, 20);
        s.conn(dev(PC), dev(CAMERA), 8080, 20);
        s.pass(HOUR);
        let own = format!("mac:{}", dev(CAMERA).0);
        for rule in ["new_contact", "new_service"] {
            if !s.found(rule).iter().any(|d| d.entity == own) {
                bad.push(format!("{name}: {rule}"));
            }
        }
        copy(&mut s, dev(CAMERA));
        if !copied(&s, dev(CAMERA).0) {
            bad.push(format!("{name}: copy"));
        }
        takeover(&mut s, thief(), dev(CAMERA).1);
        if !certain(&s, thief(), dev(CAMERA).1) {
            bad.push(format!("{name}: takeover"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// That it passes on traffic is told again when a connection shows it.
#[test]
fn a_forged_packet_does_not_use_up_that_a_device_begins_to_route() {
    let mut s = home(|_| ());
    lone(&mut s, (dev(PC).0, OUTSIDE), web());
    days(&mut s, 3);
    s.index.clear();
    s.conn((dev(PC).0, OUTSIDE), web(), 443, 20);
    s.pass(HOUR);
    let d = s.found("device_conflict");
    assert!(
        d.iter().any(|d| d.summary.contains("as a router is")),
        "{:#?}",
        s.index
    );
}

/// He uses so many addresses in forged packets that the real one has no room.
#[test]
fn many_weak_takes_leave_room_for_a_real_one() {
    let mut s = home(|s| {
        for i in 0..40 {
            s.conn(
                (mac(false, 300 + i), &format!("10.20.5.{i}")),
                web(),
                443,
                20,
            );
        }
    });
    for i in 0..40 {
        lone(&mut s, (thief(), &format!("10.20.5.{i}")), web());
    }
    s.conn((thief(), dev(NAS).1), web(), 443, 20);
    s.pass(3 * HOUR);
    assert!(takes(&s, thief(), dev(NAS).1), "{:#?}", s.index);
}

#[test]
fn a_connection_within_the_first_minutes_makes_it_certain() {
    let mut s = home(|_| ());
    lone(&mut s, (thief(), dev(NAS).1), web());
    s.pass(60);
    s.conn((thief(), dev(NAS).1), web(), 443, 20);
    s.pass(2 * HOUR);
    assert!(certain(&s, thief(), dev(NAS).1), "{:#?}", s.index);
}

/// Two places at once, forged while that was still normal.
#[test]
fn places_that_were_forged_during_the_learning_are_not_normal() {
    let c = dev(CAMERA);
    let far = (c.0, "10.30.0.99");
    let both = |s: &mut Sim| {
        for i in 0..8 {
            let (a, vlan) = [(c, 20), (far, 30)][i % 2];
            both_ways(s, a, web(), 53, vlan);
            s.pass(600);
        }
    };
    // Here the device itself is where it always is.
    let one = |s: &mut Sim| {
        for _ in 0..4 {
            s.conn(c, web(), 443, 20);
            s.pass(600);
            both_ways(s, far, web(), 53, 30);
            s.pass(600);
        }
    };
    for f in [&both as During, &one] {
        let mut s = home(f);
        copy(&mut s, c);
        assert!(copied(&s, c.0), "{:#?}", s.index);
    }
}

/// A third place that is known hides no second one, and many do not either.
#[test]
fn many_forged_places_do_not_hide_a_real_one() {
    let mut s = home(|_| ());
    let c = dev(CAMERA);
    for i in 0..8 {
        let (ip, vlan) = [(c.1, 20), ("10.30.0.99", 30)][i % 2];
        for v in 100..140 {
            both_ways(&mut s, (c.0, c.1), web(), 53, v);
        }
        s.pass(300);
        s.conn((c.0, ip), web(), 443, vlan);
        s.pass(300);
    }
    s.pass(HOUR);
    let all = s.found("device_conflict");
    let sure: Vec<_> = (all.iter().flat_map(|d| d.values.iter().zip(&d.evidence)))
        .filter(|(v, e)| {
            v.contains("VLAN 30") && e["rests_on"].as_str().unwrap().contains("completed")
        })
        .collect();
    assert!(!sure.is_empty(), "{all:#?}");
}

/// He forged the address for himself before the victim got it.
#[test]
fn an_address_he_once_pretended_to_have_is_not_his() {
    for dhcp in [false, true] {
        let mut s = home(|_| ());
        let new = (mac(false, 80), "10.20.0.80");
        lone(&mut s, (thief(), new.1), web());
        s.pass(2 * HOUR);
        s.conn(new, web(), 443, 20);
        s.pass(2 * HOUR);
        if dhcp {
            // Or an answer of the server, which anybody can send.
            s.dhcp(thief(), new.1, "x");
        }
        s.index.clear();
        takeover(&mut s, thief(), new.1);
        assert!(certain(&s, thief(), new.1), "{dhcp}: {:#?}", s.index);
    }
}

#[test]
fn a_forged_lease_does_not_explain_the_address_of_a_device_in_use() {
    let mut s = home(|_| ());
    s.dhcp(thief(), dev(NAS).1, "x");
    takeover(&mut s, thief(), dev(NAS).1);
    assert!(takes(&s, thief(), dev(NAS).1), "{:#?}", s.index);
}

/// Two forged answers explain a takeover. That the owner goes on using the
/// address does not fit, also if the thief is not seen there again.
#[test]
fn the_owner_who_goes_on_shows_that_a_lease_was_forged() {
    let (nas, a) = dev(NAS);
    for again in [false, true] {
        let mut s = home(|s| s.dhcp(nas, a, "nas"));
        s.dhcp(nas, a, "nas");
        s.pass(60);
        s.dhcp(nas, "10.20.0.77", "nas");
        s.dhcp(thief(), a, "x");
        s.conn((thief(), a), web(), 443, 20);
        // Until it is judged, and the lease explains it.
        s.pass(HOUR);
        assert!(!takes(&s, thief(), a), "{:#?}", s.index);
        s.conn((thief(), a), web(), 443, 20);
        s.pass(60);
        for _ in 0..12 {
            s.conn((nas, a), web(), 443, 20);
            s.pass(60);
            if again {
                s.conn((thief(), a), web(), 443, 20);
            }
        }
        s.pass(2 * HOUR);
        assert!(takes(&s, thief(), a), "{again} {:#?}", s.index);
    }
}

/// A flood in the name of a victim that is switched off must not make the
/// record forget which address it had.
#[test]
fn a_flood_does_not_make_an_address_free() {
    let mut s = home(|_| ());
    s.pass(26 * HOUR);
    for i in 0..60 {
        lone(&mut s, (dev(NAS).0, &format!("10.20.6.{i}")), web());
    }
    // The inputs have to be known again after a day without a line.
    for _ in 0..12 {
        s.conn(dev(PC), web(), 443, 20);
        s.dhcp(mac(false, 20), "10.20.0.20", "printer");
        s.pass(6 * HOUR);
    }
    takeover(&mut s, thief(), dev(NAS).1);
    assert!(takes(&s, thief(), dev(NAS).1), "{:#?}", s.index);
}

/// The tool does not always note hardware addresses. Then a dispute about the
/// address leaves nobody for whom it could be written down.
#[test]
fn a_dispute_does_not_hide_a_contact() {
    let mut s = home(|_| ());
    lone(&mut s, (thief(), dev(CAMERA).1), web());
    lone(&mut s, (thief(), dev(TV).1), web());
    without_mac(&mut s, dev(CAMERA).1, dev(NAS).1, 445);
    without_mac(&mut s, dev(PC).1, dev(TV).1, 8080);
    s.pass(HOUR);
    let to = |rule: &str, m: Mac, a: &str| {
        let all = s.found(rule);
        let own = all.iter().filter(|d| d.entity == format!("mac:{m}"));
        own.flat_map(|d| &d.evidence).any(|e| e["to"] == a)
    };
    assert!(
        to("new_contact", dev(CAMERA).0, dev(NAS).1),
        "{:#?}",
        s.index
    );
    assert!(to("new_service", dev(TV).0, dev(TV).1), "{:#?}", s.index);
}

/// He makes it look as if a known device were at the address of a new one, or
/// as if it were a router: the contact with the new one is still new.
#[test]
fn a_new_destination_is_not_taken_for_a_known_one() {
    let mut s = home(|_| ());
    let new = (mac(false, 80), "10.20.0.80");
    lone(&mut s, (dev(NAS).0, new.1), web());
    s.pass(HOUR);
    s.conn(new, web(), 443, 20);
    without_mac(&mut s, dev(PC).1, new.1, 445);
    s.pass(HOUR);
    let n = s.found("new_contact");
    assert_eq!(n.len(), 1, "{:#?}", s.index);

    let mut s = home(|_| ());
    lone(&mut s, (thief(), OUTSIDE), web());
    s.conn(dev(PC), (thief(), dev(NAS).1), 445, 20);
    s.pass(HOUR);
    assert_eq!(s.found("new_contact").len(), 1, "{:#?}", s.index);
}

/// A name in dispute was told, and three days later there is a new one.
#[test]
fn a_dispute_hides_new_names_for_a_day_at_most() {
    let mut s = Sim::new(Settings::default());
    for _ in 0..64 {
        usual(&mut s);
        s.tls(dev(CAMERA).1, "usual.example");
        s.pass(6 * HOUR);
    }
    s.index.clear();
    let now = s.now();
    s.b().register().single(dev(CAMERA).0, true, now).unwrap();
    for i in 0..4 {
        lone(&mut s, (thief(), dev(CAMERA).1), web());
        s.tls(dev(CAMERA).1, &format!("name-{i}.example"));
        for _ in 0..4 {
            usual(&mut s);
            s.tls(dev(PC).1, "usual.example");
            s.pass(6 * HOUR + 10);
        }
    }
    assert_eq!(s.found("new_destination").len(), 4, "{:#?}", s.index);
}

/// One packet in the name of a device that comes later must not make it known.
#[test]
fn a_device_that_was_forged_during_the_learning_is_new_when_it_comes() {
    let new = (mac(false, 80), "10.20.0.80");
    let mut s = home(|s| lone(s, new, web()));
    s.conn(new, web(), 443, 20);
    s.pass(2 * HOUR);
    let d = s.found("new_device");
    assert_eq!(d.len(), 1, "{:#?}", s.index);
    assert_eq!(d[0].entity, format!("mac:{}", new.0));
}

/// All places for services are taken by forged ones on the same day.
#[test]
fn forged_services_do_not_take_the_place_of_a_real_one() {
    let mut s = home(|_| ());
    for p in 1..90 {
        both_ways(&mut s, dev(PC), dev(NAS), p, 20);
    }
    s.conn(dev(PC), dev(NAS), 8443, 20);
    s.pass(HOUR);
    let all = s.found("new_service");
    let named = all.iter().flat_map(|d| &d.values);
    assert!(
        named.into_iter().any(|v| v.contains("tcp/8443")),
        "{all:#?}"
    );
}

/// With the routers listed, nobody else is taken for one, whatever he sends.
#[test]
fn with_a_list_of_routers_nobody_else_is_one() {
    let set = Settings {
        routers: vec![router()],
        ..Settings::default()
    };
    let mut s = Sim::new(set);
    for _ in 0..64 {
        usual(&mut s);
        // Complete connections, which one machine can also make up.
        s.conn((dev(CAMERA).0, OUTSIDE), web(), 443, 20);
        s.conn((dev(CAMERA).0, "10.20.7.7"), web(), 443, 20);
        s.pass(6 * HOUR);
    }
    s.index.clear();
    s.conn((dev(CAMERA).0, "10.20.7.7"), dev(NAS), 445, 20);
    takeover(&mut s, dev(CAMERA).0, dev(TV).1);
    assert_eq!(s.found("new_contact").len(), 1, "{:#?}", s.index);
    assert!(takes(&s, dev(CAMERA).0, dev(TV).1), "{:#?}", s.index);
}

/// Even whoever makes up whole connections for days hides nothing at the address
/// that the device had before. And two days are not enough for the others.
#[test]
fn made_up_connections_hide_little() {
    let far = "10.20.7.7";
    for n in [2, 5] {
        let mut s = home(|s| {
            for _ in 0..n {
                s.conn((dev(CAMERA).0, OUTSIDE), web(), 443, 20);
                days(s, 1);
            }
        });
        s.conn((dev(CAMERA).0, OUTSIDE), web(), 443, 20);
        s.conn(dev(CAMERA), dev(NAS), 445, 20);
        s.conn((dev(CAMERA).0, far), dev(TV), 445, 20);
        s.pass(HOUR);
        let own = s.found("new_contact");
        assert_eq!(own.len(), 1, "{n}: {:#?}", s.index);
        assert_eq!(own[0].observed, if n == 2 { 2 } else { 1 }, "{n}");
        takeover(&mut s, thief(), dev(CAMERA).1);
        assert!(certain(&s, thief(), dev(CAMERA).1), "{n}: {:#?}", s.index);
        if n == 5 {
            // As soon as the routers are listed, it is none.
            s.set.routers = vec![router()];
            s.work(true);
            s.restart();
            s.conn((dev(CAMERA).0, far), dev(PC), 445, 20);
            s.pass(HOUR);
            assert_eq!(s.found("new_contact")[0].observed, 2);
        }
    }
}

/// While the address of the server was in dispute somebody reached it. That
/// does not make the thief known, who then answers there.
#[test]
fn who_comes_to_a_known_address_is_not_known() {
    let mut s = home(|_| ());
    lone(&mut s, (thief(), dev(NAS).1), web());
    without_mac(&mut s, dev(TV).1, dev(NAS).1, 445);
    s.pass(HOUR);
    assert_eq!(s.found("new_contact")[0].observed, 1);
    s.conn(dev(TV), (thief(), dev(NAS).1), 445, 20);
    s.pass(HOUR);
    assert_eq!(s.found("new_contact")[0].observed, 2, "{:#?}", s.index);
}

/// A router that nobody has listed connects two networks. It makes no noise.
#[test]
fn a_router_that_is_not_listed_is_quiet() {
    let mut s = Sim::new(Settings::default());
    let far = |n: u32| (mac(false, 40 + n), format!("10.30.0.{}", n + 1));
    let day = |s: &mut Sim| {
        for _ in 0..4 {
            usual(s);
            for n in 0..12 {
                let (m, ip) = far(n);
                // Seen on both sides of it.
                s.conn((m, &ip), (router(), dev(NAS).1), 445, 30);
                s.conn((router(), &ip), dev(NAS), 445, 20);
            }
            s.pass(6 * HOUR);
        }
    };
    for _ in 0..16 {
        day(&mut s);
    }
    assert!(
        s.index.values().all(|d| d.0.rule == "devices_learned"),
        "{:#?}",
        s.index
    );
    s.index.clear();
    for _ in 0..5 {
        day(&mut s);
    }
    assert!(s.index.is_empty(), "{:#?}", s.index);
}

/// Whoever wants to use the address of a device that is away could first send
/// lone packets in its name, day by day, so that it never seems to be back.
#[test]
fn forged_packets_do_not_hide_that_a_device_is_back() {
    let sends: [fn(&mut Sim, Dev); 3] = [
        |s, d| lone(s, d, web()),
        |s, d| both_ways(s, d, web(), 53, 20),
        |s, d| s.dhcp(d.0, d.1, "tv"),
    ];
    for forge in sends {
        let mut s = home(|_| ());
        for i in 0..4 * 35 {
            for n in [NAS, CAMERA, PC] {
                s.conn(dev(n), web(), 443, 20);
            }
            s.dhcp(mac(false, 20), "10.20.0.20", "printer");
            if i % 4 == 1 {
                forge(&mut s, dev(TV));
            }
            s.pass(6 * HOUR);
        }
        assert!(s.found("device_returned").is_empty(), "{:#?}", s.index);
        s.conn(dev(TV), web(), 443, 20);
        s.pass(HOUR);
        let all = s.found("device_returned");
        assert_eq!(all.len(), 1, "{:#?}", s.index);
        assert_eq!(all[0].weight[0], 1, "it rests on a connection");
        assert!(all[0].summary.contains("35 days"), "{}", all[0].summary);
        assert!(
            all[0].summary.contains("can be forged"),
            "{}",
            all[0].summary
        );
    }
}

/// What somebody would be told: who, and what about it.
fn told(s: &Sim) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    for d in s.index.values().map(|d| &d.0) {
        for (v, e) in d.values.iter().zip(&d.evidence) {
            all.insert(match d.rule {
                "new_contact" => format!("{} reached {}", d.entity, e["to"]),
                "new_service" => format!("{} offers {}", d.entity, v),
                "device_conflict" if e["address"].is_string() => {
                    format!("{} uses {}", e["device"], e["address"])
                }
                "device_conflict" if v.contains("VLAN 20") && v.contains("VLAN 30") => {
                    format!("{} is copied", d.entity)
                }
                _ => continue,
            });
        }
    }
    all
}

#[derive(Clone, Copy)]
enum Real {
    Usual,
    Contact(u32, u32, u16),
    Unseen(u32, u32, u16),
    Takeover(u32),
    Copy(u32),
}

/// The same days with and without a thief who forges packets, before and after
/// the learning. Whatever is told without them is told with them.
#[test]
fn forged_packets_take_no_report_away() {
    let seeds: u64 = std::env::var("SEEDS").map_or(6, |s| s.parse().unwrap());
    let mut kinds = [0; 4];
    for seed in 0..seeds {
        let mut r = Rng::new(1000 + seed);
        let one = |r: &mut Rng| r.range(10, 13) as u32;
        let story: Vec<(Real, u64)> = (0..25)
            .map(|_| {
                let (a, b) = (one(&mut r), one(&mut r));
                let port = [22u16, 80, 445, 8080][r.range(0, 3) as usize];
                let x = match r.range(0, 9) {
                    0..=2 if a != b => Real::Contact(a, b, port),
                    3 if a != b => Real::Unseen(a, b, port),
                    4 => Real::Takeover(a),
                    5 => Real::Copy(a),
                    _ => Real::Usual,
                };
                (x, r.range(600, 4 * HOUR))
            })
            .collect();
        let run = |forge: bool| {
            let mut r = Rng::new(5000 + seed);
            let mut s = Sim::new(Settings::default());
            let mut bad = |s: &mut Sim| {
                if !forge {
                    return;
                }
                for _ in 0..r.range(0, 4) {
                    let who = [thief(), dev(one(&mut r)).0][r.range(0, 1) as usize];
                    let any = format!("10.20.8.{}", r.range(1, 200));
                    let a = [OUTSIDE, dev(one(&mut r)).1, &any][r.range(0, 2) as usize];
                    let to = [web(), dev(one(&mut r))][r.range(0, 1) as usize];
                    match r.range(0, 3) {
                        0 => both_ways(s, (who, a), to, r.range(1, 60000) as u16, 20),
                        1 => both_ways(s, (who, a), web(), 53, 30),
                        _ => lone(s, (who, a), to),
                    }
                }
            };
            for _ in 0..64 {
                usual(&mut s);
                bad(&mut s);
                s.pass(6 * HOUR);
            }
            for (x, secs) in &story {
                bad(&mut s);
                match *x {
                    Real::Usual => usual(&mut s),
                    Real::Contact(a, b, p) => s.conn(dev(a), dev(b), p, 20),
                    Real::Unseen(a, b, p) => without_mac(&mut s, dev(a).1, dev(b).1, p),
                    Real::Takeover(a) => s.conn((thief(), dev(a).1), web(), 443, 20),
                    Real::Copy(a) => copy(&mut s, dev(a)),
                }
                bad(&mut s);
                s.pass(*secs);
            }
            s.pass(3 * HOUR);
            (told(&s), s)
        };
        let ((clean, _), (forged, s)) = (run(false), run(true));
        for (n, k) in kinds
            .iter_mut()
            .zip(["reached", "offers", "uses", "copied"])
        {
            *n += clean.iter().filter(|x| x.contains(k)).count();
        }
        let gone: Vec<_> = clean.difference(&forged).collect();
        assert!(gone.is_empty(), "seed {seed}: {gone:#?}\n{:#?}", s.index);
    }
    println!("reports without a thief: {kinds:?}");
    assert!(kinds.iter().all(|n| *n > 5), "{kinds:?}");
}
