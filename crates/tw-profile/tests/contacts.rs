//! Who asked whom, and what may be forged.

mod common;
use common::*;
use serde_json::json;
use tw_ingest::{Format, read_line};
use tw_profile::Strength::{Full, Weaker};
use tw_profile::{Contact, Counts, Place, Plan, Settings, Side, Site};

/// Forbids everything, so that whatever is looked at gives a notice.
fn strict() -> Plan {
    let when = |side: &str, with: &str, proto: &str| {
        format!("side = {side:?}, with = {with:?}, proto = {proto:?}")
    };
    let mut rules = vec![];
    for side in ["began", "asked"] {
        for with in ["inside", "outside"] {
            for proto in ["tcp", "udp"] {
                rules.push(rule(
                    &format!("cam-{side}-{with}-{proto}"),
                    "never",
                    &when(side, with, proto),
                    &[],
                ));
            }
        }
    }
    load(vec![file("cam", &rules)], None)
        .unwrap()
        .plan(&device("", &["cam"]))
}

fn one(plan: &Plan, e: &tw_event::Event, side: Side) -> Option<(String, tw_profile::Strength)> {
    let mut all = says(plan, e, side);
    assert!(all.len() < 2, "{all:?}");
    all.pop()
}

#[test]
fn only_a_whole_connection_that_it_began_is_full() {
    let p = strict();
    for (h, want) in [
        (WHOLE, Some(Full)),
        ("ShAdDa", Some(Full)),
        // Both sides are needed: whoever writes the device's address on his packets
        // gets no further than this.
        ("S", Some(Weaker)),
        ("Sr", Some(Weaker)),
        ("Sh", Some(Weaker)),
        ("ShR", Some(Weaker)),
        ("ShA", Some(Weaker)),
        ("ShAD", Some(Weaker)),
        ("SAD", Some(Weaker)),
        ("Shd", Some(Weaker)),
        // Nobody saw who began.
        ("", None),
        ("DadA", None),
        ("hSADd", None),
        ("^ShADad", None),
        ("ShADad^", None),
    ] {
        let e = zeek(DEVICE, INSIDE, "tcp", 22, h);
        assert_eq!(one(&p, &e, Side::Began).map(|n| n.1), want, "{h}");
        // The one that was asked never gets a full one, and none if it did not answer.
        let asked = want.filter(|_| h.contains('h')).map(|_| Weaker);
        let e = zeek(OUTSIDE, DEVICE, "tcp", 22, h);
        assert_eq!(one(&p, &e, Side::Asked).map(|n| n.1), asked, "{h}");
    }
    for (a, b, want) in [
        ("1b", "1b", Some(Full)),
        ("1f", "1a", Some(Full)),
        ("02", "00", Some(Weaker)),
        ("02", "14", Some(Weaker)),
        ("13", "13", Some(Weaker)),
        ("1b", "12", Some(Weaker)),
        ("18", "18", None),
        ("12", "18", None),
        ("00", "00", None),
    ] {
        let e = suricata(DEVICE, INSIDE, "TCP", 22, a, b);
        assert_eq!(one(&p, &e, Side::Began).map(|n| n.1), want, "{a} {b}");
    }
}

#[test]
fn udp_is_never_full() {
    let p = strict();
    for (h, want) in [
        ("D", Some(Weaker)),
        ("Dd", Some(Weaker)),
        ("d", None),
        ("^Dd", None),
        ("", None),
    ] {
        let e = zeek(DEVICE, INSIDE, "udp", 500, h);
        assert_eq!(one(&p, &e, Side::Began).map(|n| n.1), want, "{h}");
    }
    let e = suricata(DEVICE, INSIDE, "UDP", 500, "", "");
    assert_eq!(one(&p, &e, Side::Began).map(|n| n.1), Some(Weaker));
}

#[test]
fn addresses_that_are_the_same() {
    let p = strict();
    let mut n = Counts::default();
    let e = zeek("::ffff:192.0.2.10", "::FFFF:C000:0214", "tcp", 22, WHOLE);
    let c = Contact::read(&e, &site(), &mut n).unwrap();
    assert_eq!(c.peer(Side::Began).to_string(), INSIDE);
    assert_eq!(
        one(&p, &e, Side::Began).unwrap(),
        ("cam-began-inside-tcp".into(), Full)
    );
    // In the owner's file, too.
    let own = rule(
        "own-x",
        "never",
        &format!(
            "{}, addresses = [\"::ffff:192.0.2.20\", \"::ffff:198.51.100.0/120\"]",
            began("anywhere", "22")
        ),
        &["for = { device = \"d\" }", "source = { from = \"owner\" }"],
    );
    let cam = file("cam", &[rule("cam-x", "never", &began("inside", "1"), &[])]);
    let plan = load(vec![cam], Some(&owner(&own)))
        .unwrap()
        .plan(&device("D", &[]));
    assert_eq!(broken(&plan, INSIDE, 22), ["own-x"]);
    assert_eq!(broken(&plan, OUTSIDE, 22), ["own-x"]);
    assert!(broken(&plan, "203.0.113.1", 22).is_empty());
}

#[test]
fn inside_outside_and_what_is_neither() {
    let place = |own: &str, to: &str, site: &Site| {
        let e = zeek(own, to, "tcp", 22, WHOLE);
        Contact::read(&e, site, &mut Counts::default())
            .unwrap()
            .place(Side::Began)
    };
    let s = Site::default();
    let v4 = "10.0.0.5";
    let v6 = "2001:db8:1:2::5";
    for (own, to, want) in [
        (v4, "192.168.7.7", Place::Inside),
        ("::ffff:10.0.0.5", "::ffff:10.0.0.9", Place::Inside),
        (v4, "198.51.100.7", Place::Outside),
        (v4, "100.64.1.1", Place::Unsure),
        (v4, "224.0.0.251", Place::Nobody),
        (v4, "255.255.255.255", Place::Nobody),
        (v4, "0.0.0.0", Place::Nobody),
        (v4, "127.0.0.1", Place::Nobody),
        (v4, v4, Place::Nobody),
        // Addresses of the provider, which nobody writes into the settings.
        (v6, "2001:db8:1:2::9", Place::Inside),
        (v6, "2001:db8:1:3::9", Place::Unsure),
        (v6, "2001:db8:2::9", Place::Outside),
        (v6, "fe80::9", Place::Inside),
        (v6, "fd00::9", Place::Inside),
        (v6, "ff02::fb", Place::Nobody),
    ] {
        assert_eq!(place(own, to, &s), want, "{to}");
    }
    // Without that network in the settings, it is not outside for all that.
    let none = Site { internal: vec![] };
    assert_eq!(place(v4, "10.0.0.9", &none), Place::Unsure);
    assert_eq!(place(v6, "fd00::9", &none), Place::Unsure);
}

#[test]
fn everything_is_counted_once() {
    let p = strict();
    let allowing = load(
        vec![
            file(
                "cam",
                &[rule("cam-no", "never", &began("inside", "22"), &[])],
            ),
            file(
                "nas",
                &[rule("nas-may", "may", &began("inside", "22"), &[])],
            ),
        ],
        Some(&owner(&rule(
            "own-may",
            "may",
            &began("inside", "22"),
            &["for = { device = \"d\" }", "source = { from = \"owner\" }"],
        ))),
    )
    .unwrap();
    let mut n = Counts::default();
    let mut look = |p: &Plan, to: &str, h: &str, own: bool, side| {
        let e = match side {
            Side::Began => zeek(DEVICE, to, "tcp", 22, h),
            Side::Asked => zeek(to, DEVICE, "tcp", 22, h),
        };
        let c = Contact::read(&e, &site(), &mut n).unwrap();
        p.look(&c, side, own, &mut n).len()
    };
    let b = Side::Began;
    assert_eq!(look(&p, INSIDE, WHOLE, true, b), 1);
    assert_eq!(
        look(&p, INSIDE, WHOLE, false, b),
        0,
        "the address may be another's"
    );
    assert_eq!(look(&p, INSIDE, "Dd", true, b), 0);
    assert_eq!(look(&p, "224.0.0.1", "S", true, b), 0);
    assert_eq!(look(&p, OUTSIDE, "S", true, Side::Asked), 0);
    assert_eq!(look(&p, "10.0.0.1", WHOLE, true, b), 0);
    assert_eq!(
        look(
            &allowing.plan(&device("", &["cam", "nas"])),
            INSIDE,
            WHOLE,
            true,
            b
        ),
        0
    );
    assert_eq!(
        look(
            &allowing.plan(&device("d", &["cam"])),
            INSIDE,
            WHOLE,
            true,
            b
        ),
        0
    );
    p.look_at_finding("host_sweep", Place::Inside, true, &mut n);
    p.look_at_finding("host_sweep", Place::Inside, false, &mut n);
    let icmp = r#"{"ts":1.0,"id.orig_h":"192.0.2.10","id.orig_p":8,"id.resp_h":"192.0.2.20","id.resp_p":0,"proto":"icmp"}"#;
    assert!(Contact::read(&read_line(Format::ZeekConn, icmp).unwrap(), &site(), &mut n).is_none());
    let want = Counts {
        contacts: 8,
        other_events: 1,
        looked_at: 10,
        address_not_its_own: 2,
        direction_unknown: 1,
        maybe_a_late_answer: Default::default(),
        no_single_machine: 1,
        not_answered: 1,
        fits: 2,
        allowed_by_other_kind: 1,
        allowed_by_owner: 1,
        noticed: 1,
        place_unsure: 1,
        notices_full: 1,
        notices_weaker: 0,
    };
    assert_eq!(n, want);
}

/// A rule with names is held against records with names, and no other rule is.
#[test]
fn names() {
    let when = |n: &str| format!("{}, names = [{n:?}]", began("outside", "443"));
    let f = file(
        "cam",
        &[
            rule("cam-no-tracker", "never", &when("*.Tracker.example"), &[]),
            rule("cam-no-web", "never", &began("outside", "443"), &[]),
        ],
    );
    let p = load(vec![f], None).unwrap().plan(&device("", &["cam"]));
    let ssl = |name: &str, done: bool| {
        let l = format!(
            r#"{{"ts":1.0,"id.orig_h":"{DEVICE}","id.orig_p":1,"id.resp_h":"{OUTSIDE}","id.resp_p":443,"server_name":"{name}","established":{done}}}"#
        );
        says(&p, &read_line(Format::ZeekSsl, &l).unwrap(), Side::Began)
    };
    assert_eq!(
        ssl("A.TRACKER.Example.", true),
        [("cam-no-tracker".into(), Full)]
    );
    assert_eq!(
        ssl("a.tracker.example", false),
        [("cam-no-tracker".into(), Weaker)]
    );
    assert!(ssl("tracker.example", true).is_empty() && ssl("nottracker.example", true).is_empty());
    assert_eq!(broken(&p, OUTSIDE, 443), ["cam-no-web"]);
}

/// One record can hold several names. Each is judged by itself.
#[test]
fn an_allowed_name_does_not_cover_for_another() {
    let when = |n: &str| format!("{}, names = [{n:?}]", began("outside", "443"));
    let cam = file(
        "cam",
        &[rule("cam-no-bad", "never", &when("*.bad.example"), &[])],
    );
    let nas = file(
        "nas",
        &[
            rule("nas-may-good", "may", &when("*.good.example"), &[]),
            rule("nas-may-x", "may", &when("x.bad.example"), &[]),
        ],
    );
    let own = |n: &str| {
        let more = ["for = { device = \"d\" }", "source = { from = \"owner\" }"];
        owner(&rule("own-may", "may", &when(n), &more))
    };
    let get = |label: &str, own: Option<&str>, names: &[&str]| {
        let p = load(vec![cam.clone(), nas.clone()], own).unwrap();
        let plan = p.plan(&device(label, &["cam", "nas"]));
        let mut e = zeek(DEVICE, OUTSIDE, "tcp", 443, WHOLE);
        e.kind = "ssl".into();
        e.domains = names.iter().map(|n| n.to_string()).collect();
        says(&plan, &e, Side::Began).len()
    };
    let (good, bad, x) = ("a.good.example", "a.bad.example", "x.bad.example");
    for names in [
        &[good, bad][..],
        &[bad, good],
        &[x, bad],
        &[bad, x],
        &[bad, "b.bad.example"],
    ] {
        assert_eq!(get("", None, names), 1, "{names:?}");
    }
    for names in [
        &[][..],
        &[""],
        &[good],
        &[x],
        &[good, x],
        &["else.example", x],
    ] {
        assert_eq!(get("", None, names), 0, "{names:?}");
    }
    // The same for the owner's word.
    let mine = own("a.good.example");
    assert_eq!(get("d", Some(&mine), &[good, bad]), 1);
    let mine = own("*.bad.example");
    assert_eq!(get("d", Some(&mine), &["else.example", bad]), 0);
}

/// One UDP packet or several from the device, and nothing back.
fn one_way(ports: (u16, u16), to: &str, packets: Option<u64>) -> tw_event::Event {
    let mut v = json!({"ts": 1.0, "id.orig_h": DEVICE, "id.orig_p": ports.0,
        "id.resp_h": to, "id.resp_p": ports.1, "proto": "udp", "history": "D"});
    if let Some(n) = packets {
        v["orig_pkts"] = n.into();
    }
    read_line(Format::ZeekConn, &v.to_string()).unwrap()
}

/// Forbids all UDP that the device begins, and says nothing of what it is asked.
fn no_udp() -> tw_profile::Profiles {
    let when = "side = \"began\", with = \"anywhere\", proto = \"udp\"";
    load(
        vec![file("cam", &[rule("cam-no-udp", "never", when, &[])])],
        None,
    )
    .unwrap()
}

/// Strength, and what was counted as late by port.
fn late(
    p: &Plan,
    e: &tw_event::Event,
    side: Side,
) -> (Option<tw_profile::Strength>, Vec<(u16, u64)>) {
    let mut n = Counts::default();
    let c = Contact::read(e, &site(), &mut n).unwrap();
    let out = p.look(&c, side, true, &mut n).first().map(|n| n.strength);
    (out, n.maybe_a_late_answer.into_iter().collect())
}

/// A device chooses the port it sends from. Only what looks just like a late answer
/// is left out, and that is counted.
#[test]
fn the_port_it_sends_from_hides_little() {
    let p = no_udp().plan(&device("", &["cam"]));
    let get = |ports, n| late(&p, &one_way(ports, OUTSIDE, n), Side::Began);
    let judged = (Some(Weaker), vec![]);
    for (ports, port) in [
        ((53, 40_000), 53),
        ((123, 1024), 123),
        ((67, 68), 67),
        ((547, 546), 547),
    ] {
        assert_eq!(get(ports, Some(1)), (None, vec![(port, 1)]), "{ports:?}");
        // A stream, and a count that is not there.
        for n in [Some(0), Some(2), Some(50), None] {
            assert_eq!(get(ports, n), judged, "{ports:?} {n:?}");
        }
    }
    // Other ports, also low ones, and a question from one server to another.
    for ports in [
        (22, 40_000),
        (54, 40_000),
        (1023, 40_000),
        (161, 40_000),
        (40_000, 40_000),
        (123, 123),
        (53, 68),
        (53, 1023),
    ] {
        assert_eq!(get(ports, Some(1)), judged, "{ports:?}");
    }
    // It was answered, so it was a question.
    let answered = |sp: u16| {
        let v = json!({"ts": 1.0, "id.orig_h": DEVICE, "id.orig_p": sp, "id.resp_h": INSIDE,
            "id.resp_p": 40_000, "proto": "udp", "history": "Dd", "orig_pkts": 1});
        late(
            &p,
            &read_line(Format::ZeekConn, &v.to_string()).unwrap(),
            Side::Began,
        )
    };
    assert_eq!(answered(53), judged);
    let suricata = |n: serde_json::Value, back: u64| {
        let v = json!({"timestamp": "2026-12-25T10:00:00.000000+0000", "event_type": "flow",
            "src_ip": DEVICE, "src_port": 53, "dest_ip": INSIDE, "dest_port": 40_000, "proto": "UDP",
            "flow": {"bytes_toserver": 90, "bytes_toclient": back, "pkts_toserver": n}});
        late(
            &p,
            &read_line(Format::SuricataEve, &v.to_string()).unwrap(),
            Side::Began,
        )
    };
    assert_eq!(suricata(json!(1), 0), (None, vec![(53, 1)]));
    for (n, back) in [(json!(1), 90), (json!(2), 0), (json!(null), 0)] {
        assert_eq!(suricata(n, back), judged);
    }
}

#[test]
fn the_ports_of_late_answers_are_a_setting() {
    let when = "side = \"began\", with = \"anywhere\", proto = \"udp\"";
    let files = all(
        vec![file("cam", &[rule("cam-no-udp", "never", when, &[])])],
        "",
    );
    let get = |ports: &[u16], from| {
        let set = Settings {
            late_answers: ports.to_vec(),
            ..Settings::default()
        };
        let p = tw_profile::Profiles::load(&files, None, &set).unwrap();
        late(
            &p.plan(&device("", &["cam"])),
            &one_way((from, 40_000), INSIDE, Some(1)),
            Side::Began,
        )
        .0
    };
    assert_eq!(
        (get(&[], 53), get(&[161], 53), get(&[161], 161)),
        (Some(Weaker), Some(Weaker), None)
    );
}

/// Where the rules say that nobody asks the device, it has nothing to answer.
#[test]
fn a_device_without_the_service_has_no_late_answers() {
    let began = "side = \"began\", with = \"anywhere\", proto = \"udp\"";
    let asked = "side = \"asked\", with = \"outside\", proto = \"udp\", ports = [53]";
    let f = file(
        "cam",
        &[
            rule("cam-no-udp", "never", began, &[]),
            rule("cam-no-dns", "never", asked, &[]),
        ],
    );
    let p = load(vec![f], None).unwrap().plan(&device("", &["cam"]));
    let get = |to, from| late(&p, &one_way((from, 40_000), to, Some(1)), Side::Began).0;
    assert_eq!(get(OUTSIDE, 53), Some(Weaker));
    assert_eq!((get(INSIDE, 53), get(OUTSIDE, 123)), (None, None));
}

/// One packet each to many machines, all of which look like late answers. The rules for
/// one connection leave them out; what the detector for host sweeps makes of them is
/// written in the README, and checked here.
#[test]
fn many_late_answers_are_left_to_the_host_sweep() {
    use tw_rules::{Config, Rules};
    let sweeps = |net: &str, hosts: u64, apart: u64, external: bool| {
        let mut r = Rules::new(Config {
            internal: site().internal,
            host_sweep_external: external,
            ..Config::default()
        });
        let mut found = vec![];
        for n in 0..hosts + 1 {
            // The last one, much later, is only there to let the time pass.
            let t = if n == hosts {
                1_000_000 + hosts * apart
            } else {
                1_000 + n * apart
            };
            let v = json!({"ts": t as f64, "uid": format!("C{n}"), "id.orig_h": DEVICE,
                "id.orig_p": 53, "id.resp_h": format!("{net}.{}", n + 20), "id.resp_p": 40_000,
                "proto": "udp", "history": "D", "orig_pkts": 1});
            let e = read_line(Format::ZeekConn, &v.to_string()).unwrap();
            found.extend(
                r.see(&e, (t * 1_000_000) as i64)
                    .into_iter()
                    .map(|d| d.rule),
            );
        }
        found.contains(&"host_sweep")
    };
    let got = [
        sweeps("192.0.2", 200, 0, false),
        sweeps("192.0.2", 30, 0, false),
        sweeps("192.0.2", 200, 10, false),
        sweeps("198.51.100", 200, 0, false),
        sweeps("198.51.100", 200, 0, true),
    ];
    assert_eq!(got, [true, false, false, false, true]);
}
