//! The gate of S1: the same series from the same events, in whatever order and
//! with whatever interruptions they come; and what is not known is not zero.

use serde_json::{Value, json};
use std::path::Path;
use std::time::{Duration, Instant};
use tw_event::{Event, Source};
use tw_ingest::{Format, read_line};
use tw_signal::{Baseline, Book, Feature, Key, Kind, Settings, Site, Store, Witness, list};
use tw_testgen::message::Rng;

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
const DAY: i64 = 24 * HOUR;
/// 2026-06-01T00:00:00Z, a Monday.
const START: i64 = 1_780_272_000 * SECOND;

fn site() -> Site {
    let w = |name: &str, tool| Witness {
        name: name.into(),
        tools: vec![tool],
        silent_secs: 900,
    };
    Site {
        internal: vec!["10.0.0.0/8".parse().unwrap()],
        guests: Default::default(),
        failed_sign_in_groups: vec!["authentication_failed".into()],
        witnesses: vec![
            w("zeek", Source::Zeek),
            w("suricata", Source::Suricata),
            w("wazuh", Source::Wazuh),
        ],
    }
}

fn read(f: Format, v: Value) -> Event {
    read_line(f, &v.to_string()).unwrap()
}

fn secs(t: i64) -> f64 {
    t as f64 / 1e6
}

/// A connection that began at `t` and took `secs` seconds.
fn conn(t: i64, took: f64, src: &str, dst: &str, history: &str) -> Event {
    read(
        Format::ZeekConn,
        json!({"ts": secs(t), "uid": "C", "id.orig_h": src, "id.orig_p": 5000,
            "id.resp_h": dst, "id.resp_p": 443, "proto": "tcp", "duration": took,
            "history": history, "orig_ip_bytes": 100, "resp_ip_bytes": 200}),
    )
}

fn alert(t: i64, agent: &str, user: &str, group: &str) -> Event {
    let when = jiff::Timestamp::from_microsecond(t).unwrap();
    read(
        Format::WazuhAlerts,
        json!({"timestamp": when.to_string(), "agent": {"name": agent},
            "rule": {"id": "1", "groups": [group]}, "data": {"dstuser": user}}),
    )
}

/// The events of each input, each with the name of its source.
type Inputs = Vec<(&'static str, Vec<Event>)>;

fn generated(seed: u64, days: i64) -> Inputs {
    let mut r = Rng::new(seed);
    let n = 2500;
    let at = |r: &mut Rng| START + r.range(0, (days * DAY / 1000) as u64 - 1) as i64 * 1000;
    let inside = |r: &mut Rng| format!("10.0.0.{}", r.range(1, 6));
    let mut conns = vec![];
    let mut dns = vec![];
    let mut tls = vec![];
    let mut alerts = vec![];
    for _ in 0..n {
        let (t, src) = (at(&mut r), inside(&mut r));
        let dst = match r.range(0, 3) {
            0 => inside(&mut r),
            _ => format!("192.0.2.{}", r.range(1, 9)),
        };
        // Some last for days.
        let took: f64 = [0.1, 5.0, 4000.0, 200_000.0][r.range(0, 3) as usize];
        let took = took.min(secs(START + days * DAY - t));
        let h = *r.pick(&[&"ShADadFf", &"S", &"Sr"]);
        let mut e = conn(t, took, &src, &dst, h);
        // More VLANs than are remembered one by one.
        e.link = Some(tw_event::Link {
            vlan: Some(r.range(0, 40) as u16).filter(|v| *v > 0),
            ..Default::default()
        });
        conns.push(e);
        let t = at(&mut r);
        dns.push(read(
            Format::ZeekDns,
            json!({"ts": secs(t), "uid": "C", "id.orig_h": inside(&mut r), "id.orig_p": 5,
                "id.resp_h": "10.0.0.2", "id.resp_p": 53, "proto": "udp", "query": "a.example"}),
        ));
        let when = jiff::Timestamp::from_microsecond(at(&mut r)).unwrap();
        tls.push(read(
            Format::SuricataEve,
            json!({"timestamp": when.to_string(), "event_type": "tls", "src_ip": inside(&mut r),
                "src_port": 5, "dest_ip": inside(&mut r), "dest_port": 443, "proto": "TCP",
                "tls": {"ja4": format!("t13d{}", r.range(1, 4))}}),
        ));
        let t = at(&mut r);
        let group = *r.pick(&[&"authentication_failed", &"x"]);
        let user = format!("user{}", r.range(1, 5));
        alerts.push(alert(t, &format!("pc{}", r.range(1, 3)), &user, group));
    }
    vec![
        ("zeek", conns),
        ("zeek", dns),
        ("suricata", tls),
        ("wazuh", alerts),
    ]
}

fn shuffle(r: &mut Rng, v: &mut [Event]) {
    for i in (1..v.len()).rev() {
        v.swap(i, r.range(0, i as u64) as usize);
    }
}

fn small() -> Settings {
    Settings {
        days: 20,
        pair_days: 9,
        minute_days: 3,
        times: 12,
        ..Settings::default()
    }
}

/// Where the reader is in each input.
type Places = Vec<usize>;

/// Reads like the engine: some lines of one input, then some of another; saves
/// now and then; notes places only when all before them is saved; and is killed
/// at any time, after which it begins at the noted places again.
fn read_with_kills(dir: &Path, set: &Settings, inputs: &Inputs, r: &mut Rng, wall: i64) -> Value {
    let mut now = Instant::now();
    let open = |now| Book::open(dir, set.clone(), site(), now).unwrap();
    let mut b = open(now);
    let mut at: Places = vec![0; inputs.len()];
    let mut noted = at.clone();
    let mut waiting: Option<(Instant, Places)> = None;
    let mut kills = 0;
    while at.iter().zip(inputs).any(|(a, i)| *a < i.1.len()) {
        let i = r.range(0, inputs.len() as u64 - 1) as usize;
        for _ in 0..r.range(1, 900) {
            let Some(e) = inputs[i].1.get(at[i]) else {
                break;
            };
            at[i] += 1;
            let name = format!("input{i}");
            b.see((&name, at[i] as u64), inputs[i].0, e, wall, now);
        }
        now += Duration::from_secs(r.range(0, 90));
        if waiting.is_none() {
            waiting = Some((now, at.clone()));
            now += Duration::from_millis(1);
        }
        b.work(now, false);
        if let Some((t, p)) = waiting.take() {
            if b.saved_up_to(t) {
                noted = p;
            } else {
                waiting = Some((t, p));
            }
        }
        if kills < 25 && r.range(0, 7) == 0 {
            kills += 1;
            drop(b);
            b = open(now);
            at = noted.clone();
            waiting = None;
        }
    }
    assert!(kills > 3, "{kills}");
    b.work(now, true);
    drop(b);
    let b = open(now);
    let s = b.store();
    assert_eq!(s.status()["unreadable_files"], 0);
    s.dump()
}

fn plain(set: &Settings, inputs: &Inputs, wall: impl Fn(&Event) -> i64) -> Store {
    let mut s = Store::new(set.clone(), site());
    let mut all: Vec<(usize, usize, &Event)> = vec![];
    for (i, (_, v)) in inputs.iter().enumerate() {
        all.extend(v.iter().enumerate().map(|(n, e)| (i, n, e)));
    }
    // As it happened: each line is written when the event is over.
    all.sort_by_key(|x| x.2.end_micros.or(x.2.ts_micros));
    let mut lines = vec![0; inputs.len()];
    for (i, _, e) in all {
        lines[i] += 1;
        let name = format!("input{i}");
        s.see((&name, lines[i]), inputs[i].0, e, wall(e), Instant::now());
    }
    s
}

/// The first difference between two dumps.
fn difference(a: &Value, b: &Value) -> String {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) if x.keys().eq(y.keys()) => {
            let k = x.keys().find(|k| x[*k] != y[*k]).unwrap();
            format!("{k}: {}", difference(&x[k], &y[k]))
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            let i = (0..x.len()).find(|i| x[*i] != y[*i]).unwrap();
            format!("{i}: {}", difference(&x[i], &y[i]))
        }
        (Value::Object(x), Value::Object(y)) => {
            format!("{:?} and {:?}", x.keys(), y.keys())
        }
        _ => format!("{a} and {b}"),
    }
}

/// What a right clock shows when a line is written.
fn live(e: &Event) -> i64 {
    e.end_micros.or(e.ts_micros).unwrap()
}

#[test]
fn the_same_series_in_any_order() {
    for seed in 1..=40 {
        let mut inputs = generated(seed, 35);
        let want = plain(&small(), &inputs, live).dump();
        assert!(want.to_string().len() > 10_000);
        let mut r = Rng::new(seed + 1000);
        for (_, v) in &mut inputs {
            shuffle(&mut r, v);
        }
        let mut s = Store::new(small(), site());
        let mut at = [0; 4];
        while let Some(i) = (0..4).find(|i| at[*i] < inputs[*i].1.len()) {
            let i = Some(r.range(0, 3) as usize)
                .filter(|j| at[*j] < inputs[*j].1.len())
                .unwrap_or(i);
            let e = &inputs[i].1[at[i]];
            at[i] += 1;
            let line = (["a", "b", "c", "d"][i], at[i] as u64);
            s.see(line, inputs[i].0, e, START + 50 * DAY, Instant::now());
        }
        let got = s.dump();
        assert!(got == want, "seed {seed}: {}", difference(&want, &got));
    }
}

#[test]
fn the_same_series_with_any_interruption() {
    for seed in 1..=2 {
        let set = small();
        let mut inputs = generated(seed, 35);
        let live = plain(&set, &inputs, live);
        let want = live.dump();
        let mut r = Rng::new(seed + 1000);
        // Days later, each input in some other order.
        for (_, v) in &mut inputs {
            shuffle(&mut r, v);
        }
        let d = tempfile::tempdir().unwrap();
        let wall = START + 50 * DAY;
        let got = read_with_kills(d.path(), &set, &inputs, &mut r, wall);
        assert!(got == want, "seed {seed}: {}", difference(&want, &got));
        // The same numbers come out, too.
        let again = Book::open(d.path(), set, site(), Instant::now()).unwrap();
        let again = again.store();
        for k in live.keys() {
            for f in k.kind().features() {
                assert_eq!(live.hours(&k, *f), again.hours(&k, *f), "{k}");
                assert_eq!(live.minutes(&k, *f), again.minutes(&k, *f), "{k}");
            }
            assert_eq!(live.gaps(&k), again.gaps(&k), "{k}");
        }
    }
}

#[test]
fn every_event_is_counted_where_it_belongs() {
    let set = Settings::default();
    let inputs = generated(77, 5);
    let s = plain(&set, &inputs, |_| START + 9 * DAY);
    let host: std::net::IpAddr = "10.0.0.3".parse().unwrap();
    let mine = |e: &&Event| e.flow.is_some_and(|f| f.src_ip == host);
    let want = inputs[0].1.iter().filter(mine).count() as u64;
    let last = s.latest().unwrap() / HOUR * HOUR;
    let done = |e: &&Event| e.ts_micros.unwrap() < last;
    let whole = inputs[0].1.iter().filter(mine).filter(done).count() as u64;
    assert!(whole <= want && whole > 100);
    let by_hour = s.hours(&Key::Host(host), Feature::Connections).unwrap();
    // Quiet hours are unknown here: the sources are heard too seldom.
    let sparse: u64 = by_hour.values.iter().flatten().sum();
    assert!(sparse <= whole);
    let all: u64 = s
        .dump()
        .as_object()
        .unwrap()
        .values()
        .flat_map(|d| d["all"].as_array().unwrap().clone())
        .filter(|r| r[0] == "host 10.0.0.3")
        .flat_map(|r| {
            let h: Vec<u64> = serde_json::from_value(r[3].clone()).unwrap();
            h.chunks(11).map(|c| c[1]).collect::<Vec<_>>()
        })
        .sum();
    assert_eq!(all, want);
}

/// A sensor that says every minute that it sees something.
fn alive(s: &mut Store, line: &mut u64, from: i64, to: i64) {
    let mut t = from;
    while t < to {
        *line += 1;
        s.said(("stats", *line), "zeek", (t, Some(100)), t, Instant::now());
        t += 60 * SECOND;
    }
}

fn host() -> Key {
    Key::Host("10.0.0.1".parse().unwrap())
}

#[test]
fn a_stopped_source_is_unknown_and_a_quiet_one_is_zero() {
    let mut s = Store::new(Settings::default(), site());
    let mut n = 0;
    let c = |t| conn(t, 0.1, "10.0.0.1", "192.0.2.1", "ShADad");
    let now = Instant::now();
    alive(&mut s, &mut n, START, START + 3 * HOUR);
    s.see(("conn", 1), "zeek", &c(START + 60 * SECOND), START, now);
    // Off from hour 3 to hour 5.5.
    alive(
        &mut s,
        &mut n,
        START + 5 * HOUR + HOUR / 2,
        START + 9 * HOUR,
    );
    let t = START + 7 * HOUR + 60 * SECOND;
    s.see(("conn", 2), "zeek", &c(t), t, now);
    let v = s.hours(&host(), Feature::Connections).unwrap().values;
    let (z, one) = (Some(0), Some(1));
    // The third hour ends with it still working; the ninth is not over.
    assert_eq!(v[..], [one, z, z, None, None, None, z, one][..]);
    let v = s.minutes(&host(), Feature::Connections).unwrap();
    assert_eq!(v.values[0..3], [z, one, z]);
    assert_eq!(v.values[4 * 60], None);
    // The gap over the unknown time is no gap.
    let pair = Key::Pair("10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap());
    assert_eq!(s.times(&pair).len(), 2);
    assert_eq!(s.gaps(&pair), []);
    s.see(("conn", 3), "zeek", &c(t + 90 * SECOND), t, now);
    assert_eq!(s.gaps(&pair), [(t + 90 * SECOND, 90.0)]);
}

#[test]
fn a_deaf_sensor_is_not_a_quiet_network() {
    let mut s = Store::new(Settings::default(), site());
    let mut n = 0;
    let now = Instant::now();
    alive(&mut s, &mut n, START, START + HOUR + 60 * SECOND);
    let c = conn(START, 0.1, "10.0.0.1", "192.0.2.1", "ShADad");
    s.see(("conn", 1), "zeek", &c, START, now);
    // It runs, but the cable is out.
    for m in 1..120 {
        let t = START + HOUR + m * 60 * SECOND;
        s.said(("stats", n + m as u64), "zeek", (t, Some(0)), t, now);
    }
    alive(&mut s, &mut (n + 200), START + 3 * HOUR, START + 5 * HOUR);
    let v = s.hours(&host(), Feature::Connections).unwrap().values;
    assert_eq!(v[..], [Some(1), None, None, Some(0)][..]);
    let v = s
        .hours(&Key::Sensor("zeek".into()), Feature::Packets)
        .unwrap();
    assert_eq!(
        v.values[..],
        [Some(6000), Some(100), Some(0), Some(6000)][..]
    );
}

#[test]
fn forged_times_do_no_harm() {
    let mut s = Store::new(Settings::default(), site());
    let now = Instant::now();
    let c = |t| conn(t, 0.1, "10.0.0.1", "192.0.2.1", "ShADad");
    let wall = START + 100 * DAY;
    s.see(("a", 1), "zeek", &c(wall), wall, now);
    let before = s.dump();
    for (i, t) in [
        wall + 301 * SECOND,
        wall + 4000 * DAY,
        wall - 90 * DAY,
        0,
        -5 * DAY,
    ]
    .into_iter()
    .enumerate()
    {
        s.see(("a", 2 + i as u64), "zeek", &c(t), wall, now);
    }
    assert_eq!(s.dump(), before);
    let v = s.status();
    assert_eq!((&v["clock_ahead"], &v["too_old"]), (&json!(2), &json!(3)));
    // One that claims to have lasted into the far future.
    s.see(
        ("a", 9),
        "zeek",
        &conn(wall, 1e9, "10.0.0.1", "192.0.2.1", "S"),
        wall,
        now,
    );
    // The one before it took a tenth of a second.
    assert_eq!(s.latest(), Some(wall + SECOND / 10));
}

/// Settled ones for ten days, then a flood of invented ones on one more.
fn flooded(strong: bool, first: bool) -> Store {
    let set = Settings {
        hosts: 20,
        pairs: 40,
        ..Settings::default()
    };
    let mut s = Store::new(set, site());
    let now = Instant::now();
    let mut n = 0;
    let mut see = |s: &mut Store, t: i64, src: &str, dst: &str, h: &str| {
        n += 1;
        s.see(("a", n), "zeek", &conn(t, 0.1, src, dst, h), t, now);
    };
    for d in 0..10 {
        for h in 1..=8 {
            let src = format!("10.0.0.{h}");
            see(&mut s, START + d * DAY + h, &src, "192.0.2.1", "ShADad");
        }
    }
    let t = START + 10 * DAY;
    let flood = |s: &mut Store, see: &mut dyn FnMut(&mut Store, i64, &str, &str, &str)| {
        for i in 0..3000 {
            let src = format!("10.7.{}.{}", i / 250, i % 250 + 1);
            let dst = format!("198.51.{}.{}", i / 250, i % 250 + 1);
            let h = if strong { "ShADad" } else { "S" };
            see(s, t, &src, &dst, h);
            // And one of the settled ones asks them all.
            see(s, t, "10.0.0.1", &dst, h);
        }
    };
    if first {
        flood(&mut s, &mut see);
    }
    for h in 1..=8 {
        let src = format!("10.0.0.{h}");
        see(&mut s, t + HOUR, &src, "192.0.2.1", "ShADad");
    }
    if !first {
        flood(&mut s, &mut see);
    }
    // A new device that is really there.
    see(&mut s, t + HOUR, "10.0.0.99", "192.0.2.1", "ShADad");
    s
}

#[test]
fn a_flood_pushes_out_nobody_who_was_there_before() {
    for (strong, first) in [(false, false), (false, true), (true, false), (true, true)] {
        let s = flooded(strong, first);
        let d = s.dump();
        let last = d.as_object().unwrap().values().next_back().unwrap()["all"].clone();
        let names: Vec<&str> = last
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r[0].as_str().unwrap())
            .collect();
        for h in 1..=8 {
            let host = format!("host 10.0.0.{h}");
            assert!(names.contains(&host.as_str()), "{strong} {first} {h}");
            let pair = format!("pair 10.0.0.{h} > 192.0.2.1");
            assert!(names.contains(&pair.as_str()), "{strong} {first} {h}");
        }
        // Against connections that were only pretended, a new one finds a place
        // too. Against real ones it may not.
        if !strong {
            assert!(names.contains(&"host 10.0.0.99"), "{first}");
        }
        let count = |k: &str| names.iter().filter(|n| n.starts_with(k)).count();
        assert!(count("host ") <= 20 && count("pair ") <= 40);
        let v = s.status();
        assert!(v["kinds"]["host"]["events_without_room"].as_u64().unwrap() > 1000);
        // What may have been turned away is not said to have been quiet.
        let late = Key::Host("10.0.0.99".parse().unwrap());
        if let Some(h) = s.hours(&late, Feature::Connections) {
            let whole = strong || !first;
            assert!(whole || h.values.iter().all(Option::is_none), "{h:?}");
        }
        assert!(s.keys().iter().any(|k| k.kind() == Kind::Pair));
    }
}

/// One event of each of `who` in the middle of day `d`: its last number, and
/// whether it was answered.
fn day_of(s: &mut Store, n: &mut u64, d: i64, who: &[(u32, bool)]) {
    alive(
        s,
        &mut (d as u64 * 10_000),
        START + d * DAY,
        START + (d + 1) * DAY,
    );
    let t = START + d * DAY + 12 * HOUR;
    for (h, strong) in who {
        *n += 1;
        let h = format!("10.0.0.{h}");
        let e = conn(
            t,
            0.1,
            &h,
            "192.0.2.1",
            if *strong { "ShADad" } else { "S" },
        );
        s.see(("day", *n), "zeek", &e, t, Instant::now());
    }
}

/// What is known of a device at noon of the first days.
fn noons(s: &Store, h: u32) -> Vec<Option<u64>> {
    let k = Key::Host(format!("10.0.0.{h}").parse().unwrap());
    let v = s.hours(&k, Feature::Connections).unwrap();
    let noon = |t: i64| (t - START) % DAY == 12 * HOUR;
    v.iter().filter(|x| noon(x.0)).map(|x| x.1).collect()
}

#[test]
fn who_may_have_been_turned_away_is_not_said_to_have_been_quiet() {
    let set = Settings {
        hosts: 4,
        ..Settings::default()
    };
    let mut s = Store::new(set, site());
    let mut n = 0;
    let three = [(1, true), (2, true), (3, true)];
    let with = |more: &[(u32, bool)]| [&three[..], more].concat();
    day_of(&mut s, &mut n, 0, &with(&[(4, true)]));
    day_of(&mut s, &mut n, 1, &with(&[(5, true)]));
    // No place for 5, which is known as long as 4 but proves nothing today.
    day_of(&mut s, &mut n, 2, &with(&[(4, true), (5, false)]));
    // 7 makes way for 8, which was turned away before it proved anything.
    day_of(
        &mut s,
        &mut n,
        3,
        &with(&[(7, false), (8, false), (8, true)]),
    );
    day_of(&mut s, &mut n, 4, &with(&[]));
    let (z, one) = (Some(0), Some(1));
    assert_eq!(noons(&s, 1), [one; 5]);
    // On day 1 everybody had a place, so 4 really was quiet.
    assert_eq!(noons(&s, 4), [one, z, one, z, z]);
    assert_eq!(noons(&s, 5), [one, None, z, z]);
    assert_eq!(noons(&s, 8), [None, z]);
}

#[test]
fn one_device_does_not_take_the_places_of_all_pairs() {
    let set = Settings {
        pairs: 40,
        ..Settings::default()
    };
    let mut s = Store::new(set, site());
    let mut see = |n: u64, src: &str, dst: &str| {
        let e = conn(START, 0.1, src, dst, "ShADad");
        s.see(("a", n), "zeek", &e, START, Instant::now());
    };
    for i in 1..=200 {
        see(i, "10.0.0.1", &format!("192.0.2.{i}"));
    }
    see(201, "10.0.0.2", "192.0.2.1");
    let of = |a: &str| {
        s.keys()
            .iter()
            .filter(|k| k.to_string().starts_with(a))
            .count()
    };
    assert_eq!((of("pair 10.0.0.1 "), of("pair 10.0.0.2 ")), (10, 1));
    assert_eq!(s.status()["kinds"]["pair"]["events_without_room"], 190);
}

#[test]
fn the_latest_times_are_kept_and_no_gap_is_made_up() {
    let mut s = Store::new(small(), site());
    alive(&mut s, &mut 0, START, START + 2 * DAY);
    let first = START + DAY - 60 * SECOND;
    let mut at = vec![first];
    at.extend((0..20).map(|m| START + DAY + m * 60 * SECOND));
    for (i, t) in at.iter().enumerate() {
        let e = conn(*t, 0.1, "10.0.0.1", "192.0.2.1", "ShADad");
        s.see(("a", 1 + i as u64), "zeek", &e, *t, Instant::now());
    }
    let pair = Key::Pair("10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap());
    assert_eq!(s.times(&pair), [&at[..1], &at[9..]].concat());
    // Not the eight minutes from the first to the first one kept.
    let gaps: Vec<f64> = s.gaps(&pair).iter().map(|g| g.1).collect();
    assert_eq!(gaps, [60.0; 11]);
}

#[test]
fn a_damaged_file_costs_one_day_and_no_more() {
    let d = tempfile::tempdir().unwrap();
    let set = Settings::default();
    let now = Instant::now();
    let b = Book::open(d.path(), set.clone(), site(), now).unwrap();
    for i in 0..5 {
        let t = START + i * DAY;
        let e = conn(t, 0.1, "10.0.0.1", "192.0.2.1", "ShADad");
        b.see(("a", 1 + i as u64), "zeek", &e, t, now);
    }
    b.work(now, true);
    drop(b);
    let day = START / DAY;
    let file = |i: i64| d.path().join("series").join(format!("{}.json", day + i));
    std::fs::write(file(1), "{").unwrap();
    // Well formed, but it would make later code stumble.
    let odd = std::fs::read_to_string(file(2)).unwrap();
    let odd = odd.replace("\"hours\":[0,", "\"hours\":[99,");
    std::fs::write(file(2), odd).unwrap();
    // Under the wrong name.
    std::fs::copy(file(0), file(3)).unwrap();
    let text = list(d.path(), &set, &site(), "host 10.0.0.1").unwrap();
    assert!(text.contains('?') && file(1).exists(), "{text}");
    let b = Book::open(d.path(), set, site(), now).unwrap();
    assert_eq!(b.status()["unreadable_files"], 3);
    assert_eq!(b.status()["days"], 2);
    assert!(!file(1).exists() && file(1).with_extension("bad").exists());
    assert_eq!(b.last_line("a"), 5);
}

#[test]
fn old_days_are_removed_from_the_disk() {
    let d = tempfile::tempdir().unwrap();
    let set = small();
    let now = Instant::now();
    let b = Book::open(d.path(), set, site(), now).unwrap();
    for i in 0..60 {
        let t = START + i * DAY;
        let e = conn(t, 0.1, "10.0.0.1", "192.0.2.1", "ShADad");
        b.see(("a", 1 + i as u64), "zeek", &e, t, now);
        b.work(now + Duration::from_secs(400), false);
    }
    let files = std::fs::read_dir(d.path().join("series")).unwrap().count();
    assert_eq!(files, 20);
}

/// Connections of one device by hour of the week, with chance in it.
fn office(r: &mut Rng, t: i64) -> u64 {
    let h = (t - START) / HOUR;
    let (day, hour) = (h / 24 % 7, h % 24);
    let mean = match (day, hour) {
        (0..=4, 8..=17) => 40,
        (0..=4, _) => 6,
        _ => 3,
    };
    // Sums of coin flips: close to what independent events would give.
    (0..mean * 2).map(|_| r.range(0, 1)).sum()
}

#[test]
fn baselines_are_stable_after_two_weeks() {
    let zone = Settings::default().zone().unwrap();
    let mut far = vec![];
    for seed in 1..=5 {
        let mut r = Rng::new(seed);
        let mut s = Store::new(Settings::default(), site());
        let (mut n, mut line) = (0, 0);
        let now = Instant::now();
        for h in 0..8 * 168 {
            let t = START + h * HOUR;
            alive(&mut s, &mut line, t, t + HOUR);
            for i in 0..office(&mut r, t) as i64 {
                n += 1;
                let t = t + i * 30 * SECOND;
                let e = conn(t, 0.1, "10.0.0.1", "192.0.2.1", "ShADad");
                s.see(("conn", n), "zeek", &e, t, now);
            }
        }
        let all = s.hours(&host(), Feature::Connections).unwrap();
        let after = |d: i64| Baseline::of(&all.between(START, START + d * DAY), &zone, 14);
        assert!(!after(13).unwrap().settled);
        let (two, eight) = (after(14).unwrap(), after(56).unwrap());
        assert!(two.settled);
        // How far each hour of the week moves afterwards, in its own spreads.
        for (a, b) in two.slots.iter().zip(&eight.slots) {
            far.push((a.mean - b.mean).abs() / b.spread);
        }
        // The rhythm is there.
        assert!(two.slots[10].mean > 30.0 && two.slots[2].mean < 10.0);
        assert!(two.slots[5 * 24 + 10].mean < 6.0);
    }
    far.sort_by(f64::total_cmp);
    let part = |p: usize| far[far.len() * p / 100];
    // The most of 840 is well above what is usual for one.
    let (median, nearly_all, most) = (part(50), part(99), far[far.len() - 1]);
    println!("moved by, in spreads: {median:.3} {nearly_all:.3} {most:.3}");
    assert!(
        median < 0.25 && nearly_all < 1.0 && most < 1.5,
        "{median} {nearly_all} {most}"
    );
}
