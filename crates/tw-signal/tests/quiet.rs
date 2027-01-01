//! S5: devices that connect without a lookup, stop announcing themselves, or lose or
//! change their time server. And homes in which none of this is to be told. All of it is
//! generated.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};
use tw_device::Guests;
use tw_event::Source;
use tw_ingest::{Format, read_line};
use tw_rules::{Confidence, Detection};
use tw_signal::{Absence, Book, QuietDevices, Settings, Site, Slow, Watcher, Witness, shares};
use tw_testgen::message::Rng;

const SECOND: i64 = 1_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// 2026-10-05T00:00:00Z, a Monday.
const START: i64 = 1_791_158_400 * SECOND;

const RESOLVER: u8 = 2;
const LAMP: u8 = 10;
const TV: u8 = 20;
const LAPTOP: u8 = 30;
const POOL: u8 = 40;
const PLUG: u8 = 50;

/// Somebody else's machine, that nobody looks up.
const HARD: &str = "203.0.113.66";
const CLOCK: &str = "203.0.113.123";

fn site() -> Site {
    Site {
        internal: vec!["10.0.0.0/8".parse().unwrap()],
        witnesses: vec![Witness {
            name: "zeek".into(),
            tools: vec![Source::Zeek],
            silent_secs: 900,
        }],
        ..Site::default()
    }
}

fn set() -> Settings {
    Settings {
        enabled: true,
        quiet: QuietDevices {
            enabled: true,
            ..QuietDevices::default()
        },
        ..Settings::default()
    }
}

#[derive(Clone, Debug)]
struct Line {
    t: i64,
    log: &'static str,
    v: Value,
}

impl Line {
    fn src(&self) -> &str {
        self.v["id.orig_h"].as_str().unwrap_or("")
    }

    fn dst(&self) -> &str {
        self.v["id.resp_h"].as_str().unwrap_or("")
    }

    fn port(&self) -> u64 {
        self.v["id.resp_p"].as_u64().unwrap_or(0)
    }

    fn by(&self, host: u8) -> bool {
        self.src() == home(host)
    }
}

fn home(h: u8) -> String {
    format!("10.0.0.{h}")
}

fn outside(n: u64) -> String {
    std::net::Ipv4Addr::from(0xc612_0000 + n as u32).to_string()
}

fn line(t: i64, log: &'static str, src: &str, to: (&str, u16), more: Value) -> Line {
    let mut v = json!({"ts": t as f64 / 1e6, "uid": "C", "id.orig_h": src,
        "id.orig_p": 5000, "id.resp_h": to.0, "id.resp_p": to.1});
    for (k, x) in more.as_object().unwrap() {
        v[k] = x.clone();
    }
    Line { t, log, v }
}

fn conn(t: i64, src: &str, to: (&str, u16)) -> Line {
    let more = json!({"proto": "tcp", "history": "ShADadFf", "orig_ip_bytes": 900,
        "resp_ip_bytes": 900, "duration": 2.0});
    line(t, "conn", src, to, more)
}

fn udp(t: i64, src: &str, to: (&str, u16), history: &str) -> Line {
    let more = json!({"proto": "udp", "history": history, "orig_ip_bytes": 90,
        "resp_ip_bytes": 90});
    line(t, "conn", src, to, more)
}

fn lookup(t: i64, src: &str, answers: &[&str]) -> Line {
    let mut all = vec!["alias.example"];
    all.extend(answers);
    let more = json!({"proto": "udp", "query": "a.example", "rcode": 0, "answers": all});
    line(t, "dns", src, ("10.0.0.2", 53), more)
}

/// As Zeek writes it, in both logs.
fn mdns(t: i64, src: &str) -> [Line; 2] {
    let to = ("224.0.0.251", 5353);
    let more = json!({"proto": "udp", "query": "_x._tcp.local", "rcode": 0,
        "answers": ["thing.local", src]});
    [udp(t, src, to, "D"), line(t, "dns", src, to, more)]
}

fn named(t: i64, src: &str, to: &str) -> Line {
    let more = json!({"version": "TLSv13", "server_name": "b.example"});
    line(t, "ssl", src, (to, 443), more)
}

/// Berlin or not does not matter here: UTC.
fn office(t: i64) -> bool {
    let (d, h) = ((t - START) / DAY, (t - START) % DAY / HOUR);
    d % 7 < 5 && (8..18).contains(&h)
}

/// A home in which every device takes part in its own way.
fn life(seed: u64, days: i64) -> Vec<Line> {
    let mut r = Rng::new(seed * 7919 + 1);
    let mut out = vec![];
    let (lamp, tv, laptop) = (home(LAMP), home(TV), home(LAPTOP));
    let (pool, resolver) = (home(POOL), home(RESOLVER));
    for i in 0..days * 288 {
        let at = |r: &mut Rng| START + i * 5 * MINUTE + r.range(0, 290) as i64 * SECOND;
        let v = json!({"ts": (START + i * 5 * MINUTE) as f64 / 1e6});
        out.push(Line {
            t: START + i * 5 * MINUTE,
            log: "stats",
            v,
        });
        // It looks its server up every few hours, and that moves now and then.
        let server = outside(1000 + (i / 1500) as u64);
        if i % 40 == 0 || i % 1500 == 0 {
            out.push(lookup(START + i * 5 * MINUTE, &lamp, &[&server]));
        }
        out.push(conn(at(&mut r), &lamp, (&server, 8883)));
        out.extend(mdns(at(&mut r), &lamp));
        if i % 4 == 0 {
            out.push(udp(at(&mut r), &lamp, ("198.51.100.123", 123), "Dd"));
        }
        // Lookups over HTTPS, so there is only the name in the TLS handshake.
        let film = outside(2000 + r.range(0, 60));
        let t = at(&mut r);
        out.push(conn(t, &tv, ("1.1.1.1", 443)));
        out.push(conn(t, &tv, (&film, 443)));
        out.push(named(t, &tv, &film));
        if i % 3 == 0 {
            out.push(udp(at(&mut r), &tv, ("239.255.255.250", 1900), "D"));
        }
        // Asks for others, over TCP and TLS too.
        let some = outside(5000 + r.range(0, 9000));
        out.push(lookup(at(&mut r), &resolver, &[&some]));
        out.push(conn(at(&mut r), &resolver, ("192.0.2.53", 853)));
        // A new server of the pool each time, by name.
        if i % 12 == 0 {
            let clock = outside(20_000 + r.range(0, 4000));
            let t = at(&mut r);
            out.push(lookup(t, &pool, &[&clock]));
            for n in 0..4 {
                out.push(udp(t + n * 5 * MINUTE, &pool, (&clock, 123), "Dd"));
            }
        }
        if i % 6 == 0 {
            // Looked up once a day, and remembered.
            if i % 288 < 6 {
                out.push(lookup(START + i * 5 * MINUTE, &pool, &[&outside(3000)]));
            }
            out.push(conn(at(&mut r), &pool, (&outside(3000), 443)));
        }
        if office(START + i * 5 * MINUTE) && r.range(0, 9) < 8 {
            let to = outside(30_000 + r.range(0, 20_000));
            let t = at(&mut r);
            out.push(lookup(t, &laptop, &[&to, &outside(77)]));
            out.push(conn(t + SECOND, &laptop, (&to, 443)));
            // Calls and games, and now and then something without a name.
            out.push(udp(
                t,
                &laptop,
                (&outside(60_000 + r.range(0, 999)), 3478),
                "Dd",
            ));
            if r.range(0, 39) == 0 {
                out.push(conn(
                    t,
                    &laptop,
                    (&outside(70_000 + r.range(0, 9999)), 6881),
                ));
            }
            if r.range(0, 5) == 0 {
                out.extend(mdns(t, &laptop));
            }
        }
    }
    out.sort_by_key(|l| l.t);
    out
}

/// A device that never asked anybody.
fn plug(days: i64) -> Vec<Line> {
    let all = (0..days * 144).map(|i| START + i * 10 * MINUTE);
    all.map(|t| conn(t, &home(PLUG), (HARD, 8443))).collect()
}

fn with(mut all: Vec<Line>, more: impl IntoIterator<Item = Line>) -> Vec<Line> {
    all.extend(more);
    all.sort_by_key(|l| l.t);
    all
}

struct Run {
    book: Book,
    watcher: Watcher,
    now: Instant,
    looked: i64,
    told: Vec<(i64, Detection)>,
}

fn open(dir: &Path, set: &Settings, site: Site, now: Instant) -> (Book, Watcher) {
    let book = Book::open(dir, set.clone(), site, now).unwrap();
    let watcher = Watcher::open(dir, Absence::default(), Slow::default(), &book).unwrap();
    (book, watcher)
}

impl Run {
    fn new(dir: &Path, set: &Settings, site: Site) -> Run {
        let now = Instant::now();
        let (book, watcher) = open(dir, set, site, now);
        Run {
            book,
            watcher,
            now,
            looked: 0,
            told: vec![],
        }
    }

    fn see(&self, n: u64, l: &Line) {
        see(&self.book, n, l, self.now);
    }

    fn look(&mut self, t: i64) {
        self.looked = t;
        let at = self.now + Duration::from_micros((t - START) as u64);
        self.watcher.look(&self.book, None, t, at);
        let h = self.watcher.reports();
        self.told.extend(h.reports.iter().map(|d| (t, d.clone())));
        self.watcher.stored(&h);
    }

    fn all(&mut self, all: &[Line], from: i64) {
        for (n, l) in all.iter().enumerate() {
            self.see(n as u64 + 1, l);
            if l.t >= START + from * DAY && l.t - self.looked >= 30 * MINUTE {
                self.look(l.t);
            }
        }
    }

    fn rules(&self) -> Vec<(&'static str, &str)> {
        let all = self.told.iter();
        all.map(|(_, d)| (d.rule, d.entity.as_str())).collect()
    }
}

fn see(book: &Book, n: u64, l: &Line, now: Instant) {
    let f = match l.log {
        "conn" => Format::ZeekConn,
        "dns" => Format::ZeekDns,
        "ssl" => Format::ZeekSsl,
        _ => {
            book.said(("stats", n), "zeek", (l.t, Some(1000)), l.t, now);
            return;
        }
    };
    let e = read_line(f, &l.v.to_string()).unwrap();
    book.see((l.log, n), "zeek", &e, l.t + MINUTE, now);
}

fn play(all: &[Line], from: i64) -> Run {
    play_with(all, from, &set(), site())
}

fn play_with(all: &[Line], from: i64, set: &Settings, site: Site) -> Run {
    let d = tempfile::tempdir().unwrap();
    let mut r = Run::new(d.path(), set, site);
    r.all(all, from);
    r
}

/// Every five minutes on day 20, a Sunday, from ten o'clock on, for so many hours.
fn implant(src: u8, to: &str, hours: i64) -> Vec<Line> {
    implant_from(START + 20 * DAY + 10 * HOUR, src, to, hours)
}

fn implant_from(from: i64, src: u8, to: &str, hours: i64) -> Vec<Line> {
    let all = (0..hours * 12).map(|i| from + i * 5 * MINUTE);
    all.map(|t| conn(t, &home(src), (to, 443))).collect()
}

fn seeds(n: u64) -> u64 {
    let s = std::env::var("SEEDS").ok().and_then(|s| s.parse().ok());
    s.unwrap_or(n)
}

#[test]
fn a_program_with_an_address_built_in_is_told_once() {
    let all = with(life(1, 23), implant(LAMP, HARD, 40));
    let r = play(&all, 17);
    assert_eq!(r.rules(), [("connects_without_lookup", "addr:10.0.0.10")]);
    let (t, d) = &r.told[0];
    let after = (t - START - 20 * DAY - 10 * HOUR) / MINUTE;
    println!("after {after} minutes: {}", d.summary);
    // Twelve stretches of five minutes, ten minutes to settle, a look each half hour, and
    // up to 200 until its next lookup, which shows that these are not blocked.
    assert!((55..=320).contains(&after), "{after}");
    assert_eq!(d.confidence, Confidence::Medium);
    assert_eq!(d.threshold, 12);
    assert!(d.observed >= 12 && d.summary.contains(HARD), "{d:?}");
    assert!(d.values.iter().any(|v| v.contains(HARD)), "{:?}", d.values);
}

#[test]
fn an_implant_in_a_laptop_with_odd_connections_of_its_own() {
    let from = START + 21 * DAY + 9 * HOUR;
    let r = play(&with(life(2, 23), implant_from(from, LAPTOP, HARD, 8)), 17);
    assert_eq!(r.rules(), [("connects_without_lookup", "addr:10.0.0.30")]);
}

#[test]
fn whoever_never_looks_up_is_told_once_when_it_is_known() {
    let r = play(&with(life(3, 40), plug(40)), 0);
    assert_eq!(r.rules(), [("connects_without_lookup", "addr:10.0.0.50")]);
    let (t, d) = &r.told[0];
    println!("on day {}: {}", (t - START) / DAY, d.summary);
    assert!((t - START) / DAY >= 14);
    assert_eq!(d.confidence, Confidence::Low);
    assert!(d.summary.contains("never saw"), "{}", d.summary);
}

/// Encrypted lookups, a resolver, a pool of time servers, calls, a remembered address, a
/// laptop that comes and goes; and a sensor that is away for a while.
#[test]
fn ordinary_life_is_quiet() {
    for seed in 0..seeds(2) {
        let mut all = life(100 + seed, 38);
        let away = START + 25 * DAY + (seed as i64 % 24) * HOUR;
        all.retain(|l| !(away..away + 3 * HOUR).contains(&l.t));
        let r = play(&all, 0);
        assert_eq!(r.rules(), [], "seed {seed}: {:#?}", r.told);
    }
}

/// Only mDNS is left of the log of lookups, which still goes on that way.
#[test]
fn if_no_lookups_are_seen_nothing_is_said_about_devices() {
    let gone = |from: i64| {
        let all = with(life(4, 24), implant(LAMP, HARD, 40)).into_iter();
        let all =
            all.filter(move |l| !(l.t >= START + from * DAY && l.log == "dns" && l.port() == 53));
        all.collect::<Vec<Line>>()
    };
    let r = play(&gone(0), 0);
    assert_eq!(r.rules(), [], "{:#?}", r.told);
    let r = play(&gone(19), 17);
    let rules = r.rules();
    assert!(
        !rules.iter().any(|r| r.0 == "connects_without_lookup"),
        "{rules:?}"
    );
}

/// That is what `lookups_silent` tells, and it is told once.
#[test]
fn blocked_lookups_are_not_told_twice() {
    let cut = START + 20 * DAY + 10 * HOUR;
    let mut all = life(5, 26);
    // Here it asks more often, so that its silence is noticed.
    let more = (0..26 * 96).map(|i| START + i * 15 * MINUTE);
    let more: Vec<Line> = more
        .map(|t| {
            lookup(
                t,
                &home(LAMP),
                &[&outside(1000 + (t - START) as u64 / (1500 * 300_000_000))],
            )
        })
        .collect();
    all = with(all, more);
    all.retain(|l| !(l.by(LAMP) && l.log == "dns" && l.port() == 53 && l.t >= cut));
    // And its server moves to addresses that it learns in another way.
    for l in &mut all {
        if l.by(LAMP) && l.port() == 8883 && l.t >= cut {
            l.v["id.resp_h"] = HARD.into();
        }
    }
    let r = play(&all, 17);
    assert_eq!(
        r.rules(),
        [("lookups_silent", "addr:10.0.0.10")],
        "{:#?}",
        r.told
    );
}

#[test]
fn a_name_in_the_handshake_explains_an_address() {
    let named: Vec<Line> = (implant(LAMP, HARD, 40).iter())
        .flat_map(|l| [l.clone(), named(l.t, l.src(), l.dst())])
        .collect();
    let r = play(&with(life(6, 23), named), 17);
    assert_eq!(r.rules(), []);
}

#[test]
fn a_device_that_stops_announcing_is_told_and_one_that_leaves_is_not() {
    let cut = START + 20 * DAY + 10 * HOUR;
    let quiet = |l: &Line| [5353, 1900].contains(&l.port());
    let mut all = life(7, 23);
    all.retain(|l| !(l.by(LAMP) && quiet(l) && l.t >= cut));
    let r = play(&all, 17);
    assert_eq!(r.rules(), [("announcements_silent", "addr:10.0.0.10")]);
    let (t, d) = &r.told[0];
    let after = (t - cut) / MINUTE;
    println!("after {after} minutes: {}", d.summary);
    assert!((45..=120).contains(&after), "{after}");
    assert_eq!(d.confidence, Confidence::Low);

    let mut all = life(7, 23);
    all.retain(|l| !(l.by(LAMP) && l.t >= cut));
    assert_eq!(play(&all, 17).rules(), [], "it is gone");

    // The switch no longer passes them on, or the sensor does not get them.
    let mut all = life(7, 23);
    all.retain(|l| !(quiet(l) && l.t >= cut));
    let rules = play(&all, 17);
    assert_eq!(rules.rules(), [], "nobody's are seen");
}

#[test]
fn a_clock_that_is_no_longer_set() {
    let cut = START + 20 * DAY + 10 * HOUR;
    let mut all = life(8, 23);
    // It still asks, and gets no answer.
    for l in &mut all {
        if l.by(LAMP) && l.port() == 123 && l.t >= cut {
            l.v["history"] = "D".into();
        }
    }
    let r = play(&all, 17);
    assert_eq!(r.rules(), [("time_sync_silent", "addr:10.0.0.10")]);
    println!("{}", r.told[0].1.summary);
    assert_eq!(r.told[0].1.confidence, Confidence::Low);
}

#[test]
fn a_new_time_server_is_told_unless_it_was_looked_up() {
    let cut = START + 20 * DAY + 10 * HOUR;
    let mut all = life(9, 23);
    for l in &mut all {
        if l.by(LAMP) && l.port() == 123 && l.t >= cut {
            l.v["id.resp_h"] = CLOCK.into();
        }
    }
    let r = play(&all, 17);
    assert_eq!(r.rules(), [("time_server_new", "addr:10.0.0.10")]);
    let d = &r.told[0].1;
    println!("{}", d.summary);
    assert!(d.confidence == Confidence::Low && d.summary.contains(CLOCK));
    let all = with(all, [lookup(cut, &home(LAMP), &[CLOCK])]);
    assert_eq!(play(&all, 17).rules(), []);
}

/// Lone packets in the name of the lamp to thousands of addresses, and thousands of
/// invented devices, from days before on. None of it hides the program in the lamp.
#[test]
fn lone_forged_packets_hide_nothing() {
    let mut forged = vec![];
    for d in 16..23 {
        for i in 0..3000u32 {
            let t = START + d * DAY + i64::from(i) * 20 * SECOND;
            let to = outside(100_000 + u64::from(i));
            forged.push(udp(t, &home(LAMP), (&to, 443), "D"));
            let mut syn = conn(t, &home(LAMP), (&to, 443));
            syn.v["history"] = "S".into();
            forged.push(syn);
            let nobody = std::net::Ipv4Addr::from(0x0a01_0000 + i).to_string();
            forged.push(udp(t, &nobody, (HARD, 443), "D"));
            // Without an answer.
            let mut ask = lookup(t, &home(LAMP), &[]);
            ask.v["rcode"] = Value::Null;
            ask.v["answers"] = Value::Null;
            forged.push(ask);
        }
    }
    let r = play(
        &with(with(life(10, 23), implant(LAMP, HARD, 40)), forged),
        17,
    );
    let rules = r.rules();
    assert_eq!(
        rules
            .iter()
            .filter(|r| r.0 == "connects_without_lookup")
            .collect::<Vec<_>>(),
        [&("connects_without_lookup", "addr:10.0.0.10")],
        "{rules:?}"
    );
    let told = r
        .told
        .iter()
        .find(|x| x.1.rule == "connects_without_lookup");
    let (t, d) = told.unwrap();
    assert!(*t > START + 20 * DAY + 10 * HOUR, "{t}: {}", d.summary);
    assert!(d.summary.contains(HARD), "{}", d.summary);
}

/// The limits: whoever gets an answer with the address into the network explains it, and
/// announcements can be sent in anybody's name.
#[test]
fn what_a_forger_can_hide() {
    let from = START + 20 * DAY;
    let one = lookup(from, &home(LAPTOP), &[HARD]);
    let all = with(with(life(11, 23), implant(LAMP, HARD, 40)), [one]);
    assert_eq!(play(&all, 17).rules(), []);

    let mut all = life(11, 23);
    all.retain(|l| !(l.by(LAMP) && l.port() == 5353 && l.t >= from));
    let fakes = (0..3 * 48).flat_map(|i| mdns(from + i * 30 * MINUTE, &home(LAMP)));
    assert_eq!(play(&with(all, fakes), 17).rules(), []);
}

/// Killed at any moment: before the file, before the index has it, before that is noted.
#[test]
fn a_kill_changes_nothing() {
    let cut = START + 20 * DAY + 10 * HOUR;
    let mut all = with(with(life(12, 22), implant(LAMP, HARD, 30)), plug(22));
    all.retain(|l| !(l.by(LAMP) && l.port() == 5353 && l.t >= cut));
    let want = play(&all, 17);
    let ids = |r: &[(i64, Detection)]| {
        let one = |d: &Detection| ((d.rule, d.entity.clone(), d.ts_micros), d.summary.clone());
        r.iter().map(|(_, d)| one(d)).collect::<BTreeMap<_, _>>()
    };
    assert_eq!(want.told.len(), 3, "{:?}", want.rules());
    let dump = want.book.store().dump();

    let dir = tempfile::tempdir().unwrap();
    let mut rng = Rng::new(5);
    let mut r = Run::new(dir.path(), &set(), site());
    let (mut told, mut n, mut kills) = (vec![], 0, 0);
    while n < all.len() {
        let l = &all[n];
        r.see(n as u64 + 1, l);
        n += 1;
        if l.t >= START + 17 * DAY && l.t - r.looked >= 30 * MINUTE {
            r.looked = l.t;
            let at = r.now + Duration::from_micros((l.t - START) as u64);
            r.watcher.look(&r.book, None, l.t, at);
            let h = r.watcher.reports();
            told.extend(h.reports.iter().map(|d| (l.t, d.clone())));
            if rng.range(0, 2) > 0 {
                r.watcher.stored(&h);
            }
        }
        let often = if l.t > cut { 700 } else { 20_000 };
        if kills < 25 && rng.range(0, often) == 0 {
            kills += 1;
            if rng.range(0, 1) == 0 {
                r.book.work(r.now, true);
            }
            let looked = r.looked;
            drop(r);
            r = Run::new(dir.path(), &set(), site());
            r.looked = looked;
            // It reads again what may not be in the files.
            n = (0..=n)
                .rev()
                .find(|i| *i == 0 || all[*i - 1].t < l.t - 5 * DAY)
                .unwrap();
            if rng.range(0, 3) > 0 {
                n = saved(&r.book, &all).min(n + 1);
            }
        }
    }
    println!("killed {kills} times, handed out {}", told.len());
    assert!(kills > 10);
    assert_eq!(ids(&told), ids(&want.told));
    assert_eq!(r.book.store().dump(), dump);
}

/// The first line that is certainly not in the files.
fn saved(book: &Book, all: &[Line]) -> usize {
    let s = book.store();
    let last = ["conn", "dns", "ssl", "stats"].map(|i| s.last_line(i));
    (last.into_iter().min().unwrap() as usize).min(all.len())
}

fn texts(dir: &Path) -> Vec<(String, String)> {
    let all = std::fs::read_dir(dir.join("series")).unwrap();
    let one = |p: std::path::PathBuf| {
        (
            p.display().to_string(),
            std::fs::read_to_string(&p).unwrap(),
        )
    };
    all.map(|f| one(f.unwrap().path())).collect()
}

/// Switched on over the files of an installation that runs already: they are read, what
/// the other rules have learned stands, and these begin with the first whole day. Files
/// that were written meanwhile can be read without this, and the other way round.
#[test]
fn switching_it_on_restarts_no_learning() {
    let on = START + 16 * DAY + 7 * HOUR;
    let mut all = life(13, 38);
    let cut = START + 17 * DAY + 10 * HOUR;
    let more = (0..38 * 96).map(|i| lookup(START + i * 15 * MINUTE, &home(TV), &["198.51.100.9"]));
    all = with(all, more);
    all.retain(|l| !(l.by(TV) && l.log == "dns" && l.t >= cut));
    let all = with(all, plug(38));
    let off = Settings {
        quiet: QuietDevices::default(),
        ..set()
    };
    let dir = tempfile::tempdir().unwrap();
    let mut r = Run::new(dir.path(), &off, site());
    let first = all.iter().position(|l| l.t >= on).unwrap();
    for (n, l) in all[..first].iter().enumerate() {
        r.see(n as u64 + 1, l);
    }
    r.look(on);
    let watched = |r: &Run| {
        let w = r.watcher.status()["watched"].clone();
        ["lookups_silent", "events_missing", "sensor_deaf"].map(|k| w[k].clone())
    };
    let before = watched(&r);
    assert!(before[0]["judged"].as_u64().unwrap() > 0, "{before:?}");
    r.book.work(r.now, true);
    let old = texts(dir.path());
    let names = |t: &str| t.contains("\"extra\"") || t.contains("\"signs\"");
    assert!(
        !old.iter().any(|(_, t)| names(t)),
        "nothing new is in the files"
    );

    // Opening alone writes nothing.
    let looked = r.looked;
    drop(r);
    let mut r = Run::new(dir.path(), &set(), site());
    r.looked = looked;
    r.look(on);
    assert_eq!(watched(&r), before);
    assert_eq!(r.book.status()["unreadable_files"], 0);
    r.book.work(r.now, true);
    assert_eq!(texts(dir.path()), old);

    for (n, l) in all.iter().enumerate().skip(first) {
        r.see(n as u64 + 1, l);
        if l.t - r.looked >= 30 * MINUTE {
            r.look(l.t);
        }
    }
    let rules = r.rules();
    assert_eq!(
        rules,
        [
            ("lookups_silent", "addr:10.0.0.20"),
            ("connects_without_lookup", "addr:10.0.0.50")
        ],
        "{:#?}",
        r.told
    );
    assert!(r.told[0].0 < cut + 3 * HOUR, "with what was learned before");
    let day = (r.told[1].0 - START) / DAY;
    assert!(day >= 17 + 3 + 14, "day {day}: from its own first day on");

    // Switched off again: the other rules read the files as they are, and the day goes on
    // without what is new.
    r.book.work(r.now, true);
    let now = r.book.store().dump();
    drop(r);
    let r = Run::new(dir.path(), &off, site());
    assert_eq!(r.book.status()["unreadable_files"], 0);
    assert_eq!(r.book.store().dump(), now);
    let mut l = all.last().unwrap().clone();
    l.t += SECOND;
    r.see(10_000_000, &l);
    let after = r.book.store().dump();
    let last = after.as_object().unwrap().values().next_back().unwrap();
    assert_eq!(last["extra"], Value::Null);
}

#[test]
fn guests_are_not_in_it_and_go_when_they_are_named_later() {
    let all = with(life(14, 20), plug(20));
    let dir = tempfile::tempdir().unwrap();
    let mut r = Run::new(dir.path(), &set(), site());
    for (n, l) in all.iter().enumerate() {
        r.see(n as u64 + 1, l);
    }
    r.look(all.last().unwrap().t);
    assert!(
        shares(&r.book.store(), None)
            .iter()
            .any(|s| s.device.to_string() == home(PLUG))
    );
    r.book.work(r.now, true);
    drop(r);
    let devices = tw_device::Settings {
        guest_networks: vec!["10.0.0.48/28".parse().unwrap()],
        ..tw_device::Settings::default()
    };
    let site = Site {
        guests: Guests::new(&devices, &site().internal),
        ..site()
    };
    let mut r = Run::new(dir.path(), &set(), site);
    r.look(all.last().unwrap().t);
    r.book.work(r.now, true);
    for (f, t) in texts(dir.path()) {
        assert!(!t.contains(&home(PLUG)) && !t.contains(HARD), "{f}");
    }
    assert!(
        !std::fs::read_to_string(dir.path().join("absence.json"))
            .unwrap()
            .contains(HARD)
    );
    let (n, l) = (
        all.len() as u64 + 1,
        conn(all.last().unwrap().t, &home(PLUG), (HARD, 1)),
    );
    r.see(n, &l);
    assert!(!r.book.store().dump().to_string().contains(HARD));
}

#[test]
fn settings_that_do_not_fit_are_refused() {
    let s = set();
    assert_eq!(s.quiet.check(&s, true), Ok(()));
    assert!(s.quiet.check(&s, false).is_err());
    let bad = |f: &dyn Fn(&mut Settings)| {
        let mut s = set();
        f(&mut s);
        s.quiet.check(&s, true).is_err()
    };
    assert!(bad(&|s| s.enabled = false));
    assert!(bad(&|s| s.quiet.days = 15));
    assert!(bad(&|s| s.quiet.days = 91));
    assert!(bad(&|s| s.quiet.never_share = f64::NAN));
    assert!(bad(&|s| s.network_from = tw_signal::Tool::Suricata));
    assert!(
        QuietDevices::default()
            .check(&Settings::default(), false)
            .is_ok()
    );
}

/// The lamp gets a new address for its server while the sensor is away.
#[test]
fn a_lookup_that_the_sensor_missed_is_not_held_against_anybody() {
    let from = START + 20 * DAY + HOUR;
    let mut all = with(life(15, 22), implant_from(from, LAMP, HARD, 18));
    all = with(all, [lookup(from, &home(LAMP), &[HARD])]);
    all.retain(|l| !(from..from + 40 * MINUTE).contains(&l.t));
    let r = play(&all, 17);
    assert_eq!(r.rules(), [], "{:#?}", r.told);
}

/// It asks for other names, so it is not true that it never looks up. What it does is
/// usual for it.
#[test]
fn whoever_looks_up_something_else_does_look_up() {
    let more = (0..22 * 4).map(|i| lookup(START + i * 6 * HOUR, &home(PLUG), &["198.51.100.8"]));
    let r = play(&with(with(life(16, 22), plug(22)), more), 0);
    assert_eq!(r.rules(), [], "{:#?}", r.told);
}

/// A browser that begins to look up over HTTPS and TLS, at servers it knows by address.
#[test]
fn servers_for_lookups_need_no_lookup() {
    let mut more = implant(LAMP, "1.1.1.1", 40);
    more.extend(implant(LAMP, "203.0.113.53", 40).into_iter().map(|mut l| {
        l.v["id.resp_p"] = 853.into();
        l
    }));
    let r = play(&with(life(17, 23), more), 17);
    assert_eq!(r.rules(), [], "{:#?}", r.told);
}

/// Twenty stretches on a day are far too many for the lamp, and nothing new for a machine
/// that has fifteen on every day.
#[test]
fn what_is_usual_for_a_device_is_not_told() {
    let day = |src: u8, d: i64, n: i64, to: &str| {
        let from = START + d * DAY + 2 * HOUR;
        let all = (0..n).map(move |i| from + i * 10 * MINUTE);
        all.map(|t| conn(t, &home(src), (to, 443)))
            .collect::<Vec<_>>()
    };
    let mut more: Vec<Line> = (0..23).flat_map(|d| day(POOL, d, 15, HARD)).collect();
    more.extend(day(POOL, 20, 20, "203.0.113.67"));
    let mut all = with(life(18, 23), more);
    assert_eq!(play(&all, 17).rules(), []);
    all = with(all, day(LAMP, 20, 20, HARD));
    let r = play(&all, 17);
    assert_eq!(r.rules(), [("connects_without_lookup", "addr:10.0.0.10")]);
}

/// On and on for four weeks: told on the first day only.
#[test]
fn what_goes_on_is_not_told_again() {
    let r = play(&with(life(19, 50), implant(LAMP, HARD, 29 * 24)), 17);
    assert_eq!(r.rules(), [("connects_without_lookup", "addr:10.0.0.10")]);
}

/// Names and contacts go after 30 days, what else there is stays.
#[test]
fn names_and_contacts_are_not_kept_for_longer() {
    let r = play(&life(20, 40), 39);
    let dump = r.book.store().dump();
    let days = dump.as_object().unwrap();
    assert_eq!(days.len(), 40);
    for (n, d) in days.values().enumerate() {
        let left = !d["extra"]["names"].as_array().unwrap().is_empty();
        let contacts = !d["extra"]["reached"].as_object().unwrap().is_empty();
        assert_eq!((left, contacts), (n >= 9, n >= 9), "day {n}");
    }
}

/// Invented devices reach far more addresses than there is room for, with both sides
/// forged, and there are more of them than places.
#[test]
fn room_is_limited_and_a_known_device_keeps_its_own() {
    let mut set = set();
    set.quiet.contacts = 400;
    set.quiet.names = 1000;
    set.hosts = 40;
    let mut forged = vec![];
    // On a Sunday, and on a Monday before the laptop comes, which takes a place back.
    for i in 0..40_000u32 {
        let (d, i) = (i / 20_000, i % 20_000);
        let t = START + i64::from(20 + d) * DAY + 2 * HOUR + i64::from(i) * SECOND;
        let nobody = std::net::Ipv4Addr::from(0x0a01_0000 + i % 200).to_string();
        let to = outside(100_000 + u64::from(i) % 25_000);
        forged.push(conn(t, &nobody, (&to, 443)));
        forged.push(lookup(t, &nobody, &[&outside(200_000 + u64::from(i))]));
    }
    let all = with(with(life(21, 23), implant(LAMP, HARD, 40)), forged);
    let r = play_with(&all, 17, &set, site());
    let dump = r.book.store().dump();
    for d in dump.as_object().unwrap().values() {
        let reached = d["extra"]["reached"].as_object().unwrap();
        let n: usize = reached.values().map(|m| m.as_object().unwrap().len()).sum();
        assert!(n <= 400 && reached.len() <= 40, "{n} of {}", reached.len());
        // Whoever lost the place as a device has none for contacts either.
        let all = d["all"].as_array().unwrap().iter();
        let all: Vec<&str> = all.filter_map(|r| r[0].as_str()).collect();
        for who in reached.keys() {
            assert!(all.contains(&format!("host {who}").as_str()), "{who}");
        }
        assert!(d["extra"]["names"].as_array().unwrap().len() <= 1000);
    }
    let lamp = |r: &&(&str, &str)| r.1 == "addr:10.0.0.10";
    let rules = r.rules();
    let rules: Vec<_> = rules.iter().filter(lamp).collect();
    assert_eq!(rules, [&("connects_without_lookup", "addr:10.0.0.10")]);
}

/// It looks up so seldom that its silence is told hours after it began. What it connects
/// to meanwhile is not told before that, as something else.
#[test]
fn blocked_lookups_that_are_noticed_late_are_not_told_twice() {
    let cut = START + 20 * DAY + 10 * HOUR;
    let mut all = with(life(22, 26), implant(LAMP, HARD, 100));
    all.retain(|l| !(l.by(LAMP) && l.log == "dns" && l.port() == 53 && l.t >= cut));
    let r = play(&all, 17);
    let rules = r.rules();
    assert_eq!(rules, [("lookups_silent", "addr:10.0.0.10")]);
    let after = (r.told[0].0 - cut) / MINUTE;
    println!("after {after} minutes");
    assert!(after > 120, "too early to show anything: {after}");
}

/// The engine looks again only on the day after.
#[test]
fn what_nobody_looked_at_is_still_told_a_day_later() {
    let all = with(life(23, 23), implant(LAMP, HARD, 10));
    let d = tempfile::tempdir().unwrap();
    let mut r = Run::new(d.path(), &set(), site());
    // Not at midnight, when the day before is not over for it.
    let first = START + 21 * DAY + 2 * HOUR;
    for (n, l) in all.iter().enumerate().take_while(|(_, l)| l.t < first) {
        r.see(n as u64 + 1, l);
    }
    r.look(first);
    assert_eq!(r.rules(), [("connects_without_lookup", "addr:10.0.0.10")]);
}

/// After more than a day another machine may have the address.
#[test]
fn whoever_comes_back_after_long_need_not_announce_itself() {
    let (from, to) = (START + 18 * DAY, START + 19 * DAY + 14 * HOUR);
    let mut all = life(24, 23);
    all.retain(|l| !(l.by(LAMP) && (from..to).contains(&l.t)));
    all.retain(|l| !(l.by(LAMP) && [5353, 123].contains(&l.port()) && l.t >= from));
    let r = play(&all, 17);
    assert_eq!(r.rules(), [], "{:#?}", r.told);
}

/// A file with slots that no day has is put aside, as any other that is damaged.
#[test]
fn a_damaged_file_is_not_believed() {
    let d = tempfile::tempdir().unwrap();
    let mut r = Run::new(d.path(), &set(), site());
    r.all(&life(25, 2), 5);
    r.book.work(r.now, true);
    drop(r);
    let r = Run::new(d.path(), &set(), site());
    assert_eq!(r.book.status()["unreadable_files"], 0);
    drop(r);
    let (path, text) = texts(d.path()).into_iter().min().unwrap();
    let mut v: Value = serde_json::from_str(&text).unwrap();
    let last = v["extra"]["answers"].as_array_mut().unwrap().last_mut();
    *last.unwrap() = u64::MAX.into();
    std::fs::write(path, v.to_string()).unwrap();
    let r = Run::new(d.path(), &set(), site());
    assert_eq!(r.book.status()["unreadable_files"], 1);
}
