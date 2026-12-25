//! The gate of S2: what stops is told within the configured gap, once, and
//! ordinary life is not told at all. All of it is generated.

use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};
use tw_event::{Event, Source};
use tw_ingest::{Format, read_line};
use tw_rules::{Confidence, Detection};
use tw_signal::{Absence, Book, Feature, Key, Settings, Site, Slow, Watcher, Witness};
use tw_testgen::message::Rng;

const SECOND: i64 = 1_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// 2026-10-05T00:00:00Z, a Monday. The clocks of Berlin go back on day 20.
const START: i64 = 1_791_158_400 * SECOND;

fn site() -> Site {
    let w = |name: &str, tool, silent_secs| Witness {
        name: name.into(),
        tools: vec![tool],
        silent_secs,
    };
    Site {
        internal: vec!["10.0.0.0/8".parse().unwrap()],
        failed_sign_in_groups: vec!["authentication_failed".into()],
        witnesses: vec![
            w("zeek", Source::Zeek, 900),
            w("wazuh", Source::Wazuh, 6 * 3600),
        ],
        ..Site::default()
    }
}

fn set() -> Settings {
    Settings {
        enabled: true,
        time_zone: "Europe/Berlin".into(),
        ..Settings::default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum What {
    Conn,
    /// The connection of a job.
    Job,
    Dns,
    Agent,
    Stats,
}

#[derive(Clone, Debug)]
struct Ev {
    t: i64,
    what: What,
    host: u8,
    e: Option<Event>,
    packets: u64,
}

fn conn(src: u8, dst: &str, history: &str) -> Event {
    let v = json!({"ts": 1.0, "uid": "C", "id.orig_h": format!("10.0.0.{src}"),
        "id.orig_p": 5000, "id.resp_h": dst, "id.resp_p": 443, "proto": "tcp",
        "history": history, "orig_ip_bytes": 100, "resp_ip_bytes": 200});
    read_line(Format::ZeekConn, &v.to_string()).unwrap()
}

fn dns(src: u8, answered: bool) -> Event {
    let mut v = json!({"ts": 1.0, "uid": "C", "id.orig_h": format!("10.0.0.{src}"),
        "id.orig_p": 5, "id.resp_h": "10.0.0.2", "id.resp_p": 53, "proto": "udp",
        "query": "a.example"});
    if answered {
        v["rcode"] = 0.into();
    }
    read_line(Format::ZeekDns, &v.to_string()).unwrap()
}

fn alert(host: u8, name: &str) -> Event {
    let v = json!({"timestamp": "2026-10-05T00:00:00.000+0000",
        "agent": {"name": name, "ip": format!("10.0.0.{host}")},
        "rule": {"id": "1", "groups": ["x"]}, "data": {}});
    read_line(Format::WazuhAlerts, &v.to_string()).unwrap()
}

const SERVER: u8 = 10;
const SLOW: u8 = 11;
const NAS: u8 = 20;
const LAPTOP: u8 = 30;
const OFFICE: u8 = 31;
const PHONE: u8 = 40;
const THING: u8 = 50;

/// Minutes between two signs of life of each kind, on average.
fn every(host: u8) -> [f64; 3] {
    match host {
        SERVER => [1.0, 1.2, 1.5],
        SLOW => [10.0, 15.0, 20.0],
        THING => [8.0, 9.0, 0.0],
        PHONE => [6.0, 6.0, 0.0],
        _ => [4.0, 5.0, 8.0],
    }
}

/// Berlin is two hours ahead until day 20, then one.
fn local(t: i64) -> (i64, i64) {
    let l = t - START + if t < START + 20 * DAY + HOUR { 2 } else { 1 } * HOUR;
    (l.div_euclid(DAY), l.rem_euclid(DAY) / HOUR)
}

/// The days of a small office.
fn life(seed: u64, days: i64) -> Vec<Ev> {
    let mut r = Rng::new(seed);
    let mut out = vec![];
    let ill: Vec<i64> = (0..days).filter(|_| r.range(0, 9) == 0).collect();
    let mut out_with: Vec<(i64, i64)> = vec![];
    for d in 0..days {
        let from = START + d * DAY + r.range(5 * 60, 20 * 60) as i64 * MINUTE;
        out_with.push((from, from + r.range(30, 600) as i64 * MINUTE));
    }
    for host in [SERVER, SLOW, THING, LAPTOP, OFFICE, PHONE] {
        let there = |t: i64| {
            let (d, h) = local(t);
            match host {
                // A holiday of ten days.
                LAPTOP => {
                    d % 7 < 5 && (9..17).contains(&h) && !ill.contains(&d) && !(28..38).contains(&d)
                }
                OFFICE => d % 7 < 5 && (7..18).contains(&h) && !(28..38).contains(&d),
                PHONE => !out_with.iter().any(|(a, b)| (*a..*b).contains(&t)),
                // Restarts on Sundays.
                SERVER | SLOW => {
                    let off = if host == SERVER { 8 } else { 20 };
                    !(d % 7 == 6 && h == 3 && t.rem_euclid(HOUR) < off * MINUTE)
                }
                _ => true,
            }
        };
        let name = format!("pc{host}");
        let events = [
            (What::Conn, conn(host, "192.0.2.7", "ShADadFf")),
            (What::Dns, dns(host, true)),
            (What::Agent, alert(host, &name)),
        ];
        for ((what, e), every) in events.into_iter().zip(every(host)) {
            if every == 0.0 {
                continue;
            }
            let mut t = START;
            loop {
                let u = (r.range(1, 1_000_000) as f64) / 1e6;
                t += (-u.ln() * every * MINUTE as f64) as i64 + 1;
                if t >= START + days * DAY {
                    break;
                }
                if there(t) {
                    out.push(Ev {
                        t,
                        what,
                        host,
                        e: Some(e.clone()),
                        packets: 0,
                    });
                }
            }
        }
    }
    // A backup each night at two by the clock on the wall.
    for d in 0..days {
        let t = START + d * DAY + if d < 20 { 0 } else { HOUR } + r.range(0, 9) as i64 * MINUTE;
        let e = conn(SERVER, &format!("10.0.0.{NAS}"), "ShADadFf");
        out.push(Ev {
            t,
            what: What::Job,
            host: SERVER,
            e: Some(e),
            packets: 0,
        });
    }
    for i in 1..days * 288 {
        let t = START + i * 5 * MINUTE;
        let day = (8..19).contains(&local(t).1);
        let packets = r.range(2000, 4000) * if day { 5 } else { 1 };
        out.push(Ev {
            t,
            what: What::Stats,
            host: 0,
            e: None,
            packets,
        });
    }
    out.sort_by_key(|e| (e.t, e.what, e.host));
    out
}

struct Run {
    book: Book,
    watcher: Watcher,
    now: Instant,
    lines: BTreeMap<What, u64>,
    looked: i64,
    /// Every report, with the time at which it was handed out.
    told: Vec<(i64, Detection)>,
}

fn open(dir: &Path, set: &Settings, now: Instant) -> (Book, Watcher) {
    let book = Book::open(dir, set.clone(), site(), now).unwrap();
    let watcher = Watcher::open(dir, Absence::default(), Slow::default(), &book).unwrap();
    (book, watcher)
}

impl Run {
    fn new(dir: &Path) -> Run {
        let now = Instant::now();
        let (book, watcher) = open(dir, &set(), now);
        Run {
            book,
            watcher,
            now,
            lines: BTreeMap::new(),
            looked: 0,
            told: vec![],
        }
    }

    fn at(&self, t: i64) -> Instant {
        self.now + Duration::from_micros((t - START) as u64)
    }

    fn see(&mut self, x: &Ev) {
        let now = self.now;
        let n = self.lines.entry(x.what).or_default();
        *n += 1;
        let (input, source) = match x.what {
            What::Conn | What::Job => ("conn", "zeek"),
            What::Dns => ("dns", "zeek"),
            What::Agent => ("alerts", "wazuh"),
            What::Stats => ("stats", "zeek"),
        };
        // Jobs are lines of the same input.
        let n = if x.what == What::Job {
            *n + 10_000_000
        } else {
            *n
        };
        let input = if x.what == What::Job { "conn2" } else { input };
        match &x.e {
            Some(e) => {
                let mut e = e.clone();
                (e.ts_micros, e.end_micros) = (Some(x.t), Some(x.t));
                self.book.see((input, n), source, &e, x.t, now);
            }
            None => {
                let packets = (x.t, Some(x.packets));
                self.book.said((input, n), source, packets, x.t, now);
            }
        }
    }

    /// Looks as the engine does, every five minutes.
    fn look(&mut self, t: i64) {
        if t - self.looked < 5 * MINUTE {
            return;
        }
        self.looked = t;
        self.watcher.look(&self.book, None, t, self.at(t));
        let h = self.watcher.reports();
        self.told.extend(h.reports.iter().map(|d| (t, d.clone())));
        self.watcher.stored(&h);
    }

    /// Takes in what comes, and looks from day `from` on.
    fn all(&mut self, events: &[Ev], from: i64) {
        for x in events {
            self.see(x);
            if x.t >= START + from * DAY {
                self.look(x.t);
            }
        }
    }

    fn rules(&self) -> Vec<(&'static str, &str)> {
        self.told
            .iter()
            .map(|(_, d)| (d.rule, d.entity.as_str()))
            .collect()
    }
}

/// Plays a life with something done to it, and looks from day `from` on.
fn play(events: &[Ev], from: i64, change: impl Fn(&Ev) -> Option<Ev>) -> Run {
    let d = tempfile::tempdir().unwrap();
    let mut r = Run::new(d.path());
    let all: Vec<Ev> = events.iter().filter_map(change).collect();
    r.all(&all, from);
    r
}

/// Told once, not before it happened and within an hour of the last sign. For one
/// that is less busy, within what is said to be too long for it.
fn once(r: &Run, rule: &str, entity: &str, last: i64) -> Detection {
    let all: Vec<_> = r.told.iter().filter(|(_, d)| d.rule == rule).collect();
    let said: Vec<_> = r.told.iter().map(|(_, d)| &d.summary).collect();
    assert_eq!(all.len(), 1, "{rule}: {said:#?}");
    let (t, d) = all[0];
    assert_eq!(d.entity, entity);
    let after = (t - last) / MINUTE;
    // For a busy one that is the configured gap. An event can come at the
    // beginning of a slot, and here is looked only every five minutes.
    let least = match d.threshold {
        45 => 60,
        // Only the time counts in which the machine makes connections.
        n if entity == "host:pc31" => 2 * n as i64,
        n => n as i64 + 20,
    };
    println!("{rule} after {after} minutes, at most {least}");
    assert!(
        (0..=least + 5).contains(&after),
        "{rule} after {after} minutes"
    );
    d.clone()
}

fn last_of(events: &[Ev], before: i64, what: What, host: u8) -> i64 {
    let mut all = events
        .iter()
        .filter(|x| x.what == what && x.host == host && x.t < before);
    all.next_back().unwrap().t
}

#[test]
fn a_stopped_agent_is_told_within_the_gap() {
    let all = life(1, 18);
    let cut = START + 17 * DAY + 11 * HOUR;
    let r = play(&all, 15, |x| {
        (x.t < cut || x.what != What::Agent || x.host != SERVER).then(|| x.clone())
    });
    let d = once(
        &r,
        "agent_silent",
        "host:pc10",
        last_of(&all, cut, What::Agent, SERVER),
    );
    assert_eq!(d.confidence, Confidence::High);
    assert!(d.summary.contains("while its machine"), "{}", d.summary);
    assert_eq!(r.told.len(), 1, "{:?}", r.rules());
}

#[test]
fn the_agent_of_a_laptop_is_judged_by_the_time_in_which_that_is_there() {
    let all = life(2, 27);
    let cut = START + 24 * DAY + 9 * HOUR;
    let r = play(&all, 23, |x| {
        (x.t < cut || x.what != What::Agent || x.host != OFFICE).then(|| x.clone())
    });
    let last = last_of(&all, cut, What::Agent, OFFICE);
    once(&r, "agent_silent", "host:pc31", last);
    assert_eq!(r.told.len(), 1, "{:?}", r.rules());
}

#[test]
fn blocked_lookups_are_told_within_the_gap() {
    let all = life(3, 18);
    let cut = START + 17 * DAY + 11 * HOUR;
    // It still asks, and gets no answer.
    let none = dns(SERVER, false);
    let r = play(&all, 15, |x| {
        let mut x = x.clone();
        if x.t >= cut && x.what == What::Dns && x.host == SERVER {
            x.e = Some(none.clone());
        }
        Some(x)
    });
    let last = last_of(&all, cut, What::Dns, SERVER);
    once(&r, "lookups_silent", "addr:10.0.0.10", last);
    assert_eq!(r.told.len(), 1, "{:?}", r.rules());
}

#[test]
fn an_unplugged_mirror_port_is_one_report_and_none_about_devices() {
    let all = life(4, 22);
    let (cut, back) = (START + 17 * DAY + 11 * HOUR, START + 18 * DAY + 12 * HOUR);
    // Nothing at all, and a few packets that still come.
    for (left, sure) in [(0, Confidence::High), (40, Confidence::Medium)] {
        let r = play(&all, 15, |x| {
            let mut x = x.clone();
            if (cut..back).contains(&x.t) && x.what != What::Agent {
                if x.what != What::Stats {
                    return None;
                }
                x.packets = left;
            }
            Some(x)
        });
        let d = once(&r, "sensor_deaf", "source:zeek", cut);
        assert_eq!(d.confidence, sure);
        // The backup of that night was not seen, and that is not its fault.
        assert_eq!(r.told.len(), 1, "{:?}", r.rules());
    }
}

/// Before anything is learned.
#[test]
fn a_sensor_that_hears_nothing_needs_no_weeks() {
    let all = life(4, 3);
    let cut = START + 2 * DAY;
    let r = play(&all, 0, |x| {
        let mut x = x.clone();
        if x.t >= cut {
            x.packets = 0;
            return (x.what == What::Stats || x.what == What::Agent).then_some(x);
        }
        Some(x)
    });
    once(&r, "sensor_deaf", "source:zeek", cut);
    assert_eq!(r.told.len(), 1, "{:?}", r.rules());
}

#[test]
fn a_backup_that_did_not_run_is_told() {
    let all = life(5, 27);
    // The night after the clocks were put back, and the one before.
    for night in [19, 22] {
        let r = play(&all, 15, |x| {
            let gone = x.what == What::Job && (x.t - START) / DAY == night;
            (!gone).then(|| x.clone())
        });
        let due = START + night * DAY + if night < 20 { 0 } else { HOUR };
        let all: Vec<_> = r.told.iter().collect();
        assert_eq!(all.len(), 1, "{:?}", r.rules());
        let (t, d) = all[0];
        assert_eq!(
            (d.rule, d.entity.as_str()),
            ("job_missed", "job:10.0.0.10 > 10.0.0.20")
        );
        // An hour late, and the usual differences.
        let after = (t - due) / MINUTE;
        assert!((60..=110).contains(&after), "after {after} minutes");
    }
}

#[test]
fn a_log_that_stops_while_the_others_go_on_is_told() {
    let all = life(6, 18);
    let cut = START + 17 * DAY + 11 * HOUR;
    let r = play(&all, 15, |x| {
        (x.t < cut || x.what != What::Dns).then(|| x.clone())
    });
    let last = all
        .iter()
        .rfind(|x| x.t < cut && x.what == What::Dns)
        .unwrap()
        .t;
    let d = once(&r, "events_missing", "source:zeek", last);
    assert!(d.summary.contains("kind dns"), "{}", d.summary);
    // Not one for each device whose lookups are in it.
    assert_eq!(r.told.len(), 1, "{:?}", r.rules());
}

/// Then nobody knows whether the backup ran.
#[test]
fn a_log_of_connections_that_stops_is_no_missed_backup() {
    let all = life(6, 19);
    let cut = START + 17 * DAY + 11 * HOUR;
    let r = play(&all, 15, |x| {
        let conn = matches!(x.what, What::Conn | What::Job);
        (x.t < cut || !conn).then(|| x.clone())
    });
    assert_eq!(r.rules(), [("events_missing", "source:zeek")]);
    let d = &r.told[0].1;
    assert!(d.summary.contains("kind conn"), "{}", d.summary);
}

/// A machine that is switched off is missed for its agent, not for its backup too.
#[test]
fn a_machine_that_is_off_misses_no_backup() {
    let all = life(6, 19);
    let cut = START + 17 * DAY + 20 * HOUR;
    let r = play(&all, 15, |x| {
        (x.t < cut || x.host != SERVER).then(|| x.clone())
    });
    assert_eq!(r.rules(), [("agent_silent", "host:pc10")]);
    let d = &r.told[0].1;
    assert_eq!(d.confidence, Confidence::Medium);
    assert!(d.summary.contains("switched off"), "{}", d.summary);
}

/// The usual days, and an agent more that raises an alert at these times and stops
/// on day 16. Returns after how many minutes that was told.
fn missed_after(seed: u64, times: impl Iterator<Item = i64>) -> i64 {
    let mut all = life(seed, 18);
    let e = alert(70, "pc70");
    let cut = START + 16 * DAY + 11 * HOUR;
    let one = |t| Ev {
        t,
        what: What::Agent,
        host: 70,
        e: Some(e.clone()),
        packets: 0,
    };
    all.extend(times.take_while(|t| *t < cut).map(one));
    all.sort_by_key(|e| (e.t, e.what, e.host));
    let r = play(&all, 15, |x| Some(x.clone()));
    assert_eq!(r.rules(), [("agent_silent", "host:pc70")]);
    (r.told[0].0 - last_of(&all, cut, What::Agent, 70)) / MINUTE
}

/// What comes like clockwork is missed soon.
#[test]
fn what_is_regular_is_missed_after_twice_its_usual_gap() {
    for (every, most) in [(5, 60), (10, 60), (60, 150)] {
        let after = missed_after(38, (1..).map(|i| START + i * every * MINUTE + SECOND));
        println!("every {every} minutes: after {after} minutes");
        assert!(after <= most, "every {every} minutes: after {after}");
    }
}

/// What comes by chance has long gaps now and then, so it takes longer, until by
/// chance alone 14 would have come.
#[test]
fn what_comes_by_chance_is_missed_when_that_is_improbable() {
    let mut early = 0;
    for seed in 40..44 {
        let mut rng = Rng::new(seed);
        let mut t = START;
        let times = std::iter::from_fn(|| {
            let u = rng.range(1, 1_000_000) as f64 / 1e6;
            t += (-u.ln() * 45.0 * MINUTE as f64) as i64 + 1;
            Some(t)
        });
        let after = missed_after(seed, times);
        println!("by chance: after {after} minutes");
        early += u32::from(after < 550);
    }
    assert_eq!(early, 0);
}

/// Nor does anybody if it stops shortly before the backup, or during it.
#[test]
fn a_log_that_stops_around_the_backup_is_no_missed_backup() {
    let all = life(6, 19);
    let day = START + 16 * DAY;
    let job = all.iter().find(|x| x.what == What::Job && x.t > day);
    let job = job.unwrap().t;
    for minutes in [-20, -5, 20, 40] {
        let cut = job + minutes * MINUTE;
        let r = play(&all, 15, |x| {
            let conn = matches!(x.what, What::Conn | What::Job);
            let gone = conn && x.t >= cut || x.what == What::Job && x.t > day;
            (!gone).then(|| x.clone())
        });
        assert_eq!(r.rules(), [("events_missing", "source:zeek")], "{minutes}");
        // It is back soon, and what it missed is not known.
        let back = job + 65 * MINUTE;
        let r = play(&all, 15, |x| {
            let gone = matches!(x.what, What::Conn) && (cut..back).contains(&x.t);
            (!gone && (x.what != What::Job || x.t != job)).then(|| x.clone())
        });
        let mut rules = r.rules();
        rules.retain(|x| *x != ("events_missing", "source:zeek"));
        // Less than half an hour is as in a quiet night.
        assert_eq!(rules.is_empty(), minutes < 40, "{minutes}: {rules:?}");
    }
}

/// A mirror port that passes on only a little: some connections, but the lookups
/// of one device only.
#[test]
fn an_overloaded_mirror_port_is_no_silence_of_devices() {
    let all = life(4, 19);
    let cut = START + 17 * DAY + 11 * HOUR;
    let r = play(&all, 15, |x| {
        let mut x = x.clone();
        if x.t >= cut {
            if x.what == What::Dns && x.host != SERVER {
                return None;
            }
            x.packets /= 50;
        }
        Some(x)
    });
    assert_eq!(r.rules(), [("sensor_deaf", "source:zeek")]);
}

#[test]
fn a_source_that_stops_is_no_silence_of_those_behind_it() {
    let all = life(7, 21);
    let (cut, back) = (START + 16 * DAY + 11 * HOUR, START + 17 * DAY + 20 * HOUR);
    for wazuh in [true, false] {
        let r = play(&all, 15, |x| {
            let gone = (cut..back).contains(&x.t) && (x.what == What::Agent) == wazuh;
            (!gone).then(|| x.clone())
        });
        assert_eq!(r.rules(), vec![], "wazuh: {wazuh}");
    }
}

/// Six weeks with a laptop that comes and goes, a phone, somebody ill, ten days
/// of holidays, the end of summer time and restarts, looked at all the time.
#[test]
fn ordinary_life_is_quiet() {
    for seed in 100..100 + seeds() {
        let all = life(seed, 45);
        let r = play(&all, 0, |x| Some(x.clone()));
        let said: Vec<_> = r.told.iter().map(|(_, d)| &d.summary).collect();
        assert!(said.is_empty(), "seed {seed}: {said:#?}");
        let s = r.watcher.status();
        // Two servers all the time, and two others while they are there.
        assert_eq!(s["watched"]["agent_silent"]["judged"], 4, "{s}");
        assert_eq!(s["watched"]["agent_silent"]["not_always_there"], 2, "{s}");
        assert_eq!(s["jobs"], 1, "{s}");
    }
}

#[test]
fn nothing_is_told_while_it_learns() {
    let all = life(8, 13);
    let cut = START + 11 * DAY;
    let r = play(&all, 0, |x| {
        (x.t < cut || x.host != SERVER || x.what == What::Conn).then(|| x.clone())
    });
    assert_eq!(r.rules(), vec![]);
    let s = r.watcher.status();
    assert_eq!(s["watched"]["agent_silent"]["judged"], 0, "{s}");
    assert!(
        s["watched"]["agent_silent"]["learning"].as_u64().unwrap() > 0,
        "{s}"
    );
}

/// What is being missed is not taken for a habit at midnight, nor is it if nobody
/// looked while it lasted.
#[test]
fn a_silence_over_midnight_does_not_become_usual() {
    let all = life(9, 19);
    // Midnight by UTC, by which the days are kept.
    let cut = START + 16 * DAY + 23 * HOUR + 20 * MINUTE;
    let gone = |x: &Ev| x.what == What::Agent && x.host == SERVER && x.t >= cut;
    let r = play(&all, 15, |x| (!gone(x)).then(|| x.clone()));
    let last = last_of(&all, cut, What::Agent, SERVER);
    let d = once(&r, "agent_silent", "host:pc10", last);
    assert_eq!(d.threshold, 45);
    // It was over after three hours, and the engine did not run meanwhile.
    let back = cut + 3 * HOUR;
    for look in [17, 18] {
        let r = play(&all, look, |x| (!gone(x) || x.t >= back).then(|| x.clone()));
        assert_eq!(
            r.rules(),
            [("agent_silent", "host:pc10")],
            "from day {look}"
        );
        // On the first of these days it still lasted.
        let back = r.told[0].1.summary.contains("back at");
        assert_eq!(back, look == 18, "{}", r.told[0].1.summary);
    }
}

/// Everything an attacker on the network can send in the name of others without
/// their taking part.
fn forged(seed: u64, from: i64, to: i64) -> Vec<Ev> {
    let mut r = Rng::new(seed);
    let mut out = vec![];
    for host in [SERVER, SLOW, OFFICE, 99] {
        let mut udp = conn(host, "192.0.2.9", "Dd");
        udp.raw["proto"] = "udp".into();
        for (what, e) in [
            (What::Conn, conn(host, "192.0.2.9", "S")),
            // One side can also fake the end of a handshake, but not that the
            // other takes its data.
            (What::Conn, conn(host, "10.0.0.20", "ShAR")),
            (What::Conn, udp.clone()),
            (What::Dns, dns(host, false)),
        ] {
            for _ in 0..(to - from) / (3 * MINUTE) {
                let t = r.range(from as u64, to as u64) as i64;
                out.push(Ev {
                    t,
                    what,
                    host,
                    e: Some(e.clone()),
                    packets: 0,
                });
            }
        }
    }
    out
}

/// How many random sets: `SEEDS` in the environment, or few, as it is slow
/// without `--release`.
fn seeds() -> u64 {
    let n = std::env::var("SEEDS").ok();
    let few = if cfg!(debug_assertions) { 1 } else { 3 };
    n.map_or(few, |n| n.parse().unwrap())
}

/// The same days with and without the forger: whatever is told without him is
/// told with him, of the same time.
#[test]
fn a_forger_hides_nothing() {
    for seed in 20..20 + seeds() {
        let all = life(seed, 18);
        let cut = START + 16 * DAY + 13 * HOUR;
        let none = dns(SLOW, false);
        let faults = |x: &Ev| {
            let mut x = x.clone();
            if x.t < cut {
                return Some(x);
            }
            match (x.what, x.host) {
                (What::Agent, SERVER) | (What::Job, _) => None,
                (What::Dns, SLOW) => {
                    x.e = Some(none.clone());
                    Some(x)
                }
                _ => Some(x),
            }
        };
        let without = play(&all, 15, faults);
        let mut more = all.clone();
        // From the first day he could be there, to spoil what is learned, or
        // only when it matters.
        let from = if seed % 2 == 0 { START } else { cut };
        let end = START + 18 * DAY - 1;
        more.extend(forged(seed, from, end));
        more.sort_by_key(|e| (e.t, e.what, e.host));
        let with = play(&more, 15, |x| {
            // What is forged is not changed by the faults.
            let real = x.e.as_ref().is_none_or(|e| {
                e.raw["history"] == "ShADadFf" || !e.raw["rcode"].is_null() || x.what == What::Agent
            });
            if real { faults(x) } else { Some(x.clone()) }
        });
        let names = |r: &Run| -> Vec<(&str, String, i64)> {
            let all = r
                .told
                .iter()
                .map(|(_, d)| (d.rule, d.entity.clone(), d.ts_micros));
            let mut all: Vec<_> = all.collect();
            all.sort();
            all
        };
        let (a, b) = (names(&without), names(&with));
        let rules: Vec<&str> = a.iter().map(|x| x.0).collect();
        assert_eq!(rules, ["agent_silent", "job_missed", "lookups_silent"]);
        for x in &a {
            assert!(b.contains(x), "seed {seed}: {x:?} is not in {b:?}");
        }
    }
}

/// What cannot be prevented: a DNS server answers whoever asks in the name of
/// another, and lookups have no better evidence.
#[test]
fn answered_lookups_in_the_name_of_another_hide_that_these_are_blocked() {
    let all = life(24, 18);
    let cut = START + 17 * DAY + 11 * HOUR;
    let r = play(&all, 15, |x| {
        // His own are gone, and somebody asks every now and then for him.
        let gone = x.t >= cut && x.what == What::Dns && x.host == SERVER;
        (!gone || (x.t / MINUTE) % 5 == 0).then(|| x.clone())
    });
    assert_eq!(r.rules(), vec![]);
}

/// Killed at any point between finding and storing, it tells each silence once.
#[test]
fn a_kill_neither_loses_nor_doubles_a_report() {
    let all = life(30, 19);
    let cut = START + 16 * DAY + 13 * HOUR;
    let none = dns(SLOW, false);
    let events: Vec<Ev> = all
        .iter()
        .filter(|x| {
            x.t < cut || !(x.what == What::Agent && x.host == SERVER || x.what == What::Job)
        })
        .cloned()
        .map(|mut x| {
            if x.t >= cut && x.what == What::Dns && x.host == SLOW {
                x.e = Some(none.clone());
            }
            x
        })
        .collect();
    let want = play(&events, 16, |x| Some(x.clone()));
    assert_eq!(want.told.len(), 3, "{:?}", want.rules());

    let d = tempfile::tempdir().unwrap();
    let mut r = Run::new(d.path());
    let mut rng = Rng::new(3);
    let mut index: BTreeMap<(String, String, i64), Vec<String>> = BTreeMap::new();
    for x in &events {
        r.see(x);
        if x.t < START + 16 * DAY || x.t - r.looked < 10 * MINUTE {
            continue;
        }
        r.looked = x.t;
        r.watcher.look(&r.book, None, x.t, r.at(x.t));
        let point = rng.range(0, 3);
        if point > 0 {
            let h = r.watcher.reports();
            if point > 1 {
                for d in &h.reports {
                    let id = (d.rule.into(), d.entity.clone(), d.ts_micros);
                    index.entry(id).or_default().push(format!("{d:?}"));
                }
            }
            if point > 2 {
                r.watcher.stored(&h);
            }
        }
        // Without a word of goodbye.
        r.watcher = Watcher::open(d.path(), Absence::default(), Slow::default(), &r.book).unwrap();
    }
    let ids: Vec<_> = index.keys().cloned().collect();
    let mut all: Vec<_> = (want.told.iter())
        .map(|(_, d)| (d.rule.to_string(), d.entity.clone(), d.ts_micros))
        .collect();
    all.sort();
    assert_eq!(ids, all);
    for v in index.values() {
        assert!(v.iter().all(|d| *d == v[0]), "the same each time: {v:#?}");
    }
    // One round without a kill.
    let h = r.watcher.reports();
    r.watcher.stored(&h);
    assert!(r.watcher.save());
    r.watcher = Watcher::open(d.path(), Absence::default(), Slow::default(), &r.book).unwrap();
    assert_eq!(r.watcher.status()["reports_waiting"], 0);
}

/// If the file cannot be written nothing is handed out, and it is tried again.
#[test]
fn what_is_not_in_the_file_is_not_handed_out() {
    let d = tempfile::tempdir().unwrap();
    let mut r = Run::new(d.path());
    std::fs::create_dir(d.path().join("absence.new")).unwrap();
    r.watcher
        .unusable("zeek", 100, 60, "they cannot be understood", START + DAY);
    assert!(r.watcher.reports().reports.is_empty());
    assert_eq!(r.watcher.status()["write_errors"], 1);
    std::fs::remove_dir(d.path().join("absence.new")).unwrap();
    let h = r.watcher.reports();
    assert_eq!(h.reports.len(), 1);
    assert_eq!(
        (h.reports[0].rule, &h.reports[0].entity[..]),
        ("input_unusable", "source:zeek")
    );
    // It is still there after a kill, and not again within a day.
    r.watcher = Watcher::open(d.path(), Absence::default(), Slow::default(), &r.book).unwrap();
    r.watcher
        .unusable("zeek", 100, 60, "again", START + DAY + HOUR);
    let h = r.watcher.reports();
    assert_eq!(h.reports.len(), 1);
    r.watcher.stored(&h);
    assert!(r.watcher.reports().reports.is_empty());
    // A file nobody can understand is put aside.
    std::fs::write(d.path().join("absence.json"), "{").unwrap();
    r.watcher = Watcher::open(d.path(), Absence::default(), Slow::default(), &r.book).unwrap();
    assert!(d.path().join("absence.bad").exists());
    assert_eq!(r.watcher.status()["bad_files"], 1);
}

/// It must say so itself if it cannot look.
#[test]
fn if_it_cannot_look_for_too_long_it_says_so() {
    let d = tempfile::tempdir().unwrap();
    let r = Run::new(d.path());
    let mut told = vec![];
    for m in 0..180 {
        let t = START + m * MINUTE;
        r.watcher
            .look(&r.book, Some("lines that are still to be read"), t, r.at(t));
        let h = r.watcher.reports();
        told.extend(h.reports.iter().map(|d| (m, d.entity.clone())));
        r.watcher.stored(&h);
    }
    assert_eq!(told, [(60, "engine:absence".to_string())]);
}

#[test]
fn many_at_once_are_one_report() {
    let mut all = life(31, 18);
    // Six more servers, and all agents lose their way to the manager.
    let mut r = Rng::new(1);
    for host in 60..66 {
        let e = alert(host, &format!("pc{host}"));
        for m in (0..18 * 1440).step_by(2) {
            let t = START + m * MINUTE + r.range(0, 100) as i64 * SECOND;
            all.push(Ev {
                t,
                what: What::Agent,
                host,
                e: Some(e.clone()),
                packets: 0,
            });
        }
    }
    all.sort_by_key(|e| (e.t, e.what, e.host));
    let cut = START + 17 * DAY + 3 * HOUR;
    // The manager itself goes on.
    let r = play(&all, 15, |x| {
        (x.t < cut || x.what != What::Agent || x.host == SERVER).then(|| x.clone())
    });
    let rules = r.rules();
    assert_eq!(rules[0], ("agent_silent", "many:agent_silent"), "{rules:?}");
    assert!(
        r.told[0].1.summary.starts_with("7 agents"),
        "{:?}",
        r.told[0].1
    );
    assert_eq!(rules.len(), 1, "{rules:?}");
}

/// Those that went together and never come back do not hide the next one.
#[test]
fn many_that_are_gone_for_good_hide_nobody() {
    let mut all = life(36, 20);
    for host in 60..64 {
        let e = alert(host, &format!("pc{host}"));
        for m in (0..16 * 1440).step_by(2) {
            all.push(Ev {
                t: START + m * MINUTE + i64::from(host) * SECOND,
                what: What::Agent,
                host,
                e: Some(e.clone()),
                packets: 0,
            });
        }
    }
    all.sort_by_key(|e| (e.t, e.what, e.host));
    let cut = START + 18 * DAY + 3 * HOUR;
    let r = play(&all, 15, |x| {
        (x.t < cut || x.what != What::Agent || x.host != SERVER).then(|| x.clone())
    });
    let want = [
        ("agent_silent", "many:agent_silent"),
        ("agent_silent", "host:pc10"),
    ];
    assert_eq!(r.rules(), want);
}

/// A server is replaced by another one at the same address.
#[test]
fn a_machine_that_was_replaced_is_not_missed() {
    let all = life(32, 20);
    let cut = START + 16 * DAY + 13 * HOUR;
    let new = alert(SERVER, "newserver");
    let r = play(&all, 15, |x| {
        let mut x = x.clone();
        if x.t >= cut && x.what == What::Agent && x.host == SERVER {
            // It takes half an hour.
            if x.t < cut + 30 * MINUTE {
                return None;
            }
            x.e = Some(new.clone());
        }
        Some(x)
    });
    assert_eq!(r.rules(), vec![]);
}

/// Two agents behind one address, as with containers: the one that was there
/// before is no replacement for the one that stops, however late it came.
#[test]
fn two_agents_at_one_address_do_not_hide_each_other() {
    let life = life(39, 20);
    let cut = START + 16 * DAY + 13 * HOUR;
    let other = alert(SERVER, "neighbour");
    let run = |came: i64| {
        let mut all = life.clone();
        all.extend((0..2 * 24 * 60 * 20).map(|i| Ev {
            t: START + i * MINUTE / 2 * 2 + 7 * SECOND,
            what: What::Agent,
            host: 90,
            e: Some(other.clone()),
            packets: 0,
        }));
        all.retain(|x| x.host != 90 || x.t >= came && x.t < START + 20 * DAY);
        all.sort_by_key(|e| (e.t, e.what, e.host));
        play(&all, 15, |x| {
            let gone = x.t >= cut && x.what == What::Agent && x.host == SERVER;
            (!gone).then(|| x.clone())
        })
    };
    // From the first day, and since that morning.
    for came in [START, cut - 6 * HOUR] {
        assert_eq!(run(came).rules(), [("agent_silent", "host:pc10")], "{came}");
    }
    // This one took its place.
    assert_eq!(run(cut + 20 * MINUTE).rules(), vec![]);
}

/// The address of a laptop that has left goes to a machine without an agent.
#[test]
fn an_agent_is_not_missed_at_an_address_that_another_machine_has_now() {
    let all = life(37, 24);
    let cut = START + 16 * DAY;
    let r = play(&all, 15, |x| {
        let gone =
            x.host == LAPTOP && x.t >= cut && (x.what == What::Agent || x.t < cut + 40 * HOUR);
        (!gone).then(|| x.clone())
    });
    assert_eq!(r.rules(), vec![]);
}

/// Named as guests later, nobody is described any more, not even in what waits.
#[test]
fn guests_go_from_what_is_kept() {
    let all = life(33, 18);
    let cut = START + 17 * DAY + 11 * HOUR;
    let none = dns(SERVER, false);
    let d = tempfile::tempdir().unwrap();
    let mut r = Run::new(d.path());
    for x in &all {
        let mut x = x.clone();
        if x.t >= cut && x.what == What::Dns && x.host == SERVER {
            x.e = Some(none.clone());
        }
        r.see(&x);
        if x.t >= cut {
            r.watcher.look(&r.book, None, x.t, r.at(x.t));
            // The index does not answer.
            r.watcher.reports();
        }
    }
    let file = || std::fs::read_to_string(d.path().join("absence.json")).unwrap();
    assert!(file().contains("10.0.0.10"));
    let guests = Settings {
        ignore: vec!["10.0.0.10/32".parse().unwrap()],
        ..set()
    };
    (r.book, r.watcher) = open(d.path(), &guests, r.now);
    assert!(r.watcher.reports().reports.is_empty());
    let kept: serde_json::Value = serde_json::from_str(&file()).unwrap();
    assert_eq!((&kept["notes"], &kept["reports"]), (&json!([]), &json!([])));
}

/// Less and less, for weeks.
#[test]
fn slow_fading_is_told_once() {
    let all = life(34, 62);
    let mut r = Rng::new(9);
    let from = START + 30 * DAY;
    let keep: Vec<bool> = (all.iter())
        .map(|x| {
            let days = ((x.t - from) / DAY).max(0) as i32;
            let part = (0.95f64.powi(days) * 1000.0).max(150.0) as u64;
            x.what != What::Agent || x.host != SERVER || r.range(0, 999) < part
        })
        .collect();
    let some: Vec<Ev> = (all.iter().zip(keep))
        .filter(|(_, k)| *k)
        .map(|(x, _)| x.clone())
        .collect();
    let r = play(&some, 30, |x| Some(x.clone()));
    let rules = r.rules();
    assert_eq!(rules, [("fading", "host:pc10")]);
    let day = (r.told[0].0 - from) / DAY;
    println!("told on day {day}: {}", r.told[0].1.summary);
    assert!((14..30).contains(&day), "on day {day}");
    assert_eq!(r.told[0].1.confidence, Confidence::Low);
}

#[test]
fn settings_are_checked() {
    assert!(Absence::default().check().is_ok());
    for bad in [
        Absence {
            gap_minutes: 25,
            ..Absence::default()
        },
        Absence {
            chance: 0.5,
            ..Absence::default()
        },
        Absence {
            chance: f64::NAN,
            ..Absence::default()
        },
        Absence {
            factor: 0,
            ..Absence::default()
        },
        Absence {
            at_once: 0,
            ..Absence::default()
        },
    ] {
        assert!(bad.check().is_err(), "{bad:?}");
    }
}

/// Days written before there were slots are read as they were, and are unknown
/// here instead of silent.
#[test]
fn files_of_an_older_version_are_no_silence() {
    let all = life(35, 20);
    let d = tempfile::tempdir().unwrap();
    let mut r = Run::new(d.path());
    all.iter().for_each(|x| r.see(x));
    r.book.work(r.now, true);
    let k = Key::Host("10.0.0.10".parse().unwrap());
    let hours = |b: &Book, f| b.store().hours(&k, f).unwrap();
    let before = hours(&r.book, Feature::Connections);
    let mut pairs = 0;
    for f in std::fs::read_dir(d.path().join("series")).unwrap() {
        let p = f.unwrap().path();
        let b = std::fs::read(&p).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        v.as_object_mut().unwrap().remove("format").unwrap();
        for one in v["records"].as_array_mut().unwrap() {
            let host = one[0]["Host"].is_string() || one[0]["host"].is_string();
            let pair = one[0]["Pair"].is_array() || one[0]["pair"].is_array();
            let r = one[1].as_object_mut().unwrap();
            r.remove("slots");
            r.remove("addr");
            if host {
                let h = r["hours"].as_array().unwrap();
                let old = h.chunks(11).flat_map(|c| c[..8].to_vec());
                r["hours"] = old.collect();
            }
            if pair {
                let h = r["hours"].as_array().unwrap();
                r["hours"] = h.chunks(5).flat_map(|c| c[..3].to_vec()).collect();
                pairs += 1;
            }
        }
        std::fs::write(&p, v.to_string()).unwrap();
    }
    (r.book, r.watcher) = open(d.path(), &set(), r.now);
    assert_eq!(r.book.status()["unreadable_files"], 0);
    assert_eq!(hours(&r.book, Feature::Connections), before);
    assert!(pairs > 0);
    // What was not counted then is unknown.
    let up = hours(&r.book, Feature::Uploaded);
    assert!(up.values.iter().all(Option::is_none));
    let none = hours(&r.book, Feature::Exchanges);
    assert!(none.values.iter().flatten().all(|n| *n == 0));
    // One is written again, for a late event, and is still what it was.
    let late = conn(SERVER, "192.0.2.7", "S");
    let t = START + 5 * DAY + 5 * HOUR;
    let x = Ev {
        t,
        what: What::Conn,
        host: SERVER,
        e: Some(late),
        packets: 0,
    };
    r.see(&x);
    r.book.work(r.now, true);
    (r.book, r.watcher) = open(d.path(), &set(), r.now);
    assert_eq!(r.book.status()["unreadable_files"], 0);
    let after = hours(&r.book, Feature::Connections);
    let more = after
        .values
        .iter()
        .zip(&before.values)
        .filter(|(a, b)| a != b);
    assert_eq!(more.count(), 1);
    r.look(START + 20 * DAY);
    assert_eq!(r.rules(), vec![]);
    let s = r.watcher.status();
    assert!(
        s["watched"]["agent_silent"].is_null(),
        "nothing is known: {s}"
    );
    // A week later it still learns, and those days are not taken for a silence.
    let more = life(35, 28);
    let from = START + 20 * DAY;
    more.iter().filter(|x| x.t >= from).for_each(|x| r.see(x));
    r.look(START + 28 * DAY);
    assert_eq!(r.rules(), vec![]);
    let s = r.watcher.status();
    let (agents, logs) = (
        &s["watched"]["agent_silent"],
        &s["watched"]["events_missing"],
    );
    assert_eq!(
        (&agents["judged"], &logs["judged"]),
        (&json!(0), &json!(0)),
        "{s}"
    );
    assert_eq!(logs["not_always_there"], 0, "{s}");
}
