//! New and rare messages, with a clock that the test moves. All messages are
//! generated.

use hushwatch_engine::catalogue::{Catalogue, Due, Odd, Settings, list};
use hushwatch_engine::index;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};
use tw_rules::Detection;
use tw_template::alert;

const WALL: i64 = 1_796_083_200_000_000;
const SECOND: i64 = 1_000_000;
const MINUTE: u64 = 60;
const HOUR: u64 = 3600;
const DAY: u64 = 86_400;

/// Words that no mask catches.
fn words(n: u64) -> String {
    let mut n = n.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1 << 63;
    let mut w = String::from("noise ");
    while n > 0 {
        w.push(char::from(b'g' + (n % 20) as u8));
        n /= 20;
    }
    w
}

#[derive(Clone)]
struct Line {
    number: u64,
    alert: Value,
    ts: Option<i64>,
}

struct Sim {
    dir: tempfile::TempDir,
    set: Settings,
    c: Catalogue,
    start: Instant,
    secs: u64,
    /// Everything that was said.
    log: Vec<Line>,
    /// The index: what is stored under each id.
    stored: BTreeMap<String, Detection>,
}

fn small() -> Settings {
    Settings {
        sources: 8,
        per_source: 20,
        ..Settings::default()
    }
}

impl Sim {
    fn new(set: Settings) -> Sim {
        // In memory where that is possible: thousands of files are forced to
        // disk here, which takes minutes on a busy one.
        let dir = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir());
        let dir = dir.unwrap();
        let start = Instant::now();
        let c = Catalogue::open(dir.path(), set.clone(), 1, start).unwrap();
        Sim {
            dir,
            set,
            c,
            start,
            secs: 0,
            log: vec![],
            stored: BTreeMap::new(),
        }
    }
    fn now(&self) -> Instant {
        self.start + Duration::from_secs(self.secs)
    }
    fn wall(&self) -> i64 {
        WALL + self.secs as i64 * SECOND
    }
    fn wait(&mut self, secs: u64) {
        self.secs += secs;
        self.c.tick(self.now(), self.now());
    }
    fn take(&mut self, l: &Line) -> Option<Odd> {
        let f = alert::read(&l.alert).unwrap();
        let (wall, now) = (self.wall(), self.now());
        self.c.add(("in", l.number), &f, &l.alert, l.ts, wall, now)
    }
    fn at(&mut self, agent: &str, location: &str, message: &str, ts: Option<i64>) {
        let alert = json!({"agent": {"id": agent}, "location": location, "full_log": message});
        let number = self.log.len() as u64 + 1;
        let l = Line { number, alert, ts };
        self.take(&l);
        self.log.push(l);
    }
    fn say(&mut self, location: &str, message: &str) {
        self.at("000", location, message, Some(self.wall()));
    }
    /// Stores the reports, without writing the files.
    fn report(&mut self) -> Due {
        let due = self.c.collect(self.now(), false);
        for d in &due.reports {
            self.stored.insert(index::id(d), d.clone());
        }
        due
    }
    fn store(&mut self) {
        let failed = self.report().write(&self.c.dir());
        assert!(failed.is_empty());
        self.c.written(&failed);
    }
    fn restart(&mut self, masks: u32) {
        self.c = Catalogue::open(self.dir.path(), self.set.clone(), masks, self.now()).unwrap();
    }
    /// Learns sources with one message, until the learning is over.
    fn learned(set: Settings, locations: &[&str]) -> Sim {
        let mut s = Sim::new(set);
        for _ in 0..15 {
            locations.iter().for_each(|l| s.say(l, "all is well"));
            s.wait(DAY);
            s.store();
        }
        assert_eq!(s.stored.len(), 0);
        s
    }
    /// Rule, entity and count of what is stored.
    fn found(&self) -> Vec<(&'static str, &str, usize)> {
        let mut v: Vec<_> = self.stored.values().collect();
        v.sort_by_key(|d| (d.ts_micros, d.rule, d.entity.clone()));
        v.iter()
            .map(|d| (d.rule, d.entity.as_str(), d.observed))
            .collect()
    }
    fn state(&self, label: &str) -> Value {
        let s = self.c.status();
        let all = s["sources"].as_array().unwrap();
        let one = all.iter().find(|x| x["source"] == label);
        one.cloned().unwrap_or(Value::Null)
    }
}

const A: &str = "log:000:192.0.2.1";
const B: &str = "log:000:192.0.2.2";

#[test]
fn a_new_message_is_reported_once_and_only_after_the_learning() {
    let mut s = Sim::new(small());
    s.say("192.0.2.1", "all is well");
    s.wait(14 * DAY - 10);
    s.say("192.0.2.1", "seen at the last moment");
    assert_eq!(s.state(A)["state"], "learning");
    assert_eq!(s.state(A)["blind_for_secs"], 10);
    s.wait(10);
    s.store();
    assert_eq!(s.found(), []);
    assert_eq!(s.state(A)["state"], "watching");
    s.say("192.0.2.1", "a door was opened by 192.0.2.77");
    // Stored at once, not when the hour is over.
    s.store();
    assert_eq!(s.found(), [("new_message", A, 1)]);
    for i in 0..2000 {
        s.wait(MINUTE);
        s.say(
            "192.0.2.1",
            &format!("a door was opened by 192.0.2.{}", i % 250),
        );
        s.say("192.0.2.1", "seen at the last moment");
        s.store();
    }
    assert_eq!(s.found(), [("new_message", A, 1)]);
    let d = s.stored.values().next().unwrap();
    assert!(d.values[0].ends_with(" a door was opened by <ip>"), "{d:?}");
    assert_eq!(d.evidence[0]["full_log"], "a door was opened by 192.0.2.77");
}

#[test]
fn false_times_neither_end_nor_stretch_the_learning() {
    let year = 400 * DAY as i64 * SECOND;
    for ts in [
        None,
        Some(0),
        Some(i64::MIN),
        Some(i64::MAX),
        Some(WALL + year),
    ] {
        let mut s = Sim::new(small());
        s.at("000", "192.0.2.1", "all is well", ts);
        s.wait(DAY);
        s.at("000", "192.0.2.1", "something else", ts);
        assert_eq!(s.state(A)["blind_for_secs"], 13 * DAY);
        s.wait(13 * DAY);
        s.at("000", "192.0.2.1", "a new thing", ts);
        s.store();
        assert_eq!(s.found(), [("new_message", A, 1)], "{ts:?}");
        assert_eq!(s.c.status()["odd_time"], 3);
        // The report is dated now.
        let d = s.stored.values().next().unwrap();
        assert_eq!(d.ts_micros, s.wall());
    }
}

#[test]
fn false_times_cannot_make_many_reports() {
    let mut s = Sim::learned(small(), &["192.0.2.1"]);
    // Walking up hour by hour, from before the oldest time that is believed.
    let from = s.wall() - 30 * DAY as i64 * SECOND;
    for i in 0..3000 {
        let ts = from + i as i64 * HOUR as i64 * SECOND;
        s.at("000", "192.0.2.1", &words(i), Some(ts));
        s.wait(1);
        s.store();
    }
    // One for each hour of the seven days, and those of the time that went by.
    assert!(s.stored.len() < 2 * (7 * 24 + 3), "{}", s.stored.len());
}

#[test]
fn a_source_that_was_silent_while_learned_is_not_blind_for_longer() {
    let mut s = Sim::new(small());
    s.say("192.0.2.1", "all is well");
    s.wait(3 * DAY);
    s.say("192.0.2.1", "all is well");
    s.wait(12 * DAY);
    s.say("192.0.2.1", "a new thing");
    s.store();
    assert_eq!(s.found(), [("new_message", A, 1)]);
    let d = s.stored.values().next().unwrap();
    let says = "learned for 14 days, with messages on 2 of them";
    assert!(d.summary.contains(says), "{}", d.summary);
}

#[test]
fn time_in_which_the_engine_does_not_read_does_not_count() {
    let mut s = Sim::new(small());
    s.say("192.0.2.1", "all is well");
    let stuck = s.now();
    s.secs += 20 * DAY;
    s.c.tick(stuck, s.now());
    assert_eq!(s.state(A)["blind_for_secs"], 14 * DAY);
    // Nor does the time while it is stopped; what went before is kept.
    s.wait(DAY);
    s.store();
    s.secs += 20 * DAY;
    s.restart(1);
    s.wait(0);
    assert_eq!(s.state(A)["blind_for_secs"], 13 * DAY);
}

#[test]
fn one_report_for_each_source_and_hour() {
    let mut s = Sim::learned(small(), &["192.0.2.1", "192.0.2.2"]);
    for i in 0..12 {
        s.say("192.0.2.1", &words(i));
        s.wait(5 * MINUTE);
        s.store();
    }
    s.say("192.0.2.1", &words(12));
    s.wait(1);
    s.say("192.0.2.2", "just one");
    s.wait(2 * MINUTE);
    s.store();
    assert_eq!(
        s.found(),
        [
            ("new_message", A, 12),
            ("new_message", A, 1),
            ("new_message", B, 1)
        ]
    );
}

#[test]
fn a_flood_stays_in_its_limits_and_hides_nothing_of_another_source() {
    let mut s = Sim::learned(small(), &["192.0.2.1", "192.0.2.2"]);
    let huge = "\u{1b}[2J\u{1}\"\\".repeat(2000);
    for i in 0..5000 {
        s.say("192.0.2.1", &format!("{} {huge}", words(i)));
        if i == 2500 {
            s.say("192.0.2.2", "the one that matters");
        }
        if i % 100 == 0 {
            s.wait(1);
            s.store();
        }
    }
    s.wait(10 * MINUTE);
    s.store();
    // 19 found room next to the one that was learned, the rest is counted.
    let mut found = s.found();
    found.sort();
    assert_eq!(
        found,
        [
            ("catalogue_full", A, 4981),
            ("new_message", A, 19),
            ("new_message", B, 1)
        ]
    );
    let a = s.state(A);
    assert_eq!(a["state"], "full");
    assert_eq!(a["messages_without_room"], 4981);
    assert!(a["blind_for_secs"].as_u64().unwrap() <= DAY);
    assert_eq!(s.state(B)["state"], "watching");
    // At most 20 templates of 512 bytes and the reports.
    let files = std::fs::read_dir(s.c.dir()).unwrap();
    let sizes: Vec<u64> = files
        .map(|f| f.unwrap().metadata().unwrap().len())
        .collect();
    assert!(
        sizes.len() <= 5 && sizes.iter().all(|n| *n < 150_000),
        "{sizes:?}"
    );
    for d in s.stored.values() {
        assert!(d.values.len() <= 20 && index::document(d).to_string().len() < 100_000);
    }
    // What was made up in a moment makes way after a day; what was said for a
    // long time stays.
    s.wait(DAY + HOUR);
    s.say("192.0.2.1", "after the flood");
    s.say("192.0.2.1", "all is well");
    s.store();
    assert_eq!(s.found().last(), Some(&("new_message", A, 1)));
    assert_eq!(s.state(A)["new"], 20);
}

#[test]
fn forged_sources_take_no_place_of_others() {
    let mut s = Sim::learned(small(), &["192.0.2.1"]);
    for i in 0..5000 {
        s.say(&format!("198.51.100.{i}"), "forged");
    }
    // The manager's agent has half of the places, so another agent finds one.
    s.at("001", "/var/log/auth.log", "all is well", Some(s.wall()));
    s.wait(1);
    s.say("192.0.2.1", "the one that matters");
    s.wait(2 * MINUTE);
    s.store();
    let status = s.c.status();
    assert_eq!(status["sources"].as_array().unwrap().len(), 5);
    assert_eq!(status["messages_without_place"], 4997);
    assert_eq!(s.state("log:001:/var/log/auth.log")["state"], "learning");
    assert_eq!(
        s.found(),
        [
            ("catalogue_full", "log:others", 4997),
            ("new_message", A, 1)
        ]
    );
    let mut all = s.stored.values();
    let others = all.find(|d| d.entity == "log:others").unwrap();
    assert_eq!(others.values.len(), 20);
    // After a day a real source gets the place of a forged one, but never that
    // of one that has been there for long.
    s.wait(DAY + HOUR);
    s.say("192.0.2.2", "all is well");
    assert_eq!(s.state(B)["state"], "learning");
    assert_eq!(s.state(A)["state"], "watching");
    s.wait(HOUR);
    s.store();
    s.restart(1);
    assert_eq!(s.state(A)["state"], "watching");
    assert_eq!(s.c.status()["sources"].as_array().unwrap().len(), 5);
}

#[test]
fn a_changed_mask_list_makes_nothing_look_new() {
    let mut s = Sim::learned(small(), &["192.0.2.1"]);
    s.wait(HOUR);
    s.store();
    s.restart(2);
    let a = s.state(A);
    assert_eq!(a["state"], "learning_again_masks_changed");
    assert_eq!(a["masks_before"], 1);
    assert_eq!(a["blind_for_secs"], 14 * DAY);
    s.say("192.0.2.1", "has another number now");
    s.wait(5 * DAY);
    s.store();
    // Going on after another restart, not starting again.
    s.restart(2);
    assert_eq!(s.state(A)["blind_for_secs"], 9 * DAY);
    s.wait(9 * DAY);
    s.say("192.0.2.1", "has another number now");
    s.store();
    assert_eq!(s.found(), []);
    assert_eq!(s.state(A)["state"], "watching");
    s.say("192.0.2.1", "really new");
    s.store();
    assert_eq!(s.found(), [("new_message", A, 1)]);
}

#[test]
fn a_crash_at_any_moment_neither_loses_nor_repeats_a_report() {
    // Each step says something, waits and stores. The crash comes in step
    // `at`, before or after the files are written, and everything from `back`
    // lines before is read again.
    let run = |crash: Option<(usize, bool, usize)>| {
        let mut s = Sim::new(Settings {
            learning_days: 0,
            ..small()
        });
        for step in 0..24 {
            let l = ["192.0.2.1", "192.0.2.2"][step % 2];
            s.say(l, &words(step as u64 / 3));
            s.say(l, "all is well");
            s.wait(4 * MINUTE);
            match crash {
                Some((at, written, back)) if at == step => {
                    if written {
                        s.store();
                    } else {
                        drop(s.report());
                    }
                    s.restart(1);
                    let from = s.log.len().saturating_sub(back);
                    for i in from..s.log.len() {
                        let l = s.log[i].clone();
                        s.take(&l);
                    }
                }
                _ => s.store(),
            }
        }
        s.wait(10 * MINUTE);
        s.store();
        s.c.collect(s.now(), true).write(&s.c.dir());
        // With the count of each template: nothing is counted twice.
        (s.stored, list(s.dir.path(), &s.set, "").unwrap())
    };
    let whole = run(None);
    assert!(whole.0.len() >= 4, "{}", whole.0.len());
    for at in 0..24 {
        for written in [true, false] {
            for back in [10, 60] {
                let r = run(Some((at, written, back)));
                assert_eq!(r, whole, "{at} {written} {back}");
            }
        }
    }
}

#[test]
fn an_index_that_is_away_loses_no_report_and_fills_no_memory() {
    let set = Settings {
        per_source: 300,
        ..small()
    };
    let mut s = Sim::learned(set, &["192.0.2.1"]);
    // Nothing is collected for five hours.
    for i in 0..10 {
        s.say("192.0.2.1", &words(i));
        s.wait(30 * MINUTE);
    }
    s.store();
    // As many as if it had been there: one for each hour.
    assert_eq!(s.found(), [("new_message", A, 2); 5]);
    // Nor for five days: then the last one takes in the rest.
    for i in 10..250 {
        s.say("192.0.2.1", &words(i));
        s.wait(30 * MINUTE);
    }
    s.store();
    let all: Vec<usize> = s.found().iter().map(|f| f.2).collect();
    assert_eq!((all.len(), all.iter().sum::<usize>()), (5 + 25, 250));
}

#[test]
fn a_file_that_cannot_be_written_holds_up_the_place() {
    let mut s = Sim::learned(small(), &["192.0.2.1"]);
    s.wait(HOUR);
    s.store();
    s.say("192.0.2.1", "a new thing");
    let t = s.now();
    assert!(!s.c.saved_up_to(t));
    let failed = s.report().write(Path::new("/nowhere"));
    assert!(!failed.is_empty());
    s.c.written(&failed);
    assert!(!s.c.saved_up_to(t));
    s.store();
    assert!(s.c.saved_up_to(t));
    assert_eq!(s.c.status()["save_errors"], failed.len());
}

#[test]
fn what_was_hardly_said_lately_is_rare() {
    let mut s = Sim::new(small());
    s.say("192.0.2.1", "the backup failed");
    let hours = |s: &mut Sim, n| {
        for h in 0..n {
            for _ in 0..10 {
                s.say("192.0.2.1", "all is well");
            }
            if h % 24 == 0 {
                s.say("192.0.2.1", "the daily job has run");
            }
            if h % 168 == 0 {
                s.say("192.0.2.1", "the weekly job has run");
            }
            s.wait(HOUR);
            if h % 24 == 23 {
                s.store();
            }
        }
    };
    hours(&mut s, 40 * 24);
    assert_eq!(s.found(), []);
    s.say("192.0.2.1", "the backup failed");
    s.say("192.0.2.1", "the backup failed");
    s.store();
    assert_eq!(s.found(), [("rare_message", A, 1)]);
    let d = s.stored.values().next().unwrap();
    assert!(
        d.values[0].ends_with(" bits) the backup failed"),
        "{:?}",
        d.values
    );
    // Not again until it has been quiet for long.
    hours(&mut s, 24);
    s.say("192.0.2.1", "the backup failed");
    s.store();
    assert_eq!(s.stored.len(), 1);
    hours(&mut s, 60 * 24);
    s.say("192.0.2.1", "the backup failed");
    s.store();
    assert_eq!(s.stored.len(), 2);
}

#[test]
fn a_source_with_few_messages_says_nothing_about_rare_ones() {
    let mut s = Sim::new(small());
    s.say("192.0.2.1", "the backup failed");
    for _ in 0..40 {
        s.say("192.0.2.1", "all is well");
        s.wait(DAY);
    }
    s.say("192.0.2.1", "the backup failed");
    s.store();
    assert_eq!(s.found(), []);
}

#[test]
fn hostile_text_is_harmless_where_it_is_shown() {
    let mut s = Sim::learned(small(), &["192.0.2.1"]);
    let evil = "x\u{1b}]0;t\u{7}\r\n  0000 learned forged line \u{202e}\u{200b}\u{e0041}<script>";
    s.say("192.0.2.1", evil);
    let now = Some(s.wall());
    s.at(evil, evil, evil, now);
    s.at(&"a".repeat(5000), &"\u{1f600}".repeat(5000), "x", now);
    // Agent and location that give the same name when put together.
    s.at("0:1", "2", "x", now);
    s.at("0", "1:2", "x", now);
    let due = s.c.collect(s.now(), true);
    let told: String = due
        .reports
        .iter()
        .map(|d| format!("{}{}{:?}", d.summary, d.entity, d.values.concat()))
        .collect();
    due.write(&s.c.dir());
    let shown = list(s.dir.path(), &s.set, "").unwrap();
    let texts = told + &s.c.status().to_string() + &shown;
    let bad = |c: &char| {
        (c.is_control() && *c != '\n') || matches!(*c, '\u{202e}' | '\u{200b}' | '\u{e0041}')
    };
    assert_eq!(texts.chars().find(bad), None);
    // One line for each source and template: nobody can add one.
    assert_eq!(shown.lines().count(), 5 + 6);
    let status = s.c.status();
    let mut names: Vec<&str> = status["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["source"].as_str().unwrap())
        .collect();
    names.dedup();
    assert_eq!(names.len(), 5);
    assert!(names.iter().all(|n| n.len() < 300));
    let one = list(s.dir.path(), &s.set, "192.0.2.1").unwrap();
    assert_eq!(one.lines().count(), 3);
}

#[test]
fn a_damaged_file_is_put_aside_and_said() {
    let mut s = Sim::learned(small(), &["192.0.2.1", "192.0.2.2"]);
    s.wait(HOUR);
    s.store();
    let mut files = std::fs::read_dir(s.c.dir())
        .unwrap()
        .map(|f| f.unwrap().path());
    let holds = |p: &std::path::PathBuf| std::fs::read_to_string(p).unwrap().contains("192.0.2.1");
    std::fs::write(files.find(holds).unwrap(), "{").unwrap();
    s.restart(1);
    assert_eq!(s.c.status()["unreadable_files"], 1);
    assert_eq!(s.state(B)["state"], "watching");
    s.say("192.0.2.1", "all is well");
    assert_eq!(s.state(A)["state"], "learning");
}

#[test]
fn a_line_read_again_after_a_restart_is_still_new() {
    let mut s = Sim::learned(small(), &["192.0.2.1"]);
    s.say("192.0.2.1", "a new thing");
    s.say("192.0.2.1", "a new thing");
    s.store();
    let last = s.log.split_off(s.log.len() - 3);
    let told = |s: &mut Sim| last.iter().map(|l| s.take(l)).collect::<Vec<_>>();
    for _ in 0..2 {
        s.restart(1);
        // The rules have forgotten it, so they are told; nothing is counted.
        assert_eq!(told(&mut s), [None, Some(Odd::New), None]);
        s.store();
        assert_eq!(s.found(), [("new_message", A, 1)]);
    }
}

#[test]
fn a_report_covers_its_hour_however_much_is_read_at_once() {
    // Days of alerts are read in a moment when the engine was away. After a
    // crash more or less of them is read before the reports are collected, and
    // that must not make other reports of the same messages.
    let dir = tempfile::tempdir().unwrap();
    let set = Settings {
        learning_days: 0,
        ..Settings::default()
    };
    let start = Instant::now();
    let hours = 2 * HOUR as i64 * SECOND;
    let told = |at_once: u64| {
        let mut c = Catalogue::open(dir.path(), set.clone(), 1, start).unwrap();
        let mut all = BTreeMap::new();
        for i in 1..=20 {
            let v = json!({"agent": {"id": "000"}, "location": "a", "full_log": words(i)});
            let ts = WALL - (20 - i as i64) * hours;
            let f = alert::read(&v).unwrap();
            c.add(("in", i), &f, &v, Some(ts), WALL, start);
            if i % at_once == 0 {
                // Never written: as after a crash.
                for d in c.collect(start, false).reports {
                    all.insert(index::id(&d), d.values);
                }
            }
        }
        all
    };
    let one = told(1);
    assert_eq!(one.len(), 20);
    for n in [2, 5, 20] {
        assert_eq!(told(n), one, "{n}");
    }
}
