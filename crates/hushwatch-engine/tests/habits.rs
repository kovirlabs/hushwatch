//! Locked habits in the engine: weeks of generated connections go through the real stages,
//! into an index that is a stand-in, and the program is killed, stopped, set up otherwise and
//! given orders meanwhile.
#![cfg(unix)]

#[path = "../../tw-signal/tests/life/mod.rs"]
mod life;

use hushwatch_engine::config::Config;
use hushwatch_engine::index::now_micros;
use hushwatch_engine::run::Engine;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MINUTE: i64 = 60_000_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

/// Works by day, and by night from some day on.
const MOVES: &str = "10.0.0.10";
/// Does a little more each week.
const GROWS: &str = "10.0.0.11";
/// Stays what it is.
const STAYS: &str = "10.0.0.12";

type Stored = Arc<Mutex<BTreeMap<String, Value>>>;

/// Keeps what it is given by id. Of each three writes it refuses the first with an error and
/// takes only one detection of the second, if `bad`. It takes none while `closed`.
fn index(bad: bool, closed: Arc<AtomicBool>) -> (String, Stored) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let stored = Stored::default();
    let kept = stored.clone();
    std::thread::spawn(move || {
        let mut writes = 0;
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut line, mut len) = (String::new(), 0);
            while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut body = vec![0; len];
            // The engine can be killed at any moment.
            if r.read_exact(&mut body).is_err() {
                continue;
            }
            let lines = body.split(|b| *b == b'\n').filter(|l| !l.is_empty());
            let lines: Vec<Value> = lines
                .filter_map(|l| serde_json::from_slice(l).ok())
                .collect();
            let given: Vec<_> = lines
                .chunks(2)
                .filter(|p| p[0]["index"]["_id"].is_string())
                .collect();
            writes += usize::from(!given.is_empty());
            let turn = match given.is_empty() {
                false if closed.load(Ordering::Relaxed) => 1,
                false if bad => writes % 3,
                _ => 0,
            };
            if turn == 1 {
                let none = "HTTP/1.1 503 X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                let _ = c.write_all(none.as_bytes());
                continue;
            }
            let mut items = vec![];
            for p in given {
                if turn == 2 && !items.is_empty() {
                    items.push(json!({"index": {"status": 429, "error": {"type": "busy"}}}));
                    continue;
                }
                items.push(json!({"index": {"status": 201}}));
                let id = p[0]["index"]["_id"].as_str().unwrap();
                kept.lock().unwrap().insert(id.into(), p[1].clone());
            }
            let a = json!({"errors": turn == 2, "items": items, "docs": []}).to_string();
            let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close";
            let _ = write!(c, "{head}\r\ncontent-length: {}\r\n\r\n{a}", a.len());
        }
    });
    (url, stored)
}

struct Lab {
    dir: tempfile::TempDir,
    url: String,
    stored: Stored,
    closed: Arc<AtomicBool>,
}

const ON: &str = "[habits]\nenabled = true\n";

impl Lab {
    fn new(bad: bool) -> Lab {
        let closed = Arc::default();
        let (url, stored) = index(bad, Arc::clone(&closed));
        // In memory where that is possible: a shared disk can stand still.
        let dir = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir());
        let lab = Lab {
            dir: dir.unwrap(),
            url,
            stored,
            closed,
        };
        for f in ["conn", "stats"] {
            std::fs::write(lab.file(f), "").unwrap();
        }
        lab
    }

    fn file(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }

    fn config(&self, more: &str) -> PathBuf {
        std::fs::write(self.file("pw"), "x").unwrap();
        let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        std::fs::write(self.file("ca"), pem).unwrap();
        let (d, url) = (self.dir.path().display(), &self.url);
        let toml = format!(
            "state = '{d}/state'\nreplay_secs = 1\n\
             [index]\nurl = '{url}'\nuser = 'u'\npassword_file = '{d}/pw'\nca_file = '{d}/ca'\n\
             [[input]]\npath = '{d}/conn'\nformat = 'zeek-conn'\nsource = 'zeek'\n\
             [[input]]\npath = '{d}/stats'\nformat = 'zeek-stats'\nsource = 'zeek'\n\
             [rules]\ninternal = ['10.0.0.0/8']\n\
             [absence]\nenabled = false\n[slow]\nenabled = false\n\
             [series]\nenabled = true\n{more}"
        );
        std::fs::write(self.file("c.toml"), toml).unwrap();
        self.file("c.toml")
    }

    /// Adds what the sensor writes on the days from `from` up to `to`, counted back from today.
    /// `n` tells how many connections a device has in an hour.
    fn weeks(&self, days: std::ops::Range<i64>, n: impl Fn(&str, i64, i64) -> u64) {
        let (now, mut conns, mut stats) = (now_micros(), String::new(), String::new());
        for d in days {
            for h in 0..24 {
                let hour = (now.div_euclid(DAY) + d) * DAY + h * HOUR;
                for m in 0..6 {
                    let t = hour + m * 10 * MINUTE;
                    if t < now {
                        let v = json!({"ts": t as f64 / 1e6, "peer": "zeek", "pkts_proc": 900,
                            "pkts_dropped": 0});
                        let _ = writeln!(stats, "{v}");
                    }
                }
                for who in [MOVES, GROWS, STAYS] {
                    let n = n(who, d, h);
                    for k in 0..n {
                        let t = hour + 58 * MINUTE * k as i64 / n as i64;
                        if t < now {
                            conns += &conn(who, t, 3000);
                        }
                    }
                }
            }
        }
        for (f, text) in [("conn", conns), ("stats", stats)] {
            let mut f = std::fs::File::options()
                .append(true)
                .open(self.file(f))
                .unwrap();
            f.write_all(text.as_bytes()).unwrap();
        }
    }

    /// Ten an hour from midnight to 8, to addresses that do not answer.
    fn lone_packets(&self, days: std::ops::Range<i64>, who: &str) {
        let mut all = String::new();
        for (d, h) in days.flat_map(|d| (0..8).map(move |h| (d, h))) {
            let hour = (now_micros().div_euclid(DAY) + d) * DAY + h * HOUR;
            for k in 0..10 {
                all += &conn(who, hour + k * MINUTE, 40).replace("ShADadFf", "S");
            }
        }
        let mut f = std::fs::File::options()
            .append(true)
            .open(self.file("conn"))
            .unwrap();
        f.write_all(all.as_bytes()).unwrap();
    }

    fn of(&self, rule: &str) -> Vec<Value> {
        let s = self.stored.lock().unwrap();
        s.values().filter(|v| v["rule"] == rule).cloned().collect()
    }

    /// Everything that was told, but for its id.
    fn told(&self) -> BTreeMap<String, Value> {
        let s = self.stored.lock().unwrap();
        let all = s.iter().filter(|v| v.1["rule"].is_string());
        all.map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    fn state(&self) -> PathBuf {
        self.file("state")
    }

    fn habits(&self) -> Value {
        let b = std::fs::read(self.state().join("habits.json")).unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    /// Runs until all days are judged that are over.
    fn run(&self, more: &str) -> Value {
        let e = Engine::start(Config::read(&self.config(more)).unwrap()).unwrap();
        let s = until(&e, judged);
        e.stop();
        s
    }

    fn command(&self, args: &[&str]) -> (bool, String) {
        self.command_with(args, "")
    }

    fn command_with(&self, args: &[&str], typed: &str) -> (bool, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
            .args(["habit", args[0]])
            .arg(self.file("c.toml"))
            .args(&args[1..])
            .env("USER", "ann")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may not want to read it.
        let _ = c.stdin.take().unwrap().write_all(typed.as_bytes());
        let o = c.wait_with_output().unwrap();
        let text = [o.stdout, o.stderr].concat();
        (o.status.success(), String::from_utf8(text).unwrap())
    }
}

fn conn(who: &str, t: i64, bytes: u64) -> String {
    let v = json!({"ts": t as f64 / 1e6, "uid": "C", "id.orig_h": who, "id.orig_p": 5000,
        "id.resp_h": "198.51.100.1", "id.resp_p": 443, "proto": "tcp", "duration": 0.1,
        "history": "ShADadFf", "orig_ip_bytes": bytes, "resp_ip_bytes": 2000});
    format!("{v}\n")
}

fn until(e: &Engine, mut done: impl FnMut(&Value) -> bool) -> Value {
    let t = Instant::now();
    loop {
        let s = e.status();
        if done(&s) {
            return s;
        }
        assert!(t.elapsed() < Duration::from_secs(600), "{s}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn all_read(s: &Value) -> bool {
    let left = s["bytes_not_read_yet"].as_object().unwrap();
    left.len() == 2 && left.values().all(|n| *n == 0)
}

/// The last day that is over, an hour after its end, is judged, and its reports are stored.
fn judged(s: &Value) -> bool {
    let last = (now_micros() - 61 * MINUTE).div_euclid(DAY) * DAY;
    let last = jiff::Timestamp::from_microsecond(last).unwrap();
    s["habits"]["judged_to"] == last.strftime("%Y-%m-%d").to_string()
        && s["habits"]["reports_waiting"] == 0
}

/// Ends the program when the test does, however that is.
struct Running(Child);

impl Running {
    fn start(config: &Path) -> Running {
        let mut c = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"));
        let c = c.arg("run").arg(config).stderr(Stdio::null()).spawn();
        Running(c.unwrap())
    }

    fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn by_day(h: i64) -> u64 {
    if (8..18).contains(&h) { 10 } else { 0 }
}

/// One moves its work to the night three weeks ago, one does 10 % more each week, and one
/// stays what it is.
fn changes(who: &str, d: i64, h: i64) -> u64 {
    match who {
        MOVES if d >= -21 => by_day((h + 12) % 24),
        GROWS => (8.0 * 1.1f64.powf((d + 70).max(0) as f64 / 7.0)) as u64,
        _ => by_day(h),
    }
}

fn who(all: &[Value]) -> BTreeSet<&str> {
    all.iter().map(|v| v["entity"].as_str().unwrap()).collect()
}

#[test]
fn a_slow_rise_and_work_by_night_are_told_once_however_often_it_is_killed() {
    let calm = Lab::new(false);
    calm.weeks(-88..1, changes);
    calm.run(ON);
    let want = calm.told();
    let proved = calm.of("habit_changed");
    let addr = |a: &str| format!("addr:{a}");
    let all = [addr(MOVES), addr(GROWS)];
    let both: BTreeSet<&str> = all.iter().map(String::as_str).collect();
    assert_eq!(who(&proved), both, "{proved:#?}");
    assert!(want.values().all(|v| v["confidence"] == "low"), "{want:#?}");
    assert!(want.values().all(|v| v["entity"] != addr(STAYS)));

    let l = Lab::new(true);
    l.weeks(-88..1, changes);
    let config = l.config(ON);
    let mut before = None;
    for n in 0.. {
        let e = Running::start(&config);
        // While it reads, while it judges, and after it has told.
        std::thread::sleep(Duration::from_millis(3000 + 1370 * n % 9000));
        e.kill();
        let f = l.state().join("habits.json");
        let now = f.exists().then(|| l.habits()["day"].as_i64()).flatten();
        // What is judged stays judged.
        assert!(now >= before, "{now:?} after {before:?}");
        before = now;
        let over = (now_micros() - 61 * MINUTE).div_euclid(DAY);
        if now == Some(over) && l.habits()["reports"] == json!([]) {
            println!("killed {} times", n + 1);
            assert!(n > 4, "it was not killed often enough to mean anything");
            break;
        }
        assert!(n < 150, "it does not get on: {now:?}");
    }
    assert_eq!(l.told(), want);
    // The files are the same, too: nothing was learned twice or left out.
    assert_eq!(l.habits()["habits"], calm.habits()["habits"]);
    assert_eq!(l.habits()["notes"], calm.habits()["notes"]);
}

/// The homes of the gate of S8, in the engine: everything a sensor writes in ten weeks.
#[test]
fn ordinary_homes_are_not_reported() {
    let l = Lab::new(false);
    let today = now_micros().div_euclid(DAY);
    // They begin on a Monday.
    let first = today - 63 - (today - 63 + 3).rem_euclid(7);
    let days = (today - first + 1) as usize;
    let (mut conns, mut stats) = (vec![], String::new());
    for seed in 0..3u8 {
        let home = life::home(7000 + u64::from(seed), 77, life::ORDINARY);
        for (i, hours) in home.hosts.values().enumerate() {
            let who = format!("10.0.{seed}.{}", 10 + i);
            for (h, n) in hours.iter().enumerate().take(days * 24) {
                // A tenth of the connections, with as much in all: a test must end.
                let [whole, up, ..] = n.unwrap();
                let n = whole.div_ceil(10);
                for k in 0..n {
                    let t = first * DAY + h as i64 * HOUR + 58 * MINUTE * k as i64 / n as i64;
                    conns.push((t, conn(&who, t, up / n + 200)));
                }
            }
        }
    }
    conns.retain(|c| c.0 < now_micros());
    conns.sort_by_key(|c| c.0);
    let conns: String = conns.into_iter().map(|c| c.1).collect();
    let mut t = first * DAY;
    while t < now_micros() {
        let v = json!({"ts": t as f64 / 1e6, "peer": "zeek", "pkts_proc": 900, "pkts_dropped": 0});
        let _ = writeln!(stats, "{v}");
        t += 10 * MINUTE;
    }
    std::fs::write(l.file("conn"), conns).unwrap();
    std::fs::write(l.file("stats"), stats).unwrap();
    let s = l.run(ON);
    assert_eq!(s["habits"]["locked"], 18, "{}", s["habits"]);
    assert_eq!(s["habits"]["last_day"]["too_little_known"], 0);
    assert_eq!(l.told(), BTreeMap::new());
}

/// What the sensor counts can be read long before its connections are. A day of which only half
/// is read must not pass for a quiet one, so nothing is judged before all is read, and has had
/// five seconds to go through the engine.
#[test]
fn no_day_is_judged_before_everything_is_read() {
    let l = Lab::new(false);
    // There are series when it begins, and days that came while it was off.
    l.weeks(-30..-5, changes);
    let e = Engine::start(Config::read(&l.config("")).unwrap()).unwrap();
    until(&e, all_read);
    std::thread::sleep(Duration::from_secs(3));
    e.stop();
    l.weeks(-5..1, changes);
    let e = Engine::start(Config::read(&l.config(ON)).unwrap()).unwrap();
    let mut read = None;
    until(&e, |s| {
        if all_read(s) {
            read.get_or_insert_with(Instant::now);
        }
        s["habits"]["judged_to"].is_string()
    });
    // It notices the end up to a second before this does.
    let after = read.map(|t| t.elapsed());
    assert!(after > Some(Duration::from_secs(3)), "{after:?}");
    until(&e, judged);
    assert_eq!(e.status()["habits"]["waits_for"], Value::Null);
    e.stop();
}

/// Everything was off for three weeks. What is locked is still there, the time between is
/// unknown, and what is different since is found.
#[test]
fn after_a_long_outage_it_goes_on_where_it_was() {
    let l = Lab::new(false);
    l.weeks(-80..-40, |_, _, h| by_day(h));
    let before = {
        let e = Engine::start(Config::read(&l.config(ON)).unwrap()).unwrap();
        until(&e, |s| {
            s["habits"]["locked"] == 3 && s["habits"]["judged_to"].is_string() && {
                let last =
                    jiff::Timestamp::from_microsecond((now_micros().div_euclid(DAY) - 41) * DAY);
                s["habits"]["judged_to"] == last.unwrap().strftime("%Y-%m-%d").to_string()
            }
        });
        e.stop();
        l.habits()
    };
    l.weeks(-19..1, |who, _, h| {
        let by_night = who == MOVES;
        by_day(if by_night { (h + 12) % 24 } else { h })
    });
    let s = l.run(ON);
    assert_eq!(s["habits"]["locked"], 3);
    let first = |v: &Value| -> Vec<Value> {
        let all = v["habits"].as_array().unwrap().iter();
        all.map(|h| h["locked"][0]["first"].clone()).collect()
    };
    assert_eq!(first(&before), first(&l.habits()));
    let told = l.of("habit_changed");
    assert_eq!(who(&told), BTreeSet::from(["addr:10.0.0.10"]), "{told:#?}");
}

/// The state of an engine that knew nothing of this. Then it is switched on, off and on.
#[test]
fn it_begins_with_what_there_is_and_can_be_switched_off_and_on() {
    let l = Lab::new(false);
    l.weeks(-50..1, |who, d, h| {
        if who == GROWS {
            by_day(h)
        } else {
            changes(who, d, h)
        }
    });
    let files = |l: &Lab| (l.state().join("habits.json"), l.state().join("habits"));
    for more in ["", "[habits]\nhours = 60\n", "[habits]\nenabled = false\n"] {
        let e = Engine::start(Config::read(&l.config(more)).unwrap()).unwrap();
        until(&e, all_read);
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!(e.status()["habits"], Value::Null, "{more}");
        e.stop();
        let (file, folder) = files(&l);
        assert!(!file.exists() && !folder.exists(), "{more}");
    }
    assert_eq!(l.told(), BTreeMap::new());
    let s = l.run(ON);
    assert_eq!(s["habits"]["locked"], 3);
    let told = l.told();
    assert_eq!(
        who(&l.of("habit_changed")),
        BTreeSet::from(["addr:10.0.0.10"])
    );
    let kept = l.habits();
    let e = Engine::start(Config::read(&l.config("")).unwrap()).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(e.status()["habits"], Value::Null);
    e.stop();
    assert_eq!(l.habits(), kept, "it waits");
    let s = l.run(ON);
    assert_eq!(s["habits"]["locked"], 3);
    assert_eq!(l.told(), told, "nothing is told again");
}

fn seen_by_night(l: &Lab) {
    l.weeks(-50..1, |who, d, h| {
        if who == GROWS {
            by_day(h)
        } else {
            changes(who, d, h)
        }
    });
}

#[test]
fn a_change_is_accepted_with_and_without_an_engine() {
    let l = Lab::new(false);
    // One does three times as much by day, and lone packets go out in its name by night.
    l.weeks(-50..1, |who, d, h| match who {
        GROWS if d >= -21 => 3 * by_day(h),
        GROWS => by_day(h),
        _ => changes(who, d, h),
    });
    l.lone_packets(-21..1, GROWS);
    // Before there is anything at all.
    l.config(ON);
    let (ok, text) = l.command(&["accept", MOVES, "works at night"]);
    assert!(!ok && text.contains("nothing is locked"), "{text}");
    let e = Engine::start(Config::read(&l.config(ON)).unwrap()).unwrap();
    until(&e, judged);
    let anew = |who: &str| {
        let f = l.habits();
        let mut all = f["habits"].as_array().unwrap().iter();
        let mine = all.find(|h| h["key"]["host"] == who).unwrap();
        let all = mine["locked"].as_array().unwrap().iter();
        let of = all.filter(|l| l["anew"].is_i64());
        of.map(|l| l["feature"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    for (args, says) in [
        (&["accept", "10.0.0.99", "x"][..], "nothing is locked"),
        (&["accept", STAYS, "x"], "nothing was reported"),
        (&["accept", "printer", "x"], "is no device"),
        (&["accept", MOVES, "  "], "say why"),
        (&["accept", MOVES], "nothing was done"),
        (
            &["accept", MOVES, "x", "habits_full"],
            "nothing was reported",
        ),
        (&["also", MOVES, "x", "speed"], "none of the words"),
        (&["also", "10.0.0.99", "x", "queries"], "nothing is locked"),
    ] {
        let (ok, text) = l.command(args);
        assert!(!ok && text.contains(says), "{args:?}: {text}");
    }
    assert_eq!(l.habits()["accepted"], json!([]));
    let (ok, text) = l.command(&["show", MOVES]);
    assert!(ok && text.contains("reported as habit_changed"), "{text}");
    assert!(
        text.contains("completed TCP connections (exchanges): "),
        "{text}"
    );
    assert!(!text.contains(STAYS), "{text}");

    // By the engine that runs.
    let (ok, text) = l.command(&["accept", MOVES, "works at night"]);
    assert!(ok && text.contains("(exchanges): "), "{text}");
    let a = l.habits()["accepted"].clone();
    assert_eq!(a.as_array().unwrap().len(), 1);
    assert_eq!(a[0]["key"]["host"], MOVES);
    assert_eq!(a[0]["who"], "ann on the command line");
    assert_eq!(a[0]["why"], "works at night");
    assert!((now_micros() - a[0]["at"].as_i64().unwrap()).abs() < 60_000_000);
    assert!(anew(MOVES).contains(&"exchanges".to_string()));
    assert!(anew(STAYS).is_empty() && anew(GROWS).is_empty());
    let s = until(&e, |s| s["habits"]["orders_done"] == 1);
    assert_eq!(s["habits"]["accepted"], 1);
    assert!(!s.to_string().contains("works at night"));

    // Something that was not reported: first it only shows it.
    let before = l.habits();
    let (ok, text) = l.command(&["also", STAYS]);
    assert!(ok && text.contains("Nothing was accepted"), "{text}");
    assert!(text.contains("(destinations): 0 hours"), "{text}");
    assert_eq!(l.habits(), before);
    let (ok, text) = l.command(&["also", STAYS, "new resolver", "destinations"]);
    assert!(ok, "{text}");
    assert_eq!(anew(STAYS), ["destinations"]);

    // Reported in two ways, of which one can be forged: he has to say which.
    let (ok, text) = l.command(&["accept", GROWS, "new program"]);
    assert!(!ok && text.contains("say which of them"), "{text}");
    assert!(
        text.contains("habit_changed and as habit_changed_unproved"),
        "{text}"
    );
    assert!(anew(GROWS).is_empty());
    let (ok, text) = l.command(&["accept", GROWS, "new program", "habit_changed"]);
    assert!(ok, "{text}");
    assert_eq!(anew(GROWS), ["exchanges"]);
    e.stop();

    // Nobody runs: the command does it itself.
    let (ok, text) = l.command(&["also", GROWS, "new server", "destinations"]);
    assert!(ok, "{text}");
    assert_eq!(anew(GROWS), ["exchanges", "destinations"]);
    let (ok, text) = l.command(&["show"]);
    assert!(ok);
    for says in [
        "ann on the command line: works at night (exchanges",
        "new resolver (destinations)",
        "new program (exchanges)",
        "new server (destinations)",
        "learning anew from",
    ] {
        assert!(text.contains(says), "{says}: {text}");
    }
    // The next engine knows it. Nothing but the lock is left in the folder.
    let s = l.run(ON);
    assert_eq!(s["habits"]["accepted"], 4);
    let left = std::fs::read_dir(l.state().join("habits")).unwrap();
    let left: Vec<_> = left.map(|f| f.unwrap().file_name()).collect();
    assert_eq!(left, ["lock"]);
    // An index that is gone keeps no order waiting.
    let dead = std::fs::read_to_string(l.config(ON)).unwrap();
    let dead = dead.replace(&l.url, "http://127.0.0.1:1");
    std::fs::write(l.file("c.toml"), dead).unwrap();
    let e = Engine::start(Config::read(&l.file("c.toml")).unwrap()).unwrap();
    until(&e, |s| s["failed_writes"].as_u64() > Some(0));
    let (ok, text) = l.command(&["also", STAYS, "for the test", "queries"]);
    assert!(ok, "{text}");
    assert_eq!(e.status()["habits"]["orders_done"], 1);
    e.stop();
    // And with everything switched off it says so.
    l.config("");
    let (ok, text) = l.command(&["accept", MOVES, "x"]);
    assert!(!ok && text.contains("switched off"), "{text}");
}

/// The index takes nothing, somebody accepts something about another device, which writes the file, and
/// then the machine goes down. The report that was waiting is still told.
#[test]
fn an_order_while_a_report_waits_does_not_cost_the_report() {
    let l = Lab::new(false);
    seen_by_night(&l);
    l.closed.store(true, Ordering::Relaxed);
    let e = Running::start(&l.config(ON));
    let begin = Instant::now();
    let waiting = || {
        let f = l.state().join("habits.json");
        f.exists() && l.habits()["reports"] != json!([])
    };
    while !waiting() {
        assert!(begin.elapsed() < Duration::from_secs(600));
        std::thread::sleep(Duration::from_millis(50));
    }
    // It has them in its hands, and tries.
    std::thread::sleep(Duration::from_secs(2));
    let (ok, text) = l.command(&["also", STAYS, "for the test", "queries"]);
    assert!(ok, "{text}");
    e.kill();
    assert_eq!(l.habits()["accepted"].as_array().unwrap().len(), 1);
    assert!(l.told().is_empty());
    l.closed.store(false, Ordering::Relaxed);
    l.run(ON);
    let told = l.of("habit_changed");
    assert_eq!(who(&told), BTreeSet::from(["addr:10.0.0.10"]));
    assert_eq!(told.len(), 1);
}

/// Guests, and networks to leave out, that are named after everything was learned, reported
/// and accepted; with the habits still on, or off by then.
#[test]
fn whoever_is_left_out_later_goes_from_all_files() {
    for (more, on) in [
        ("[devices]\nguest_networks = ['10.0.0.10/32']\n", true),
        ("[devices]\nguest_networks = ['10.0.0.10/32']\n", false),
        ("ignore = ['10.0.0.10/32']\n", true),
        ("ignore = ['10.0.0.10/32']\n", false),
    ] {
        let l = Lab::new(false);
        seen_by_night(&l);
        l.run(ON);
        let (ok, text) = l.command(&["accept", MOVES, "works at night"]);
        assert!(ok, "{text}");
        assert!(l.habits()["habits"].to_string().contains(MOVES));
        // Put aside before, and left by somebody who did not wait.
        let old = l.state().join("habits.bad");
        std::fs::write(&old, format!("{{\"{MOVES}")).unwrap();
        for ext in ["answer", "taken", "new"] {
            let f = format!("{:020}-7.{ext}", 1);
            std::fs::write(l.state().join("habits").join(f), MOVES).unwrap();
        }
        let more = format!("{more}{}", if on { ON } else { "" });
        let e = Engine::start(Config::read(&l.config(&more)).unwrap()).unwrap();
        std::thread::sleep(Duration::from_secs(2));
        e.stop();
        assert!(!old.exists());
        let mut f = l.habits();
        assert_eq!(f["habits"].as_array().unwrap().len(), 2, "{more}");
        // The rule that leaves them out is written down itself.
        f.as_object_mut().unwrap().remove("follow");
        assert!(!f.to_string().contains(MOVES), "{more}: {f}");
        for p in std::fs::read_dir(l.state().join("habits")).unwrap() {
            let p = p.unwrap().path();
            let b = std::fs::read(&p).unwrap();
            assert!(!String::from_utf8_lossy(&b).contains(MOVES), "{p:?}");
        }
    }
}

/// It is off by now, a guest was named, and he cannot be removed.
#[test]
fn it_does_not_start_while_a_guest_stays_in_the_file() {
    let l = Lab::new(false);
    seen_by_night(&l);
    l.run(ON);
    let guests = "[devices]\nguest_networks = ['10.0.0.10/32']\n";
    let start = |more: &str| Engine::start(Config::read(&l.config(more)).unwrap());
    // A folder in the way of the file that is written first.
    std::fs::create_dir_all(l.state().join("habits.new").join("x")).unwrap();
    let e = start(guests).err().expect("it started");
    assert!(e.contains("habits.json"), "{e}");
    assert!(l.habits()["habits"].to_string().contains(MOVES));
    // With nobody to be removed it is no reason not to start.
    start("").unwrap().stop();
    std::fs::remove_dir_all(l.state().join("habits.new")).unwrap();
    start(guests).unwrap().stop();
    assert!(!l.habits()["habits"].to_string().contains(MOVES));
}

/// Whoever tries to log in chooses the name.
#[test]
fn an_account_is_accepted_whatever_it_is_called() {
    let l = Lab::new(false);
    seen_by_night(&l);
    l.run(ON);
    let mut f = l.habits();
    let names = ["a\tb", "a\u{a0}b", "a\u{202e}b", "x$(reboot)", "it's"];
    let key = |n: &str| tw_signal::Key::from_entity(&format!("account:{n}")).unwrap();
    let mut keys = names.map(key);
    keys.sort();
    for k in &keys {
        let mut h = f["habits"][0].clone();
        h["key"] = json!(k);
        h["locked"][0]["feature"] = json!("failures");
        f["habits"].as_array_mut().unwrap().push(h);
        let mut n = f["notes"][0].clone();
        n["key"] = json!(k);
        n["feature"] = json!("failures");
        f["notes"].as_array_mut().unwrap().push(n);
    }
    std::fs::write(l.state().join("habits.json"), f.to_string()).unwrap();
    for k in &keys {
        // As a report calls it.
        let name = k.to_string().replacen("account ", "account:", 1);
        let (ok, text) = l.command(&["show", &name]);
        assert!(ok && text.contains(&format!("{k}: locked with")), "{text}");
        let (ok, text) = l.command(&["also", &name]);
        assert!(ok && text.contains(&format!("{k}: locked with")), "{text}");
        let (ok, text) = l.command_with(&["accept", "-", "that is me"], &format!("{name}\n"));
        assert!(ok && text.contains(&format!("accepted for {k}")), "{text}");
        let tomorrow = jiff::Timestamp::from_microsecond(now_micros() + DAY).unwrap();
        let from = format!("learned anew from {} on", tomorrow.strftime("%Y-%m-%d"));
        assert!(text.contains(&from), "{text}");
        assert_eq!(
            l.habits()["accepted"].as_array().unwrap().last().unwrap()["key"],
            json!(k)
        );
    }
    let (ok, text) = l.command_with(&["accept", "-", "x"], "");
    assert!(!ok && text.contains("is no device"), "{text}");
}

/// It may lead to Watch, together with something else, and nobody is asked for a block.
#[test]
fn nobody_acts_on_a_changed_habit() {
    let l = Lab::new(false);
    seen_by_night(&l);
    let socket = l.file("socket");
    let ear = UnixListener::bind(&socket).unwrap();
    let asked = Arc::new(Mutex::new(vec![]));
    let kept = asked.clone();
    std::thread::spawn(move || {
        for c in ear.incoming() {
            let mut c = c.unwrap();
            let mut line = String::new();
            let _ = BufReader::new(c.try_clone().unwrap()).read_line(&mut line);
            kept.lock().unwrap().push(line);
            let _ = writeln!(c, "{}", json!({"verdict": "planned", "why": "x"}));
        }
    });
    let more = format!(
        "{ON}[reflex]\nenabled = true\nstrong = ['habit_changed']\n[respond]\nsocket = '{}'\n",
        socket.display()
    );
    let s = l.run(&more);
    assert!(!l.of("habit_changed").is_empty());
    // Even called strong it is a Watch, and never a vote.
    let sign = &s["reflex"]["events"]["evidence"]["habit_changed"];
    assert!(sign.as_u64().unwrap() > 0, "{}", s["reflex"]);
    assert!(!l.of("reflex_watch").is_empty());
    assert!(l.of("reflex_act").is_empty());
    assert_eq!(*asked.lock().unwrap(), Vec::<String>::new());
    assert_eq!(s["respond"]["answers"], json!({}));
}

/// The disk takes no file, and later it does. Nothing is handed out before, it is counted, and
/// an order is not called done.
#[test]
fn a_disk_that_fails_loses_nothing() {
    let l = Lab::new(false);
    seen_by_night(&l);
    // A folder in the way of the file that is written first.
    std::fs::create_dir_all(l.state().join("habits.new").join("x")).unwrap();
    let e = Engine::start(Config::read(&l.config(ON)).unwrap()).unwrap();
    let s = until(&e, |s| {
        s["habits"]["write_errors"].as_u64() > Some(3)
            && s["habits"]["reports_waiting"].as_u64() > Some(0)
    });
    assert!(l.told().is_empty(), "{s}");
    let (ok, text) = l.command(&["accept", MOVES, "x"]);
    assert!(!ok && text.contains("cannot write"), "{text}");
    std::fs::remove_dir_all(l.state().join("habits.new")).unwrap();
    until(&e, judged);
    e.stop();
    assert_eq!(
        who(&l.of("habit_changed")),
        BTreeSet::from(["addr:10.0.0.10"])
    );
    assert_eq!(l.habits()["accepted"], json!([]));
}

#[test]
fn settings_are_checked() {
    let l = Lab::new(false);
    let read = |more: &str| Config::read(&l.config(more)).map(|c| c.habits);
    let on = |more: &str| read(&format!("{ON}{more}"));
    assert!(!read("").unwrap().enabled);
    assert!(!read("[habits]\nhours = 70\n").unwrap().enabled);
    assert_eq!(on("hours = 70\n").unwrap().hours, 70);
    assert_eq!(on("").unwrap(), tw_signal::Habits::default());
    for (more, says) in [
        ("hours = 5\n", "[habits] hours must be"),
        ("hour = 5\n", "unknown field `hour`"),
        ("hours = 'x'\n", "invalid type"),
    ] {
        let e = on(more).unwrap_err();
        assert!(e.contains(says), "{more}: {e}");
    }
    let e = read("days = 27\npair_days = 9\n[habits]\nenabled = true\n").unwrap_err();
    assert!(
        e.contains("[habits] it needs series of at least 28 days"),
        "{e}"
    );
    let c = std::fs::read_to_string(l.config(ON)).unwrap();
    let off = c.replace("[series]\nenabled = true", "[series]\nenabled = false");
    std::fs::write(l.file("c.toml"), off).unwrap();
    let e = Config::read(&l.file("c.toml")).unwrap_err();
    assert!(e.contains("[habits] it needs the series"), "{e}");
}
