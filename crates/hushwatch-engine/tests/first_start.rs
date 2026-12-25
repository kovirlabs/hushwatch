//! An engine that ends before it has recorded how far it is done with an input
//! has recorded where it began, and counts nothing twice.
#![cfg(unix)]

use flate2::{Compression, write::GzEncoder};
use hushwatch_engine::catalogue;
use hushwatch_engine::config::Config;
use hushwatch_engine::run::Engine;
use hushwatch_engine::series::site;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tw_testgen::message::Rng;

const SECOND: i64 = 1_000_000;
/// The disk of a shared machine can stand still for minutes.
const PATIENCE: Duration = Duration::from_secs(900);

/// An index that keeps what it gets, and can be away.
#[derive(Default)]
struct Index {
    away: AtomicBool,
    docs: Mutex<Vec<Value>>,
}

fn index() -> (String, Arc<Index>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let index = Arc::new(Index::default());
    let kept = index.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut line, mut len) = (String::new(), 0);
            // The engine can be killed at any moment.
            while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                let low = line.to_lowercase();
                if let Some(n) = low.strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut body = vec![0; len];
            if r.read_exact(&mut body).is_err() {
                continue;
            }
            let status = if kept.away.load(Relaxed) { 503 } else { 200 };
            let text = String::from_utf8(body).unwrap();
            let docs: Vec<Value> = (text.lines().skip(1).step_by(2))
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect();
            let items = vec![json!({"index": {"status": 201}}); docs.len()];
            if status == 200 {
                kept.docs.lock().unwrap().extend(docs);
            }
            let a = json!({"errors": false, "items": items, "docs": []}).to_string();
            let _ = write!(
                c,
                "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{a}",
                a.len()
            );
        }
    });
    (url, index)
}

/// The logs of a network, and an engine that reads them.
struct Lab {
    dir: tempfile::TempDir,
    url: String,
    index: Arc<Index>,
    t: i64,
    n: u64,
    /// All that was written to each input.
    said: BTreeMap<String, String>,
}

/// Killed (SIGKILL) at the latest when a test fails.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn append(p: &Path, text: &str) {
    let mut how = std::fs::File::options();
    let mut f = how.append(true).create(true).open(p).unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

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

const ALL: [&str; 3] = ["conn", "dhcp", "alerts"];

impl Lab {
    /// With `days`, `alerts.json` is a link to the file of a day.
    fn new(days: bool) -> Lab {
        let (url, index) = index();
        let now = hushwatch_engine::index::now_micros();
        let lab = Lab {
            dir: tempfile::tempdir().unwrap(),
            url,
            index,
            // All within one hour, so that there is one report.
            t: (now / (3600 * SECOND) - 2) * 3600 * SECOND,
            n: 0,
            said: BTreeMap::new(),
        };
        std::fs::write(lab.path("pw"), "x").unwrap();
        // Read, but not used without TLS.
        let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        std::fs::write(lab.path("ca"), pem).unwrap();
        if days {
            lab.rotate(1);
        }
        lab
    }

    fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }

    fn log(&self, input: &str) -> PathBuf {
        self.path(&format!("{input}.json"))
    }

    /// The file of a day this many days ago, as the manager names it.
    fn day(&self, ago: i64) -> PathBuf {
        let t = self.t - ago * 86_400 * SECOND;
        let t = jiff::Timestamp::from_microsecond(t).unwrap();
        self.path(&t.strftime("%Y/%b/ossec-alerts-%d.json").to_string())
    }

    /// Begins the file of a day and makes it the current one.
    fn rotate(&self, ago: i64) {
        let p = self.day(ago);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::File::create(&p).unwrap();
        let _ = std::fs::remove_file(self.log("alerts"));
        std::fs::hard_link(&p, self.log("alerts")).unwrap();
    }

    /// As the manager does with the file of the day before.
    fn compress(&self, ago: i64) {
        let p = self.day(ago);
        let to = std::fs::File::create(format!("{}.gz", p.display())).unwrap();
        let mut z = GzEncoder::new(to, Compression::fast());
        z.write_all(&std::fs::read(&p).unwrap()).unwrap();
        z.finish().unwrap();
        std::fs::remove_file(p).unwrap();
    }

    fn config(&self, inputs: &[&str], replay: u64) -> Config {
        let p = |n: &str| self.path(n).display().to_string();
        let mut toml = format!(
            "state = '{}'\nreplay_secs = {replay}\n[index]\nurl = '{}'\nuser = 'u'\npassword_file = '{}'\nca_file = '{}'\n",
            p("state"),
            self.url,
            p("pw"),
            p("ca"),
        );
        for i in inputs {
            let format = match *i {
                "alerts" => "wazuh-alerts",
                "dhcp" => "zeek-dhcp",
                _ => "zeek-conn",
            };
            let consume = *i == "dhcp";
            toml += &format!(
                "[[input]]\npath = '{}'\nformat = '{format}'\nsource = '{i}'\nconsume = {consume}\n",
                self.log(i).display()
            );
        }
        toml += "[rules]\ninternal = ['10.0.0.0/8']\n[rules.canary]\nwazuh_rules = ['100102']\n";
        toml += "[templates]\nlearning_days = 0\n[series]\nenabled = true\n";
        std::fs::write(p("c.toml"), toml).unwrap();
        Config::read(&self.path("c.toml")).unwrap()
    }

    fn alert(&self, rule: &str, message: &str, data: Value) -> String {
        let t = self.t + self.n as i64 * SECOND / 100;
        let t = jiff::Timestamp::from_microsecond(t).unwrap();
        let ts = t.strftime("%Y-%m-%dT%H:%M:%S%.3f+0000").to_string();
        json!({"timestamp": ts, "rule": {"id": rule, "description": "generated"},
            "agent": {"id": "000", "name": "generated"}, "location": "gen",
            "full_log": message, "data": data})
        .to_string()
            + "\n"
    }

    /// The next line of an input.
    fn line(&mut self, input: &str) -> String {
        self.n += 1;
        let n = self.n;
        let ts = (self.t + n as i64 * SECOND / 100) as f64 / 1e6;
        let v = match input {
            "alerts" => return self.alert("1", &words(n / 3 % 3), json!({})),
            "dhcp" => {
                json!({"ts": ts, "uids": ["C"], "mac": format!("00:00:5e:00:53:{:02x}", n % 4),
                "host_name": format!("host-{}", n % 4), "assigned_addr": format!("10.0.1.{}", n % 4 + 1),
                "msg_types": ["REQUEST", "ACK"], "filler": "x".repeat(700), "n": n})
            }
            _ => json!({"ts": ts, "uid": "C", "id.orig_h": format!("10.0.0.{}", n % 4 + 1),
                "id.orig_p": 5000, "id.resp_h": "192.0.2.1", "id.resp_p": 443, "proto": "tcp",
                "duration": 1.5, "history": "ShADad", "orig_ip_bytes": 100, "resp_ip_bytes": 200}),
        };
        format!("{v}\n")
    }

    fn write(&mut self, inputs: &[&str], lines: usize) {
        for _ in 0..lines {
            for i in inputs {
                let text = self.line(i);
                self.say(i, &text);
            }
        }
    }

    fn say(&mut self, input: &str, text: &str) {
        append(&self.log(input), text);
        *self.said.entry(input.into()).or_default() += text;
    }

    fn canary(&mut self) {
        let text = self.alert("100102", "touched", json!({"srcip": "192.0.2.77"}));
        self.say("alerts", &text);
    }

    /// Reads all there is and ends in good order. Then all is in the files, but
    /// with 900 for `replay` no place is.
    fn run(&self, inputs: &[&str], replay: u64) -> Value {
        let e = Engine::start(self.config(inputs, replay)).unwrap();
        self.read(&e, inputs.len());
        let s = e.status();
        e.stop();
        s
    }

    fn read(&self, e: &Engine, inputs: usize) {
        let end = Instant::now() + PATIENCE;
        // What the status says can be a second old.
        std::thread::sleep(Duration::from_millis(1500));
        loop {
            let s = e.status();
            let left = s["bytes_not_read_yet"].as_object();
            if left.is_some_and(|m| m.len() == inputs && m.values().all(|v| v == 0)) {
                break;
            }
            assert!(Instant::now() < end, "{s}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn program(&self) -> Running {
        let log = std::fs::File::options()
            .append(true)
            .create(true)
            .open(self.path("log"))
            .unwrap();
        Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
            .arg("run")
            .arg(self.path("c.toml"))
            .stderr(Stdio::from(log))
            .spawn()
            .map(Running)
            .unwrap()
    }

    fn places(&self) -> Value {
        let b = std::fs::read(self.path("state/places.json")).unwrap_or_default();
        serde_json::from_slice(&b).unwrap_or_default()
    }

    /// All that was counted, in lines of text.
    fn counted(&self) -> Vec<String> {
        let cfg = Config::read(&self.path("c.toml")).unwrap();
        let b = tw_signal::Book::open(&cfg.state, cfg.series.clone(), site(&cfg), Instant::now());
        let mut all = vec![];
        for (day, v) in b.unwrap().store().dump().as_object().unwrap() {
            all.push(format!("series, day {day}: heard {}", v["heard"]));
            for r in v["all"].as_array().unwrap() {
                all.push(format!("series, day {day}: {r}"));
            }
        }
        let out = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
            .arg("devices")
            .arg(self.path("c.toml"))
            .arg("host-")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let mut who = String::new();
        for l in String::from_utf8(out.stdout).unwrap().lines() {
            if let Some(i) = l.find("00:00:5e:") {
                who = l[i..i + 17].into();
            }
            if let Some(i) = l.find("DHCP: ") {
                let n: String = l[i..].split(' ').take(3).collect::<Vec<_>>().join(" ");
                all.push(format!("device {who}: {n}"));
            }
        }
        let list = catalogue::list(&cfg.state, &cfg.templates, "").unwrap();
        all.extend(list.lines().map(|l| format!("catalogue: {l}")));
        all
    }

    /// What was counted has to be what one engine counts that reads all the
    /// lines once.
    fn counted_once(&self) {
        let one = Lab::new(false);
        for (input, text) in &self.said {
            append(&one.log(input), text);
        }
        one.run(&ALL, 900);
        same(&self.counted(), &one.counted());
    }

    fn found(&self, rule: &str) -> Vec<String> {
        let docs = self.index.docs.lock().unwrap();
        let of = docs.iter().filter(|d| d["rule"] == rule);
        let mut who: Vec<String> = of.map(|d| d["entity"].to_string()).collect();
        who.sort();
        who.dedup();
        who
    }
}

/// Says what differs.
fn same(got: &[String], want: &[String]) {
    for what in ["series", "device", "catalogue"] {
        assert!(want.iter().any(|l| l.starts_with(what)), "{what}: {want:?}");
    }
    let not_in = |a: &[String], b: &[String], sign: &str| -> String {
        let only = a.iter().filter(|l| !b.contains(l));
        only.map(|l| format!("{sign} {l}\n")).collect()
    };
    assert!(
        got == want,
        "counted (-), and there was (+):\n{}{}",
        not_in(got, want, "-"),
        not_in(want, got, "+")
    );
}

#[test]
fn an_engine_that_ends_before_the_first_place_counts_nothing_twice() {
    for days in [false, true] {
        let mut lab = Lab::new(days);
        lab.write(&ALL, 20);
        lab.run(&ALL, 900);
        // Once more without anything new, and then with more.
        lab.run(&ALL, 900);
        lab.write(&ALL, 15);
        let s = lab.run(&ALL, 900);
        assert_eq!(s["places_lost"], 0, "{s}");
        lab.counted_once();
        // And when a place is recorded at last.
        lab.write(&ALL, 5);
        let e = Engine::start(lab.config(&ALL, 1)).unwrap();
        let end = Instant::now() + PATIENCE;
        let done = |p: &Value| {
            let all = p.as_object().unwrap();
            all.len() == 3 && all.values().all(|p| p["offset"].as_u64() > Some(0))
        };
        while !lab.places().is_object() || !done(&lab.places()) {
            assert!(Instant::now() < end, "{}", lab.places());
            std::thread::sleep(Duration::from_millis(50));
        }
        e.stop();
        lab.write(&ALL, 5);
        lab.run(&ALL, 1);
        lab.counted_once();
    }
}

#[test]
fn an_input_that_is_added_later_is_counted_once_too() {
    for days in [false, true] {
        let mut lab = Lab::new(days);
        lab.write(&ALL, 10);
        let e = Engine::start(lab.config(&["conn"], 1)).unwrap();
        let end = Instant::now() + PATIENCE;
        let name = lab.log("conn").display().to_string();
        while lab.places()[&name]["offset"].as_u64().unwrap_or(0) == 0 {
            assert!(Instant::now() < end, "no place recorded");
            std::thread::sleep(Duration::from_millis(50));
        }
        e.stop();
        for _ in 0..2 {
            lab.write(&ALL, 10);
            lab.run(&ALL, 900);
        }
        lab.counted_once();
    }
}

#[test]
fn files_that_change_after_the_first_start_are_read_to_their_end() {
    // One for each day: the first is compressed, with lines nobody has read.
    let mut lab = Lab::new(true);
    lab.write(&ALL, 10);
    lab.run(&ALL, 900);
    lab.write(&["alerts"], 5);
    lab.canary();
    lab.rotate(0);
    lab.compress(1);
    lab.write(&["alerts"], 5);
    // One that grows, renamed.
    lab.write(&["conn"], 5);
    std::fs::rename(lab.log("conn"), lab.path("conn.1")).unwrap();
    lab.write(&["conn"], 5);
    let s = lab.run(&ALL, 900);
    assert_eq!(
        (&s["places_lost"], &s["files_not_read"]),
        (&json!(0), &json!(0)),
        "{s}"
    );
    assert_eq!(lab.found("canary").len(), 1);
    lab.counted_once();
}

#[test]
fn a_file_that_was_replaced_is_a_new_one_and_that_is_said() {
    let mut lab = Lab::new(false);
    lab.write(&ALL, 10);
    lab.run(&ALL, 900);
    for i in ALL {
        std::fs::remove_file(lab.log(i)).unwrap();
    }
    lab.write(&ALL, 12);
    let s = lab.run(&ALL, 900);
    assert_eq!(s["places_lost"], 3, "{s}");
    lab.counted_once();
    // It began anew there, and that was recorded too.
    lab.write(&ALL, 3);
    let s = lab.run(&ALL, 900);
    assert_eq!(s["places_lost"], 0, "{s}");
    lab.counted_once();
}

#[test]
fn a_file_without_a_whole_line_at_the_first_start_is_counted_once() {
    for days in [false, true] {
        let mut lab = Lab::new(days);
        // One is missing, one empty, one has half a line.
        std::fs::write(lab.log("dhcp"), "").unwrap();
        let first = lab.line("alerts");
        lab.say("alerts", &first[..40]);
        let e = Engine::start(lab.config(&ALL, 900)).unwrap();
        std::thread::sleep(Duration::from_secs(1));
        lab.say("alerts", &first[40..]);
        lab.write(&ALL, 6);
        lab.read(&e, 3);
        e.stop();
        lab.write(&ALL, 6);
        lab.run(&ALL, 900);
        lab.counted_once();
    }
}

#[test]
fn nothing_is_lost_if_the_index_is_away_at_the_first_start() {
    let mut lab = Lab::new(true);
    lab.write(&ALL, 10);
    lab.canary();
    lab.index.away.store(true, Relaxed);
    lab.run(&ALL, 900);
    assert!(lab.found("canary").is_empty());
    lab.index.away.store(false, Relaxed);
    lab.write(&ALL, 3);
    lab.run(&ALL, 900);
    assert_eq!(lab.found("canary").len(), 1);
    assert_eq!(lab.found("new_message").len(), 1);
    lab.counted_once();
}

/// The real program, killed with SIGKILL at any moment after its first start,
/// before, while and after things are saved for the first time.
#[test]
fn an_engine_that_is_killed_right_after_its_first_start_counts_each_line_once() {
    let seed = std::env::var("SEED").map_or(1, |s| s.parse().unwrap());
    let mut r = Rng::new(seed);
    for round in 0..6 {
        let mut lab = Lab::new(round % 2 == 1);
        lab.config(&ALL, 1);
        lab.write(&ALL, 30);
        let mut waits = vec![];
        for _ in 0..3 {
            let e = lab.program();
            let wait = r.range(0, 40);
            if round < 4 {
                // Not before something is saved, which a slow disk puts off.
                let end = Instant::now() + PATIENCE;
                let some = |n: &str| {
                    let all = std::fs::read_dir(lab.path("state").join(n));
                    all.is_ok_and(|mut d| {
                        d.any(|f| f.unwrap().path().extension().is_some_and(|e| e == "json"))
                    })
                };
                while !some(["series", "templates", "devices"][round % 3]) {
                    assert!(Instant::now() < end, "nothing was saved");
                    std::thread::sleep(Duration::from_millis(2));
                }
                std::thread::sleep(Duration::from_millis(wait));
            } else {
                std::thread::sleep(Duration::from_millis(wait * 50));
            }
            drop(e);
            waits.push((wait, lab.places().to_string()));
            lab.write(&ALL, 4);
        }
        lab.run(&ALL, 900);
        println!("round {round}: {waits:?}");
        lab.counted_once();
    }
}

/// The disk does not take the place where reading begins.
#[test]
fn without_a_start_on_the_disk_nothing_is_saved_and_detections_go_out() {
    let mut lab = Lab::new(true);
    lab.write(&ALL, 10);
    lab.canary();
    let in_the_way = lab.path("state/places.new");
    std::fs::create_dir_all(&in_the_way).unwrap();
    let e = Engine::start(lab.config(&ALL, 1)).unwrap();
    lab.read(&e, 3);
    let end = Instant::now() + PATIENCE;
    while lab.found("canary").is_empty() || lab.found("new_message").is_empty() {
        assert!(Instant::now() < end, "{}", e.status());
        std::thread::sleep(Duration::from_millis(50));
    }
    // Long enough for a place, and so for all to be saved.
    std::thread::sleep(Duration::from_secs(3));
    e.stop();
    for n in ["series", "templates", "devices"] {
        let all = std::fs::read_dir(lab.path("state").join(n)).unwrap();
        let all: Vec<_> = all.map(|f| f.unwrap().file_name()).collect();
        let saved = all.iter().any(|n| n.to_string_lossy().ends_with(".json"));
        assert!(!saved, "{n}: {all:?}");
    }
    std::fs::remove_dir(in_the_way).unwrap();
    lab.write(&ALL, 3);
    lab.run(&ALL, 900);
    lab.counted_once();
}
