//! Reflex in the real program: off unless switched on, every Act in the index once
//! however often it is killed, and what other parts report reaches it. All data is
//! made up.

use hushwatch_engine::config::Config;
use hushwatch_engine::index::now_micros;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
const PLANTED: &str = "planted-name";

/// In memory where that is possible: many files are forced to disk here.
fn folder() -> tempfile::TempDir {
    let d = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir());
    d.unwrap()
}

/// What the index has, by id.
type Docs = Arc<Mutex<BTreeMap<String, Value>>>;

/// An index that refuses each third request to store something.
fn index() -> (String, Docs) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let docs = Docs::default();
    let all = docs.clone();
    std::thread::spawn(move || {
        let mut n = 0;
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut line, mut len, mut bulk) = (String::new(), 0, false);
            while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                bulk |= line.contains("/_bulk");
                if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut body = vec![0; len];
            if r.read_exact(&mut body).is_err() {
                continue;
            }
            let body = String::from_utf8_lossy(&body).into_owned();
            let lines: Vec<Value> = (body.lines())
                .map(|l| serde_json::from_str(l).unwrap_or_default())
                .collect();
            n += u32::from(bulk);
            let (status, a) = if bulk && n % 3 == 1 {
                (503, json!({"error": {"type": "refused"}, "status": 503}))
            } else {
                for two in lines.chunks(2).filter(|t| t.len() == 2) {
                    if two[1]["rule"].is_string() {
                        let id = two[0]["index"]["_id"].to_string();
                        all.lock().unwrap().insert(id, two[1].clone());
                    }
                }
                let items = vec![json!({"index": {"status": 201}}); lines.len() / 2];
                (200, json!({"errors": false, "items": items, "docs": []}))
            };
            let a = a.to_string();
            let _ = write!(
                c,
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{a}",
                a.len()
            );
        }
    });
    (url, docs)
}

fn config(dir: &Path, url: &str, more: &str) -> PathBuf {
    std::fs::write(dir.join("pw"), "x").unwrap();
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(dir.join("ca"), pem).unwrap();
    let p = |n: &str| dir.join(n).display().to_string();
    let mut toml = format!(
        "state = '{}'\nreplay_secs = 1\n[index]\nurl = '{url}'\nuser = 'u'\npassword_file = '{}'\nca_file = '{}'\n",
        p("state"),
        p("pw"),
        p("ca")
    );
    for f in ["suricata-eve", "decoys", "zeek-conn"] {
        toml += &format!("[[input]]\npath = '{}'\nformat = '{f}'\n", p(f));
    }
    std::fs::write(dir.join("c.toml"), toml + more).unwrap();
    dir.join("c.toml")
}

fn say(dir: &Path, format: &str, v: &Value) {
    let f = std::fs::File::options()
        .append(true)
        .create(true)
        .open(dir.join(format));
    writeln!(f.unwrap(), "{v}").unwrap();
}

fn decoy(dir: &Path, kind: &str, src: &str) {
    let v = json!({"v": 1, "id": "0123456789abcdef", "tree": "nas", "src": src, "kind": kind, "dport": 22,
        "user": PLANTED, "code": 4002, "ts": now_micros() as f64 / 1e6, "allowlisted": false,
        "charge": 6.0, "confirmed": 6.0});
    say(dir, "decoys", &v);
}

fn signature(dir: &Path, src: &str) {
    let t = jiff::Timestamp::now().strftime("%Y-%m-%dT%H:%M:%S%.6f+0000");
    let v = json!({"timestamp": t.to_string(), "event_type": "alert", "proto": "TCP", "app_proto": "http",
        "src_ip": src, "src_port": 50_000, "dest_ip": "198.51.100.7", "dest_port": 80, "direction": "to_server",
        "flow": {"pkts_toserver": 4, "pkts_toclient": 5, "src_ip": src, "dest_ip": "198.51.100.7"},
        "alert": {"gid": 1, "signature_id": 9_000_001, "signature": "invented", "severity": 1,
            "category": "A Network Trojan was detected"}});
    say(dir, "suricata-eve", &v);
}

/// A connection between two devices of the house.
fn conn(at: i64, a: u8, b: u8) -> Value {
    let mac = |n: u8| format!("00:00:5e:00:53:{n:02x}");
    json!({"ts": at as f64 / 1e6, "uid": "C", "id.orig_h": format!("10.0.0.{a}"), "id.orig_p": 50_000,
        "id.resp_h": format!("10.0.0.{b}"), "id.resp_p": 445, "proto": "tcp", "conn_state": "SF",
        "history": "ShADadFf", "orig_pkts": 5, "resp_pkts": 5, "orig_l2_addr": mac(a), "resp_l2_addr": mac(b)})
}

/// Stopped when it goes out of use, also by a test that fails.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(config: &Path) -> Running {
    let mut c = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"));
    c.arg("run").arg(config).stderr(Stdio::null());
    Running(c.spawn().unwrap())
}

/// The entities of the reports of a rule, one for each id.
fn about(docs: &Docs, rule: &str) -> Vec<String> {
    let all = docs.lock().unwrap();
    let mut all: Vec<_> = (all.values().filter(|d| d["rule"] == rule))
        .map(|d| d["entity"].as_str().unwrap().to_string())
        .collect();
    all.sort();
    all
}

fn wait(what: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while Instant::now() < end && !what() {
        std::thread::sleep(Duration::from_millis(100));
    }
    // Whether more comes than should.
    std::thread::sleep(Duration::from_secs(3));
}

#[test]
fn an_engine_that_is_killed_tells_each_act_once_and_loses_no_vote() {
    let d = folder();
    let (url, docs) = index();
    let c = config(d.path(), &url, "[reflex]\nenabled = true\n");
    let host = |n: u64| format!("10.0.0.{}", n + 1);
    let rounds = 14;
    for round in 0..rounds {
        let e = start(&c);
        // The first vote of one host, and the second of the one of three rounds ago.
        decoy(d.path(), "login_attempt", &host(round));
        decoy(d.path(), "touch", &host(100 + round));
        std::thread::sleep(Duration::from_millis(30 + 270 * (round * 5 % 7)));
        if round >= 3 {
            signature(d.path(), &host(round - 3));
        }
        std::thread::sleep(Duration::from_millis(20 + 190 * (round * 3 % 5)));
        drop(e);
    }
    let e = start(&c);
    let mut acts: Vec<_> = (0..rounds - 3)
        .map(|n| format!("addr:{}", host(n)))
        .collect();
    acts.sort();
    wait(|| about(&docs, "reflex_act").len() >= acts.len());
    drop(e);
    assert_eq!(about(&docs, "reflex_act"), acts);
    // Each of the others once for Watch, and nothing about more.
    let mut watch: Vec<_> = (0..rounds)
        .chain(100..100 + rounds)
        .map(|n| format!("addr:{}", host(n)))
        .collect();
    watch.sort();
    let seen = about(&docs, "reflex_watch");
    let together: u64 = (docs.lock().unwrap().values())
        .filter(|d| d["rule"] == "reflex_watches")
        .map(|d| d["observed"].as_u64().unwrap())
        .max()
        .unwrap_or(0);
    let mut once = seen.clone();
    once.dedup();
    assert_eq!(once, seen);
    assert_eq!(seen.len(), 20);
    assert!(seen.iter().all(|s| watch.contains(s)));
    assert!((4..=8).contains(&together), "{together}");
    for d in docs.lock().unwrap().values() {
        assert_eq!(d["mode"], "log-only", "{d}");
        assert!(!d.to_string().contains(PLANTED), "{d}");
    }
    let file = std::fs::read_to_string(d.path().join("state/reflex.json")).unwrap();
    assert!(!file.contains(PLANTED));
}

#[test]
fn a_device_that_is_back_after_weeks_is_at_watch() {
    let d = folder();
    let (url, docs) = index();
    let more = "[devices]\nenabled = true\n[reflex]\nenabled = true\n";
    let config = config(d.path(), &url, more);
    let c = Config::read(&config).unwrap();
    let state = d.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    // Fifty days with the record's own code and a clock that runs faster. One device
    // is there for the first sixteen.
    let start_at = Instant::now();
    let steps = 50 * 4;
    let book = tw_device::Book::open(&state, c.devices, c.rules.internal, start_at).unwrap();
    let input = d.path().join("zeek-conn").display().to_string();
    let mut line = 0;
    for i in 0..=steps {
        let at = start_at + Duration::from_secs(6 * 3600 * i);
        let wall = now_micros() - (steps - i) as i64 * 6 * HOUR;
        let absent = (i > 16 * 4).then_some(6);
        for (a, b) in [(3, 4), (4, 5), (5, 3), (6, 3)] {
            if Some(a) != absent {
                let v = conn(wall, a, b);
                let e = tw_ingest::read_line(tw_ingest::Format::ZeekConn, &v.to_string()).unwrap();
                line += 1;
                // Not in the log: without a recorded place the engine would read it again.
                book.see((&input, line), &e, wall, at);
            }
        }
        book.work(at, wall, at, true);
        let h = book.reports(at, true);
        book.stored(&h, at);
    }
    drop(book);
    for round in 0..4 {
        let e = start(&config);
        if round == 1 {
            say(d.path(), "zeek-conn", &conn(now_micros(), 6, 3));
        }
        std::thread::sleep(Duration::from_millis(400 + 500 * round));
        drop(e);
    }
    let e = start(&config);
    wait(|| !about(&docs, "reflex_watch").is_empty());
    drop(e);
    assert_eq!(about(&docs, "device_returned"), ["mac:00:00:5e:00:53:06"]);
    assert_eq!(about(&docs, "reflex_watch"), ["addr:10.0.0.6"]);
    assert!(about(&docs, "reflex_act").is_empty());
}

#[test]
fn it_is_off_unless_switched_on() {
    let d = folder();
    let (url, docs) = index();
    let run = |more: &str| {
        let c = Config::read(&config(d.path(), &url, more)).unwrap();
        let e = hushwatch_engine::run::Engine::start(c).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        let s = e.status();
        e.stop();
        s
    };
    decoy(d.path(), "lead_used", "10.0.0.1");
    assert!(run("")["reflex"].is_null());
    assert!(docs.lock().unwrap().is_empty());
    assert!(!d.path().join("state/reflex.json").exists());

    decoy(d.path(), "lead_used", "10.0.0.2");
    let s = run("[reflex]\nenabled = true\n");
    assert_eq!(s["reflex"]["act"], 1, "{s}");
    assert_eq!(s["reflex"]["mode"], "log-only");
    // Numbers only: the status is in the index.
    assert!(!s["reflex"].to_string().contains("10.0.0."), "{s}");
    assert_eq!(about(&docs, "reflex_act"), ["addr:10.0.0.2"]);

    // Off again, the file stays, but not with somebody who is a guest.
    let text = || std::fs::read_to_string(d.path().join("state/reflex.json")).unwrap();
    run("");
    assert!(text().contains("10.0.0.2"));
    run("[devices]\nenabled = false\nguest_networks = ['10.0.0.0/24']\n");
    assert!(!text().contains("10.0.0.2"), "{}", text());
}

/// Then the lines are numbered anew, and must not look like ones that were read.
#[test]
fn a_new_log_and_lost_places_hide_nothing() {
    let d = folder();
    let (url, docs) = index();
    let c = config(
        d.path(),
        &url,
        "[devices]\nenabled = false\n[reflex]\nenabled = true\n",
    );
    for _ in 0..5 {
        decoy(d.path(), "lead_used", "10.0.0.1");
    }
    let e = start(&c);
    wait(|| !about(&docs, "reflex_act").is_empty());
    // It is written when it ends in order.
    drop(e);
    let run = |secs| {
        let e = hushwatch_engine::run::Engine::start(Config::read(&c).unwrap()).unwrap();
        std::thread::sleep(Duration::from_secs(secs));
        e.stop();
    };
    run(2);
    std::fs::remove_file(d.path().join("state/places.json")).unwrap();
    std::fs::remove_file(d.path().join("decoys")).unwrap();
    decoy(d.path(), "lead_used", "10.0.0.2");
    let e = start(&c);
    wait(|| about(&docs, "reflex_act").len() >= 2);
    drop(e);
    assert_eq!(
        about(&docs, "reflex_act"),
        ["addr:10.0.0.1", "addr:10.0.0.2"]
    );
}

#[test]
fn settings_are_checked() {
    let d = folder();
    for (bad, why) in [
        ("log_accounts = 1", "log_accounts"),
        ("inside = 100000", "inside"),
        ("strong = ['canari']", "canari"),
        ("hold_minutes = 1", "hold_minutes"),
        ("colour = 1", "colour"),
    ] {
        let more = format!("[reflex]\n{bad}\n");
        let e = Config::read(&config(d.path(), "http://127.0.0.1:1", &more)).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
}
