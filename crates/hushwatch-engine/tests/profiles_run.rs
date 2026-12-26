//! Kinds of devices in the real program: off unless switched on, every notice in the
//! index once however often it is killed, nothing of it told to reflex, and a mistake in
//! the owner's file seen. All data is made up.

use hushwatch_engine::config::Config;
use hushwatch_engine::index::now_micros;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_hushwatch-engine");
const ON: &str = "[devices]\nenabled = true\n[profiles]\nenabled = true\n";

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
    for f in ["zeek-dhcp", "zeek-conn"] {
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

fn mac(n: u8) -> String {
    format!("00:00:5e:00:53:{n:02x}")
}

fn lease(dir: &Path, n: u8) {
    let v = json!({"ts": now_micros() as f64 / 1e6, "uids": ["C"], "mac": mac(n),
        "assigned_addr": format!("10.0.0.{n}"), "lease_time": 864_000.0, "msg_types": ["REQUEST", "ACK"]});
    say(dir, "zeek-dhcp", &v);
}

/// A device logs in at another one over Telnet.
fn telnet(dir: &Path, a: u8) {
    let v = json!({"ts": now_micros() as f64 / 1e6, "uid": "C", "id.orig_h": format!("10.0.0.{a}"), "id.orig_p": 50_000,
        "id.resp_h": "10.0.0.200", "id.resp_p": 23, "proto": "tcp", "conn_state": "SF", "history": "ShADadFf",
        "orig_pkts": 5, "resp_pkts": 5, "orig_l2_addr": mac(a), "resp_l2_addr": mac(200)});
    say(dir, "zeek-conn", &v);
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
    let mut c = Command::new(BIN);
    c.arg("run").arg(config).stderr(Stdio::null());
    Running(c.spawn().unwrap())
}

fn command(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn about(docs: &Docs, rule: &str) -> Vec<Value> {
    let all = docs.lock().unwrap();
    all.values()
        .filter(|d| d["rule"] == rule)
        .cloned()
        .collect()
}

fn wait(what: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while Instant::now() < end && !what() {
        std::thread::sleep(Duration::from_millis(100));
    }
    // Whether more comes than should.
    std::thread::sleep(Duration::from_secs(3));
}

/// The record of devices, with cameras in it.
fn cameras(dir: &Path, c: &Path, n: std::ops::Range<u8>) {
    n.clone().for_each(|n| lease(dir, n));
    let e = hushwatch_engine::run::Engine::start(Config::read(c).unwrap()).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    e.stop();
    for n in n {
        let o = command(&["devices", c.to_str().unwrap(), "kind", &mac(n), "camera"]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
}

#[test]
fn an_engine_that_is_killed_tells_each_notice_once_and_counts_right() {
    let d = folder();
    let (url, docs) = index();
    let c = config(d.path(), &url, &format!("{ON}[reflex]\nenabled = true\n"));
    let rounds = 12;
    cameras(d.path(), &c, 10..10 + rounds);
    for round in 0..rounds {
        let e = start(&c);
        telnet(d.path(), 10 + round);
        std::thread::sleep(Duration::from_millis(30 + 270 * (u64::from(round) * 5 % 7)));
        telnet(d.path(), 10 + round);
        std::thread::sleep(Duration::from_millis(20 + 190 * (u64::from(round) * 3 % 5)));
        drop(e);
    }
    let e = start(&c);
    let twice = || {
        let all = about(&docs, "profile_notice");
        all.iter().filter(|d| d["observed"] == 2).count()
    };
    wait(|| twice() >= usize::from(rounds));
    drop(e);
    let mut who: Vec<_> = (about(&docs, "profile_notice").iter())
        .map(|d| {
            (
                d["entity"].as_str().unwrap().to_string(),
                d["observed"].as_u64(),
            )
        })
        .collect();
    who.sort();
    let want: Vec<_> = (10..10 + rounds)
        .map(|n| (format!("mac:{}", mac(n)), Some(2)))
        .collect();
    assert_eq!(who, want);
    // Nobody else heard of it.
    for d in docs.lock().unwrap().values() {
        assert_eq!(d["mode"], "log-only", "{d}");
        assert!(!d["rule"].as_str().unwrap().starts_with("reflex_"), "{d}");
    }
    let reflex = std::fs::read_to_string(d.path().join("state/reflex.json")).unwrap_or_default();
    assert!(!reflex.contains("profile_"), "{reflex}");
}

#[test]
fn it_is_off_unless_switched_on() {
    let d = folder();
    let (url, docs) = index();
    let c = config(d.path(), &url, "");
    cameras(d.path(), &c, 10..11);
    let run = |more: &str| {
        let c = Config::read(&config(d.path(), &url, more)).unwrap();
        let e = hushwatch_engine::run::Engine::start(c).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        let s = e.status();
        e.stop();
        s
    };
    telnet(d.path(), 10);
    assert!(run("")["profiles"].is_null());
    let file = d.path().join("state/profiles.json");
    assert!(!file.exists() && about(&docs, "profile_notice").is_empty());
    telnet(d.path(), 10);
    let s = run(ON);
    assert_eq!(s["profiles"]["state"], "on", "{s}");
    assert_eq!(s["profiles"]["events"]["noticed"], 1, "{s}");
    assert_eq!(about(&docs, "profile_notice").len(), 1);
    assert!(file.exists());
    // Off again, nothing is left that nobody would keep in order.
    run("");
    assert!(!file.exists());
}

#[test]
fn a_mistake_in_the_owners_file_is_seen_and_stops_nothing_else() {
    let d = folder();
    let (url, docs) = index();
    cameras(d.path(), &config(d.path(), &url, ""), 10..11);
    let own = d.path().join("own.toml");
    let c = config(d.path(), &url, &format!("{ON}file = '{}'\n", own.display()));
    let good = "schema = 1\nlayer = \"owner\"\n[[off]]\nrule = \"camera-no-telnet\"\nreason = \"an old one\"\n";
    std::fs::write(&own, good.replace("telnet", "telnett")).unwrap();
    let path = c.to_str().unwrap();
    let o = command(&["check", path]);
    let text = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!o.status.success() && text.contains("telnett"), "{text}");
    // The configuration itself can be read, so a check of the health does not fail.
    let run = || {
        let e = hushwatch_engine::run::Engine::start(Config::read(&c).unwrap()).unwrap();
        telnet(d.path(), 10);
        std::thread::sleep(Duration::from_secs(4));
        let s = e.status();
        e.stop();
        s
    };
    let s = run();
    assert_eq!(s["profiles"]["state"], "failed", "{s}");
    assert_eq!(s["profiles"]["not_checked"], 1, "{s}");
    assert_eq!(s["devices"]["devices"], 2, "{s}");
    let t = about(&docs, "profile_file");
    assert_eq!(t.len(), 1);
    assert!(t[0].to_string().contains("telnett"), "{}", t[0]);
    std::fs::write(&own, good).unwrap();
    assert!(command(&["check", path]).status.success());
    let s = run();
    assert_eq!(s["profiles"]["state"], "on", "{s}");
    assert_eq!(s["profiles"]["events"]["allowed_by_owner"], 0, "{s}");
    assert_eq!(s["profiles"]["profiles"]["owner_off"], 1, "{s}");
    assert!(about(&docs, "profile_notice").is_empty());
}

#[test]
fn settings_are_checked() {
    let d = folder();
    for (bad, why) in [
        (
            "[profiles]\nenabled = true\nreports_per_day = 0",
            "reports_per_day",
        ),
        (
            "[profiles]\nenabled = true\nreports_per_device = 501",
            "reports_per_device",
        ),
        (
            "[profiles]\nenabled = true\nleave_out = ['everybody']",
            "everybody",
        ),
        (
            "[profiles]\nenabled = true\ntool = 'suricata'",
            "suricata-eve",
        ),
        ("[profiles]\nenabled = true\ntool = 'gateway'", "gateway"),
        ("[profiles]\ncolour = 1", "colour"),
        (
            "[devices]\nenabled = false\n[profiles]\nenabled = true",
            "record of devices",
        ),
    ] {
        let e = Config::read(&config(d.path(), "http://127.0.0.1:1", bad)).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
    let good = "[profiles]\nenabled = true\nleave_out = ['job', 'maker', 'owner', 'seen-here']\n";
    Config::read(&config(d.path(), "http://127.0.0.1:1", good)).unwrap();
}
