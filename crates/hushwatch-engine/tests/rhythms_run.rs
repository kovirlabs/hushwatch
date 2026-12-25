//! The search for regular contacts in the real program: off unless switched on,
//! and with every report in the index however often it is killed.

use hushwatch_engine::config::Config;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SECOND: i64 = 1_000_000;
const PRINT: &str = "t13d1516h2_00000000000a_00000000000b";

/// The bodies of all detections by id, as an index has them.
type Docs = Arc<Mutex<BTreeSet<String>>>;

/// An index that remembers the ids and rules of what it is given.
fn index() -> (String, Docs) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let docs = Docs::default();
    let all = docs.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut line, mut len) = (String::new(), 0);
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
            let body = String::from_utf8_lossy(&body).into_owned();
            let lines: Vec<&str> = body.lines().collect();
            for two in lines.chunks(2) {
                let read = |s: &str| serde_json::from_str::<Value>(s).unwrap_or_default();
                if let [head, doc] = two {
                    let (id, doc) = (read(head)["index"]["_id"].clone(), read(doc));
                    if doc["rule"] == "regular_contact" {
                        let one = json!([id, doc["entity"], doc["summary"], doc["mode"]]);
                        all.lock().unwrap().insert(one.to_string());
                    }
                }
            }
            let items = vec![json!({"index": {"status": 201}}); lines.len() / 2];
            let a = json!({"errors": false, "items": items, "docs": []}).to_string();
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{a}",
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
    let toml = format!(
        "state = '{}'\nreplay_secs = 1\n[index]\nurl = '{url}'\nuser = 'u'\npassword_file = '{}'\nca_file = '{}'\n[[input]]\npath = '{}'\nformat = 'suricata-eve'\n{more}",
        p("state"),
        p("pw"),
        p("ca"),
        p("eve"),
    );
    std::fs::write(dir.join("c.toml"), toml).unwrap();
    dir.join("c.toml")
}

/// Beat `n` of a beacon that asks another address each time.
fn beat(dir: &Path, device: u32, n: i64) {
    let t = hushwatch_engine::index::now_micros() / SECOND - 40_000 + n * 60;
    let at = jiff::Timestamp::from_second(t).unwrap();
    let at = at.strftime("%Y-%m-%dT%H:%M:%S.000000+0000").to_string();
    let v = json!({"timestamp": at, "event_type": "tls", "src_ip": format!("10.0.0.{device}"),
        "src_port": 50_000, "dest_ip": format!("198.51.100.{}", n % 250 + 1), "dest_port": 443,
        "proto": "TCP", "tls": {"version": "TLS 1.3", "ja4": PRINT}});
    let mut f = std::fs::File::options()
        .append(true)
        .create(true)
        .open(dir.join("eve"))
        .unwrap();
    writeln!(f, "{v}").unwrap();
}

fn start(config: &Path) -> Child {
    let mut c = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"));
    c.arg("run").arg(config).stderr(Stdio::null());
    c.spawn().unwrap()
}

fn list(config: &Path) -> (bool, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"));
    let out = c.arg("rhythms").arg(config).output().unwrap();
    let text = [out.stdout, out.stderr].concat();
    (out.status.success(), String::from_utf8(text).unwrap())
}

#[test]
fn an_engine_that_is_killed_reports_each_beacon_once() {
    let d = tempfile::tempdir().unwrap();
    let (url, docs) = index();
    let config = config(
        d.path(),
        &url,
        "[rhythms]\nenabled = true\nlearn_days = 0\n",
    );
    for round in 0..10u32 {
        let mut e = start(&config);
        for part in 0..4u32 {
            // A second one begins later.
            for n in 0..3u32 {
                let n = i64::from(round * 12 + part * 3 + n);
                beat(d.path(), 1, n);
                if round >= 5 {
                    beat(d.path(), 2, n);
                }
            }
            std::thread::sleep(Duration::from_millis(40 + 230 * u64::from(round * 3 % 7)));
        }
        e.kill().unwrap();
        e.wait().unwrap();
    }
    let mut e = start(&config);
    let end = Instant::now() + Duration::from_secs(60);
    let seen = |who: &str| {
        let all = docs.lock().unwrap();
        all.iter().filter(|d| d.contains(who)).count()
    };
    while Instant::now() < end && (seen("10.0.0.1") == 0 || seen("10.0.0.2") == 0) {
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(3));
    e.kill().unwrap();
    e.wait().unwrap();
    let all = docs.lock().unwrap().clone();
    assert_eq!(all.len(), 2, "{all:#?}");
    assert!(
        all.iter()
            .all(|d| d.contains(PRINT) && d.contains("log-only"))
    );
}

#[test]
fn it_is_off_unless_switched_on() {
    let d = tempfile::tempdir().unwrap();
    let (url, docs) = index();
    let c = config(d.path(), &url, "");
    assert!(!Config::read(&c).unwrap().rhythms.enabled);
    for n in 0..40 {
        beat(d.path(), 1, n);
    }
    let run = |c: &Path| {
        let e = hushwatch_engine::run::Engine::start(Config::read(c).unwrap()).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        let s = e.status();
        e.stop();
        s
    };
    assert!(run(&c)["rhythms"].is_null());
    assert!(docs.lock().unwrap().is_empty());
    assert!(!d.path().join("state/rhythms.json").exists());
    let (ok, says) = list(&c);
    assert!(!ok && says.contains("switches it on"), "{says}");

    // While learning, it is in the list and in no report.
    let c = config(d.path(), &url, "[rhythms]\nenabled = true\n");
    for n in 40..80 {
        beat(d.path(), 1, n);
    }
    let s = run(&c);
    assert_eq!(s["rhythms"]["usual"], 1, "{s}");
    assert_eq!(s["rhythms"]["learning"], true);
    // Numbers only: the status is in the index.
    assert!(!s["rhythms"].to_string().contains("10.0.0.1"));
    assert!(docs.lock().unwrap().is_empty());
    let (ok, says) = list(&c);
    assert!(ok && says.contains("learning: day 1 of 14"), "{says}");
    assert!(
        says.contains(&format!("10.0.0.1: TLS client {PRINT}, ")),
        "{says}"
    );
    assert!(says.contains("every 60.0 s"), "{says}");

    // Switched off again, the file stays, but not with somebody who is a guest.
    let text = || std::fs::read_to_string(d.path().join("state/rhythms.json")).unwrap();
    run(&config(d.path(), &url, ""));
    assert!(text().contains("10.0.0.1"));
    let guests = "[devices]\nenabled = false\nguest_networks = ['10.0.0.0/24']\n";
    run(&config(d.path(), &url, guests));
    assert!(!text().contains("10.0.0.1"), "{}", text());
}

#[test]
fn settings_are_checked() {
    let d = tempfile::tempdir().unwrap();
    for (bad, why) in [
        ("least_beats = 2", "least_beats"),
        ("longest_secs = 5", "longest_secs"),
        ("surprise = 1.0", "surprise"),
        ("common_devices = 1", "common_devices"),
        ("colour = 1", "colour"),
    ] {
        let c = config(
            d.path(),
            "http://127.0.0.1:1",
            &format!("[rhythms]\n{bad}\n"),
        );
        let e = Config::read(&c).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
}
