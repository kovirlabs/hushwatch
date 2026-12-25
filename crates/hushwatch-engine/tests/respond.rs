//! The engine and a stand-in for `tw-respond` that is well, away, busy or
//! silent. Whatever it does, detections go on.
#![cfg(unix)]

use hushwatch_engine::config::Config;
use hushwatch_engine::run::Engine;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Stores everything, and counts it.
fn index() -> (String, Arc<Mutex<usize>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let stored = Arc::new(Mutex::new(0));
    let n = stored.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut first, mut len) = (String::new(), 0);
            let _ = r.read_line(&mut first);
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(x) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = x.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            if r.read_exact(&mut body).is_err() {
                continue;
            }
            let lines = body.split(|b| *b == b'\n').filter(|l| !l.is_empty());
            let items = lines.count() / 2;
            let mut a = json!({});
            if first.contains("/_bulk") {
                *n.lock().unwrap() += items;
                let each = json!({"index": {"status": 201}});
                a = json!({"errors": false, "items": vec![each; items]});
            }
            let a = a.to_string();
            let head = "HTTP/1.1 200 X\r\nconnection: close\r\ncontent-length:";
            let _ = write!(c, "{head} {}\r\n\r\n{a}", a.len());
        }
    });
    (url, stored)
}

/// Notes what it is asked and says what `say` says; `None` keeps silent.
fn responder(at: &Path, say: fn(usize) -> Option<&'static str>) -> Arc<Mutex<Vec<Value>>> {
    let l = UnixListener::bind(at).unwrap();
    let asked = Arc::new(Mutex::new(vec![]));
    let kept = asked.clone();
    std::thread::spawn(move || {
        let mut silent = vec![];
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut line = String::new();
            let mut r = BufReader::new(c.try_clone().unwrap());
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let n = {
                let mut k = kept.lock().unwrap();
                k.push(serde_json::from_str(&line).unwrap());
                k.len()
            };
            match say(n) {
                Some(v) => drop(writeln!(c, "{}", json!({"verdict": v, "why": "x"}))),
                None => silent.push(c),
            }
        }
    });
    asked
}

fn event(src: &str, kind: i64, user: &str) -> String {
    let now = jiff::Timestamp::now();
    let now = now.strftime("%Y-%m-%d %H:%M:%S.000000").to_string();
    json!({"dst_host": "10.0.0.9", "dst_port": 22, "src_host": src, "src_port": 50000,
        "logtype": kind, "node_id": "c1", "utc_time": now,
        "logdata": {"USERNAME": user, "PASSWORD": "secret-word"}})
    .to_string()
        + "\n"
}

/// Runs until `done`; returns the last status and how long stopping took.
fn run(
    dir: &Path,
    url: &str,
    lines: &str,
    respond: bool,
    done: impl Fn(&Value) -> bool,
) -> (Value, Duration) {
    std::fs::write(dir.join("in.json"), lines).unwrap();
    std::fs::write(dir.join("pw"), "x").unwrap();
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(dir.join("ca"), pem).unwrap();
    let d = dir.display();
    let more = match respond {
        true => format!("[respond]\nsocket = '{d}/socket'\n"),
        false => String::new(),
    };
    let toml = format!(
        "state = '{d}/state'\n{more}[index]\nurl = '{url}'\nuser = 'u'\npassword_file = '{d}/pw'\n\
         ca_file = '{d}/ca'\n[[input]]\npath = '{d}/in.json'\nformat = 'opencanary'\n"
    );
    std::fs::write(dir.join("c.toml"), toml).unwrap();
    let e = Engine::start(Config::read(&dir.join("c.toml")).unwrap()).unwrap();
    let t = Instant::now();
    while !done(&e.status()) {
        assert!(t.elapsed() < Duration::from_secs(120), "{}", e.status());
        std::thread::sleep(Duration::from_millis(50));
    }
    let s = e.status();
    let t = Instant::now();
    e.stop();
    (s, t.elapsed())
}

/// Whoever knocks first is reported for that, and then not for a while. The
/// sign-in that follows has to be asked about all the same.
#[test]
fn it_asks_for_what_is_proven() {
    let d = tempfile::tempdir().unwrap();
    let (url, _) = index();
    let asked = responder(&d.path().join("socket"), |_| Some("planned"));
    let long = "x".repeat(50_000);
    let lines = [
        event("8.8.4.4", 4000, ""),
        event("8.8.4.4", 4002, &long),
        event("8.8.4.4", 4002, "found"),
        event("8.8.4.4", 4002, "FOUND"),
        event("10.0.0.7", 4002, "inside"),
    ];
    let (s, _) = run(d.path(), &url, &lines.concat(), true, |s| {
        s["respond"]["answers"]["planned"] == 4
    });
    let asked = asked.lock().unwrap();
    let what = |r: &Value| (r["tier"].as_i64().unwrap(), r["about"].to_string());
    let tiers: Vec<_> = asked.iter().map(what).collect();
    let is = |t, a: &str| (t, format!("\"{a}\""));
    let want = [
        is(0, "addr:8.8.4.4"),
        is(1, "8.8.4.4"),
        is(1, "8.8.4.4"),
        is(0, "addr:10.0.0.7"),
    ];
    assert_eq!(tiers, want, "{s}");
    assert_eq!(
        asked[2]["evidence"][0]["event"]["logdata"],
        json!({"USERNAME": "found"})
    );
    assert_ne!(asked[1]["id"], asked[2]["id"]);
    for r in asked.iter() {
        assert!(r.to_string().len() < 2000, "it is as long as he likes");
        assert!(!r.to_string().contains("secret-word"));
    }
}

#[test]
fn it_is_off_unless_configured() {
    let d = tempfile::tempdir().unwrap();
    let (url, stored) = index();
    let asked = responder(&d.path().join("socket"), |_| Some("planned"));
    let line = event("8.8.4.4", 4002, "a");
    let (s, _) = run(d.path(), &url, &line, false, |_| {
        *stored.lock().unwrap() == 1
    });
    assert!(s["respond"].is_null());
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn nobody_there() {
    let d = tempfile::tempdir().unwrap();
    let (url, stored) = index();
    let lines: String = (1..=200)
        .map(|n| event(&format!("5.5.5.{n}"), 4002, "a"))
        .collect();
    let (s, stop) = run(d.path(), &url, &lines, true, |s| {
        *stored.lock().unwrap() == 200 && s["respond"]["problem"].is_string()
    });
    assert_eq!(s["respond"]["answers"], json!({}));
    assert!(stop < Duration::from_secs(30), "{stop:?}");
}

/// It takes everything and never says a word.
#[test]
fn it_hangs() {
    let d = tempfile::tempdir().unwrap();
    let (url, stored) = index();
    responder(&d.path().join("socket"), |_| None);
    let lines: String = (0..1000)
        .map(|n| event(&format!("5.5.{}.{}", n / 250, n % 250 + 1), 4002, "a"))
        .collect();
    let (s, stop) = run(d.path(), &url, &lines, true, |s| {
        *stored.lock().unwrap() == 1000 && s["respond"]["problem"].is_string()
    });
    let dropped = s["respond"]["dropped"].as_u64().unwrap();
    assert!(dropped > 500, "{}", s["respond"]);
    assert!(stop < Duration::from_secs(30), "{stop:?}");
}

#[test]
fn asked_again_later() {
    let d = tempfile::tempdir().unwrap();
    let (url, _) = index();
    let asked = responder(&d.path().join("socket"), |n| {
        Some(if n < 3 { "later" } else { "planned" })
    });
    let line = event("8.8.4.4", 4002, "a");
    run(d.path(), &url, &line, true, |s| {
        s["respond"]["answers"]["planned"] == 1
    });
    let asked = asked.lock().unwrap();
    assert_eq!(asked.len(), 3);
    assert!(asked.iter().all(|r| r["id"] == asked[0]["id"]));
}
