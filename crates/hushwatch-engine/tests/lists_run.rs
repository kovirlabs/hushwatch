//! Lists of known bad marks in the real program: off unless switched on, every hit in the
//! index once however often it is killed, nobody asked for a block, lists exchanged while it
//! runs, and it runs without any. All lists and events are made up.
#![cfg(unix)]

use hushwatch_engine::config::Config;
use hushwatch_engine::index::now_micros;
use hushwatch_engine::run::Engine;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tw_marks::{Format, List, Store, Verdict};

const BIN: &str = env!("CARGO_BIN_EXE_hushwatch-engine");
const BAD: &str = "198.51.100.7";
const OTHER: &str = "198.51.100.8";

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

/// A stand-in for `tw-respond` that notes what it is asked.
fn responder(at: &Path) -> Arc<Mutex<Vec<Value>>> {
    let l = UnixListener::bind(at).unwrap();
    let asked = Arc::new(Mutex::new(vec![]));
    let kept = asked.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut line = String::new();
            let mut r = BufReader::new(c.try_clone().unwrap());
            if r.read_line(&mut line).unwrap_or(0) > 0 {
                kept.lock()
                    .unwrap()
                    .push(serde_json::from_str(&line).unwrap());
                let _ = writeln!(c, "{}", json!({"verdict": "planned", "why": "x"}));
            }
        }
    });
    asked
}

fn on(dir: &Path) -> String {
    format!(
        "[lists]\nenabled = true\ndir = '{}'\nrefresh_secs = 1\n[lists.marks]\nnever_networks = []\n",
        dir.join("feeds").display()
    )
}

fn config(dir: &Path, url: &str, more: &str) -> PathBuf {
    std::fs::write(dir.join("pw"), "x").unwrap();
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(dir.join("ca"), pem).unwrap();
    let d = dir.display();
    let mut toml = format!(
        "state = '{d}/state'\nreplay_secs = 1\n[index]\nurl = '{url}'\nuser = 'u'\npassword_file = '{d}/pw'\nca_file = '{d}/ca'\n[respond]\nsocket = '{d}/socket'\n[rules]\ninternal = ['10.0.0.0/8']\n"
    );
    for f in ["zeek-conn", "opencanary"] {
        toml += &format!("[[input]]\npath = '{d}/{f}'\nformat = '{f}'\n");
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

fn call(dir: &Path, a: u8, port: u16, to: &str) {
    let v = json!({"ts": now_micros() as f64 / 1e6, "uid": "C", "id.orig_h": format!("10.0.0.{a}"), "id.orig_p": port,
        "id.resp_h": to, "id.resp_p": 8443, "proto": "tcp", "conn_state": "SF", "history": "ShADadFf",
        "orig_pkts": 5, "resp_pkts": 5});
    say(dir, "zeek-conn", &v);
}

fn list(ips: &[&str]) -> String {
    let one = |ip: &&str| {
        format!("\"2026-11-30 10:00:00\",\"{ip}\",\"8443\",\"online\",\"2026-12-01\",\"Made Up\"\n")
    };
    let head =
        "\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n";
    format!("{head}{}", ips.iter().map(one).collect::<String>())
}

/// As the program that fetches does it.
fn take(dir: &Path, content: &str) {
    let set = tw_marks::Settings {
        lists: vec![List {
            name: "feodo".into(),
            format: Format::FeodoCsv,
        }],
        never_networks: vec![],
        ..tw_marks::Settings::default()
    };
    let s = Store::open(&dir.join("feeds"), set).unwrap();
    let o = s.offer("feodo", content.as_bytes(), now_micros(), false);
    assert_eq!(o.unwrap().verdict, Verdict::Taken);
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
}

#[test]
fn an_engine_that_is_killed_tells_each_hit_once_and_asks_for_no_block() {
    let d = folder();
    let (url, docs) = index();
    let asked = responder(&d.path().join("socket"));
    take(d.path(), &list(&[BAD]));
    let more = format!("{}[reflex]\nenabled = true\n", on(d.path()));
    let c = config(d.path(), &url, &more);
    let rounds = 10;
    for round in 0..rounds {
        let e = start(&c);
        call(d.path(), 10 + round, 50_000, BAD);
        std::thread::sleep(Duration::from_millis(30 + 270 * (u64::from(round) * 5 % 7)));
        // The same connection from another log, and then another one.
        call(d.path(), 10 + round, 50_000, BAD);
        call(d.path(), 10 + round, 50_001, BAD);
        // The lists change while it is killed.
        take(
            d.path(),
            &list(&[BAD, &format!("198.51.100.{}", 50 + round)]),
        );
        std::thread::sleep(Duration::from_millis(20 + 190 * (u64::from(round) * 3 % 5)));
        drop(e);
    }
    let e = start(&c);
    let twice = || {
        let all = about(&docs, "list_hit");
        all.iter().filter(|d| d["observed"] == 2).count()
    };
    wait(|| twice() >= usize::from(rounds));
    // Whether more comes than should.
    std::thread::sleep(Duration::from_secs(3));
    let of = |d: &Value| {
        (
            d["entity"].as_str().unwrap().to_string(),
            d["observed"].as_u64(),
        )
    };
    let mut who: Vec<_> = about(&docs, "list_hit").iter().map(of).collect();
    who.sort();
    let want: Vec<_> = (10..10 + rounds)
        .map(|n| (format!("addr:10.0.0.{n}"), Some(2)))
        .collect();
    assert_eq!(who, want);
    // Reflex has it as one vote for each, which is Watch, and nobody was asked for anything.
    let watch = about(&docs, "reflex_watch");
    assert_eq!(watch.len(), usize::from(rounds), "{watch:?}");
    assert!(about(&docs, "reflex_act").is_empty());
    assert_eq!(*asked.lock().unwrap(), [json!(null); 0]);
    // The stand-in would have heard of it: a login at a decoy it is asked about.
    let now = jiff::Timestamp::now().strftime("%Y-%m-%d %H:%M:%S.000000");
    let v = json!({"dst_host": "10.0.0.9", "dst_port": 22, "src_host": "10.0.0.77", "src_port": 50000,
        "logtype": 4002, "node_id": "c1", "utc_time": now.to_string(), "logdata": {"USERNAME": "a", "PASSWORD": "b"}});
    say(d.path(), "opencanary", &v);
    wait(|| !asked.lock().unwrap().is_empty());
    drop(e);
    let asked = asked.lock().unwrap();
    assert!(!asked.is_empty() && asked.iter().all(|a| a.to_string().contains("10.0.0.77")));
}

/// While what was found cannot be saved, it is not reported, and the engine does not believe
/// that the line is done: whoever is killed then reads it again.
#[test]
fn a_hit_that_could_not_be_saved_is_read_again() {
    let d = folder();
    let (url, docs) = index();
    take(d.path(), &list(&[BAD]));
    let c = config(d.path(), &url, &on(d.path()));
    let block = d.path().join("state/lists.new");
    std::fs::create_dir_all(block.join("full")).unwrap();
    let e = start(&c);
    std::thread::sleep(Duration::from_secs(1));
    call(d.path(), 10, 50_000, BAD);
    std::thread::sleep(Duration::from_secs(4));
    drop(e);
    assert!(about(&docs, "list_hit").is_empty());
    std::fs::remove_dir_all(&block).unwrap();
    let _e = start(&c);
    wait(|| !about(&docs, "list_hit").is_empty());
    let all = about(&docs, "list_hit");
    assert_eq!((all.len(), &all[0]["observed"]), (1, &json!(1)));
}

#[test]
fn it_is_off_unless_switched_on() {
    let d = folder();
    let (url, docs) = index();
    take(d.path(), &list(&[BAD]));
    let run = |more: &str| {
        let c = Config::read(&config(d.path(), &url, more)).unwrap();
        let e = Engine::start(c).unwrap();
        call(d.path(), 10, 50_000, BAD);
        std::thread::sleep(Duration::from_secs(3));
        let s = e.status();
        e.stop();
        s
    };
    assert!(run("")["lists"].is_null());
    let file = d.path().join("state/lists.json");
    assert!(!file.exists() && about(&docs, "list_hit").is_empty());
    let s = run(&on(d.path()));
    assert_eq!(s["lists"]["lists"][0]["state"], "good", "{s}");
    assert_eq!(s["lists"]["events"]["hit"], 1, "{s}");
    assert_eq!(about(&docs, "list_hit").len(), 1);
    assert!(file.exists());
    // Off again, nothing is left that nobody would keep in order.
    run("");
    assert!(!file.exists());
}

#[test]
fn it_starts_without_lists_and_takes_them_when_they_come() {
    let d = folder();
    let (url, docs) = index();
    let c = config(d.path(), &url, &on(d.path()));
    let e = Engine::start(Config::read(&c).unwrap()).unwrap();
    let state = |e: &Engine| e.status()["lists"]["lists"][0]["state"].clone();
    assert_eq!(state(&e), "never_fetched");
    assert!(!d.path().join("feeds").exists(), "it only reads there");
    call(d.path(), 10, 50_000, BAD);
    take(d.path(), &list(&[BAD]));
    wait(|| state(&e) == "good");
    call(d.path(), 11, 50_000, BAD);
    wait(|| about(&docs, "list_hit").len() == 1);
    assert_eq!(about(&docs, "list_hit")[0]["entity"], "addr:10.0.0.11");
    // Another one in its place, and then a broken one, after which it goes on with the last.
    take(d.path(), &list(&[OTHER]));
    wait(|| {
        call(d.path(), 12, 50_000, OTHER);
        std::thread::sleep(Duration::from_millis(300));
        about(&docs, "list_hit").len() == 2
    });
    let p = d.path().join("feeds/feodo.list");
    std::fs::write(&p, "{").unwrap();
    wait(|| state(&e) == "damaged");
    call(d.path(), 13, 50_000, OTHER);
    wait(|| about(&docs, "list_hit").len() == 3);
    assert_eq!(about(&docs, "list_hit").len(), 3);
    e.stop();
    // With a pipe in its place the engine starts and works.
    std::fs::remove_file(&p).unwrap();
    assert!(Command::new("mkfifo").arg(&p).status().unwrap().success());
    let e = Engine::start(Config::read(&c).unwrap()).unwrap();
    assert_eq!(state(&e), "damaged");
    wait(|| !about(&docs, "list_trouble").is_empty());
    assert_eq!(about(&docs, "list_trouble").len(), 1);
    e.stop();
}

fn command(args: &[&str], typed: &str) -> Output {
    let mut c = Command::new(BIN);
    c.args(args).stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut c = c.stderr(Stdio::piped()).spawn().unwrap();
    // It may end without reading.
    let _ = c.stdin.take().unwrap().write_all(typed.as_bytes());
    c.wait_with_output().unwrap()
}

#[test]
fn the_owner_changes_his_own_list() {
    let d = folder();
    let (url, docs) = index();
    let c = config(d.path(), &url, &on(d.path()));
    let c_ = c.to_str().unwrap();
    let ok = |args: &[&str], typed: &str| {
        let o = command(args, typed);
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        (
            o.status.success(),
            text + &String::from_utf8_lossy(&o.stderr),
        )
    };
    assert!(
        ok(&["marks", c_], "")
            .1
            .contains("nothing on your own list")
    );
    let e = Engine::start(Config::read(&c).unwrap()).unwrap();
    // Typed, so that no shell reads it.
    let r = ok(
        &["marks", c_, "add", "-", "me", "seen in May", "days=30"],
        &format!("{OTHER}:8443\n"),
    );
    assert!(r.0, "{}", r.1);
    for (args, typed, why) in [
        (
            &["marks", c_, "add", "-", "me", "x"][..],
            "x$(reboot).example\n",
            "not a mark",
        ),
        (&["marks", c_, "add", "10.0.0.5", "me", "x"], "", "private"),
        (
            &["marks", c_, "add", OTHER, "me", "x", "days=0"],
            "",
            "nothing was done",
        ),
        (&["marks", c_, "add", OTHER], "", "nothing was done"),
        (
            &["marks", c_, "remove", "-"],
            "other.example\n",
            "not on your own list",
        ),
    ] {
        let r = ok(args, typed);
        assert!(!r.0 && r.1.contains(why), "{args:?}: {}", r.1);
    }
    let listed = ok(&["marks", c_], "").1;
    assert!(
        listed.contains(OTHER) && listed.contains("seen in May"),
        "{listed}"
    );
    wait(|| e.status()["lists"]["lists"][3]["list"]["live"] == 2);
    call(d.path(), 10, 50_000, OTHER);
    wait(|| !about(&docs, "list_hit").is_empty());
    let all = about(&docs, "list_hit");
    assert!(
        all[0]["summary"].as_str().unwrap().contains("seen in May"),
        "{all:?}"
    );
    assert!(ok(&["marks", c_, "remove", "-"], &format!("{OTHER}:8443\n")).0);
    e.stop();
    let off = config(d.path(), &url, "");
    let r = ok(
        &[
            "marks",
            off.to_str().unwrap(),
            "add",
            "bad.example",
            "me",
            "x",
        ],
        "",
    );
    assert!(r.0 && r.1.contains("switched off"), "{}", r.1);
}

#[test]
fn settings_are_checked() {
    let d = folder();
    for (bad, why) in [
        ("[lists]\nreports_per_day = 0", "reports_per_day"),
        ("[lists]\ncolour = 1", "colour"),
        ("[lists]\nurl = 'https://x.example/'", "url"),
        ("[lists.marks]\ninternal = ['10.0.0.0/8']", "internal"),
        ("[lists]\nfeeds = [{name = 'x', format = 'y'}]", "y"),
        ("[lists.marks.feed]\nja3 = 'act'", "act"),
    ] {
        let e = Config::read(&config(d.path(), "http://127.0.0.1:1", bad)).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
    let good = "[lists]\nenabled = true\nfeeds = []\n[lists.marks]\naddress_days = 7\n[lists.marks.local]\nja3 = 'watch'\n";
    Config::read(&config(d.path(), "http://127.0.0.1:1", good)).unwrap();
}
