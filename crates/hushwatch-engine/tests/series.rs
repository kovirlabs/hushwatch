//! The series of the real program: killed again and again, it counts each line
//! once, and gives what a single pass over the same lines gives.

use hushwatch_engine::config::Config;
use hushwatch_engine::run::Engine;
use hushwatch_engine::series::site;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tw_ingest::{Format, read_line};
use tw_signal::{Feature, Key, Store};
use tw_testgen::message::Rng;

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;

/// An index that takes everything.
fn index() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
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
            let n = body.iter().filter(|b| **b == b'\n').count() / 2;
            let items = vec![json!({"index": {"status": 201}}); n];
            let a = json!({"errors": false, "items": items, "docs": []}).to_string();
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{a}",
                a.len()
            );
        }
    });
    url
}

fn config(dir: &Path, url: &str, more: &str) -> std::path::PathBuf {
    std::fs::write(dir.join("pw"), "x").unwrap();
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(dir.join("ca"), pem).unwrap();
    let p = |n: &str| dir.join(n).display().to_string();
    let mut toml = format!(
        "state = '{}'\nreplay_secs = 1\n[index]\nurl = '{url}'\nuser = 'u'\npassword_file = '{}'\nca_file = '{}'\n",
        p("state"),
        p("pw"),
        p("ca"),
    );
    for (file, format) in [("conn", "zeek-conn"), ("stats", "zeek-stats")] {
        toml += &format!(
            "[[input]]\npath = '{}'\nformat = '{format}'\nsource = 'zeek'\n",
            p(file)
        );
    }
    toml += "[rules]\ninternal = ['10.0.0.0/8']\n";
    toml += more;
    if !more.contains("[series]") {
        toml += "[series]\nenabled = true\n";
    }
    std::fs::write(dir.join("c.toml"), toml).unwrap();
    dir.join("c.toml")
}

fn append(dir: &Path, file: &str, v: &Value) {
    let mut f = std::fs::File::options()
        .append(true)
        .create(true)
        .open(dir.join(file))
        .unwrap();
    writeln!(f, "{v}").unwrap();
}

fn conn(t: i64, src: &str, dst: &str) -> Value {
    json!({"ts": t as f64 / 1e6, "uid": "C", "id.orig_h": src, "id.orig_p": 5000,
        "id.resp_h": dst, "id.resp_p": 443, "proto": "tcp", "duration": 1.5,
        "history": "ShADad", "orig_ip_bytes": 100, "resp_ip_bytes": 200})
}

fn stats(t: i64, packets: u64) -> Value {
    json!({"ts": t as f64 / 1e6, "peer": "zeek", "pkts_proc": packets, "pkts_dropped": 0})
}

/// Some hours ago, at the beginning of an hour.
fn hours_ago(n: i64) -> i64 {
    (hushwatch_engine::index::now_micros() / HOUR - n) * HOUR
}

/// Compares what two stores hold, and says what differs.
fn same(got: &Value, want: &Value) {
    let lines = |v: &Value| -> Vec<String> {
        let days = v.as_object().unwrap().iter();
        let of = |(day, v): (&String, &Value)| {
            let all = v["all"].as_array().unwrap().iter();
            let mut l: Vec<String> = all.map(|r| format!("day {day}: {r}\n")).collect();
            l.push(format!(
                "day {day}: heard {} lost {}\n",
                v["heard"], v["lost"]
            ));
            l
        };
        days.flat_map(of).collect()
    };
    let (a, b) = (lines(got), lines(want));
    let only = |a: &[String], b: &[String]| -> String {
        a.iter().filter(|l| !b.contains(l)).cloned().collect()
    };
    let (more, less) = (only(&a, &b), only(&b, &a));
    assert!(got == want, "counted:\n{more}and there was:\n{less}");
}

#[test]
fn an_engine_that_is_killed_counts_each_line_once() {
    let d = tempfile::tempdir().unwrap();
    let config = config(d.path(), &index(), "");
    let start = || {
        Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
            .arg("run")
            .arg(&config)
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut r = Rng::new(5);
    let from = hours_ago(80);
    let (mut conns, mut said) = (vec![], vec![]);
    for round in 0..12 {
        let mut e = start();
        for _ in 0..6 {
            for _ in 0..40 {
                // Late ones and early ones, over three days.
                let t = from + r.range(0, 72 * 3600) as i64 * SECOND;
                let src = format!("10.0.0.{}", r.range(1, 5));
                let v = conn(t, &src, &format!("192.0.2.{}", r.range(1, 5)));
                append(d.path(), "conn", &v);
                conns.push(v);
            }
            let t = from + said.len() as i64 * 300 * SECOND;
            append(d.path(), "stats", &stats(t, 7));
            said.push(t);
            std::thread::sleep(Duration::from_millis(30 + 97 * (round * 5 % 7)));
        }
        e.kill().unwrap();
        e.wait().unwrap();
    }
    let cfg = Config::read(&config).unwrap();
    let mut want = Store::new(cfg.series.clone(), site(&cfg));
    let (wall, now) = (hushwatch_engine::index::now_micros(), Instant::now());
    for (i, t) in said.iter().enumerate() {
        want.said(("s", i as u64 + 1), "zeek", (*t, Some(7)), wall, now);
    }
    for (i, v) in conns.iter().enumerate() {
        let e = read_line(Format::ZeekConn, &v.to_string()).unwrap();
        want.see(("c", i as u64 + 1), "zeek", &e, wall, now);
    }
    // One that ends in good order, so that everything is in the files.
    let e = Engine::start(cfg.clone()).unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    while Instant::now() < end {
        let s = e.status();
        let left = s["bytes_not_read_yet"].as_object();
        if left.is_some_and(|m| m.len() == 2 && m.values().all(|v| v == 0)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(1));
    let s = e.status();
    e.stop();
    assert_eq!(s["series"]["clock_ahead"], 0, "{s}");
    let b = tw_signal::Book::open(&cfg.state, cfg.series.clone(), site(&cfg), now).unwrap();
    println!("{s}");
    same(&b.store().dump(), &want.dump());
    let places = std::fs::read_to_string(cfg.state.join("places.json")).unwrap();
    assert!(places.contains("conn"), "{places}");

    let out = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
        .arg("series")
        .arg(&config)
        .arg("host 10.0.0.1")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("Connections=") && text.contains("burning in"),
        "{text}"
    );
}

#[test]
fn an_engine_that_was_off_catches_up_and_a_sensor_that_was_off_is_unknown() {
    let d = tempfile::tempdir().unwrap();
    let config = config(d.path(), &index(), "");
    let from = hours_ago(10);
    // Nothing between hour 3 and hour 6. The engine starts after all of it.
    for m in (0..8 * 60).step_by(5).filter(|m| !(180..360).contains(m)) {
        append(d.path(), "stats", &stats(from + m * 60 * SECOND, 9));
    }
    for h in [0, 7] {
        append(
            d.path(),
            "conn",
            &conn(from + h * HOUR, "10.0.0.1", "192.0.2.1"),
        );
    }
    append(d.path(), "stats", &stats(from + 8 * HOUR + SECOND, 9));
    let cfg = Config::read(&config).unwrap();
    let e = Engine::start(cfg.clone()).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    e.stop();
    let b = tw_signal::Book::open(&cfg.state, cfg.series.clone(), site(&cfg), Instant::now());
    let b = b.unwrap();
    let k = Key::Host("10.0.0.1".parse().unwrap());
    let v = b.store().hours(&k, Feature::Connections).unwrap().values;
    let (z, one) = (Some(0), Some(1));
    // The last word before the gap was at 2:55, so that hour is not whole.
    assert_eq!(v, [one, z, None, None, None, None, z, one]);
}

/// Everything in the folder of the series.
fn files(cfg: &Config) -> String {
    let all = std::fs::read_dir(cfg.state.join("series")).unwrap();
    all.map(|f| std::fs::read_to_string(f.unwrap().path()).unwrap())
        .collect()
}

#[test]
fn guests_are_named_once_for_devices_and_series() {
    let d = tempfile::tempdir().unwrap();
    let url = index();
    let run = |more: &str| {
        let cfg = Config::read(&config(d.path(), &url, more)).unwrap();
        let e = Engine::start(cfg.clone()).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        e.stop();
        cfg
    };
    let t = hours_ago(5);
    let seen = |src: &str| append(d.path(), "conn", &conn(t, src, "192.0.2.1"));
    seen("10.50.0.7");
    seen("10.0.0.2");
    let f = files(&run(""));
    assert!(f.contains("10.50.0.7"), "{f}");

    // Named under [devices], which is off. What was written goes, and what
    // comes is not written.
    let guests = "[devices]\nenabled = false\nguest_networks = ['10.50.0.0/24']\n";
    seen("10.50.0.8");
    seen("10.0.0.3");
    let f = files(&run(guests));
    assert!(!f.contains("10.50.0.7") && !f.contains("10.50.0.8"), "{f}");
    assert!(f.contains("10.0.0.2") && f.contains("10.0.0.3"), "{f}");

    // Also when the series are switched off again: files are still there.
    seen("10.50.0.9");
    let f = files(&run(""));
    assert!(f.contains("10.50.0.9"), "{f}");
    seen("10.0.0.4");
    let f = files(&run(&format!("{guests}[series]\nenabled = false\n")));
    assert!(!f.contains("10.50.0.9") && f.contains("10.0.0.2"), "{f}");
    assert!(!f.contains("10.0.0.4"), "{f}");
}

#[test]
fn a_shorter_time_to_keep_counts_from_the_next_start() {
    let d = tempfile::tempdir().unwrap();
    let cfg = |more: &str| Config::read(&config(d.path(), "http://127.0.0.1:1", more)).unwrap();
    let open = |c: &Config| hushwatch_engine::series::open(c).unwrap();
    let on = cfg("");
    let b = open(&on).unwrap();
    for i in 0..6 {
        let t = hours_ago(24 * (6 - i));
        let e = read_line(
            Format::ZeekConn,
            &conn(t, "10.0.0.1", "192.0.2.1").to_string(),
        );
        b.see(("a", i as u64 + 1), "zeek", &e.unwrap(), t, Instant::now());
    }
    b.work(Instant::now(), true);
    drop(b);
    let n = || std::fs::read_dir(on.state.join("series")).unwrap().count();
    assert_eq!(n(), 6);
    // Switched off as well: nothing more comes in that would tell the time.
    let less =
        "[series]\nenabled = false\ndays = 2\npair_days = 2\nminute_days = 2\nburn_in_days = 2\n";
    assert!(open(&cfg(less)).is_none());
    assert_eq!(n(), 2);
}

#[test]
fn the_series_are_off_unless_switched_on_and_settings_are_checked() {
    let d = tempfile::tempdir().unwrap();
    let off = config(d.path(), "http://127.0.0.1:1", "[series]\n");
    let cfg = Config::read(&off).unwrap();
    assert!(hushwatch_engine::series::open(&cfg).unwrap().is_none());
    assert!(!cfg.state.join("series").exists());
    let out = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
        .arg("series")
        .arg(&off)
        .output()
        .unwrap();
    let says = String::from_utf8(out.stderr).unwrap();
    assert!(says.contains("switched off"), "{says}");
    for (bad, why) in [
        ("time_zone = 'Mars/Base'", "time_zone"),
        ("days = 0", "days"),
        ("pair_days = 91", "pair_days"),
        ("colour = 1", "colour"),
    ] {
        let c = config(
            d.path(),
            "http://127.0.0.1:1",
            &format!("[series]\n{bad}\n"),
        );
        let e = Config::read(&c).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
}

/// The first counts are on the disk, and the first place is not.
#[test]
fn a_first_start_that_ends_before_the_place_counts_nothing_twice() {
    let d = tempfile::tempdir().unwrap();
    let config = config(d.path(), &index(), "");
    let from = hours_ago(10);
    for n in 0..20 {
        let v = conn(from + n * SECOND, "10.0.0.1", "192.0.2.1");
        append(d.path(), "conn", &v);
    }
    append(d.path(), "stats", &stats(from, 9));
    let mut cfg = Config::read(&config).unwrap();
    cfg.replay_secs = 900;
    let run = || {
        let e = Engine::start(cfg.clone()).unwrap();
        std::thread::sleep(Duration::from_secs(4));
        e.stop();
        let b = tw_signal::Book::open(&cfg.state, cfg.series.clone(), site(&cfg), Instant::now());
        b.unwrap().store().dump()
    };
    let once = run();
    assert!(once.to_string().contains("10.0.0.1"), "{once}");
    same(&run(), &once);
}
