//! The real program, killed again and again while an agent has fallen silent: that
//! is in the index once. And a source whose lines are of no use is told.

use hushwatch_engine::index::now_micros;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MINUTE: i64 = 60_000_000;
const DAY: i64 = 1440 * MINUTE;

/// Every version of each detection that was written, by its id.
type Stored = Arc<Mutex<BTreeMap<String, Vec<Value>>>>;

fn index() -> (String, Stored) {
    index_that_fails(0)
}

/// One that fails at first: in turn it answers with an error, or takes only the
/// first detection of those it was given.
fn index_that_fails(mut times: u32) -> (String, Stored) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let stored = Stored::default();
    let kept = stored.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut line, mut len) = (String::new(), 0);
            // The engine can be killed at any moment.
            while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut body = vec![0; len];
            if r.read_exact(&mut body).is_err() {
                continue;
            }
            let lines = body.split(|b| *b == b'\n').filter(|l| !l.is_empty());
            let lines: Vec<Value> = lines
                .filter_map(|l| serde_json::from_slice(l).ok())
                .collect();
            let given = lines.chunks(2).filter(|p| p[0]["index"]["_id"].is_string());
            let bad = times > 0 && given.count() > 0;
            if bad {
                times -= 1;
                if times % 2 == 1 {
                    let _ = c.write_all(
                        b"HTTP/1.1 503 X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    );
                    continue;
                }
            }
            let mut items = vec![];
            for p in lines.chunks(2).filter(|p| p[0]["index"].is_object()) {
                if bad && !items.is_empty() {
                    items.push(json!({"index": {"status": 429, "error": {"type": "busy"}}}));
                    continue;
                }
                items.push(json!({"index": {"status": 201}}));
                let id = p[0]["index"]["_id"].as_str().unwrap_or_default();
                let mut s = kept.lock().unwrap();
                s.entry(id.into()).or_default().push(p[1].clone());
            }
            let a = json!({"errors": bad, "items": items, "docs": []}).to_string();
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{a}",
                a.len()
            );
        }
    });
    (url, stored)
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
        p("ca"),
    );
    for (file, format, source) in [
        ("conn", "zeek-conn", "zeek"),
        ("stats", "zeek-stats", "zeek"),
        ("alerts", "wazuh-alerts", "wazuh"),
    ] {
        toml += &format!(
            "[[input]]\npath = '{}'\nformat = '{format}'\nsource = '{source}'\n",
            p(file)
        );
    }
    toml += "[rules]\ninternal = ['10.0.0.0/8']\n[series]\nenabled = true\n";
    toml += more;
    std::fs::write(dir.join("c.toml"), toml).unwrap();
    dir.join("c.toml")
}

fn conn(t: i64) -> Value {
    json!({"ts": t as f64 / 1e6, "uid": "C", "id.orig_h": "10.0.0.1", "id.orig_p": 5000,
        "id.resp_h": "192.0.2.1", "id.resp_p": 443, "proto": "tcp", "duration": 1.5,
        "history": "ShADad", "orig_ip_bytes": 100, "resp_ip_bytes": 200})
}

fn alert(t: i64, agent: &str, ip: &str) -> Value {
    let when = jiff::Timestamp::from_microsecond(t).unwrap();
    json!({"timestamp": when.strftime("%Y-%m-%dT%H:%M:%S%.3f+0000").to_string(),
        "agent": {"name": agent, "ip": ip},
        "rule": {"id": "1", "level": 3, "description": "x", "groups": ["x"]}, "data": {}})
}

fn start(config: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
        .arg("run")
        .arg(config)
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn of(stored: &Stored, rule: &str) -> Vec<(String, Vec<Value>)> {
    let s = stored.lock().unwrap();
    let all = s.iter().filter(|(_, v)| v[0]["rule"] == rule);
    all.map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// Waits for a report. The disk of a shared machine can stand still.
fn wait(stored: &Stored, rule: &str) {
    let end = Instant::now() + Duration::from_secs(300);
    while of(stored, rule).is_empty() {
        assert!(Instant::now() < end, "no {rule}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A device that asks the same address every four minutes, and an agent that
/// stopped five hours ago.
fn seventeen_days(dir: &Path) {
    let now = now_micros();
    let (mut conns, mut stats, mut alerts) = (String::new(), String::new(), String::new());
    let mut t = now - 17 * DAY;
    while t < now {
        let _ = writeln!(conns, "{}", conn(t));
        let v = json!({"ts": t as f64 / 1e6, "peer": "zeek", "pkts_proc": 900, "pkts_dropped": 0});
        let _ = writeln!(stats, "{v}");
        if t < now - 300 * MINUTE {
            let _ = writeln!(alerts, "{}", alert(t, "pc1", "10.0.0.1"));
        }
        let _ = writeln!(alerts, "{}", alert(t + 1000, "manager", "127.0.0.1"));
        t += 4 * MINUTE;
    }
    std::fs::write(dir.join("conn"), conns).unwrap();
    std::fs::write(dir.join("stats"), stats).unwrap();
    std::fs::write(dir.join("alerts"), alerts).unwrap();
}

#[test]
fn an_engine_that_is_killed_tells_a_silence_once() {
    let d = tempfile::tempdir().unwrap();
    let (url, stored) = index();
    let config = config(d.path(), &url, "");
    seventeen_days(d.path());
    // While it reads, before it may look, and when it has just told.
    for ms in [150, 600, 1500, 3000, 5200, 5600, 6000, 6500, 7500] {
        let mut e = start(&config);
        std::thread::sleep(Duration::from_millis(ms));
        e.kill().unwrap();
        e.wait().unwrap();
    }
    let mut e = start(&config);
    wait(&stored, "agent_silent");
    // Right after it got there, and then at other moments again.
    e.kill().unwrap();
    e.wait().unwrap();
    for ms in [5300, 5700, 6400, 9000] {
        let mut e = start(&config);
        std::thread::sleep(Duration::from_millis(ms));
        e.kill().unwrap();
        e.wait().unwrap();
    }
    let told = of(&stored, "agent_silent");
    assert_eq!(told.len(), 1, "{told:#?}");
    let (_, versions) = &told[0];
    println!(
        "written {} times: {}",
        versions.len(),
        versions[0]["summary"]
    );
    assert!(versions.iter().all(|v| *v == versions[0]), "{versions:#?}");
    assert_eq!(versions[0]["entity"], "host:pc1");
    assert_eq!(versions[0]["mode"], "log-only");
    let all = stored.lock().unwrap();
    let rules: Vec<&Value> = all
        .values()
        .map(|v| &v[0]["rule"])
        .filter(|r| !r.is_null())
        .collect();
    assert_eq!(rules, ["agent_silent"]);
    drop(all);

    let out = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
        .arg("absence")
        .arg(&config)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("agent_silent agent manager: judged"),
        "{text}"
    );
    assert!(text.contains("missing: Agent pc1"), "{text}");
}

/// The same for something that leaves slowly.
#[test]
fn an_engine_that_is_killed_tells_a_slow_upload_once() {
    let d = tempfile::tempdir().unwrap();
    let (url, stored) = index();
    let config = config(d.path(), &url, "[absence]\nenabled = false\n");
    let now = now_micros();
    let (mut conns, mut stats) = (String::new(), String::new());
    let mut t = now - 45 * DAY;
    while t < now {
        let mut one = |to: &str, bytes: u64| {
            let mut c = conn(t);
            (c["id.resp_h"], c["orig_ip_bytes"]) = (to.into(), bytes.into());
            let _ = writeln!(conns, "{c}");
        };
        // A megabyte each hour, and a little more to somebody new.
        if t.rem_euclid(60 * MINUTE) < 10 * MINUTE {
            one("192.0.2.1", 1_000_000);
        }
        if t > now - 10 * DAY && t.rem_euclid(DAY) < 10 * MINUTE {
            one("198.51.100.7", 2_500_000);
        }
        let v = json!({"ts": t as f64 / 1e6, "peer": "zeek", "pkts_proc": 900, "pkts_dropped": 0});
        let _ = writeln!(stats, "{v}");
        t += 10 * MINUTE;
    }
    std::fs::write(d.path().join("conn"), conns).unwrap();
    std::fs::write(d.path().join("stats"), stats).unwrap();
    std::fs::write(d.path().join("alerts"), "").unwrap();
    for ms in [150, 600, 1500, 5200, 5600, 6000, 6500, 7500] {
        let mut e = start(&config);
        std::thread::sleep(Duration::from_millis(ms));
        e.kill().unwrap();
        e.wait().unwrap();
    }
    let mut e = start(&config);
    wait(&stored, "slow_upload");
    e.kill().unwrap();
    e.wait().unwrap();
    for ms in [5300, 6400, 9000] {
        let mut e = start(&config);
        std::thread::sleep(Duration::from_millis(ms));
        e.kill().unwrap();
        e.wait().unwrap();
    }
    let told = of(&stored, "slow_upload");
    assert_eq!(told.len(), 1, "{told:#?}");
    let versions = &told[0].1;
    println!(
        "written {} times: {}",
        versions.len(),
        versions[0]["summary"]
    );
    assert!(versions.iter().all(|v| *v == versions[0]), "{versions:#?}");
    assert_eq!(versions[0]["entity"], "addr:10.0.0.1");
    assert_eq!(versions[0]["mode"], "log-only");
    let text = versions[0]["summary"].as_str().unwrap();
    assert!(text.contains("2.5 MB a day to 198.51.100.7"), "{text}");
    let all = stored.lock().unwrap();
    let rules = all.values().map(|v| &v[0]["rule"]).filter(|r| !r.is_null());
    assert_eq!(rules.collect::<Vec<_>>(), ["slow_upload"]);
    drop(all);

    let out = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
        .arg("absence")
        .arg(&config)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("slow_upload 10.0.0.1: judged"), "{text}");
    assert!(text.contains("more: 10.0.0.1 sends more"), "{text}");
}

/// Silences and regular contacts are handed out side by side. Whatever the index
/// does with one of them, each gets there, and once.
#[test]
fn an_index_that_fails_gets_silences_and_rhythms_once_each() {
    let d = tempfile::tempdir().unwrap();
    let (url, stored) = index_that_fails(6);
    let config = config(
        d.path(),
        &url,
        "[rhythms]\nenabled = true\nlearn_days = 0\n",
    );
    seventeen_days(d.path());
    let mut e = start(&config);
    wait(&stored, "agent_silent");
    wait(&stored, "regular_contact");
    std::thread::sleep(Duration::from_secs(8));
    e.kill().unwrap();
    e.wait().unwrap();
    for rule in [
        "agent_silent",
        "regular_contact",
        "regular_contacts_learned",
    ] {
        let all = of(&stored, rule);
        assert_eq!(all.len(), 1, "{rule}: {all:#?}");
        assert_eq!(all[0].1.len(), 1, "{rule} was taken twice: {all:#?}");
    }
}

#[test]
fn lines_that_are_of_no_use_are_told() {
    let d = tempfile::tempdir().unwrap();
    let (url, stored) = index();
    let config = config(d.path(), &url, "[absence]\nuseless_minutes = 1\n");
    let write = |file: &str, v: String| {
        let mut f = std::fs::File::options();
        let mut f = f
            .append(true)
            .create(true)
            .open(d.path().join(file))
            .unwrap();
        f.write_all(v.as_bytes()).unwrap();
    };
    let mut e = start(&config);
    let end = Instant::now() + Duration::from_secs(360);
    while of(&stored, "input_unusable").len() < 2 {
        assert!(Instant::now() < end, "{:?}", of(&stored, "input_unusable"));
        // One writes something else than before, and the clock of the other is
        // wrong.
        write("alerts", "{\"something\": \"else\"}\n".repeat(3));
        write(
            "conn",
            format!("{}\n", conn(now_micros() + 60 * MINUTE)).repeat(3),
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    e.kill().unwrap();
    e.wait().unwrap();
    let mut all: Vec<(String, String)> = (of(&stored, "input_unusable").iter())
        .map(|(_, v)| (v[0]["entity"].to_string(), v[0]["summary"].to_string()))
        .collect();
    all.sort();
    assert!(
        all[0].0.contains("source:wazuh") && all[0].1.contains("understood"),
        "{all:?}"
    );
    assert!(
        all[1].0.contains("source:zeek") && all[1].1.contains("clock"),
        "{all:?}"
    );
}

/// The same for a program with an address built in, in a device that looks up all else.
/// It is off unless it is switched on.
#[test]
fn an_engine_that_is_killed_tells_a_connection_without_a_lookup_once() {
    let d = tempfile::tempdir().unwrap();
    let now = now_micros();
    let (mut conns, mut stats, mut lookups) = (String::new(), String::new(), String::new());
    let mut t = now - 24 * DAY;
    while t < now {
        let _ = writeln!(conns, "{}", conn(t));
        if t > now - 6 * 60 * MINUTE {
            let mut c = conn(t + MINUTE);
            c["id.resp_h"] = "203.0.113.66".into();
            let _ = writeln!(conns, "{c}");
        }
        let v = json!({"ts": t as f64 / 1e6, "peer": "zeek", "pkts_proc": 900, "pkts_dropped": 0});
        let _ = writeln!(stats, "{v}");
        let v = json!({"ts": t as f64 / 1e6, "uid": "D", "id.orig_h": "10.0.0.1",
            "id.orig_p": 5353, "id.resp_h": "10.0.0.2", "id.resp_p": 53, "proto": "udp",
            "query": "a.example", "rcode": 0, "answers": ["b.example", "192.0.2.1"]});
        let _ = writeln!(lookups, "{v}");
        t += 4 * MINUTE;
    }
    std::fs::write(d.path().join("conn"), conns).unwrap();
    std::fs::write(d.path().join("stats"), stats).unwrap();
    std::fs::write(d.path().join("alerts"), "").unwrap();
    std::fs::write(d.path().join("dns"), lookups).unwrap();
    let dns = format!(
        "[[input]]\npath = '{}'\nformat = 'zeek-dns'\nsource = 'zeek'\n",
        d.path().join("dns").display()
    );

    // Off, as it is delivered.
    let (url, stored) = index();
    let off = config(d.path(), &url, &dns);
    let mut e = start(&off);
    std::thread::sleep(Duration::from_secs(15));
    e.kill().unwrap();
    e.wait().unwrap();
    assert_eq!(of(&stored, "connects_without_lookup").len(), 0);
    let state = d.path().join("state");
    std::fs::remove_dir_all(&state).unwrap();

    let (url, stored) = index();
    let on = format!("{dns}[quiet_devices]\nenabled = true\n");
    let config = config(d.path(), &url, &on);
    for ms in [150, 600, 1500, 3000, 5200, 5600, 6000, 6500, 7500] {
        let mut e = start(&config);
        std::thread::sleep(Duration::from_millis(ms));
        e.kill().unwrap();
        e.wait().unwrap();
    }
    let mut e = start(&config);
    wait(&stored, "connects_without_lookup");
    e.kill().unwrap();
    e.wait().unwrap();
    for ms in [5300, 5700, 6400, 9000] {
        let mut e = start(&config);
        std::thread::sleep(Duration::from_millis(ms));
        e.kill().unwrap();
        e.wait().unwrap();
    }
    let told = of(&stored, "connects_without_lookup");
    assert_eq!(told.len(), 1, "{told:#?}");
    let versions = &told[0].1;
    println!(
        "written {} times: {}",
        versions.len(),
        versions[0]["summary"]
    );
    assert!(versions.iter().all(|v| *v == versions[0]), "{versions:#?}");
    assert_eq!(versions[0]["entity"], "addr:10.0.0.1");
    assert_eq!(versions[0]["mode"], "log-only");
    let text = versions[0]["summary"].as_str().unwrap();
    assert!(text.contains("203.0.113.66"), "{text}");
    let all = stored.lock().unwrap();
    let rules = all.values().map(|v| &v[0]["rule"]).filter(|r| !r.is_null());
    assert_eq!(rules.collect::<Vec<_>>(), ["connects_without_lookup"]);
    drop(all);

    let out = Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
        .arg("absence")
        .arg(&config)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("connects_without_lookup 10.0.0.1: judged"),
        "{text}"
    );
    assert!(text.contains("missing: 10.0.0.1 connected"), "{text}");
}

/// What it rests on has to be on, and a wrong setting is refused.
#[test]
fn quiet_devices_without_what_they_need_are_refused() {
    let d = tempfile::tempdir().unwrap();
    for more in [
        "[absence]\nenabled = false\n[quiet_devices]\nenabled = true\n",
        "[quiet_devices]\nenabled = true\ndays = 5\n",
        "[quiet_devices]\nnonsense = 1\n",
    ] {
        let c = config(d.path(), "http://127.0.0.1:1", more);
        let e = hushwatch_engine::config::Config::read(&c).unwrap_err();
        assert!(e.contains("quiet_devices") || e.contains("nonsense"), "{e}");
    }
    let c = config(
        d.path(),
        "http://127.0.0.1:1",
        "[quiet_devices]\nenabled = true\n",
    );
    let c = hushwatch_engine::config::Config::read(&c).unwrap();
    assert!(c.series.quiet.enabled);
}
