//! The whole engine against a stand-in for the index that refuses things.

use hushwatch_engine::config::Config;
use hushwatch_engine::run::Engine;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Bulk = Vec<(Value, Value)>;

/// Answers `/_bulk` with what `judge` says: a status for the whole request,
/// or one for each item. Returns the address and what was stored.
fn index(judge: fn(&str, &Bulk) -> Result<Vec<u16>, u16>) -> (String, Arc<Mutex<Bulk>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let stored = Arc::new(Mutex::new(Bulk::new()));
    let kept = stored.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut first, mut len) = (String::new(), 0);
            if r.read_line(&mut first).is_err() {
                continue;
            }
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(n) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            // Whoever sent this was killed while doing so.
            if r.read_exact(&mut body).is_err() {
                continue;
            }
            let body = String::from_utf8(body).unwrap();
            let (status, answer) = if first.contains("/_bulk") {
                let lines: Vec<Value> = body
                    .lines()
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect();
                let ops: Bulk = lines
                    .chunks(2)
                    .map(|p| (p[0]["index"].clone(), p[1].clone()))
                    .collect();
                match judge(&body, &ops) {
                    Err(s) => (s, json!({"error": {"type": "refused"}, "status": s})),
                    Ok(each) => {
                        let items: Vec<Value> = each
                            .iter()
                            .map(|s| match s {
                                200..300 => json!({"index": {"status": s}}),
                                _ => json!({"index": {"status": s, "error": {"type": "refused"}}}),
                            })
                            .collect();
                        let ok = each.iter().map(|s| *s < 300);
                        let good = ops.into_iter().zip(ok.clone()).filter(|x| x.1);
                        kept.lock().unwrap().extend(good.map(|x| x.0));
                        (
                            200,
                            json!({"errors": !ok.clone().all(|b| b), "items": items}),
                        )
                    }
                }
            } else {
                (200, json!({}))
            };
            let answer = answer.to_string();
            let _ = write!(
                c,
                "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    (url, stored)
}

fn touch(src: &str, time: &str, user: &str) -> String {
    json!({"dst_host": "10.0.0.9", "dst_port": 22, "src_host": src, "src_port": 50000, "logtype": 4002,
        "node_id": "c1", "utc_time": time, "logdata": {"USERNAME": user}})
    .to_string()
        + "\n"
}

/// Runs the engine on these lines until `n` detections are stored or ten
/// seconds have gone by, and returns its last status.
fn run(dir: &Path, url: &str, lines: &str, stored: &Mutex<Bulk>, n: usize) -> Value {
    std::fs::write(dir.join("in.json"), lines).unwrap();
    std::fs::write(dir.join("pw"), "x").unwrap();
    // Read, but not used without TLS.
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(dir.join("ca"), pem).unwrap();
    let p = |n: &str| dir.join(n).display().to_string();
    let toml = format!(
        "state = '{}'\n[index]\nurl = '{url}'\nuser = 'u'\npassword_file = '{}'\nca_file = '{}'\n[[input]]\npath = '{}'\nformat = 'opencanary'\n",
        p("state"),
        p("pw"),
        p("ca"),
        p("in.json")
    );
    std::fs::write(dir.join("c.toml"), toml).unwrap();
    let e = Engine::start(Config::read(&dir.join("c.toml")).unwrap()).unwrap();
    let t = Instant::now();
    while stored.lock().unwrap().len() < n && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(700));
    let s = e.status();
    e.stop();
    s
}

fn now() -> String {
    jiff::Timestamp::now()
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string()
}

#[test]
fn half_a_request_does_not_stop_the_stand_in() {
    // An engine that is killed leaves one behind.
    let (url, stored) = index(|_, ops| Ok(vec![201; ops.len()]));
    let to = url.strip_prefix("http://").unwrap();
    for cut in [
        "POST /_bu",
        "POST /_bulk HTTP/1.1\r\ncontent-length: 99\r\n\r\n{",
    ] {
        let mut c = std::net::TcpStream::connect(to).unwrap();
        c.write_all(cut.as_bytes()).unwrap();
    }
    let d = tempfile::tempdir().unwrap();
    run(d.path(), &url, &touch("10.0.0.1", &now(), "a"), &stored, 1);
    assert_eq!(stored.lock().unwrap().len(), 1);
}

#[test]
fn f11_an_event_cannot_choose_its_index() {
    let (url, stored) = index(|_, ops| Ok(vec![201; ops.len()]));
    let d = tempfile::tempdir().unwrap();
    let lines = touch("10.0.0.1", "2099-01-01 00:00:00", "a")
        + &touch("10.0.0.2", "1999-01-01 00:00:00", "a")
        + &touch("10.0.0.3", &now(), "a");
    run(d.path(), &url, &lines, &stored, 3);
    let today = jiff::Timestamp::now().strftime("%Y.%m.%d").to_string();
    let s = stored.lock().unwrap();
    assert_eq!(s.len(), 3);
    for (op, _) in s.iter() {
        assert_eq!(op["_index"], format!("hushwatch-detections-{today}"));
    }
}

#[test]
fn f13_a_refused_detection_does_not_hold_up_the_others() {
    // Whole requests that hold it are refused, with or without evidence.
    let (url, stored) = index(|body, ops| {
        if body.contains("10.0.0.66") {
            Err(413)
        } else {
            Ok(vec![201; ops.len()])
        }
    });
    let d = tempfile::tempdir().unwrap();
    let lines: String = ["10.0.0.1", "10.0.0.66", "10.0.0.2", "10.0.0.3"]
        .iter()
        .map(|a| touch(a, &now(), "a"))
        .collect();
    let s = run(d.path(), &url, &lines, &stored, 3);
    assert_eq!(stored.lock().unwrap().len(), 3, "{s}");
    assert_eq!(s["detections_set_aside"], 1, "{s}");
    assert_eq!(s["detections_stored"], 3, "{s}");
    let kept = std::fs::read_to_string(d.path().join("state/set_aside.jsonl")).unwrap();
    assert!(kept.contains("10.0.0.66"));
}

#[test]
fn f13_one_item_refused_is_tried_without_its_evidence() {
    let (url, stored) = index(|_, ops| {
        Ok(ops
            .iter()
            .map(|(_, d)| {
                if d["evidence"].to_string().contains("poison") {
                    400
                } else {
                    201
                }
            })
            .collect())
    });
    let d = tempfile::tempdir().unwrap();
    let lines = touch("10.0.0.1", &now(), "poison") + &touch("10.0.0.2", &now(), "a");
    let s = run(d.path(), &url, &lines, &stored, 2);
    let stored = stored.lock().unwrap();
    assert_eq!(stored.len(), 2, "{s}");
    let bare = stored
        .iter()
        .find(|x| x.1["entity"] == "addr:10.0.0.1")
        .unwrap();
    assert_eq!(bare.1["evidence"], json!([]));
    assert_eq!(bare.1["evidence_refused"], true);
    assert_eq!(s["detections_without_evidence"], 1, "{s}");
}

#[test]
fn f13_a_busy_index_loses_nothing() {
    static TRIES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let (url, stored) = index(|_, ops| {
        match TRIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) {
            0 => Err(503),
            // Only the first item is taken.
            1 => Ok((0..ops.len())
                .map(|i| if i == 0 { 201 } else { 429 })
                .collect()),
            _ => Ok(vec![201; ops.len()]),
        }
    });
    let d = tempfile::tempdir().unwrap();
    let lines: String = (1..=3)
        .map(|i| touch(&format!("10.0.0.{i}"), &now(), "a"))
        .collect();
    let s = run(d.path(), &url, &lines, &stored, 3);
    let mut who: Vec<String> = stored
        .lock()
        .unwrap()
        .iter()
        .map(|x| x.1["entity"].to_string())
        .collect();
    who.sort();
    who.dedup();
    assert_eq!(who.len(), 3, "{s}");
    assert_eq!(s["detections_set_aside"], 0, "{s}");
}

#[test]
fn f14_a_deeply_nested_event_does_not_empty_its_detection() {
    // The index refuses everything that comes with evidence.
    let (url, stored) = index(|_, ops| {
        let bare = |d: &Value| d["evidence"] == json!([]);
        Ok(ops
            .iter()
            .map(|(_, d)| if bare(d) { 201 } else { 400 })
            .collect())
    });
    let d = tempfile::tempdir().unwrap();
    for deep in [10, 125] {
        stored.lock().unwrap().clear();
        let nested = format!("{}1{}", "[".repeat(deep), "]".repeat(deep));
        let line = touch("10.0.0.1", &now(), "DEEP").replace("\"DEEP\"", &nested);
        let dir = d.path().join(deep.to_string());
        std::fs::create_dir(&dir).unwrap();
        let s = run(&dir, &url, &line, &stored, 1);
        let stored = stored.lock().unwrap();
        assert_eq!(stored.len(), 1, "{deep}: {s}");
        assert_eq!(stored[0].1["rule"], "canary", "{deep}: {:?}", stored[0]);
        assert_eq!(stored[0].1["entity"], "addr:10.0.0.1");
    }
}

/// Runs the engine on a file that `write` may add to, for some time at least
/// and then until `done`. The disk may be slow.
fn listen(
    dir: &Path,
    url: &str,
    secs: f32,
    write: impl FnOnce(&Path),
    done: impl Fn() -> bool,
) -> Value {
    let p = |n: &str| dir.join(n).display().to_string();
    let c = Config::read(&dir.join("c.toml"));
    let mut c = c.unwrap_or_else(|_| {
        // Writes the files that `run` uses, without anything to read.
        let (_, stored) = index(|_, ops| Ok(vec![201; ops.len()]));
        run(dir, url, "", &stored, 0);
        Config::read(&dir.join("c.toml")).unwrap()
    });
    c.silence_grace_secs = 0;
    c.inputs[0].source = Some("trap".into());
    c.inputs[0].silent_secs = Some(1);
    let e = Engine::start(c).unwrap();
    std::thread::sleep(Duration::from_millis(400));
    write(Path::new(&p("in.json")));
    std::thread::sleep(Duration::from_secs_f32(secs));
    let end = Instant::now() + Duration::from_secs(30);
    while !done() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    let s = e.status();
    e.stop();
    s
}

#[test]
fn a_silent_source_is_reported_once_also_over_restarts() {
    let (url, stored) = index(|_, ops| Ok(vec![201; ops.len()]));
    let d = tempfile::tempdir().unwrap();
    let rules = || -> Vec<String> {
        let s = stored.lock().unwrap();
        let of = |x: &(Value, Value)| x.1["entity"] == "source:trap";
        s.iter()
            .filter(|x| of(x))
            .map(|x| x.1["rule"].as_str().unwrap().to_string())
            .collect()
    };
    let add = |p: &Path| {
        use std::io::Write;
        let mut f = std::fs::File::options().append(true).open(p).unwrap();
        // Dated long ago: the clock of the source does not matter.
        f.write_all(touch("10.0.0.1", "2020-01-01 00:00:00", "a").as_bytes())
            .unwrap();
    };
    let s = listen(d.path(), &url, 1.5, |_| {}, || true);
    assert_eq!(s["heard"]["trap"]["state"], "never_heard", "{s}");
    assert_eq!(rules(), [""; 0]);
    let s = listen(d.path(), &url, 2.5, add, || !rules().is_empty());
    assert_eq!(s["heard"]["trap"]["state"], "silent", "{s}");
    assert_eq!(rules(), ["source_silent"]);
    // The engine reads the same line again, and that is no sign of life.
    let s = listen(d.path(), &url, 1.5, |_| {}, || true);
    assert_eq!(s["heard"]["trap"]["state"], "silent", "{s}");
    assert_eq!(rules(), ["source_silent"]);
    // Then it may fall silent once more, if this takes long.
    let s = listen(d.path(), &url, 0.0, add, || rules().len() > 1);
    assert_eq!(rules()[..2], ["source_silent", "source_heard_again"]);
    assert_eq!(s["balanced"], true);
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

fn alert(rule: &str, location: &str, message: &str, data: Value) -> String {
    let ts = jiff::Timestamp::now().strftime("%Y-%m-%dT%H:%M:%S%.3f+0000");
    json!({"timestamp": ts.to_string(), "rule": {"id": rule, "description": "generated"},
        "agent": {"id": "000", "name": "generated"}, "location": location,
        "full_log": message, "data": data})
    .to_string()
        + "\n"
}

/// A configuration that reads Wazuh alerts and learns for no time at all.
fn message_config(dir: &Path, url: &str) -> std::path::PathBuf {
    std::fs::write(dir.join("pw"), "x").unwrap();
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(dir.join("ca"), pem).unwrap();
    let p = |n: &str| dir.join(n).display().to_string();
    let toml = format!(
        "state = '{}'\nreplay_secs = 1\n[index]\nurl = '{url}'\nuser = 'u'\npassword_file = '{}'\nca_file = '{}'\n[[input]]\npath = '{}'\nformat = 'wazuh-alerts'\n[templates]\nlearning_days = 0\n[rules.canary]\nwazuh_rules = ['100102']\n",
        p("state"),
        p("pw"),
        p("ca"),
        p("alerts.json")
    );
    std::fs::write(dir.join("c.toml"), toml).unwrap();
    dir.join("c.toml")
}

fn append(dir: &Path, text: &str) {
    let mut f = std::fs::File::options()
        .append(true)
        .create(true)
        .open(dir.join("alerts.json"))
        .unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

/// The last version of each report: number of templates, and those named.
fn reports(stored: &Mutex<Bulk>, rule: &str) -> Vec<(u64, Vec<String>)> {
    let mut last = std::collections::BTreeMap::new();
    for (op, d) in stored.lock().unwrap().iter() {
        if d["rule"] == rule {
            let names = d["values"].as_array().unwrap().iter();
            let names = names.map(|v| v.as_str().unwrap().to_string()).collect();
            let key = (op["_index"].to_string(), op["_id"].to_string());
            last.insert(key, (d["observed"].as_u64().unwrap(), names));
        }
    }
    last.into_values().collect()
}

#[test]
fn an_engine_that_is_killed_reports_every_new_message_once() {
    // Now and then the index is away, too.
    static TRIES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let (url, stored) =
        index(
            |_, ops| match TRIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 4 {
                3 => Err(503),
                _ => Ok(vec![201; ops.len()]),
            },
        );
    let d = tempfile::tempdir().unwrap();
    let config = message_config(d.path(), &url);
    let start = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
            .arg("run")
            .arg(&config)
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    const ROUNDS: u64 = 14;
    for round in 0..ROUNDS {
        let mut e = start();
        for i in 0..8 {
            // Each message twice, from eight sources with 14 each at the end.
            let line = alert("1", &format!("s{i}"), &words(round * 8 + i), json!({}));
            append(d.path(), &(line.clone() + &line));
            std::thread::sleep(Duration::from_millis(40 + 61 * (round * 5 % 7)));
        }
        e.kill().unwrap();
        e.wait().unwrap();
    }
    let mut e = start();
    let told = || -> u64 { reports(&stored, "new_message").iter().map(|r| r.0).sum() };
    let end = Instant::now() + Duration::from_secs(100);
    while told() < ROUNDS * 8 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(3));
    e.kill().unwrap();
    e.wait().unwrap();
    let all = reports(&stored, "new_message");
    let mut names: Vec<String> = all.iter().flat_map(|r| r.1.clone()).collect();
    assert_eq!(names.len() as u64, ROUNDS * 8);
    names.sort();
    names.dedup();
    assert_eq!(names.len() as u64, ROUNDS * 8, "one was reported twice");
    assert_eq!(told(), ROUNDS * 8);
    // One for each source, unless the hour was over in between.
    assert!((8..=16).contains(&all.len()), "{}", all.len());
}

#[test]
fn a_canary_cannot_be_hidden_with_odd_text_or_a_bad_address() {
    let (url, stored) = index(|_, ops| Ok(vec![201; ops.len()]));
    let d = tempfile::tempdir().unwrap();
    let config = message_config(d.path(), &url);
    let mut f = std::fs::File::create(d.path().join("alerts.json")).unwrap();
    let odd = alert(
        "100102",
        "gw",
        "x",
        json!({"srcip": "none", "unifi_client_hostname": "h1"}),
    );
    let one = alert(
        "100102",
        "gw",
        "NAME",
        json!({"unifi_client_hostname": "h2"}),
    );
    let (before, after) = one.split_once("NAME").unwrap();
    f.write_all(odd.as_bytes()).unwrap();
    f.write_all(&[before.as_bytes(), b"a\xffb", after.as_bytes()].concat())
        .unwrap();
    f.write_all(
        one.replace("NAME", "a\\ud800b")
            .replace("h2", "h3")
            .as_bytes(),
    )
    .unwrap();
    let e = Engine::start(Config::read(&config).unwrap()).unwrap();
    let end = Instant::now() + Duration::from_secs(15);
    while reports(&stored, "canary").len() < 3 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    let s = e.status();
    e.stop();
    assert_eq!(reports(&stored, "canary").len(), 3, "{s}");
    assert_eq!(s["messages"]["canary_not_learned"], 3, "{s}");
}

#[test]
fn an_alert_nobody_can_read_is_reported_and_a_canary_in_it_too() {
    let (url, stored) = index(|_, ops| Ok(vec![201; ops.len()]));
    let d = tempfile::tempdir().unwrap();
    let config = message_config(d.path(), &url);
    let mut dated: Value = serde_json::from_str(&alert("100102", "gw", "x", json!({}))).unwrap();
    dated["timestamp"] = json!("yesterday");
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    let deep = alert("1", "gw", "too deep", json!("DEEP")).replace("\"DEEP\"", &deep);
    append(d.path(), &format!("{dated}\n{deep}[1]\n\n"));
    let e = Engine::start(Config::read(&config).unwrap()).unwrap();
    let end = Instant::now() + Duration::from_secs(15);
    while stored.lock().unwrap().len() < 2 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    let s = e.status();
    e.stop();
    assert_eq!(reports(&stored, "canary").len(), 1, "{s}");
    let r = reports(&stored, "unreadable_message");
    assert_eq!((r.len(), r[0].0), (1, 2), "{s}");
    assert!(r[0].1[0].contains("too deep"), "{r:?}");
    assert_eq!(s["messages"]["unreadable"], 2, "{s}");
}

#[test]
fn canaries_are_not_learned_and_unusable_alerts_are() {
    let (url, stored) = index(|_, ops| Ok(vec![201; ops.len()]));
    let d = tempfile::tempdir().unwrap();
    let config = message_config(d.path(), &url);
    let lines = alert("100102", "gw", "honeypot touched", json!({"srcip": "192.0.2.9"}))
        // Not an address: the rules cannot use this alert.
        + &alert("1", "gw", "hidden behind a bad address", json!({"srcip": "none"}))
        + &alert("1", "gw", "plain", json!({}))
        + "{not json\n";
    append(d.path(), &lines);
    let e = Engine::start(Config::read(&config).unwrap()).unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while stored.lock().unwrap().len() < 2 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    let s = e.status();
    e.stop();
    let new = reports(&stored, "new_message");
    assert_eq!(new.len(), 1);
    assert_eq!(new[0].0, 2, "{new:?}");
    assert_eq!(reports(&stored, "canary").len(), 1);
    assert_eq!(s["messages"]["canary_not_learned"], 1, "{s}");
    assert_eq!(s["messages"]["sources"][0]["new"], 2, "{s}");
    assert_eq!(s["balanced"], true);
    // Stopped in good order, everything is in the files.
    let set = Config::read(&config).unwrap().templates;
    let list = hushwatch_engine::catalogue::list(&d.path().join("state"), &set, "").unwrap();
    assert!(!list.contains("honeypot"), "{list}");
    assert!(list.contains("hidden behind a bad address"), "{list}");
}

/// An entry of the gateway's firewall, as deploy/manager stores it.
fn entry(n: u64) -> String {
    let (host, port, policy) = (n % 250, 1024 + n % 60_000, words(n % 700));
    let (letter, flags) = [("A", "SYN "), ("D", "ACK PSH "), ("R", "RST ")][n as usize % 3];
    let tag = format!("LAN_LAN-{letter}-{}", 10_000 + n % 40);
    let log = format!(
        "Dec 26 09:12:01 GW GW [{tag}] DESCR=\"{policy}\" IN=br20 OUT=br{} MAC=02:00:5e:00:53:01:02:00:5e:00:53:{:02x}:08:00 SRC=192.0.2.{host} DST=198.51.100.5 LEN={} TOS=00 PREC=0x00 TTL=63 ID={n} DF PROTO=TCP SPT={port} DPT=22 SEQ={} ACK=0 WINDOW=65535 {flags}URGP=0 MARK=1a0000",
        n % 9,
        n % 256,
        40 + n % 1400,
        n * 7919
    );
    let data = json!({"srcip": format!("192.0.2.{host}"), "srcport": port.to_string(),
        "dstip": "198.51.100.5", "dstport": "22", "protocol": "TCP", "unifi_firewall_rule": tag,
        "unifi_firewall_action": letter, "unifi_firewall_policy": policy});
    let line = alert("100622", "192.0.2.1", &log, data);
    let mut v: Value = serde_json::from_str(&line).unwrap();
    v["rule"]["groups"] = json!(["hushwatch", "unifi_firewall", "unifi_firewall_allowed"]);
    format!("{v}\n")
}

/// The gateway's other messages come from the same sender. A busy policy must neither
/// use up their places nor be told as something new.
#[test]
fn a_flood_of_firewall_entries_does_not_hide_a_new_message() {
    let (url, stored) = index(|_, ops| Ok(vec![201; ops.len()]));
    let d = tempfile::tempdir().unwrap();
    let config = message_config(d.path(), &url);
    let flood: String = (0..3000).map(entry).collect();
    let odd = alert("1", "192.0.2.1", "somebody opened the back door", json!({}));
    append(d.path(), &(flood + &odd));
    let e = Engine::start(Config::read(&config).unwrap()).unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    while e.status()["messages"]["sources"][0]["last"].is_null() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    while reports(&stored, "new_message").is_empty() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    let s = e.status();
    e.stop();
    assert_eq!(
        s["messages"]["firewall_not_learned"], 3000,
        "{}",
        s["messages"]
    );
    assert_eq!(s["balanced"], true);
    let new = reports(&stored, "new_message");
    assert_eq!((new.len(), new[0].0), (1, 1), "{new:?}");
    assert!(new[0].1[0].contains("back door"), "{new:?}");
    assert!(reports(&stored, "catalogue_full").is_empty());
    // Nor is it a scan: the firewall tells of connections, one line for each.
    assert!(reports(&stored, "host_sweep").is_empty());
    assert!(reports(&stored, "port_sweep").is_empty());
}

/// A program that does not outlive the test, also if that fails.
struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The real program, killed again and again, with the sensor's log as an input
/// whose space is given back, and with orders in between.
#[test]
fn the_record_of_devices_survives_being_killed() {
    let (url, _) = index(|_, ops| Ok(vec![201; ops.len()]));
    let d = tempfile::tempdir().unwrap();
    let config = message_config(d.path(), &url);
    let toml = std::fs::read_to_string(&config).unwrap();
    let log = d.path().join("dhcp.log");
    let toml = toml.replace(
        "[templates]",
        &format!(
            "[[input]]\npath = '{}'\nformat = 'zeek-dhcp'\nconsume = true\n[templates]",
            log.display()
        ),
    );
    std::fs::write(&config, toml).unwrap();
    let program = |args: &[&str]| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"));
        c.args([args[0], config.to_str().unwrap()]).args(&args[1..]);
        c.stderr(std::process::Stdio::null());
        c
    };
    let ask = |args: &[&str]| {
        let o = program(args).output().unwrap();
        (o.status.success(), String::from_utf8(o.stdout).unwrap())
    };
    let say = |n: u64| {
        let mut how = std::fs::File::options();
        let mut f = how.append(true).create(true).open(&log).unwrap();
        for i in 0..8 {
            let ts = jiff::Timestamp::now().as_microsecond() as f64 / 1e6;
            let line = json!({"ts": ts, "uids": ["C"], "mac": format!("00:00:5e:00:53:{i:02x}"),
                "host_name": format!("host-{i}"), "assigned_addr": format!("10.0.0.{}", i + 1),
                "msg_types": ["REQUEST", "ACK"], "filler": "x".repeat(1000), "n": n});
            writeln!(f, "{line}").unwrap();
        }
    };
    const ROUNDS: u64 = 10;
    let key = "00:00:5e:00:53:03";
    for round in 0..ROUNDS {
        let e = Running(program(&["run"]).spawn().unwrap());
        say(round);
        // Long enough now and then for the place to move on.
        std::thread::sleep(Duration::from_millis(300 + 900 * (round * 5 % 4)));
        if round == 4 {
            let (ok, text) = ask(&["devices", "confirm", key, "Printer"]);
            assert!(ok && text.contains("Printer"), "{text}");
        }
        drop(e);
    }
    let e = Running(program(&["run"]).spawn().unwrap());
    std::thread::sleep(Duration::from_secs(3));
    // An order makes it write everything.
    assert!(ask(&["devices", "confirm", key]).0);
    let (_, text) = ask(&["devices", "host-"]);
    let n = format!("DHCP: {ROUNDS} exchanges");
    assert_eq!(text.matches(&n).count(), 8, "{text}");
    assert_eq!(text.matches("Printer  confirmed").count(), 1, "{text}");
    assert!(ask(&["devices", "delete", key]).0);
    assert!(!ask(&["devices", "delete", key]).0);
    drop(e);
    // It reads old lines again and does not bring it back.
    let e = Running(program(&["run"]).spawn().unwrap());
    std::thread::sleep(Duration::from_secs(3));
    assert!(ask(&["devices", "confirm", "00:00:5e:00:53:04"]).0);
    let (_, text) = ask(&["devices"]);
    assert!(!text.contains(key) && !text.contains("Printer"), "{text}");
    let other = "00:00:5e:00:53:04";
    for (args, n) in [
        (&["devices", "single", other][..], 1),
        (&["devices", "single", other, "no"], 0),
    ] {
        assert!(ask(args).0);
        assert_eq!(
            ask(&["devices"]).1.matches("has a single purpose").count(),
            n
        );
    }
    assert_eq!(text.matches("calls itself").count(), 7, "{text}");
    drop(e);
}

/// The real program with a record that is past its learning, killed again and
/// again while the index comes and goes: each report has one id, and what is
/// noted as stored is stored.
#[test]
fn what_is_new_about_devices_is_told_once_when_killed() {
    static TRIES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let (url, stored) =
        index(
            |_, ops| match TRIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 3 {
                1 => Err(503),
                _ => Ok(vec![201; ops.len()]),
            },
        );
    let d = tempfile::tempdir().unwrap();
    let config = message_config(d.path(), &url);
    let log = d.path().join("conn.log");
    let toml = std::fs::read_to_string(&config).unwrap();
    let more = format!(
        "[[input]]\npath = '{}'\nformat = 'zeek-conn'\n[templates]",
        log.display()
    );
    std::fs::write(&config, toml.replace("[templates]", &more)).unwrap();
    let mac = |n: u8| format!("00:00:5e:00:53:{n:02x}");
    let line = |ts: i64, a: u8, b: u8, port: u16| {
        json!({"ts": ts as f64 / 1e6, "uid": "C", "id.orig_h": format!("10.0.0.{a}"), "id.orig_p": 50000,
            "id.resp_h": format!("10.0.0.{b}"), "id.resp_p": port, "proto": "tcp", "conn_state": "SF",
            "history": "ShADadFf", "orig_pkts": 5, "resp_pkts": 5, "orig_l2_addr": mac(a), "resp_l2_addr": mac(b)})
        .to_string()
            + "\n"
    };
    // Sixteen days of the same, with the record's own code and a clock that
    // runs faster.
    let c = Config::read(&config).unwrap();
    let state = d.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let now = || jiff::Timestamp::now().as_microsecond();
    let (start, hour) = (Instant::now(), 3600 * 1_000_000i64);
    let steps = 16 * 6;
    let mut lines = String::new();
    {
        let open =
            tw_device::Book::open(&state, c.devices.clone(), c.rules.internal.clone(), start);
        let book = open.unwrap();
        for i in 0..=steps {
            let at = start + Duration::from_secs(4 * 3600 * i);
            let wall = now() - (steps - i) as i64 * 4 * hour;
            for (a, b) in [(3, 4), (4, 5), (5, 3)] {
                let l = line(wall, a, b, 445);
                let e = tw_ingest::read_line(tw_ingest::Format::ZeekConn, &l).unwrap();
                let n = lines.lines().count() as u64 + 1;
                book.see((&log.display().to_string(), n), &e, wall, at);
                lines += &l;
            }
            book.work(at, wall, at, true);
            let h = book.reports(at, true);
            assert!(h.reports.iter().all(|r| r.rule == "devices_learned"));
            book.stored(&h, at);
        }
        let at = start + Duration::from_secs(4 * 3600 * steps);
        book.work(at, now(), at, true);
    }
    std::fs::write(&log, &lines).unwrap();
    let engine = || {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"));
        c.args(["run", config.to_str().unwrap()]);
        c.stderr(std::process::Stdio::null());
        Running(c.spawn().unwrap())
    };
    let say = |a, b, port| {
        let mut f = std::fs::File::options().append(true).open(&log).unwrap();
        f.write_all(line(now(), a, b, port).as_bytes()).unwrap();
    };
    for round in 0..8u64 {
        let e = engine();
        match round {
            1 => say(3, 5, 22),
            3 => say(4, 3, 445),
            5 => say(3, 4, 8443),
            _ => say(3, 4, 445),
        }
        std::thread::sleep(Duration::from_millis(200 + 700 * (round * 5 % 4)));
        drop(e);
    }
    let e = engine();
    // One for each index and id.
    let ids = |rule: &str| reports(&stored, rule);
    let end = Instant::now() + Duration::from_secs(30);
    while (ids("new_contact").len(), ids("new_service").len()) != (2, 2) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(2));
    drop(e);
    let (contacts, services) = (ids("new_contact"), ids("new_service"));
    assert_eq!(
        (contacts.len(), services.len()),
        (2, 2),
        "{contacts:#?} {services:#?}"
    );
    for rule in ["new_device", "device_conflict", "devices_full"] {
        assert!(ids(rule).is_empty(), "{rule}");
    }
}

#[test]
fn an_engine_that_is_killed_matches_every_signature_once() {
    // Now and then the index is away, too.
    static TRIES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let (url, stored) =
        index(
            |_, ops| match TRIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 5 {
                4 => Err(503),
                _ => Ok(vec![201; ops.len()]),
            },
        );
    let d = tempfile::tempdir().unwrap();
    let config = message_config(d.path(), &url);
    let eve = d.path().join("eve.json");
    let more = format!(
        "[[input]]\npath = '{}'\nformat = 'suricata-eve'\n[templates]",
        eve.display()
    );
    let toml = std::fs::read_to_string(&config).unwrap();
    let toml = toml.replace("[templates]", &more);
    // Long enough for the two halves of a pair, short enough that the engine
    // goes on from a later place than the start while this runs.
    let toml = toml.replace("replay_secs = 1", "replay_secs = 12");
    std::fs::write(&config, toml).unwrap();
    std::fs::write(&eve, "").unwrap();
    let hit = |who: &str| {
        let ts = jiff::Timestamp::now().strftime("%Y-%m-%dT%H:%M:%S%.6f+0000");
        let v = json!({"timestamp": ts.to_string(), "event_type": "alert", "src_ip": who, "src_port": 40000,
            "dest_ip": "203.0.113.9", "dest_port": 53, "proto": "UDP",
            "alert": {"gid": 1, "signature_id": 7, "signature": "invented", "category": "x", "severity": 2}});
        let mut f = std::fs::File::options().append(true).open(&eve).unwrap();
        writeln!(f, "{v}").unwrap();
    };
    let start = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_hushwatch-engine"))
            .arg("run")
            .arg(&config)
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    const ROUNDS: u64 = 14;
    // How far each input is done with. At first that is where it begins.
    let reached = || -> Vec<u64> {
        let b = std::fs::read(d.path().join("state/places.json")).unwrap_or_default();
        let v: Value = serde_json::from_slice(&b).unwrap_or_default();
        let all = v.as_object().into_iter().flatten();
        all.map(|p| p.1["offset"].as_u64().unwrap()).collect()
    };
    // Of the pairs one half is written, and the other later, mostly after the
    // engine has been killed. Every second one begins with the signature.
    let half = |i: u64, second: bool| {
        let (who, other) = (format!("10.1.0.{}", i + 1), format!("10.2.0.{}", i + 1));
        if i.is_multiple_of(2) == second {
            hit(&who);
            hit(&other);
        } else {
            let canary = alert("100102", "gw", "touched", json!({"srcip": who}));
            let new = alert("1", "gw", &words(i), json!({"srcip": other}));
            append(d.path(), &(canary + &new));
        }
    };
    for round in 0..ROUNDS {
        let mut e = start();
        let long = round % 7 == 0;
        for i in (0..4).filter(|_| round > 0 && long) {
            half((round - 1) * 4 + i, true);
        }
        if long {
            // Until it has a place to go on from, behind all that was written.
            append(d.path(), &alert("1", "gw", "nothing", json!({})));
            hit("10.3.0.1");
            let old = reached();
            let end = Instant::now() + Duration::from_secs(900);
            while reached() == old || reached().contains(&0) {
                assert!(Instant::now() < end, "no place was recorded");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        for i in 0..4 {
            if round > 0 && !long {
                half((round - 1) * 4 + i, true);
            }
            half(round * 4 + i, false);
            std::thread::sleep(Duration::from_millis(150 + 61 * (round * 5 % 7)));
        }
        e.kill().unwrap();
        e.wait().unwrap();
    }
    let mut e = start();
    for i in 0..4 {
        half((ROUNDS - 1) * 4 + i, true);
    }
    let both = ["signature_and_canary", "signature_and_new_message"];
    let done = || both.map(|r| reports(&stored, r).len() as u64);
    let end = Instant::now() + Duration::from_secs(100);
    while done() != [ROUNDS * 4; 2] && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(3));
    e.kill().unwrap();
    e.wait().unwrap();
    assert_eq!(done(), [ROUNDS * 4; 2]);
    for rule in both {
        let mut who: Vec<String> = (stored.lock().unwrap().iter())
            .filter(|x| x.1["rule"] == rule)
            .map(|x| x.1["entity"].to_string())
            .collect();
        who.sort();
        who.dedup();
        assert_eq!(who.len() as u64, ROUNDS * 4, "{rule}");
    }
}
