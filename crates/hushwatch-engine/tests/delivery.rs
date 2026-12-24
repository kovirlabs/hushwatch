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
            r.read_line(&mut first).unwrap();
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap() == 0 || h == "\r\n" {
                    break;
                }
                if let Some(n) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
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
