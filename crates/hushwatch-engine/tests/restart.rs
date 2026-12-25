//! What the engine knows after it was stopped or killed: the real program,
//! with alert files as Wazuh 4.14 keeps them, and an index that keeps things.
#![cfg(unix)]

use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Every version of every document, by index and id, and all in their order.
#[derive(Default)]
struct Kept {
    docs: BTreeMap<(String, String), Vec<Value>>,
    order: Vec<Value>,
    /// Answers to `_mget` are not JSON.
    dumb: bool,
}

type Index = Arc<Mutex<Kept>>;

fn answer(kept: &Index, first: &str, body: &str) -> String {
    let mut k = kept.lock().unwrap();
    let key = |v: &Value| {
        let s = |f: &str| v[f].as_str().unwrap().to_string();
        (s("_index"), s("_id"))
    };
    if first.contains("/_bulk") {
        let lines: Vec<Value> = (body.lines())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        for p in lines.chunks(2) {
            k.docs
                .entry(key(&p[0]["index"]))
                .or_default()
                .push(p[1].clone());
            k.order.push(p[1].clone());
        }
        let items = vec![json!({"index": {"status": 201}}); lines.len() / 2];
        return json!({"errors": false, "items": items}).to_string();
    }
    if first.contains("/_mget") {
        if k.dumb {
            return "no".into();
        }
        let v: Value = serde_json::from_str(body).unwrap();
        let docs = v["docs"].as_array().unwrap().iter().map(|d| {
            match k.docs.get(&key(d)).and_then(|v| v.last()) {
                Some(s) => {
                    json!({"_index": d["_index"], "_id": d["_id"], "found": true, "_source": s})
                }
                None => json!({"_index": d["_index"], "_id": d["_id"],
                    "error": {"type": "index_not_found_exception"}}),
            }
        });
        return json!({"docs": docs.collect::<Vec<_>>()}).to_string();
    }
    "{}".into()
}

fn index() -> (String, Index) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let kept = Index::default();
    let k = kept.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut first, mut len) = (String::new(), 0);
            // The engine can be killed at any moment.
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
            if r.read_exact(&mut body).is_err() {
                continue;
            }
            let a = answer(&k, &first, &String::from_utf8(body).unwrap());
            let _ = write!(
                c,
                "HTTP/1.1 200 X\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{a}",
                a.len()
            );
        }
    });
    (url, kept)
}

/// A folder with a manager's alerts, and an engine that reads them.
struct Lab {
    dir: tempfile::TempDir,
    kept: Index,
}

const SECOND: i64 = 1_000_000;
const DAY: i64 = 86_400 * SECOND;

fn now() -> i64 {
    jiff::Timestamp::now().as_microsecond()
}

fn stamp(t: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(t).unwrap();
    t.strftime("%Y-%m-%dT%H:%M:%S%.3f+0000").to_string()
}

fn alert(t: i64, rule: &str, message: &str, data: Value) -> String {
    json!({"timestamp": stamp(t), "rule": {"id": rule, "description": "generated"},
        "agent": {"id": "000", "name": "generated"}, "location": "gen",
        "full_log": message, "data": data})
    .to_string()
        + "\n"
}

fn canary(t: i64, who: &str) -> String {
    alert(t, "100102", "touched", json!({"srcip": who}))
}

fn failed(t: i64, who: &str, account: &str) -> String {
    let mut v: Value =
        serde_json::from_str(&alert(t, "5710", "failed", json!({"srcip": who}))).unwrap();
    v["rule"]["groups"] = json!(["authentication_failed"]);
    v["data"]["srcuser"] = json!(account);
    format!("{v}\n")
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

impl Lab {
    fn new(more: &str) -> Lab {
        let (url, kept) = index();
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n).display().to_string();
        std::fs::write(p("pw"), "x").unwrap();
        // Read, but not used without TLS.
        let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        std::fs::write(p("ca"), pem).unwrap();
        std::fs::create_dir(p("alerts")).unwrap();
        let toml = format!(
            "state = '{}'\nreplay_secs = 1\n{more}\n[index]\nurl = '{url}'\nuser = 'u'\npassword_file = '{}'\nca_file = '{}'\n[[input]]\npath = '{}'\nformat = 'wazuh-alerts'\n[[input]]\npath = '{}'\nformat = 'suricata-eve'\n[templates]\nlearning_days = 0\n[rules.canary]\nwazuh_rules = ['100102']\n",
            p("state"),
            p("pw"),
            p("ca"),
            p("alerts/alerts.json"),
            p("eve.json"),
        );
        std::fs::write(p("c.toml"), toml).unwrap();
        Lab { dir, kept }
    }

    fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }

    fn start(&self) -> Engine {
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
            .map(Engine)
            .unwrap()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("log")).unwrap()
    }

    /// The file of the day this many days ago, as the manager names it.
    fn day(&self, ago: i64) -> PathBuf {
        let t = jiff::Timestamp::from_microsecond(now() - ago * DAY).unwrap();
        let name = t.strftime("alerts/%Y/%b/ossec-alerts-%d.json").to_string();
        let p = self.path(&name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        p
    }

    /// Begins the file of a day and makes it the current one.
    fn rotate(&self, ago: i64) -> PathBuf {
        let (p, live) = (self.day(ago), self.path("alerts/alerts.json"));
        std::fs::File::create(&p).unwrap();
        let _ = std::fs::remove_file(&live);
        std::fs::hard_link(&p, live).unwrap();
        p
    }

    fn status(&self) -> Value {
        let b = std::fs::read(self.path("state/status.json")).unwrap_or_default();
        serde_json::from_slice(&b).unwrap_or_default()
    }

    /// Waits until the place in this file is the recorded one, at its end.
    fn recorded(&self, p: &Path) {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(p).unwrap();
        self.until("a place", || {
            let b = std::fs::read(self.path("state/places.json")).unwrap_or_default();
            let v: Value = serde_json::from_slice(&b).unwrap_or_default();
            let v = &v[self.path("alerts/alerts.json").display().to_string()];
            v["file"] == m.ino() && v["offset"] == m.len()
        });
    }

    fn until(&self, what: &str, done: impl Fn() -> bool) {
        // The disk of a shared machine can stand still for minutes.
        let end = Instant::now() + Duration::from_secs(900);
        while !done() {
            assert!(
                Instant::now() < end,
                "{what} did not come; {}\n{}",
                self.status(),
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The last version of each report of a rule.
    fn reports(&self, rule: &str) -> Vec<Value> {
        let k = self.kept.lock().unwrap();
        let last = k.docs.values().filter_map(|v| v.last());
        last.filter(|d| d["rule"] == rule).cloned().collect()
    }

    fn entities(&self, rule: &str) -> Vec<String> {
        let k = self.kept.lock().unwrap();
        let all = k.order.iter().filter(|d| d["rule"] == rule);
        all.map(|d| d["entity"].as_str().unwrap()[5..].to_string())
            .collect()
    }
}

fn append(p: &Path, s: &str) {
    let mut f = std::fs::File::options()
        .append(true)
        .create(true)
        .open(p)
        .unwrap();
    f.write_all(s.as_bytes()).unwrap();
}

/// As the manager does with the file of the day before.
fn compress(p: &Path) -> PathBuf {
    let to = PathBuf::from(format!("{}.gz", p.display()));
    let mut z = GzEncoder::new(std::fs::File::create(&to).unwrap(), Compression::default());
    z.write_all(&std::fs::read(p).unwrap()).unwrap();
    z.finish().unwrap();
    std::fs::remove_file(p).unwrap();
    to
}

/// Killed (SIGKILL) at the latest when a test fails.
struct Engine(Child);

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn kill(e: Engine) {
    drop(e);
}

#[test]
fn files_between_are_read_in_order() {
    let lab = Lab::new("");
    let t = now();
    let first = lab.rotate(5);
    append(&first, &canary(t - 5 * DAY, "192.0.2.1"));
    let e = lab.start();
    lab.recorded(&first);
    kill(e);
    // The engine is away for five days. The file it was in goes on, and is
    // compressed with a line in it that was not read.
    append(&first, &canary(t - 5 * DAY + SECOND, "192.0.2.2"));
    let p = lab.rotate(4);
    compress(&first);
    append(&p, &canary(t - 4 * DAY, "192.0.2.3"));
    compress(&p);
    // Three of one day, the last without the end of its line.
    let p = lab.rotate(3);
    append(&p, &canary(t - 3 * DAY, "192.0.2.4"));
    let name = p.display().to_string();
    append(
        Path::new(&name.replace(".json", "-001.json")),
        &canary(t - 3 * DAY + SECOND, "192.0.2.5"),
    );
    append(
        Path::new(&name.replace(".json", "-002.json")),
        canary(t - 3 * DAY + 2 * SECOND, "192.0.2.6").trim_end(),
    );
    // No file for one day: nothing happened.
    let p = lab.rotate(1);
    append(&p, &canary(t - DAY, "192.0.2.7"));
    // What lies there too and is none of it.
    let folder = p.parent().unwrap();
    for n in [
        "ossec-alerts-01.json.sum",
        "ossec-alerts-1.json",
        "x-ossec-alerts-20.json",
        "ossec-archive-20.json",
    ] {
        append(&folder.join(n), &canary(t, "203.0.113.1"));
    }
    append(&lab.path("elsewhere"), &canary(t, "203.0.113.2"));
    let link = lab.day(2);
    std::os::unix::fs::symlink(lab.path("elsewhere"), &link).unwrap();
    let live = lab.rotate(0);
    append(&live, &canary(t, "192.0.2.8"));
    let e = lab.start();
    lab.until("the last canary", || {
        lab.entities("canary").contains(&"192.0.2.8".into())
    });
    lab.recorded(&live);
    kill(e);
    let mut who = lab.entities("canary");
    // The first may have been read twice.
    who.dedup();
    let all: Vec<String> = (1..=8).map(|i| format!("192.0.2.{i}")).collect();
    assert_eq!(who, all);
    // Dated when it happened, and not when it was read.
    for (d, ago) in lab.reports("canary").iter().map(|d| {
        let n: usize = d["entity"].as_str().unwrap()[13..].parse().unwrap();
        (d, [5, 5, 4, 3, 3, 3, 1, 0][n - 1])
    }) {
        let at = &stamp(t - ago * DAY)[..13];
        assert!(d["@timestamp"].as_str().unwrap().starts_with(at), "{d}");
    }
    assert!(lab.log().contains("is not read"), "{}", lab.log());
}

#[test]
fn killed_over_many_days_it_reports_everything_once() {
    const DAYS: i64 = 9;
    let lab = Lab::new("");
    let t = now();
    let mut n = 0;
    let mut write = |ago: i64, p: &Path| {
        n += 1;
        let at = t - ago * DAY;
        append(p, &canary(at, &format!("192.0.2.{n}")));
        append(p, &alert(at, "1", &words(n), json!({})));
        n
    };
    // It must have begun with the first file: a first start reads only the
    // current one.
    let first = lab.rotate(DAYS);
    write(DAYS, &first);
    let e = lab.start();
    lab.until("the start", || lab.path("state/places.json").exists());
    kill(e);
    let mut before = Some(first);
    let mut last = 0;
    for ago in (0..DAYS).rev() {
        // Killed in the middle of a day, at its end, or after two of them.
        let p = lab.rotate(ago);
        write(ago, &p);
        let e = (ago % 3 != 1).then(|| lab.start());
        std::thread::sleep(Duration::from_millis(300 + 400 * (ago as u64 * 5 % 7)));
        last = write(ago, &p);
        if let Some(b) = before.replace(p.clone()) {
            compress(&b);
        }
        std::thread::sleep(Duration::from_millis(200 * (ago as u64 % 4)));
        if let Some(e) = e {
            kill(e);
        }
        last = last.max(write(ago, &p));
    }
    let e = lab.start();
    let named = || -> Vec<String> {
        let all = lab.reports("new_message");
        let all = all
            .iter()
            .flat_map(|d| d["values"].as_array().unwrap().clone());
        all.map(|v| v.as_str().unwrap().to_string()).collect()
    };
    lab.until("the last message", || {
        named().len() as u64 >= last && lab.reports("canary").len() as u64 >= last
    });
    std::thread::sleep(Duration::from_secs(2));
    kill(e);
    let mut all = named();
    all.sort();
    all.dedup();
    assert_eq!((all.len(), named().len()), (last as usize, last as usize));
    let mut who = lab.entities("canary");
    who.sort();
    who.dedup();
    assert_eq!(
        (who.len(), lab.reports("canary").len() as u64),
        (last as usize, last)
    );
    assert_eq!(lab.status()["places_lost"], 0);
    assert_eq!(lab.status()["files_not_read"], 0);
}

#[test]
fn a_backlog_neither_holds_up_what_is_live_nor_is_taken_for_it() {
    let lab = Lab::new("");
    let t = now();
    let first = lab.rotate(4);
    append(&first, &canary(t - 4 * DAY, "192.0.2.1"));
    append(&lab.path("eve.json"), "");
    let e = lab.start();
    lab.recorded(&first);
    kill(e);
    // Twelve accounts from one address, but in four days; and eight from another
    // within a minute, three days ago.
    for ago in (1..=4).rev() {
        let p = if ago == 4 {
            first.clone()
        } else {
            lab.rotate(ago)
        };
        let at = t - ago * DAY;
        let mut s = String::new();
        for i in 0..3 {
            s += &failed(at + i * SECOND, "192.0.2.50", &format!("a{ago}{i}"));
        }
        for i in (0..8).filter(|_| ago == 3) {
            s += &failed(at + i * SECOND, "192.0.2.60", &format!("b{i}"));
        }
        for i in 0..12_000 {
            s += &alert(
                at + i * SECOND,
                "1",
                "nothing at all",
                json!({"n": i, "x": "y".repeat(900)}),
            );
        }
        append(&p, &s);
        if ago > 1 {
            compress(&p);
        }
    }
    let live = lab.rotate(0);
    append(&live, &canary(t, "192.0.2.2"));
    let e = lab.start();
    std::thread::sleep(Duration::from_millis(300));
    let hit = json!({"timestamp": stamp(now()), "event_type": "alert", "src_ip": "10.1.0.1", "src_port": 40000,
        "dest_ip": "203.0.113.9", "dest_port": 53, "proto": "UDP",
        "alert": {"gid": 1, "signature_id": 7, "signature": "invented",
            "category": "A Network Trojan was detected", "severity": 1}});
    append(&lab.path("eve.json"), &format!("{hit}\n"));
    lab.until("the last canary", || {
        lab.entities("canary").contains(&"192.0.2.2".into())
    });
    kill(e);
    let k = lab.kept.lock().unwrap();
    let at = |rule: &str, who: &str| {
        let who = format!("addr:{who}");
        k.order
            .iter()
            .position(|d| d["rule"] == rule && d["entity"] == who)
    };
    assert!(at("signature", "10.1.0.1").unwrap() < at("canary", "192.0.2.2").unwrap());
    let spraying: Vec<&Value> = k.order.iter().filter(|d| d["rule"] == "spraying").collect();
    assert_eq!(spraying.len(), 1, "{spraying:?}");
    assert_eq!(spraying[0]["entity"], "addr:192.0.2.60");
    let day = &stamp(t - 3 * DAY)[..13];
    assert!(spraying[0]["@timestamp"].as_str().unwrap().starts_with(day));
    let others = ["late_events", "table_full", "source_silent"];
    assert!(
        !k.order
            .iter()
            .any(|d| others.iter().any(|r| d["rule"] == *r))
    );
}

// ---- A stored report never gets weaker ----

impl Lab {
    /// Adds a hit on `who` by the signature with this number.
    fn hit(&self, who: &str, sid: u64, severity: u64, followed: bool) {
        let mut v = json!({"timestamp": stamp(now()), "event_type": "alert", "src_ip": who, "src_port": 40000,
            "dest_ip": "203.0.113.9", "dest_port": 53, "proto": "UDP",
            "alert": {"gid": 1, "signature_id": sid, "signature": format!("invented {sid}"), "category": "x", "severity": severity}});
        if followed {
            v["proto"] = json!("TCP");
            v["app_proto"] = json!("http");
            v["flow"] = json!({"pkts_toserver": 5, "pkts_toclient": 5});
        }
        append(&self.path("eve.json"), &format!("{v}\n"));
    }

    /// Waits until what was read up to now will not be read again.
    fn passed(&self) {
        self.hit("10.9.9.9", 1, 3, false);
        append(
            &self.path("alerts/alerts.json"),
            &alert(now(), "1", "nothing", json!({})),
        );
        for f in ["eve.json", "alerts/alerts.json"] {
            let n = std::fs::metadata(self.path(f)).unwrap().len();
            self.until("a place", || {
                let b = std::fs::read(self.path("state/places.json")).unwrap_or_default();
                let v: Value = serde_json::from_slice(&b).unwrap_or_default();
                v[self.path(f).display().to_string()]["offset"] == n
            });
        }
    }

    /// Goes through all versions of all reports, and returns how many there are
    /// of spraying.
    fn never_weaker(&self) -> usize {
        let k = self.kept.lock().unwrap();
        for v in k.docs.values() {
            for w in v.windows(2) {
                let rank = |d: &Value| {
                    let c = ["low", "medium", "high"];
                    c.iter().position(|c| d["confidence"] == *c).unwrap()
                };
                let (a, b) = (&w[0], &w[1]);
                assert!(rank(a) <= rank(b), "{a}\n{b}");
                let n = |d: &Value| d["observed"].as_u64().unwrap();
                assert!(n(a) <= n(b), "{a}\n{b}");
                let names = |d: &Value| d["values"].as_array().unwrap().clone();
                let kept = names(a).iter().all(|x| names(b).contains(x));
                assert!(kept || names(b).len() >= 20, "{a}\n{b}");
            }
        }
        let of = |v: &&Vec<Value>| v[0]["rule"] == "spraying";
        k.docs.values().filter(of).map(Vec::len).sum()
    }
}

/// An engine that has reported a canary with ten signatures and is killed. When
/// it starts again it finds the canary once more, but not the hits.
fn ten_signatures_forgotten() -> Lab {
    let lab = Lab::new("");
    lab.rotate(0);
    let e = lab.start();
    for sid in 100..110 {
        lab.hit("10.1.0.1", sid, 1, true);
    }
    lab.passed();
    append(&lab.path("alerts/alerts.json"), &canary(now(), "10.1.0.1"));
    lab.until("the report", || {
        !lab.reports("signature_and_canary").is_empty()
    });
    kill(e);
    let r = &lab.reports("signature_and_canary")[0];
    assert_eq!(
        (&r["observed"], &r["confidence"]),
        (&json!(10), &json!("high"))
    );
    lab
}

#[test]
fn a_report_made_again_after_a_kill_does_not_replace_a_stronger_one() {
    let lab = ten_signatures_forgotten();
    let before = lab.reports("signature_and_canary");
    lab.hit("10.1.0.1", 200, 3, false);
    let e = lab.start();
    lab.until("the canary", || {
        let s = lab.status();
        s["detections_already_stored"] == 1 && s["detections_stored"] == 1
    });
    std::thread::sleep(Duration::from_secs(2));
    kill(e);
    lab.never_weaker();
    let after = lab.reports("signature_and_canary");
    assert_eq!(after.len(), 1);
    // The hit that is new is named, and all that was said before still stands.
    let r = &after[0];
    assert_eq!(
        (&r["observed"], &r["confidence"]),
        (&json!(10), &json!("high"))
    );
    assert!(r["summary"].as_str().unwrap().contains("severity 1"), "{r}");
    assert!(r["values"].to_string().contains("invented 200"), "{r}");
    let events = |d: &Value| d["evidence"].as_array().unwrap().clone();
    assert!(events(r).starts_with(&events(&before[0])), "{r}");
}

#[test]
fn what_is_worse_after_a_kill_is_added_to_what_was_known() {
    let lab = Lab::new("");
    lab.rotate(0);
    let e = lab.start();
    for sid in 100..110 {
        lab.hit("10.1.0.1", sid, 3, false);
    }
    lab.passed();
    append(&lab.path("alerts/alerts.json"), &canary(now(), "10.1.0.1"));
    let one = || lab.reports("signature_and_canary").pop();
    lab.until("the report", || one().is_some());
    kill(e);
    assert_eq!(one().unwrap()["confidence"], "medium");
    lab.hit("10.1.0.1", 200, 1, true);
    let e = lab.start();
    lab.until("the worse one", || one().unwrap()["confidence"] == "high");
    kill(e);
    lab.never_weaker();
    let r = one().unwrap();
    assert_eq!(r["observed"], 10);
    let names = r["values"].to_string();
    for sid in [100, 109, 200] {
        assert!(names.contains(&format!("invented {sid}")), "{r}");
    }
    assert!(
        r["summary"].as_str().unwrap().contains("invented 200"),
        "{r}"
    );
    assert!(
        r["earlier"]
            .to_string()
            .contains("10 hits of 10 signatures"),
        "{r}"
    );
    let evidence = r["evidence"].to_string();
    assert!(evidence.contains("invented 200") && evidence.contains("invented 100"));
}

#[test]
fn a_window_that_is_half_forgotten_does_not_replace_a_full_one() {
    let lab = Lab::new("");
    let live = lab.rotate(0);
    let e = lab.start();
    // All in one millisecond, so the report has one id.
    let t = now();
    let some = |from: i64, to: i64| -> String {
        let one = |i| failed(t, "192.0.2.50", &format!("a{i}"));
        (from..to).map(one).collect()
    };
    append(&live, &some(0, 8));
    lab.passed();
    append(&live, &some(8, 16));
    let last = || -> Vec<u64> {
        let r = lab.reports("spraying");
        let mut n: Vec<u64> = r.iter().map(|d| d["observed"].as_u64().unwrap()).collect();
        n.sort();
        n
    };
    lab.until("the doubled report", || last() == [16]);
    kill(e);
    // It reads the last eight again, and they are enough for a report.
    let e = lab.start();
    lab.until("a status", || {
        lab.status()["rules"]["detections"]["spraying"] == 1
    });
    std::thread::sleep(Duration::from_secs(2));
    kill(e);
    assert_eq!(lab.never_weaker(), 2);
    assert_eq!(last(), [16]);
}

#[test]
fn an_index_that_cannot_answer_what_it_has_holds_up_nothing() {
    let lab = Lab::new("");
    lab.kept.lock().unwrap().dumb = true;
    let live = lab.rotate(0);
    append(&live, &canary(now(), "192.0.2.1"));
    let e = lab.start();
    lab.until("the canary", || lab.entities("canary").len() == 1);
    lab.until("the status", || {
        lab.status()["detections_not_compared"].as_u64() > Some(0)
    });
    kill(e);
}
