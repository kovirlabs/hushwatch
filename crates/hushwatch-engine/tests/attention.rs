//! What reaches the page "What needs attention" from the engine through the real index
//! server. All data is made up.

use base64::Engine as _;
use hushwatch_engine::config::Config;
use hushwatch_engine::index::now_micros;
use hushwatch_engine::run::Engine;
use hushwatch_index_server::auth::Users;
use hushwatch_index_server::{App, http};
use hushwatch_index_store::store::{self, Store};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LAMP: &str = "00:00:5e:00:53:05";
const PHONE: &str = "00:00:5e:00:53:06";
const PLANTED: &str = "planted-name";
const REFLEX: &str = "[reflex]\nenabled = true\n[devices]\nguest_networks = ['10.50.0.0/24']\n";

struct Index {
    at: SocketAddr,
    store: Arc<Store>,
    rt: tokio::runtime::Runtime,
}

impl Index {
    fn start(dir: &Path, at: Option<SocketAddr>) -> Index {
        let mut c = store::Config::new(dir);
        c.min_free = 0;
        let store = Store::open(c).unwrap();
        let users =
            "reader:reader:reader-pass-1\nowner:owner:owner-pass-12\nengine:engine:engine-pass-1\n";
        let app = App::new(store.clone(), Users::parse(users).unwrap());
        let app = http::router(Arc::new(app)).into_make_service();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let any = "127.0.0.1:0".parse().unwrap();
        let l = until("free port", || TcpListener::bind(at.unwrap_or(any)).ok());
        l.set_nonblocking(true).unwrap();
        let at = l.local_addr().unwrap();
        rt.spawn(async move { axum_server::from_tcp(l).unwrap().serve(app).await });
        Index { at, store, rt }
    }

    fn stop(self) {
        self.rt.shutdown_timeout(Duration::from_secs(1));
        self.store.close().unwrap();
    }

    fn ask(&self, who: &str, method: &str, path: &str) -> Value {
        let b = base64::engine::general_purpose::STANDARD.encode(who);
        let r = ureq::http::Request::builder()
            .method(method)
            .uri(format!("http://{}/_hushwatch/{path}", self.at))
            .header("authorization", format!("Basic {b}"))
            .header("content-type", "application/json")
            .header("x-hushwatch", "change");
        let mut a = ureq::agent().run(r.body(String::new()).unwrap()).unwrap();
        serde_json::from_str(&a.body_mut().read_to_string().unwrap()).unwrap()
    }

    fn see(&self) -> Value {
        self.ask("reader:reader-pass-1", "GET", "attention")
    }

    /// The report, once it fits.
    fn report(&self, what: &str, fits: impl Fn(&Value) -> bool) -> Value {
        until(what, || {
            let v = self.see()["report"].take();
            (!v.is_null() && fits(&v)).then_some(v)
        })
    }
}

fn until<T>(what: &str, f: impl Fn() -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(x) = f() {
            return x;
        }
        assert!(Instant::now() < end, "still no {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn config(dir: &Path, url: &str, more: &str) -> Config {
    let p = |n: &str| dir.join(n).display().to_string();
    std::fs::write(p("pw"), "engine-pass-1").unwrap();
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(p("ca"), pem).unwrap();
    let mut toml = format!(
        "state = '{}'\nreplay_secs = 1\n[index]\nurl = '{url}'\nuser = 'engine'\npassword_file = '{}'\nca_file = '{}'\n",
        p("state"),
        p("pw"),
        p("ca")
    );
    for f in ["zeek-dhcp", "decoys", "suricata-eve"] {
        toml += &format!(
            "[[input]]\npath = '{}'\nformat = '{f}'\nsource = 'from-{f}'\n",
            p(f)
        );
        let _ = std::fs::File::options()
            .append(true)
            .create(true)
            .open(p(f));
    }
    std::fs::write(p("c.toml"), toml + more).unwrap();
    Config::read(&dir.join("c.toml")).unwrap()
}

fn say(dir: &Path, format: &str, v: &Value) {
    let f = std::fs::File::options().append(true).open(dir.join(format));
    writeln!(f.unwrap(), "{v}").unwrap();
}

fn lamp(dir: &Path) {
    dhcp(dir, LAMP, "<b>lamp");
}

fn dhcp(dir: &Path, mac: &str, name: &str) {
    let v = json!({"ts": now_micros() as f64 / 1e6, "uids": ["C"], "mac": mac, "host_name": name,
        "assigned_addr": "10.0.0.5", "msg_types": ["REQUEST", "ACK"]});
    say(dir, "zeek-dhcp", &v);
}

fn decoy(dir: &Path, kind: &str, src: &str) {
    let v = json!({"v": 1, "id": "0123456789abcdef", "tree": "nas", "src": src, "kind": kind, "dport": 22,
        "user": PLANTED, "code": 4002, "ts": now_micros() as f64 / 1e6, "allowlisted": false,
        "charge": 6.0, "confirmed": 6.0});
    say(dir, "decoys", &v);
}

fn hosts(v: &Value) -> Vec<(&str, &str)> {
    let all = v["hosts"].as_array().unwrap().iter();
    all.map(|h| (h["address"].as_str().unwrap(), h["level"].as_str().unwrap()))
        .collect()
}

#[test]
fn from_an_event_to_the_page_and_away_again() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let i = Index::start(&dir.join("index"), None);
    let v = i.see();
    assert!(v["report"].is_null() && v["about"]["away"] == true, "{v}");
    let url = format!("http://{}", i.at);
    let e = Engine::start(config(dir, &url, REFLEX)).unwrap();

    // A home where nothing stands: an empty list, with what is not looked at.
    lamp(dir);
    let v = i.report("source", |v| {
        v["sources"]["from-zeek-dhcp"]["state"] == "heard" && v["reading"] == false
    });
    assert_eq!((&v["reflex"], &v["hosts"]), (&json!("on"), &json!([])));
    assert_eq!(v["sources"]["from-decoys"]["state"], "never_heard");
    // Nothing stands, and that is no reason to be calm.
    let why = |v: &Value| {
        let all = v["doubts"].as_array().unwrap().iter();
        all.map(|d| format!("{} {}", d["why"], d["sources"]).replace('"', ""))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        why(&v),
        ["no_connections null", "never_heard [from-suricata-eve]"]
    );
    let c = i.ask("owner:owner-pass-12", "GET", "attention/count");
    assert_eq!(c["doubt"], true);
    let look = |v: &Value, name: &str| {
        let mut all = v["looks"].as_array().unwrap().iter();
        all.find(|l| l["name"] == name).cloned()
    };
    assert_eq!(look(&v, "connections").unwrap()["state"], "none", "{v}");
    assert_eq!(look(&v, "logs").unwrap()["state"], "none");
    assert!(look(&v, "decoys").is_none());
    assert_eq!(
        (&v["guests_left_out"], &v["signs"]),
        (&json!(true), &json!({}))
    );

    let before = now_micros() / 1000;
    decoy(dir, "touch", "10.0.0.5");
    decoy(dir, "lead_used", "203.0.113.9");
    decoy(dir, "lead_used", "10.50.0.7");
    let v = i.report("two hosts", |v| {
        hosts(v).len() == 2 && !v["hosts"][1]["device"].is_null()
    });
    assert_eq!(hosts(&v), [("203.0.113.9", "act"), ("10.0.0.5", "watch")]);
    let own = &v["hosts"][1];
    assert_eq!(own["device"]["calls_itself"], "<b>lamp");
    assert_eq!(
        (&own["inside"], &v["hosts"][0]["inside"]),
        (&json!(true), &json!(false))
    );
    let sign = &own["signs"][0];
    assert_eq!(
        (&sign["name"], &sign["vote"]),
        (&json!("decoy_touched"), &json!(false))
    );
    assert_eq!(sign["sources"], json!(["decoys"]));
    let t = |v: &Value| v.as_i64().unwrap();
    assert!(
        (before - 1000..=t(&v["made"])).contains(&t(&own["since"])),
        "{v}"
    );
    assert_eq!(t(&sign["until"]) - t(&sign["last"]), 3_600_000);
    assert!(v["signs"]["decoy_touched"]["first"].as_str().unwrap().len() > 40);
    let all = i.see().to_string();
    assert!(!all.contains(PLANTED) && !all.contains("10.50."), "{all}");
    let c = i.ask("owner:owner-pass-12", "GET", "attention/count");
    assert_eq!(
        c,
        json!({"state": "on", "act": 1, "watch": 1, "doubt": true})
    );

    // Another device gets the address, and may have had no part in it. The clocks of tools
    // may differ by 5 seconds.
    std::thread::sleep(Duration::from_secs(7));
    dhcp(dir, PHONE, "phone");
    let v = i.report("two at one address", |v| {
        let by = v["hosts"][1]["now"]["by"].as_array();
        by.is_some_and(|b| b.len() == 2 && b.iter().all(Value::is_object))
    });
    let own = &v["hosts"][1];
    assert!(own.get("device").is_none(), "{own}");
    let had = &own["signs"][0]["had"];
    assert_eq!(
        (&had["by"][0]["calls_itself"], &had["by"][1], &had["all"]),
        (&json!("<b>lamp"), &Value::Null, &json!(true))
    );

    // Whoever deletes a device deletes its name here, too.
    i.ask(
        "owner:owner-pass-12",
        "POST",
        &format!("devices/{LAMP}/delete"),
    );
    let v = i.report("deletion", |v| {
        v["hosts"][1]["now"]["by"].as_array().unwrap().len() == 1
    });
    assert_eq!(hosts(&v).len(), 2);
    // The one that is left did not have it then, and nobody knows who did.
    let own = &v["hosts"][1];
    assert!(own.get("device").is_none(), "{own}");
    assert_eq!(
        own["signs"][0]["had"],
        json!({"by": [], "more": 0, "all": false})
    );
    assert!(!v.to_string().contains(LAMP) && !v.to_string().contains("<b>lamp"));

    // The index starts again and knows nothing, until it is told.
    let at = i.at;
    i.stop();
    let i = Index::start(&dir.join("index"), Some(at));
    assert!(i.see()["report"].is_null());
    i.report("two hosts anew", |v| hosts(v).len() == 2);

    // A sign that ends goes by itself. The engine goes on with what its file says, and
    // that is about to end.
    e.stop();
    let file = dir.join("state/reflex.json");
    let mut kept: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let sign = &mut kept["hosts"]["10.0.0.5"]["standing"][0];
    let end = now_micros() + 15_000_000;
    for k in ["since", "last"] {
        sign[k] = (end - 3_600_000_000).into();
    }
    sign["until"] = end.into();
    std::fs::write(&file, kept.to_string()).unwrap();
    let e = Engine::start(config(dir, &url, REFLEX)).unwrap();
    let v = i.report("the last seconds", |v| {
        v["hosts"][1]["signs"][0]["until"].as_i64() == Some(end / 1000)
    });
    assert_eq!(hosts(&v).len(), 2);
    let v = i.report("end", |v| hosts(v).len() == 1);
    assert_eq!(hosts(&v), [("203.0.113.9", "act")]);
    assert!(t(&v["made"]) >= end / 1000, "{v}");

    // It stops. What it said last is still there, and is said to be old.
    e.stop();
    let v = until("silence", || {
        let v = i.see();
        (v["about"]["away"] == true).then_some(v)
    });
    assert!(v["about"]["reported_ms_ago"].as_u64().unwrap() > 30_000);
    assert_eq!(hosts(&v["report"]).len(), 1);
    let c = i.ask("reader:reader-pass-1", "GET", "attention/count");
    assert_eq!(c, json!({"state": "unknown"}));

    // Switched off is a state of its own, also with a file from before.
    let e = Engine::start(config(dir, &url, "")).unwrap();
    let v = i.report("off", |v| v["reflex"] == "off");
    assert_eq!(v["hosts"], json!([]));
    assert_eq!(i.see()["about"]["away"], false);
    assert!(!i.see().to_string().contains("203.0.113.9"));
    e.stop();
    i.stop();
}

/// The settings as they are shipped, with their paths below `dir`, and reflex switched on.
fn shipped(dir: &Path, url: &str) -> Config {
    config(dir, url, "");
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/engine/engine.toml"
    );
    let mut toml = std::fs::read_to_string(file).unwrap();
    let p = |n: &str| dir.join(n).display().to_string();
    for (from, to) in [
        ("https://hushwatch-index:9200", url),
        ("/run/secrets/engine_password", &p("pw")),
        ("/run/secrets/ca", &p("ca")),
        ("\"/data\"", &format!("\"{}\"", p("state"))),
        ("# [reflex]\n# enabled = true", "[reflex]\nenabled = true"),
    ] {
        assert!(toml.contains(from), "{from}");
        toml = toml.replace(from, to);
    }
    let toml = toml.replace("\npath = \"", &format!("\npath = \"{}", dir.display()));
    let paths = toml.lines().filter_map(|l| l.strip_prefix("path = "));
    for path in paths.map(|p| Path::new(p.trim_matches('"'))) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut f = std::fs::File::options();
        f.append(true).create(true).open(path).unwrap();
    }
    std::fs::write(p("shipped.toml"), &toml).unwrap();
    Config::read(&dir.join("shipped.toml")).unwrap()
}

/// What the sensor writes when it is alive, with the packets that each tool has seen: Zeek
/// since the last time, Suricata since it was started.
fn beat(dir: &Path, zeek: u64, suricata: u64) {
    let now = now_micros();
    let ts = now as f64 / 1e6;
    let time = jiff::Timestamp::from_microsecond(now).unwrap().to_string();
    let of = |file: &str, v: Value| say(dir, file, &v);
    of(
        "sensor/zeek-stats.log",
        json!({"ts": ts, "peer": "zeek", "pkts_proc": zeek, "pkts_dropped": 0}),
    );
    of(
        "sensor/zeek-capture_loss.log",
        json!({"ts": ts, "peer": "zeek", "gaps": 0, "acks": 0, "percent_lost": 0.0}),
    );
    of(
        "sensor/suricata-eve.json",
        json!({"timestamp": time, "event_type": "stats",
            "stats": {"capture": {"kernel_packets": suricata, "kernel_drops": 0}}}),
    );
    of(
        "wazuh-logs/alerts/alerts.json",
        json!({"timestamp": time, "rule": {"id": "502", "level": 3, "description": "x"},
            "agent": {"id": "000", "name": "x"}, "id": "1.1"}),
    );
    of(
        "flows/flowlanes.json",
        json!({"event": "flow", "fields": {"sourceIPv4Address": "10.20.0.5",
            "destinationIPv4Address": "198.51.100.7", "protocolIdentifier": 17,
            "sourceTransportPort": 50000, "destinationTransportPort": 53,
            "flowStartMilliseconds": now / 1000}}),
    );
}

/// A sensor whose cable was pulled goes on writing, but only that nothing came. All sources
/// are heard then, and it looks like a quiet home.
#[test]
fn a_sensor_that_hears_nothing_is_a_doubt_with_the_settings_as_shipped() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let i = Index::start(&dir.join("index"), None);
    let url = format!("http://{}", i.at);
    let start = || Engine::start(shipped(dir, &url)).unwrap();
    let mut e = start();
    let why = |v: &Value| -> Vec<String> {
        let all = v["doubts"].as_array().unwrap().iter();
        let names = |d: &Value| d["sources"].to_string().replace(&url, "");
        all.map(|d| format!("{} {}", d["why"], names(d)).replace('"', ""))
            .map(|s| s.replace(&dir.display().to_string(), ""))
            .collect()
    };
    // Once each has said something, and twice, so that there is a difference.
    let says = |what: &str, zeek: u64, suricata: u64, want: &[&str]| {
        for _ in 0..2 {
            beat(dir, zeek, suricata);
            std::thread::sleep(Duration::from_millis(1100));
        }
        let from = now_micros() / 1000;
        let v = i.report(what, |v| {
            // None are known at the very start.
            let all = v["sources"].as_object();
            let all = all.into_iter().flatten().map(|x| x.1);
            let mut limited = all.filter(|s| !s["limit_secs"].is_null()).peekable();
            v["made"].as_i64() > Some(from)
                && v["reading"] == false
                && limited.peek().is_some()
                && limited.all(|s| s["state"] == "heard")
        });
        assert_eq!(why(&v), want, "{what}");
        assert_eq!(hosts(&v), []);
        let c = i.ask("owner:owner-pass-12", "GET", "attention/count");
        assert_eq!(c["doubt"], !want.is_empty(), "{what}");
    };
    let conn = "nothing_from [sensor-zeek: /sensor/zeek-conn.log]";
    let both = "deaf [sensor-suricata,sensor-zeek]";
    says("deaf from the start", 0, 0, &[conn, both]);
    says(
        "packets, no connection",
        90,
        70,
        &[conn, "deaf [sensor-suricata]"],
    );
    let v = json!({"ts": now_micros() as f64 / 1e6, "uid": "C1", "id.orig_h": "10.20.0.5",
        "id.orig_p": 50000, "id.resp_h": "198.51.100.7", "id.resp_p": 443, "proto": "tcp",
        "conn_state": "SF", "history": "ShADadFf"});
    say(dir, "sensor/zeek-conn.log", &v);
    // The home is quiet, and all is well: no alert, no touched decoy, no other log of Zeek.
    let calm = |what: &str, from: u64| {
        beat(dir, 5, from);
        std::thread::sleep(Duration::from_millis(1100));
        beat(dir, 5, from + 9);
        let v = i.report(what, |v| why(v).is_empty() && v["reading"] == false);
        assert_eq!(hosts(&v), []);
        let c = i.ask("owner:owner-pass-12", "GET", "attention/count");
        assert_eq!(c["doubt"], false);
    };
    calm("calm", 80);
    says("only Suricata is deaf", 5, 89, &["deaf [sensor-suricata]"]);
    calm("Suricata again", 100);
    // Suricata was started anew as well, and its count is lower.
    beat(dir, 0, 3);
    std::thread::sleep(Duration::from_millis(1100));
    beat(dir, 0, 9);
    let v = i.report("only Zeek is deaf", |v| !why(v).is_empty());
    assert_eq!(why(&v), ["deaf [sensor-zeek]"]);
    says("both again", 0, 9, &[both]);

    // The engine is started again, and nothing new comes from the sensor. No report may say
    // that all is well, from the first one on.
    e.stop();
    let from = now_micros() / 1000;
    e = start();
    let end = Instant::now() + Duration::from_secs(12);
    let mut seen = 0;
    while Instant::now() < end {
        let v = i.see()["report"].take();
        if v["made"].as_i64() > Some(from) {
            assert!(!why(&v).is_empty(), "{v}");
            seen += 1;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(seen > 10, "{seen}");
    let v = i.report("deaf as before", |v| v["reading"] == false);
    assert_eq!(why(&v), [both]);
    calm("packets again", 200);
    e.stop();
    // All was well when it was stopped, so it need not wait for the next statistics.
    e = start();
    let from = now_micros() / 1000;
    let v = i.report("calm as before", |v| {
        v["made"].as_i64() > Some(from) && v["reading"] == false && v["sources"] != json!({})
    });
    assert_eq!(why(&v), Vec::<String>::new());
    e.stop();
    i.stop();
}

/// An index from before this page refuses the path. The page about devices goes on, and
/// the engine does not ask all the time.
#[test]
fn an_older_index_does_not_mind() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let paths: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = paths.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut line, mut len, mut first) = (String::new(), 0, String::new());
            while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                if first.is_empty() {
                    first = line.clone();
                }
                if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
                line.clear();
            }
            let _ = r.read_exact(&mut vec![0; len]);
            let (status, a) = match first.contains("/attention") {
                true => (
                    400,
                    r#"{"error":{"type":"illegal_argument_exception","reason":"no"}}"#,
                ),
                false => (
                    200,
                    r#"{"errors":false,"items":[],"docs":[],"orders":[],"full":false}"#,
                ),
            };
            seen.lock().unwrap().push(first);
            let n = a.len();
            let _ = write!(
                c,
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {n}\r\nconnection: close\r\n\r\n{a}"
            );
        }
    });
    let d = tempfile::tempdir().unwrap();
    let e = Engine::start(config(d.path(), &url, REFLEX)).unwrap();
    lamp(d.path());
    std::thread::sleep(Duration::from_secs(16));
    let count = |p: &str| {
        paths
            .lock()
            .unwrap()
            .iter()
            .filter(|x| x.contains(p))
            .count()
    };
    assert_eq!(count("/_hushwatch/attention/report"), 1);
    assert!(
        count("/_hushwatch/devices/report") >= 3,
        "{:?}",
        paths.lock().unwrap()
    );
    assert_eq!(e.status()["devices"]["devices"], 1);
    let t = Instant::now();
    e.stop();
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}
