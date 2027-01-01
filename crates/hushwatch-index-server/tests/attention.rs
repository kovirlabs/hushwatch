//! The page "What needs attention" at the server: who may see it, how old it is, and that
//! nothing of it is written down.

mod common;

use common::*;
use serde_json::{Value, json};
use std::time::Duration;

const MAC: &str = "00:00:5e:00:53:05";
const OTHER: &str = "00:00:5e:00:53:06";
const PAGE: &str = "/_hushwatch/attention";
const REPORT: &str = "/_hushwatch/attention/report";
const DEVICES: &str = "/_hushwatch/devices/report";
const EVIL: &str = "\u{202e}</script><img src=x onerror=alert(1)>";

fn host(level: &str, address: &str) -> Value {
    json!({"address": address, "level": level, "since": 1, "inside": true, "signs": [{"name": "canary", "what": EVIL}]})
}

fn report() -> Value {
    let mut own = host("act", "192.0.2.5");
    own["device"] = json!({"mac": MAC, "behind": false, "unsure": true});
    // The address was that of one device, and is another's by now.
    let mut other = host("watch", "192.0.2.6");
    let of = |mac| json!({"mac": mac, "behind": false, "unsure": true});
    other["now"] = json!({"by": [of(OTHER)], "more": 0});
    other["signs"][0]["had"] = json!({"by": [of(MAC), of(OTHER)], "more": 0, "all": true});
    let hosts = [own, other, host("watch", "192.0.2.7")];
    json!({"reflex": "on", "made": 1, "hosts": hosts, "doubts": [], "left_out": {"act": 0, "watch": 3}})
}

/// The record of devices as any engine since the page about them writes it.
fn devices(name: &str) -> String {
    let d = json!({"mac": MAC, "label": null, "calls_itself": name, "gateway_calls_it": null, "talks": []});
    format!(
        "{{\"done\":[]}}\n{}\n{d}\n",
        json!({"made": 1, "devices": [d]})
    )
}

impl Server {
    fn tell(&self, path: &str, body: &str) {
        let (c, v) = self.send(ENGINE, "POST", path, body, None);
        assert_eq!(c, 200, "{v}");
    }

    fn see(&self, path: &str) -> Value {
        let (c, v) = self.send(READER, "GET", &format!("{PAGE}{path}"), "", None);
        assert_eq!(c, 200, "{v}");
        v
    }
}

/// Exactly who may see the devices.
#[test]
fn who_may_see_it_and_who_may_report() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let r = report().to_string();
    s.tell(REPORT, &r);
    s.tell(DEVICES, &devices("lamp"));
    for (who, sees, reports) in [
        (READER, 200, 403),
        (OWNER, 200, 403),
        (ADMIN, 403, 403),
        (ENGINE, 403, 200),
        ("owner:wrong", 401, 401),
        ("nobody:battery-staple-2", 401, 401),
        ("", 401, 401),
    ] {
        for m in ["GET", "HEAD"] {
            for p in [PAGE, "/_hushwatch/attention/count"] {
                let (c, v) = s.send(who, m, p, "", None);
                assert_eq!(c, sees, "{who} {m} {p}");
                assert!(c == 200 || !v.to_string().contains("192.0.2"), "{v}");
            }
            assert_eq!(s.send(who, m, "/_hushwatch/devices", "", None).0, sees);
        }
        assert_eq!(s.send(who, "POST", REPORT, &r, None).0, reports, "{who}");
        // There is nothing here that could be changed.
        for m in ["POST", "PUT", "DELETE"] {
            for p in ["", "/count", "/192.0.2.5", "/192.0.2.5/confirm", "/_search"] {
                let c = s.send(who, m, &format!("{PAGE}{p}"), "{}", None).0;
                assert!((400..500).contains(&c), "{who} {m} {p}: {c}");
            }
        }
        // The page itself holds nothing, and needs a sign-in like the others.
        let c = s.send(who, "GET", "/_ui/attention", "", None).0;
        assert_eq!(c, if sees == 401 { 401 } else { 200 });
    }
    assert_eq!(s.see("")["report"]["hosts"].as_array().unwrap().len(), 3);
    s.stop();
}

#[test]
fn another_site_reads_and_changes_nothing() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let evil = Some("https://evil.example");
    let r = report().to_string();
    assert_eq!(s.send(ENGINE, "POST", REPORT, &r, evil).0, 403);
    assert!(s.see("")["report"].is_null());
    s.tell(REPORT, &r);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let headers = |path: &str| {
        use base64::Engine as _;
        let who = base64::engine::general_purpose::STANDARD.encode(READER);
        let r = agent.get(format!("{}{path}", s.url));
        let r = r.header("authorization", format!("Basic {who}"));
        r.header("origin", "https://evil.example").call().unwrap()
    };
    // A browser hands an answer to another site only if it is told that it may.
    for p in [PAGE, "/_hushwatch/attention/count", "/_ui/attention"] {
        let a = headers(p);
        let mut names = a.headers().keys();
        assert!(!names.any(|k| k.as_str().starts_with("access-control")));
        assert_eq!(a.headers()["x-content-type-options"], "nosniff");
    }
    assert_eq!(headers(PAGE).headers()["cache-control"], "no-store");
    for p in ["attention", "attention.js", "common.js", "mark.js"] {
        let a = headers(&format!("/_ui/{p}"));
        assert_eq!(a.status(), 200, "{p}");
        let policy = a.headers()["content-security-policy"].to_str().unwrap();
        assert!(policy.contains("default-src 'none'") && !policy.contains("unsafe"));
        assert!(policy.contains("frame-ancestors 'none'"));
        assert_eq!(a.headers()["x-frame-options"], "DENY");
    }
    let html = include_str!("../ui/attention.html");
    assert_eq!(
        html.matches("<script").count(),
        html.matches("<script src=\"/_ui/").count()
    );
    assert!(!html.contains("style=") && !html.contains(" on") && !html.contains("<button"));
    s.stop();
}

#[test]
fn it_says_how_old_it_is_and_never_guesses() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    // Just started: nothing is known, and that is said.
    let v = s.see("");
    assert!(v["report"].is_null() && v["about"]["reported_ms_ago"].is_null());
    assert_eq!(
        (&v["about"]["away"], &v["about"]["engine_runs"]),
        (&json!(true), &json!(false))
    );
    assert!(v["about"]["server_up_ms"].as_u64().unwrap() < 30_000);
    assert_eq!(s.see("/count"), json!({"state": "unknown"}));

    // An engine from before this page: it calls about devices only.
    s.tell(DEVICES, &devices("lamp"));
    let v = s.see("");
    assert!(v["report"].is_null());
    assert_eq!(
        (&v["about"]["away"], &v["about"]["engine_runs"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(s.see("/count")["state"], "unknown");
    let (_, v) = s.send(
        READER,
        "GET",
        &format!("/_hushwatch/devices/{MAC}"),
        "",
        None,
    );
    assert_eq!(v["calls_itself"], "lamp");

    s.tell(REPORT, &report().to_string());
    std::thread::sleep(Duration::from_millis(300));
    let v = s.see("");
    assert_eq!(
        (&v["about"]["away"], &v["about"]["engine_runs"]),
        (&json!(false), &json!(true))
    );
    assert!((300..30_000).contains(&v["about"]["reported_ms_ago"].as_u64().unwrap()));
    // The text of a stranger arrives as it was, as JSON.
    assert_eq!(v["report"]["hosts"][1]["signs"][0]["what"], EVIL);
    // With those that were left out.
    assert_eq!(
        s.see("/count"),
        json!({"state": "on", "act": 1, "watch": 5, "doubt": false})
    );

    s.tell(REPORT, r#"{"reflex":"off","made":1,"hosts":[]}"#);
    assert_eq!(s.see("/count"), json!({"state": "off"}));
    // The link must not look calm if the page does not.
    for (doubts, doubt) in [
        (r#""doubts":[]"#, false),
        (r#""doubts":[{"why":"silent","sources":["a"]}]"#, true),
        (r#""doubts":null"#, true),
        (r#""x":1"#, true),
    ] {
        s.tell(
            REPORT,
            &format!(r#"{{"reflex":"on","made":1,"hosts":[],{doubts}}}"#),
        );
        let want = json!({"state": "on", "act": 0, "watch": 0, "doubt": doubt});
        assert_eq!(s.see("/count"), want, "{doubts}");
    }
    s.stop();
}

#[test]
fn a_device_has_the_name_that_the_record_has_now() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.tell(REPORT, &report().to_string());
    let own = || s.see("")["report"]["hosts"][0]["device"].clone();
    assert_eq!(own(), Value::Null, "the record is not here yet");
    s.tell(DEVICES, &devices(EVIL));
    let want = json!({"mac": MAC, "label": null, "calls_itself": EVIL, "gateway_calls_it": null, "behind": false, "unsure": true});
    assert_eq!(own(), want);
    let other = s.see("")["report"]["hosts"][1].clone();
    assert!(other.get("device").is_none());
    // Also where it only had the address. The second is not in the record.
    assert_eq!(other["signs"][0]["had"]["by"], json!([want, null]));
    assert_eq!(other["now"]["by"], json!([null]));
    assert!(!s.see("").to_string().contains(OTHER));
    // Deleted there: neither its name nor its hardware address is left here.
    s.tell(DEVICES, "{\"done\":[]}\n{\"made\":2,\"devices\":[]}\n");
    assert_eq!(own(), Value::Null);
    assert!(!s.see("").to_string().contains(MAC));
    s.stop();
}

#[test]
fn a_report_is_taken_whole_or_not_at_all_and_never_written_down() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.tell(REPORT, &report().to_string());
    let long = format!(
        "{{\"reflex\":\"on\",\"hosts\":[],\"x\":\"{}\"}}",
        "x".repeat(5 << 20)
    );
    for (bad, code) in [
        ("", 400),
        ("[]", 400),
        ("{\"reflex\":\"on\"}", 400),
        ("{\"hosts\":[]}", 400),
        ("{\"reflex\":\"on\",\"hosts\":{}}", 400),
        ("{\"reflex\":\"on\",\"hosts\":[\"203.0.113.77\"]}", 400),
        ("{\"reflex\":\"on\",\"hosts\":[]", 400),
        (&long, 413),
    ] {
        let (c, v) = s.send(ENGINE, "POST", REPORT, bad, None);
        assert_eq!(c, code, "{v}");
        assert!(!v.to_string().contains("203.0.113"), "{v}");
    }
    assert_eq!(s.see("")["report"]["hosts"][0]["address"], "192.0.2.5");
    let (_, v) = s.send(ADMIN, "GET", "/_search?q=canary", "", None);
    assert_eq!(v["hits"]["hits"], json!([]), "{v}");
    s.stop();
    let mut left = vec![d.path().to_path_buf()];
    let mut files = 0;
    while let Some(p) = left.pop() {
        if p.is_dir() {
            left.extend(std::fs::read_dir(p).unwrap().map(|f| f.unwrap().path()));
            continue;
        }
        files += 1;
        let b = std::fs::read(&p).unwrap();
        for no in ["192.0.2.", MAC, "canary", "onerror"] {
            let found = b.windows(no.len()).any(|w| w == no.as_bytes());
            assert!(!found, "{no} in {}", p.display());
        }
    }
    assert!(files > 0);
}
