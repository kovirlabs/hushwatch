//! The page's side of the record of devices: who may see and change it, and
//! what is passed on between the engine and the page.

mod common;

use base64::Engine as _;
use common::*;
use serde_json::{Value, json};

const MAC: &str = "00:00:5e:00:53:05";
const OTHER: &str = "00:00:5e:00:53:06";
const EVIL: &str = "\u{202e}</script><img src=x onerror=alert(1)>";

/// A report as the engine writes it.
fn report(done: Value, macs: &[&str]) -> String {
    let rows: Vec<Value> = macs
        .iter()
        .map(|m| json!({"mac": m, "calls_itself": EVIL}))
        .collect();
    let mut s = json!({ "done": done }).to_string();
    s += &format!("\n{}\n", json!({"made": 1, "devices": rows}));
    for m in macs {
        let d = json!({"mac": m, "talks": [{"name": "habit.example"}]});
        s += &format!("{d}\n");
    }
    s
}

const NONE: &str = "{\"done\":[]}\n";

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

impl Server {
    fn tell(&self, body: &str) -> Value {
        let (c, v) = self.send(ENGINE, "POST", "/_hushwatch/devices/report", body, None);
        assert_eq!(c, 200, "{v}");
        v
    }

    /// Asks as the page does.
    fn change(&self, who: &str, path: &str, body: &str, headers: &[(&str, &str)]) -> (u16, Value) {
        let b = base64::engine::general_purpose::STANDARD.encode(who);
        let mut r = ureq::http::Request::builder()
            .method("POST")
            .uri(format!("{}/_hushwatch/devices/{path}", self.url))
            .header("authorization", format!("Basic {b}"));
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let mut a = agent().run(r.body(body.to_string()).unwrap()).unwrap();
        let t = a.body_mut().read_to_string().unwrap();
        let v = serde_json::from_str(&t).unwrap_or(Value::String(t));
        (a.status().as_u16(), v)
    }
}

const JSON: (&str, &str) = ("content-type", "application/json");
const MARK: (&str, &str) = ("x-hushwatch", "change");
const PAGE: [(&str, &str); 2] = [MARK, JSON];

#[test]
fn who_may_see_change_and_report() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.tell(&report(json!([]), &[MAC]));
    let of = format!("/_hushwatch/devices/{MAC}");
    let confirm = format!("{MAC}/confirm");
    // Who, sees, changes, reports.
    for (who, sees, changes, reports) in [
        (READER, 200, 403, 403),
        (OWNER, 200, 202, 403),
        (ADMIN, 403, 403, 403),
        (ENGINE, 403, 403, 200),
        ("owner:wrong", 401, 401, 401),
        ("", 401, 401, 401),
    ] {
        for p in ["/_hushwatch/devices", &of] {
            for m in ["GET", "HEAD"] {
                assert_eq!(s.send(who, m, p, "", None).0, sees, "{who} {m} {p}");
            }
        }
        assert_eq!(s.change(who, &confirm, "{}", &PAGE).0, changes, "{who}");
        let single = s.change(who, &format!("{MAC}/single"), r#"{"yes":true}"#, &PAGE);
        assert_eq!(single.0, changes, "{who}");
        let kind = s.change(who, &format!("{MAC}/kind"), r#"{"kind":"nas"}"#, &PAGE);
        assert_eq!(kind.0, changes, "{who}");
        let gone = s.change(who, &format!("{MAC}/delete"), "", &PAGE);
        assert_eq!(gone.0, changes, "{who}");
        let r = s.send(who, "POST", "/_hushwatch/devices/report", NONE, None);
        assert_eq!(r.0, reports, "{who}");
        assert!(r.0 == 200 || r.1["orders"].is_null());
    }
    // An owner is no admin.
    for (m, p) in [("DELETE", "/x"), ("PUT", "/x/_doc/1"), ("POST", "/_bulk")] {
        assert_eq!(s.send(OWNER, m, p, "{}", None).0, 403, "{m} {p}");
    }
    // Other ways to write the same change nothing.
    for (m, p) in [
        ("PUT", format!("{of}/confirm")),
        ("DELETE", of.clone()),
        ("GET", format!("{of}/confirm")),
        ("GET", format!("{of}/delete")),
        ("GET", format!("{of}/kind")),
        ("PUT", format!("{of}/kind")),
        ("POST", format!("{of}/_search")),
        ("POST", "/_hushwatch/devices/_search".into()),
        ("GET", "/_hushwatch/devices/report".into()),
        ("GET", "/_hushwatch/devices/order/1".into()),
    ] {
        let (c, v) = s.send(READER, m, &p, "{}", None);
        assert!((400..500).contains(&c), "{m} {p}: {c} {v}");
    }
    assert_eq!(s.tell(NONE)["orders"].as_array().unwrap().len(), 4);
    s.stop();
}

#[test]
fn another_site_changes_nothing() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.tell(&report(json!([]), &[MAC]));
    let own = ("origin", s.url.as_str());
    let p = format!("{MAC}/delete");
    let kind = format!("{MAC}/kind");
    for headers in [
        &[][..],
        &[JSON],
        &[MARK],
        &[MARK, ("content-type", "text/plain")],
        &[MARK, ("content-type", "application/x-www-form-urlencoded")],
        &[MARK, JSON, ("origin", "https://evil.example")],
        &[MARK, JSON, ("origin", "null")],
        &[MARK, JSON, ("sec-fetch-site", "cross-site")],
        &[MARK, JSON, ("sec-fetch-site", "same-site")],
    ] {
        let (c, v) = s.change(OWNER, &p, "{}", headers);
        assert_eq!(c, 403, "{headers:?}: {v}");
        let (c, v) = s.change(OWNER, &kind, r#"{"kind":null}"#, headers);
        assert_eq!(c, 403, "{headers:?}: {v}");
    }
    assert_eq!(s.tell(NONE)["orders"], json!([]));
    let good = [MARK, JSON, own, ("sec-fetch-site", "same-origin")];
    assert_eq!(s.change(OWNER, &p, "{}", &good).0, 202);
    // Nobody who asks beforehand is told that it is allowed.
    let r = ureq::http::Request::builder()
        .method("OPTIONS")
        .uri(format!("{}/_hushwatch/devices/{p}", s.url))
        .header("origin", "https://evil.example")
        .header("access-control-request-headers", "x-hushwatch");
    let a = agent().run(r.body(()).unwrap()).unwrap();
    let mut names = a.headers().keys();
    assert!(!names.any(|k| k.as_str().starts_with("access-control")));
    s.stop();
}

#[test]
fn an_order_goes_to_the_engine_and_its_outcome_back() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let confirm = format!("{MAC}/confirm");
    let ask = || s.change(OWNER, &confirm, r#"{"name":" Lamp "}"#, &PAGE);
    // No engine has called yet.
    let (c, v) = ask();
    assert_eq!(c, 503, "{v}");
    assert_eq!(s.tell(NONE)["have_list"], false);
    assert_eq!(s.tell(&report(json!([]), &[MAC]))["have_list"], true);
    let id = ask().1["order"].as_str().unwrap().to_string();
    let state = |id: &str| {
        let p = format!("/_hushwatch/devices/order/{id}");
        s.send(OWNER, "GET", &p, "", None).1
    };
    assert_eq!(state(&id), json!({"state": "waiting"}));
    // As often as it asks: an answer can get lost.
    let order = json!({"confirm": {"mac": MAC, "name": "Lamp"}});
    let want = json!([{"id": id, "by": "owner", "order": order}]);
    assert_eq!(s.tell(NONE)["orders"], want);
    assert_eq!(s.tell(NONE)["orders"], want);
    let done = json!([{"id": id, "done": true, "text": "it is Lamp"}]);
    assert_eq!(s.tell(&report(done, &[MAC]))["orders"], json!([]));
    assert_eq!(state(&id), json!({"state": "done", "text": "it is Lamp"}));
    assert_eq!(state("x")["state"], "unknown");
    let single = format!("{MAC}/single");
    let id = s.change(OWNER, &single, r#"{"yes":false}"#, &PAGE).1["order"].clone();
    let order = json!({"single": {"mac": MAC, "yes": false}});
    let want = json!([{"id": id, "by": "owner", "order": order}]);
    assert_eq!(s.tell(NONE)["orders"], want);
    let done = json!([{"id": id, "done": true, "text": ""}]);
    assert_eq!(s.tell(&report(done, &[MAC]))["orders"], json!([]));
    let kind = format!("{MAC}/kind");
    for (body, want) in [
        (r#"{"kind":"camera"}"#, json!("camera")),
        (r#"{"kind":null}"#, Value::Null),
    ] {
        let id = s.change(OWNER, &kind, body, &PAGE).1["order"].clone();
        let order = json!({"kind": {"mac": MAC, "kind": want}});
        let want = json!([{"id": id, "by": "owner", "order": order}]);
        assert_eq!(s.tell(NONE)["orders"], want);
        let done = json!([{"id": id, "done": true, "text": ""}]);
        s.tell(&report(done, &[MAC]));
    }
    // Orders that make no sense get no further.
    for (p, b) in [
        ("nonsense/confirm", "{}".to_string()),
        ("00:00:5E:00:53:05/confirm", "{}".into()),
        (&confirm, json!({"name": 5}).to_string()),
        (&confirm, json!({"name": "x".repeat(65)}).to_string()),
        (&confirm, "x".repeat(5000)),
        (&confirm, "{".into()),
        (&single, "{}".into()),
        (&single, json!({"yes": "true"}).to_string()),
        (&kind, "{}".into()),
        (&kind, json!({"kind": 5}).to_string()),
        (&kind, json!({"kind": ["camera"]}).to_string()),
        (&kind, json!({"kind": "x".repeat(65)}).to_string()),
    ] {
        assert_eq!(s.change(OWNER, p, &b, &PAGE).0, 400, "{p} {b}");
    }
    for _ in 0..100 {
        assert_eq!(ask().0, 202);
    }
    assert_eq!(ask().0, 503);
    s.stop();
}

#[test]
fn a_deleted_device_is_gone_here_too_and_never_was_in_a_file() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.tell(&report(json!([]), &[MAC, OTHER]));
    let see = |p: &str| s.send(READER, "GET", &format!("/_hushwatch/devices{p}"), "", None);
    let one = see(&format!("/{MAC}")).1.to_string();
    assert!(one.contains("habit.example"));
    let order = s.change(OWNER, &format!("{MAC}/delete"), "", &PAGE);
    let order = order.1["order"].clone();
    let done = json!([{"id": order, "done": true, "text": format!("{MAC} is deleted")}]);
    s.tell(&report(done, &[OTHER]));
    assert_eq!(see(&format!("/{MAC}")).0, 404);
    assert!(!see("").1.to_string().contains(MAC));
    assert_eq!(see(&format!("/{OTHER}")).0, 200);
    let p = format!("/_hushwatch/devices/order/{}", order.as_str().unwrap());
    let o = s.send(OWNER, "GET", &p, "", None).1;
    assert_eq!(o, json!({"state": "done", "text": ""}));
    // Nor can a search find anything.
    let (_, v) = s.send(ADMIN, "GET", "/_search?q=example", "", None);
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
        for no in [MAC, OTHER, "habit"] {
            let found = b.windows(no.len()).any(|w| w == no.as_bytes());
            assert!(!found, "{no} in {}", p.display());
        }
    }
    assert!(files > 0);
}

#[test]
fn it_says_how_old_the_list_is_and_who_looks() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let see = |who| s.send(who, "GET", "/_hushwatch/devices", "", None).1;
    let v = see(READER);
    assert!(v["list"].is_null() && v["about"]["list_ms_ago"].is_null());
    assert_eq!(v["about"]["engine_away"], true);
    s.tell(&report(json!([]), &[MAC]));
    std::thread::sleep(std::time::Duration::from_millis(300));
    s.tell(NONE);
    let v = see(READER);
    let a = &v["about"];
    let ms = |k: &str| a[k].as_u64().unwrap();
    assert!(ms("list_ms_ago") >= 300 && ms("engine_called_ms_ago") < ms("list_ms_ago"));
    assert_eq!(a["engine_away"], false);
    assert_eq!(
        (&a["user"], &a["may_change"]),
        (&json!("reader"), &json!(false))
    );
    assert_eq!(see(OWNER)["about"]["may_change"], true);
    // The text of a stranger arrives as it was, as JSON.
    assert_eq!(v["list"]["devices"][0]["calls_itself"], EVIL);
    s.stop();
}

#[test]
fn a_report_is_taken_whole_or_not_at_all() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.tell(&report(json!([]), &[MAC]));
    let good = report(json!([]), &[OTHER]);
    for bad in [
        String::new(),
        "[]".into(),
        good.replace(OTHER, "x\":\"y"),
        good.clone() + "{\"mac\":\"x\"}\n",
        good.clone() + "{\"mac\":\n",
        good.clone() + "{}, {}",
        good.replacen("{\"made\":1,", "{\"made\":1},{", 1),
    ] {
        let (c, v) = s.send(ENGINE, "POST", "/_hushwatch/devices/report", &bad, None);
        assert_eq!(c, 400, "{bad}");
        assert!(!v.to_string().contains("53:06"), "{v}");
    }
    let v = s.send(READER, "GET", "/_hushwatch/devices", "", None).1;
    assert_eq!(v["list"]["devices"][0]["mac"], MAC);
    s.stop();
}
