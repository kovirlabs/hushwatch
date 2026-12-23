//! The API over HTTP, as Filebeat, the manager and the dashboard use it.
//! All data is made up here.

use base64::Engine as _;
use hushwatch_index_server::auth::Users;
use hushwatch_index_server::{App, http};
use hushwatch_index_store::store::{Config, Store};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

const ADMIN: &str = "admin:correct-horse-1";
const READER: &str = "reader:battery-staple-2";

struct Server {
    url: String,
    store: Arc<Store>,
    rt: Option<tokio::runtime::Runtime>,
}

impl Server {
    fn start(dir: &Path) -> Server {
        let mut c = Config::new(dir);
        c.min_free = 0;
        c.keep_days = 0;
        let store = Store::open(c).unwrap();
        let users =
            Users::parse("admin:admin:correct-horse-1\nreader:reader:battery-staple-2\n").unwrap();
        let app = http::router(Arc::new(App::new(store.clone(), users))).into_make_service();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        rt.spawn(async move { axum_server::from_tcp(l).unwrap().serve(app).await });
        Server {
            url,
            store,
            rt: Some(rt),
        }
    }

    fn stop(mut self) {
        self.rt.take().unwrap().shutdown_background();
        self.store.close().unwrap();
    }

    fn send(
        &self,
        who: &str,
        method: &str,
        path: &str,
        body: &str,
        origin: Option<&str>,
    ) -> (u16, Value) {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let mut r = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.url))
            .header("content-type", "application/json");
        if !who.is_empty() {
            r = r.header(
                "authorization",
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(who)
                ),
            );
        }
        if let Some(o) = origin {
            r = r.header("origin", o).header("sec-fetch-site", "cross-site");
        }
        let mut a = agent.run(r.body(body.to_string()).unwrap()).unwrap();
        let t = a.body_mut().read_to_string().unwrap();
        (
            a.status().as_u16(),
            serde_json::from_str(&t).unwrap_or(Value::String(t)),
        )
    }

    fn ok(&self, method: &str, path: &str, body: Value) -> Value {
        let b = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let (s, v) = self.send(ADMIN, method, path, &b, None);
        assert!(s < 300, "{method} {path}: {s} {v}");
        v
    }

    fn load(&self) {
        self.ok("PUT", "/_ingest/pipeline/alerts", json!({"processors": [
            {"json": {"field": "message", "add_to_root": true}},
            {"date_index_name": {"field": "timestamp", "date_rounding": "d", "index_name_prefix": "{{fields.index_prefix}}", "index_name_format": "yyyy.MM.dd"}},
            {"remove": {"field": "message"}}, {"remove": {"field": "fields"}}]}));
        self.ok("PUT", "/_template/wazuh", json!({"index_patterns": ["wazuh-alerts-*"], "mappings": {"properties": {
            "timestamp": {"type": "date"}, "rule": {"properties": {"level": {"type": "long"}, "groups": {"type": "keyword"}}}}}}));
        let mut b = String::new();
        for i in 0..30 {
            let day = 1 + i % 3;
            let m = json!({"timestamp": format!("2026-12-0{day}T10:00:{i:02}.000+0000"), "rule": {"level": i % 5, "groups": ["g", format!("g{}", i % 2)]}});
            b += &format!(
                "{}\n{}\n",
                json!({"create": {"_index": "filebeat", "pipeline": "alerts"}}),
                json!({"message": m.to_string(), "fields": {"index_prefix": "wazuh-alerts-4.x-"}})
            );
        }
        let (s, v) = self.send(ADMIN, "POST", "/_bulk", &b, None);
        assert_eq!((s, &v["errors"]), (200, &json!(false)), "{v}");
        assert_eq!(
            v["items"][0]["create"]["_index"],
            "wazuh-alerts-4.x-2026.12.01"
        );
        self.ok("POST", "/wazuh-alerts-*/_refresh", Value::Null);
    }
}

#[test]
fn alerts_go_in_as_filebeat_sends_them_and_survive_a_restart() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.load();
    let q = json!({"size": 2, "track_total_hits": true, "sort": [{"timestamp": "desc"}],
        "query": {"bool": {"filter": [{"range": {"rule.level": {"gte": 3}}}, {"match_phrase": {"rule.groups": "g1"}}]}},
        "aggs": {"days": {"terms": {"field": "_index", "order": {"_key": "asc"}}, "aggs": {"l": {"terms": {"field": "rule.level"}}}}}});
    let a = s.ok("POST", "/wazuh-alerts-*/_search", q.clone());
    assert_eq!(a["hits"]["total"]["value"], 6);
    let days = a["aggregations"]["days"]["buckets"].as_array().unwrap();
    assert_eq!(days.len(), 3);
    assert_eq!(days[0]["key"], "wazuh-alerts-4.x-2026.12.01");
    assert_eq!(
        days.iter()
            .map(|d| d["doc_count"].as_u64().unwrap())
            .sum::<u64>(),
        6
    );
    s.stop();
    let s = Server::start(d.path());
    let b = s.ok("POST", "/wazuh-alerts-*/_search", q);
    assert_eq!(
        (&a["hits"], &a["aggregations"]),
        (&b["hits"], &b["aggregations"])
    );
    s.stop();
}

#[test]
fn who_may_do_what() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.load();
    assert_eq!(s.send("", "GET", "/wazuh-alerts-*/_count", "", None).0, 401);
    assert_eq!(s.send("admin:wrong", "GET", "/", "", None).0, 401);
    assert_eq!(
        s.send(READER, "GET", "/wazuh-alerts-*/_count", "", None).1["count"],
        30
    );
    for (m, p, b) in [
        ("DELETE", "/wazuh-alerts-4.x-2026.12.01", ""),
        ("PUT", "/x/_doc/1", "{}"),
        ("POST", "/_bulk", "{\"index\":{\"_index\":\"x\"}}\n{}\n"),
        ("PUT", "/_template/t", "{\"index_patterns\":[\"*\"]}"),
    ] {
        assert_eq!(s.send(READER, m, p, b, None).0, 403, "{m} {p}");
    }
    // A page of another site cannot use the password a browser remembers.
    let (c, _) = s.send(
        ADMIN,
        "DELETE",
        "/wazuh-alerts-4.x-2026.12.01",
        "",
        Some("https://evil.example"),
    );
    assert_eq!(c, 403);
    assert_eq!(
        s.ok("GET", "/wazuh-alerts-*/_count", Value::Null)["count"],
        30
    );
    s.stop();
}

#[test]
fn what_is_not_supported_is_refused_and_not_ignored() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.load();
    for b in [
        json!({"query": {"more_like_this": {"like": "x"}}}),
        json!({"aggs": {"a": {"matrix_stats": {"fields": ["x"]}}}}),
        json!({"collapse": {"field": "rule.level"}}),
        json!({"script_fields": {"x": {"script": "1"}}}),
    ] {
        let (c, v) = s.send(
            ADMIN,
            "POST",
            "/wazuh-alerts-*/_search",
            &b.to_string(),
            None,
        );
        assert_eq!(c, 400, "{b}");
        assert!(v["error"]["reason"].is_string(), "{v}");
        assert!(v.get("hits").is_none());
    }
    s.stop();
}

#[test]
fn answers_have_the_stock_shape() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    // An error is not cut down by filter_path.
    let (c, v) = s.send(
        ADMIN,
        "GET",
        "/nope/_settings?filter_path=*.settings.index.uuid",
        "",
        None,
    );
    assert_eq!(
        (c, &v["error"]["type"]),
        (404, &json!("index_not_found_exception"))
    );
    // Remote clusters: there are none, and that is no error.
    let v = s.ok(
        "POST",
        "/*%3A*/_search?ignore_unavailable=true",
        json!({"size": 0, "aggs": {"i": {"terms": {"field": "_index"}}}}),
    );
    assert_eq!(
        (&v["hits"]["total"]["value"], v.get("aggregations")),
        (&json!(0), None)
    );
    s.ok("PUT", "/m", json!({"mappings": {"dynamic": false, "properties": {"o": {"dynamic": "true", "properties": {}}, "dynamic": {"type": "keyword"}}}}));
    let v = s.ok("GET", "/m/_mapping", Value::Null);
    assert_eq!(
        v["m"]["mappings"],
        json!({"dynamic": "false", "properties": {"o": {"dynamic": "true"}, "dynamic": {"type": "keyword"}}})
    );
    let v = s.ok("GET", "/", Value::Null);
    assert_eq!(v["version"]["number"], "7.10.2");
    s.stop();
}

#[test]
fn the_search_page_loads_nothing_from_elsewhere() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let agent: ureq::Agent = ureq::Agent::config_builder().build().into();
    let mut r = agent
        .get(format!("{}/_ui/", s.url))
        .header(
            "authorization",
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(READER)
            ),
        )
        .call()
        .unwrap();
    let csp = r.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        csp.contains("default-src 'none'")
            && csp.contains("script-src 'self'")
            && !csp.contains("unsafe"),
        "{csp}"
    );
    let html = r.body_mut().read_to_string().unwrap();
    assert!(
        !html.contains("http://") && !html.contains("https://"),
        "{html}"
    );
    s.stop();
}
