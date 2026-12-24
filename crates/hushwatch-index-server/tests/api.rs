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
        Server::with(Config::new(dir))
    }

    fn with(mut c: Config) -> Server {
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
            "timestamp": {"type": "date"}, "location": {"type": "keyword"}, "rule": {"properties": {"level": {"type": "long"}, "groups": {"type": "keyword"}}}}}}));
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

/// Every way found to make a write look like a search by its last part.
#[test]
fn a_reader_cannot_write_through_any_path() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.load();
    let before = s.ok(
        "GET",
        "/_cat/indices?format=json&h=index,docs.count",
        Value::Null,
    );
    let ends = [
        "_search",
        "_msearch",
        "_count",
        "_mget",
        "_field_caps",
        "_analyze",
        "scroll",
        "%5Fsearch",
        "_search%2F",
        "_search/",
    ];
    let starts = [
        "/x/_doc",
        "/x/_create",
        "/x/_update",
        "/x/_alias",
        "/x/_aliases",
        "/_template",
        "/_index_template",
        "/_component_template",
        "/_ingest/pipeline",
        "/x%2F_doc",
        "/x/%5Fdoc",
        "/x",
        "/wazuh-alerts-4.x-2026.12.01/_doc",
    ];
    let body = r#"{"index_patterns":["x*"],"processors":[],"doc":{"a":1},"text":"a"}"#;
    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        for a in starts {
            for b in ends {
                let p = format!("{a}/{b}");
                let (c, v) = s.send(READER, method, &p, body, None);
                let search = method == "POST" && (a == "/x" || a == "/x%2F_doc") && c != 403;
                assert!(c == 403 || search, "{method} {p}: {c} {v}");
            }
        }
    }
    for (m, p) in [
        ("POST", "/x/_update/_count"),
        ("POST", "/x/_alias/_search"),
        ("GET", "/_refresh"),
        ("GET", "/x/_refresh"),
        ("GET", "/x/_flush"),
        ("POST", "/_aliases"),
        ("POST", "/_bulk"),
        ("POST", "/x/_bulk"),
        ("PUT", "/x/_mapping"),
        ("PUT", "/x/_settings"),
        ("POST", "/wazuh-alerts-*/_delete_by_query"),
        ("POST", "/wazuh-alerts-*/_forcemerge"),
        ("PUT", "/x"),
        ("DELETE", "/_template/wazuh"),
        ("PUT", "/_search"),
        ("PUT", "/_plugins/_security/api/account"),
    ] {
        let (c, v) = s.send(READER, m, p, body, None);
        assert_eq!(c, 403, "{m} {p}: {v}");
    }
    // Bodies that name an action are searches all the same.
    s.send(
        READER,
        "POST",
        "/_msearch",
        "{\"index\":\"x\",\"create\":{\"_index\":\"x\"}}\n{\"query\":{\"match_all\":{}}}\n",
        None,
    );
    s.send(
        READER,
        "POST",
        "/_mget",
        r#"{"docs":[{"_index":"x","_id":"1","_source":true,"doc":{"a":1}}]}"#,
        None,
    );
    let after = s.ok(
        "GET",
        "/_cat/indices?format=json&h=index,docs.count",
        Value::Null,
    );
    assert_eq!(before, after);
    assert_eq!(
        s.ok("GET", "/_template", Value::Null)
            .as_object()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        s.ok("GET", "/_ingest/pipeline", Value::Null)
            .as_object()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        s.ok("GET", "/_alias", Value::Null)
            .to_string()
            .matches("scroll")
            .count(),
        0
    );
    s.stop();
}

/// Indices whose name starts with a dot hold the dashboard's own data.
#[test]
fn a_reader_does_not_reach_system_indices() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.load();
    s.ok(
        "PUT",
        "/.kibana_1/_doc/a?refresh=true",
        json!({"private": "zebra"}),
    );
    s.ok("PUT", "/.kibana_1/_alias/.kibana", json!({}));
    s.ok("PUT", "/.kibana_1/_alias/plain", json!({}));
    let reads: Vec<(&str, String, String)> = [
        ".kibana_1",
        ".kibana",
        "plain",
        ".*",
        "*",
        "_all",
        "wazuh-*,plain",
    ]
    .iter()
    .flat_map(|i| {
        [
            ("POST", format!("/{i}/_search"), "{}".to_string()),
            ("GET", format!("/{i}/_doc/a"), String::new()),
            ("GET", format!("/{i}/_source/a"), String::new()),
            ("GET", format!("/{i}/_mapping"), String::new()),
            ("GET", format!("/{i}"), String::new()),
            ("POST", format!("/{i}/_field_caps?fields=*"), String::new()),
            (
                "POST",
                "/_msearch".into(),
                format!("{{\"index\":\"{i}\"}}\n{{}}\n"),
            ),
            (
                "POST",
                "/_mget".into(),
                json!({"docs": [{"_index": i, "_id": "a"}]}).to_string(),
            ),
            (
                "POST",
                format!("/{i}/_mget"),
                json!({"ids": ["a"]}).to_string(),
            ),
            ("POST", format!("/{i}/_search?scroll=1m"), "{}".to_string()),
        ]
    })
    .chain([
        ("POST", "/_search".to_string(), "{}".to_string()),
        ("GET", "/_mapping".to_string(), String::new()),
    ])
    .collect();
    for (m, p, b) in reads {
        let v = s.send(READER, m, &p, &b, None).1.to_string();
        assert!(
            !v.contains("zebra") && !v.contains("private"),
            "{m} {p} {b}: {v}"
        );
    }
    assert_eq!(
        s.ok("GET", "/plain/_doc/a", Value::Null)["_source"]["private"],
        "zebra"
    );
    s.stop();
}

#[test]
fn a_scroll_belongs_to_who_opened_it() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.load();
    let v = s.ok(
        "POST",
        "/wazuh-alerts-*/_search?scroll=1m",
        json!({"size": 1}),
    );
    let id = v["_scroll_id"].as_str().unwrap().to_string();
    let b = json!({"scroll_id": id}).to_string();
    assert_eq!(s.send(READER, "POST", "/_search/scroll", &b, None).0, 404);
    assert_eq!(s.send(READER, "DELETE", "/_search/scroll", &b, None).0, 404);
    assert_eq!(
        s.send(READER, "DELETE", "/_search/scroll/_all", "", None).0,
        404
    );
    assert_eq!(s.send(ADMIN, "POST", "/_search/scroll", &b, None).0, 200);
    s.stop();
}

/// Opens a scroll and returns the status and its id.
fn open(s: &Server, who: &str, keep: &str) -> (u16, String) {
    let p = format!("/wazuh-alerts-*/_search?scroll={keep}");
    let (c, v) = s.send(who, "POST", &p, r#"{"size": 1}"#, None);
    (c, v["_scroll_id"].as_str().unwrap_or("").to_string())
}

#[test]
fn one_user_cannot_use_up_the_scrolls_of_others() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.load();
    let mut ids = vec![];
    let refused = (0..200).any(|_| {
        let (c, id) = open(&s, READER, "1h");
        ids.push(id);
        c == 429
    });
    assert!(refused, "there is a limit");
    assert_eq!(open(&s, ADMIN, "1m").0, 200, "and it is each user's own");
    // An admin can free them, one or all; a reader only their own.
    let one = json!({"scroll_id": [ids[0]]}).to_string();
    assert_eq!(
        s.send(ADMIN, "DELETE", "/_search/scroll", &one, None).0,
        200
    );
    assert_eq!(open(&s, READER, "1m").0, 200);
    assert_eq!(open(&s, READER, "1m").0, 429);
    let (_, mine) = open(&s, ADMIN, "1m");
    assert_eq!(
        s.send(READER, "DELETE", "/_search/scroll/_all", "", None).0,
        200
    );
    let b = json!({ "scroll_id": mine }).to_string();
    assert_eq!(s.send(ADMIN, "POST", "/_search/scroll", &b, None).0, 200);
    open(&s, READER, "1m");
    assert_eq!(
        s.send(ADMIN, "DELETE", "/_search/scroll/_all", "", None).1["num_freed"],
        3
    );
    s.stop();
}

#[test]
fn scrolls_end_on_time() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.load();
    for bad in ["25h", "2d", "x", "-1"] {
        assert_eq!(open(&s, READER, bad).0, 400, "{bad}");
    }
    let (_, id) = open(&s, READER, "1s");
    let b = json!({ "scroll_id": id }).to_string();
    assert_eq!(s.send(READER, "POST", "/_search/scroll", &b, None).0, 200);
    let long = json!({ "scroll_id": id, "scroll": "25h" }).to_string();
    assert_eq!(
        s.send(READER, "POST", "/_search/scroll", &long, None).0,
        400
    );
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert_eq!(
        s.ok("GET", "/_hushwatch/stats", Value::Null)["open_scrolls"],
        0
    );
    assert_eq!(s.send(READER, "POST", "/_search/scroll", &b, None).0, 404);
    s.stop();
}

/// `_all` stands for every index, but is not the name of one.
#[test]
fn all_is_every_index_and_not_a_name() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.load();
    let n = s.ok("GET", "/_count", Value::Null)["count"].clone();
    assert_eq!(s.ok("GET", "/_all/_count", Value::Null)["count"], n);
    s.ok("POST", "/_all/_refresh", Value::Null);
    s.ok("GET", "/_all/_mapping", Value::Null);
    assert_eq!(s.send(READER, "POST", "/_all/_refresh", "", None).0, 403);
    for (m, p) in [
        ("PUT", "/_all"),
        ("DELETE", "/_all"),
        ("POST", "/_all/_doc"),
        ("PUT", "/_all/_doc/1"),
    ] {
        let (c, v) = s.send(ADMIN, m, p, "{}", None);
        assert!((400..500).contains(&c), "{m} {p}: {c} {v}");
    }
    assert_eq!(s.ok("GET", "/_count", Value::Null)["count"], n);
    s.stop();
}

/// A filter of many `**` over a deep answer took time and memory that
/// doubled with each level.
#[test]
fn a_response_filter_cannot_blow_up() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let mut doc = json!(1);
    for _ in 0..19 {
        doc = json!({ "a": doc });
    }
    s.ok("PUT", "/deep/_doc/1", doc);
    for f in [
        vec!["**"; 40].join("."),
        format!("{}.z", ["**", "*"].repeat(12).join(".")),
        format!("-{}.z", ["**.a"; 12].join(".")),
    ] {
        let t = std::time::Instant::now();
        let (c, v) = s.send(
            ADMIN,
            "GET",
            &format!("/deep/_doc/1?filter_path={f}"),
            "",
            None,
        );
        assert!(c == 200 || c == 400, "{c} {v}");
        assert!(
            t.elapsed().as_millis() < 1000,
            "{f}: {} ms",
            t.elapsed().as_millis()
        );
    }
    // Too much is refused, and before anything is done.
    let f = vec!["a"; 5000].join(".");
    assert_eq!(
        s.send(
            ADMIN,
            "PUT",
            &format!("/y/_doc/1?filter_path={f}"),
            "{}",
            None
        )
        .0,
        400
    );
    assert_eq!(s.send(ADMIN, "GET", "/y", "", None).0, 404);
    s.stop();
}

/// Hits are sent as text that was never a tree, except where the answer is
/// filtered or laid out. Both ways must say the same.
#[test]
fn an_answer_is_the_same_however_it_is_made() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    s.load();
    let body = json!({"size": 7, "version": true, "sort": [{"timestamp": "desc"}],
        "docvalue_fields": [{"field": "timestamp", "format": "date_time"}],
        "_source": {"excludes": ["rule.level"]},
        "aggs": {"l": {"terms": {"field": "rule.level"}}}})
    .to_string();
    let lines = format!(
        "{{\"index\":\"wazuh-alerts-*\"}}\n{body}\n{{\"index\":\"nope\"}}\n{{}}\n{{}}\n{{\"size\":1}}\n"
    );
    let ask = |path: &str, body: &str| {
        let (_, mut v) = s.send(ADMIN, "POST", path, body, None);
        let id = v["_scroll_id"].as_str().map(str::to_string);
        if id.is_some() {
            v["_scroll_id"] = json!("");
        }
        v["took"] = json!(0);
        for r in v["responses"].as_array_mut().into_iter().flatten() {
            if r["took"].is_u64() {
                r["took"] = json!(0);
            }
        }
        (v, id)
    };
    for (path, body) in [
        ("/wazuh-alerts-*/_search?", &body),
        (
            "/wazuh-alerts-*/_search?rest_total_hits_as_int=true&",
            &body,
        ),
        ("/wazuh-alerts-*/_search?scroll=1m&", &body),
        ("/_search?size=0&", &"{}".to_string()),
        ("/nope/_search?ignore_unavailable=true&", &body),
        ("/_msearch?", &lines),
        ("/_msearch?rest_total_hits_as_int=true&", &lines),
    ] {
        let (plain, id) = ask(path, body);
        for how in ["pretty", "filter_path=**"] {
            let (tree, other) = ask(&format!("{path}{how}"), body);
            assert_eq!(plain.to_string(), tree.to_string(), "{path}{how}");
            if let (Some(a), Some(b)) = (&id, other) {
                let next = |id: &str, how: &str| {
                    ask(
                        &format!("/_search/scroll?{how}"),
                        &json!({"scroll_id": id}).to_string(),
                    )
                    .0
                };
                let (x, y) = (next(a, ""), next(&b, how));
                assert_eq!(x["hits"]["hits"].as_array().unwrap().len(), 7);
                // The first scroll goes on for the second comparison.
                if how == "pretty" {
                    assert_eq!(x.to_string(), y.to_string());
                }
            }
        }
        assert!(plain.get("error").is_none(), "{plain}");
    }
    let (v, _) = ask("/wazuh-alerts-*/_search?", &body);
    assert_eq!(v["hits"]["hits"].as_array().unwrap().len(), 7);
    assert!(v["hits"]["hits"][0]["_source"]["rule"]["level"].is_null());
    let (c, v) = s.send(
        ADMIN,
        "POST",
        "/_search?filter_path=hits.hits._id",
        &body,
        None,
    );
    assert_eq!((c, v.as_object().unwrap().len()), (200, 1), "{v}");
    s.stop();
}

/// Alerts with template numbers, and the same alerts without.
fn with_and_without(d: &Path) -> [Server; 2] {
    [20_000, 0].map(|n| {
        let s = Server::with(Config {
            max_templates: n,
            ..Config::new(d.join(n.to_string()))
        });
        s.load();
        let mut b = String::new();
        for i in 0..40 {
            let user = format!("user{i}");
            let doc = json!({"timestamp": format!("2026-12-04T10:00:{i:02}.000+0000"), "location": format!("/var/log/{}", i % 2),
                "data": {"srcuser": user}, "agent": {"name": "generated"}, "rule": {"level": i % 5, "groups": ["g"]},
                "full_log": format!("{} password for {user} from 192.0.2.{i} port 4{i:04} ssh2", ["Failed", "Accepted"][i % 4 / 3])});
            b += &format!("{}\n{doc}\n", json!({"index": {"_index": "wazuh-alerts-4.x-2026.12.04", "_id": i.to_string()}}));
        }
        let (code, v) = s.send(ADMIN, "POST", "/_bulk?refresh=true", &b, None);
        assert_eq!((code, &v["errors"]), (200, &json!(false)), "{v}");
        s
    })
}

/// Requests as the stock dashboard sends them get the same bytes back
/// whether alerts have template numbers or not.
#[test]
fn template_numbers_change_no_other_answer() {
    let d = tempfile::tempdir().unwrap();
    let s = with_and_without(d.path());
    let all = json!({"match_all": {}});
    let asks = [
        ("GET", "/wazuh-alerts-*/_mapping", Value::Null),
        ("GET", "/wazuh-alerts-*/_field_caps?fields=*", Value::Null),
        (
            "GET",
            "/wazuh-alerts-*/_field_caps?fields=*&include_unmapped=true",
            Value::Null,
        ),
        ("GET", "/wazuh-alerts-4.x-2026.12.04/_doc/7", Value::Null),
        (
            "GET",
            "/_cat/indices?format=json&h=index,docs.count,health",
            Value::Null,
        ),
        ("POST", "/wazuh-alerts-*/_count", json!({"query": all})),
        (
            "POST",
            "/wazuh-alerts-4.x-2026.12.04/_search",
            json!({"size": 500, "sort": [{"timestamp": {"order": "desc", "unmapped_type": "boolean"}}], "version": true, "stored_fields": ["*"],
            "docvalue_fields": [{"field": "timestamp", "format": "date_time"}, {"field": "*"}], "_source": {"excludes": ["@timestamp"]},
            "highlight": {"pre_tags": ["@k@"], "post_tags": ["@/k@"], "fields": {"*": {}}, "fragment_size": 2147483647}, "query": all}),
        ),
        (
            "POST",
            "/wazuh-alerts-*/_search",
            json!({"size": 50, "sort": [{"timestamp": "asc"}], "query": {"query_string": {"query": "password", "analyze_wildcard": true}}}),
        ),
        (
            "POST",
            "/wazuh-alerts-*/_search",
            json!({"size": 50, "sort": [{"timestamp": "asc"}], "query": {"multi_match": {"query": "192.0.2.7", "type": "phrase", "lenient": true}}}),
        ),
        (
            "POST",
            "/wazuh-alerts-*/_search",
            json!({"size": 0, "query": {"query_string": {"query": "ip"}}, "track_total_hits": true}),
        ),
        (
            "POST",
            "/wazuh-alerts-*/_search",
            json!({"size": 0, "query": {"query_string": {"query": "user"}}, "track_total_hits": true}),
        ),
        (
            "POST",
            "/wazuh-alerts-*/_search",
            json!({"size": 0, "query": {"query_string": {"query": "*:*"}}, "track_total_hits": true, "aggs": {
            "2": {"terms": {"field": "rule.level", "size": 5, "order": {"_count": "desc"}}, "aggs": {"3": {"date_histogram": {"field": "timestamp", "fixed_interval": "1d", "min_doc_count": 1}}}},
            "4": {"cardinality": {"field": "rule.groups"}}}}),
        ),
    ];
    for (method, path, body) in asks {
        let mut got = s.each_ref().map(|s| s.ok(method, path, body.clone()));
        for v in &mut got {
            assert!(!v.to_string().contains("@hushwatch"), "{path} {v}");
            if let Some(o) = v.as_object_mut() {
                o.remove("took");
            }
        }
        let text = got.each_ref().map(Value::to_string);
        assert_eq!(text[0], text[1], "{method} {path} {body}");
    }
    s.into_iter().for_each(Server::stop);
}

#[test]
fn alerts_are_grouped_by_template_over_the_api() {
    let d = tempfile::tempdir().unwrap();
    let [s, off] = with_and_without(d.path());
    let q = json!({"size": 0, "aggs": {
        "t": {"terms": {"field": "@hushwatch:template", "size": 200}, "aggs": {
            "text": {"terms": {"field": "@hushwatch:template_text", "size": 1}},
            "from": {"terms": {"field": "location", "size": 20}, "aggs": {"a": {"min": {"field": "timestamp"}}, "b": {"max": {"field": "timestamp"}}}}}},
        "v": {"terms": {"field": "@hushwatch:template_version"}},
        "none": {"missing": {"field": "@hushwatch:template"}},
        "dropped": {"filter": {"bool": {"filter": [{"exists": {"field": "@hushwatch:template_version"}}], "must_not": [{"exists": {"field": "@hushwatch:template"}}]}}}}});
    let (code, r) = s.send(
        READER,
        "POST",
        "/wazuh-alerts-*/_search",
        &q.to_string(),
        None,
    );
    assert_eq!(code, 200, "{r}");
    let a = &r["aggregations"];
    let b = a["t"]["buckets"].as_array().unwrap();
    assert_eq!(b.len(), 2);
    assert_eq!(
        (&b[0]["doc_count"], &b[1]["doc_count"]),
        (&json!(30), &json!(10))
    );
    assert_eq!(
        b[0]["text"]["buckets"][0]["key"],
        "Failed password for <user> from <ip> port <n> ssh2"
    );
    // The number as a text of 16 hex digits, and by source as well.
    let id = b[0]["key"].as_str().unwrap();
    assert_eq!(id, "0b9c56396e46cdfd");
    let from = b[0]["from"]["buckets"].as_array().unwrap();
    assert_eq!(
        (&from[0]["key"], &from[0]["doc_count"]),
        (&json!("/var/log/0"), &json!(20))
    );
    assert_eq!(from[0]["a"]["value_as_string"], "2026-12-04T10:00:00.000Z");
    assert_eq!(from[0]["b"]["value_as_string"], "2026-12-04T10:00:38.000Z");
    assert_eq!(
        (&a["none"]["doc_count"], &a["dropped"]["doc_count"]),
        (&json!(30), &json!(0))
    );
    assert_eq!(a["v"]["buckets"][0]["doc_count"], 40);
    let one = json!({"query": {"bool": {"filter": [{"term": {"@hushwatch:template": {"value": id}}}, {"term": {"location": {"value": "/var/log/0"}}}]}}, "track_total_hits": true});
    let r = s.ok("POST", "/wazuh-alerts-*/_search", one);
    assert_eq!(r["hits"]["total"]["value"], 20);
    let bad = json!({"query": {"term": {"@hushwatch:template": "nonsense"}}});
    assert_eq!(
        s.send(
            READER,
            "POST",
            "/wazuh-alerts-*/_search",
            &bad.to_string(),
            None
        )
        .0,
        400
    );

    let t = &s.ok("GET", "/_hushwatch/stats", Value::Null)["templates"];
    assert_eq!(
        (
            &t["limit_per_index"],
            &t["alerts_over_limit"],
            &t["alerts_without_message"]
        ),
        (&json!(20_000), &json!(0), &json!(30))
    );
    let r = off.ok("POST", "/wazuh-alerts-*/_search", q);
    assert_eq!(r["aggregations"]["t"]["buckets"], json!([]));
    s.stop();
    off.stop();
}

/// What a reader of the index needs to know about each source: when it sent
/// each template first, and since when its room was used up.
#[test]
fn it_can_be_asked_which_source_ran_out() {
    let d = tempfile::tempdir().unwrap();
    // 4 templates for each of 2 places, 2 for the rest.
    let s = Server::with(Config {
        max_templates: 10,
        max_template_sources: 2,
        ..Config::new(d.path())
    });
    s.load();
    let evil = "<b>\u{202e}192.0.2.9";
    let mut b = String::new();
    let mut add = |agent: &str, location: &str, letter: u8, n: u8| {
        for i in 0..n {
            let word = char::from(letter + i).to_string().repeat(5);
            let doc = json!({"timestamp": format!("2026-12-04T10:00:{i:02}.000+0000"), "agent": {"id": agent}, "location": location,
                "full_log": format!("{agent}: noise {word} from a source")});
            b += &format!(
                "{}\n{doc}\n",
                json!({"index": {"_index": "wazuh-alerts-4.x-2026.12.04"}})
            );
        }
    };
    add("000", evil, b'g', 6);
    add("001", "/var/log/a", b'm', 4);
    add("000", "192.0.2.77", b'r', 3);
    let (code, v) = s.send(ADMIN, "POST", "/_bulk?refresh=true", &b, None);
    assert_eq!((code, &v["errors"]), (200, &json!(false)), "{v}");

    let first = json!({"first": {"min": {"field": "timestamp"}}});
    let q = json!({"size": 0, "query": {"exists": {"field": "@hushwatch:template_version"}}, "aggs": {
        "agent": {"terms": {"field": "agent.id.keyword", "size": 1000}, "aggs": {"location": {"terms": {"field": "location", "size": 1000}, "aggs": {
            "known": {"terms": {"field": "@hushwatch:template", "size": 1000}, "aggs": first},
            "no_room": {"missing": {"field": "@hushwatch:template"}, "aggs": first}}}}}}});
    let r = s.ok("POST", "/wazuh-alerts-4.x-2026.12.04/_search", q);
    let mut got = Vec::new();
    for a in r["aggregations"]["agent"]["buckets"].as_array().unwrap() {
        for l in a["location"]["buckets"].as_array().unwrap() {
            let known = l["known"]["buckets"].as_array().unwrap();
            assert!(known.iter().all(|k| k["first"]["value"].is_number()));
            got.push((
                l["key"].as_str().unwrap(),
                known.len(),
                l["no_room"]["doc_count"].as_u64().unwrap(),
                l["no_room"]["first"]["value_as_string"].as_str(),
            ));
        }
    }
    got.sort();
    assert_eq!(
        got,
        [
            ("/var/log/a", 4, 0, None),
            ("192.0.2.77", 2, 1, Some("2026-12-04T10:00:02.000Z")),
            (evil, 4, 2, Some("2026-12-04T10:00:04.000Z")),
        ]
    );
    let v = s.ok("GET", "/_hushwatch/stats", Value::Null);
    let t = &v["templates"];
    assert_eq!(
        (&t["share_of_a_place"], &t["share_of_all_others"]),
        (&json!(4), &json!(2))
    );
    let i = v["indices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["index"] == "wazuh-alerts-4.x-2026.12.04")
        .unwrap();
    assert_eq!(
        i["template_sources"],
        json!({"places_taken": 2, "ran_out_not_listed": 0,
        "ran_out": [{"agent": "000", "location": evil, "templates": 4, "alerts_over_limit": 2}],
        "all_others": {"templates": 2, "alerts_over_limit": 1}})
    );
    // The marks the shares are counted from are nobody else's business.
    let q = json!({"query": {"exists": {"field": "@hushwatch:template_source"}}, "docvalue_fields": ["@hushwatch:template_source", "*"]});
    assert_eq!(
        s.ok("POST", "/wazuh-alerts-*/_search", q)["hits"]["total"]["value"],
        0
    );
    s.stop();
}

/// Two weeks of reports are counted with the query in `deploy/`. The documents
/// are as the engine stores them, and dated relative to now because the query is.
#[test]
fn signature_reports_can_be_counted_by_rule_host_and_signature() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let word = json!({"type": "keyword"});
    let fields = json!({"@timestamp": {"type": "date"}, "rule": word, "entity": word, "confidence": word, "values": word});
    s.ok(
        "PUT",
        "/_index_template/hushwatch-detections",
        json!({"index_patterns": ["hushwatch-detections-*"], "template": {"mappings": {"properties": fields}}}),
    );
    let mut b = String::new();
    for (days, rule, entity, values) in [
        (
            0,
            "signature_and_canary",
            "addr:192.0.2.1",
            json!(["1:7 a", "1:8 b"]),
        ),
        (
            1,
            "signature_and_canary",
            "addr:192.0.2.2",
            json!(["1:7 a"]),
        ),
        (1, "signature", "addr:192.0.2.2", json!(["1:9 c"])),
        (1, "canary", "addr:192.0.2.2", json!(["x"])),
        (20, "signature", "addr:192.0.2.2", json!(["1:9 c"])),
    ] {
        let at = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24 * days);
        let day = at.strftime("%Y.%m.%d");
        let index = json!({"index": {"_index": format!("hushwatch-detections-{day}")}});
        let doc = json!({"@timestamp": at.to_string(), "rule": rule, "entity": entity, "confidence": "low", "values": values});
        b += &format!("{index}\n{doc}\n");
    }
    let (code, v) = s.send(ADMIN, "POST", "/_bulk?refresh=true", &b, None);
    assert_eq!((code, &v["errors"]), (200, &json!(false)), "{v}");
    let q = include_str!("../../../deploy/count-signatures.json");
    let (code, v) = s.send(READER, "POST", "/hushwatch-detections-*/_search", q, None);
    assert_eq!(code, 200, "{v}");
    let list = |v: &Value| -> Vec<(String, u64)> {
        let b = v["buckets"].as_array().unwrap().iter();
        let key = |b: &Value| b["key"].as_str().unwrap_or("").to_string();
        b.map(|b| (key(b), b["doc_count"].as_u64().unwrap()))
            .collect()
    };
    let rules = &v["aggregations"]["rule"];
    let pair = |k: &str, n| (k.to_string(), n);
    assert_eq!(
        list(rules),
        [pair("signature_and_canary", 2), pair("signature", 1)]
    );
    let first = &rules["buckets"][0];
    assert_eq!(
        list(&first["signature"]),
        [pair("1:7 a", 2), pair("1:8 b", 1)]
    );
    assert_eq!(list(&first["host"]).len(), 2);
    assert_eq!(list(&first["day"]).len(), 2);
    assert_eq!(list(&first["confidence"]), [pair("low", 2)]);
    s.stop();
}

#[test]
fn reports_can_be_counted_by_rule_source_and_day() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let word = json!({"type": "keyword"});
    let fields = json!({"@timestamp": {"type": "date"}, "rule": word, "entity": word, "observed": {"type": "long"}});
    s.ok(
        "PUT",
        "/_index_template/hushwatch-detections",
        json!({"index_patterns": ["hushwatch-detections-*"], "template": {"mappings": {"properties": fields}}}),
    );
    let mut b = String::new();
    for (days, rule, entity, observed) in [
        (0, "new_message", "log:000:192.0.2.1", 3),
        (1, "new_message", "log:000:192.0.2.1", 1),
        (1, "new_message", "log:001:/var/log/a", 1),
        (2, "rare_message", "log:001:/var/log/a", 2),
        (3, "canary", "client:x", 9),
        (20, "new_message", "log:001:/var/log/a", 50),
    ] {
        let at = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24 * days);
        let day = at.strftime("%Y.%m.%d");
        let index = json!({"index": {"_index": format!("hushwatch-detections-{day}")}});
        let doc = json!({"@timestamp": at.to_string(), "rule": rule, "entity": entity, "observed": observed});
        b += &format!("{index}\n{doc}\n");
    }
    let (code, v) = s.send(ADMIN, "POST", "/_bulk?refresh=true", &b, None);
    assert_eq!((code, &v["errors"]), (200, &json!(false)), "{v}");
    let q = include_str!("../../../deploy/count-reports.json");
    let path = "/hushwatch-detections-*/_search";
    let (code, v) = s.send(READER, "POST", path, q, None);
    assert_eq!(code, 200, "{v}");
    let list = |v: &Value| v["buckets"].as_array().unwrap().clone();
    let sum = |b: &Value| {
        let n = b["messages"]["value"].as_f64().unwrap();
        (
            b["key"].as_str().unwrap().to_string(),
            b["doc_count"].as_u64().unwrap(),
            n,
        )
    };
    let rules = list(&v["aggregations"]["rule"]);
    let got: Vec<_> = rules.iter().map(sum).collect();
    assert_eq!(
        got,
        [
            ("new_message".into(), 3, 5.0),
            ("rare_message".into(), 1, 2.0)
        ]
    );
    assert_eq!(list(&rules[0]["day"]).len(), 2);
    let sources: Vec<_> = list(&rules[0]["source"]).iter().map(sum).collect();
    assert_eq!(
        sources,
        [
            ("log:000:192.0.2.1".into(), 2, 4.0),
            ("log:001:/var/log/a".into(), 1, 1.0)
        ]
    );
    s.stop();
}

#[test]
fn reports_about_devices_can_be_counted_by_rule_day_and_device() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let word = json!({"type": "keyword"});
    let fields = json!({"@timestamp": {"type": "date"}, "rule": word, "entity": word, "confidence": word, "observed": {"type": "long"}});
    s.ok(
        "PUT",
        "/_index_template/hushwatch-detections",
        json!({"index_patterns": ["hushwatch-detections-*"], "template": {"mappings": {"properties": fields}}}),
    );
    let (one, two) = ("mac:00:00:5e:00:53:01", "mac:00:00:5e:00:53:02");
    let mut b = String::new();
    for (days, rule, entity, observed) in [
        (0, "new_contact", one, 3),
        (1, "new_contact", one, 1),
        (1, "new_contact", two, 1),
        (2, "new_device", "devices:made-up", 4),
        (3, "canary", "client:x", 9),
        (20, "new_contact", two, 50),
    ] {
        let at = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24 * days);
        let day = at.strftime("%Y.%m.%d");
        let index = json!({"index": {"_index": format!("hushwatch-detections-{day}")}});
        let doc = json!({"@timestamp": at.to_string(), "rule": rule, "entity": entity, "confidence": "low", "observed": observed});
        b += &format!("{index}\n{doc}\n");
    }
    let (code, v) = s.send(ADMIN, "POST", "/_bulk?refresh=true", &b, None);
    assert_eq!((code, &v["errors"]), (200, &json!(false)), "{v}");
    let q = include_str!("../../../deploy/count-devices.json");
    let path = "/hushwatch-detections-*/_search";
    let (code, v) = s.send(READER, "POST", path, q, None);
    assert_eq!(code, 200, "{v}");
    let list = |v: &Value| -> Vec<(String, u64)> {
        let b = v["buckets"].as_array().unwrap().iter();
        let key = |b: &Value| b["key"].as_str().unwrap_or("").to_string();
        b.map(|b| (key(b), b["doc_count"].as_u64().unwrap()))
            .collect()
    };
    let rules = &v["aggregations"]["rule"];
    let pair = |k: &str, n| (k.to_string(), n);
    assert_eq!(list(rules), [pair("new_contact", 3), pair("new_device", 1)]);
    let first = &rules["buckets"][0];
    assert_eq!(first["things"]["value"].as_f64(), Some(5.0));
    assert_eq!(list(&first["device"]), [pair(one, 2), pair(two, 1)]);
    assert_eq!(list(&first["day"]).len(), 2);
    assert_eq!(list(&first["confidence"]), [pair("low", 3)]);
    s.stop();
}

/// The engine looks up what is stored before it writes a detection again, so
/// that a weaker one does not replace it.
#[test]
fn what_was_just_written_can_be_looked_up_at_once() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let i = "hushwatch-detections-2026.12.24";
    // Deeper than most, as an event from outside can be.
    let deep: Value = serde_json::from_str(&("[".repeat(90) + &"]".repeat(90))).unwrap();
    let doc = json!({"observed": 9, "weight": [1, 2], "evidence": [deep]});
    for observed in [8, 9] {
        let mut v = doc.clone();
        v["observed"] = observed.into();
        let b = format!("{}\n{v}\n", json!({"index": {"_index": i, "_id": "a"}}));
        let (status, r) = s.send(ADMIN, "POST", "/_bulk", &b, None);
        assert_eq!((status, &r["errors"]), (200, &json!(false)));
    }
    let r = s.ok(
        "POST",
        "/_mget",
        json!({"docs": [{"_index": i, "_id": "a"}, {"_index": i, "_id": "b"},
            {"_index": "hushwatch-detections-2026.12.25", "_id": "a"}]}),
    );
    let r = &r["docs"];
    assert_eq!((&r[0]["_id"], &r[0]["found"]), (&json!("a"), &json!(true)));
    assert_eq!(r[0]["_source"], doc);
    assert_eq!(
        (&r[1]["found"], &r[1]["_source"]),
        (&json!(false), &Value::Null)
    );
    assert_eq!(r[2]["error"]["type"], "index_not_found_exception");
    s.stop();
}

/// The baseline of a detector: a reader may ask for it, and the names in it
/// are text somebody else chose.
#[test]
fn counts_by_hour_source_and_template() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let word = json!({"type": "keyword"});
    s.ok("PUT", "/_template/wazuh", json!({"index_patterns": ["wazuh-alerts-*"], "mappings": {"properties": {
        "timestamp": {"type": "date"}, "location": word, "agent": {"properties": {"id": word}}, "rule": {"properties": {"id": word}}}}}));
    let evil = "\"]}<b>\u{202e}\n192.0.2.9";
    let mut b = String::new();
    // 2026-12-07 was a Monday.
    for (at, location) in [
        ("2026-12-07T01:00:00.000Z", evil),
        ("2026-12-07T01:59:59.999Z", evil),
        ("2026-12-07T02:00:00.000Z", evil),
        ("2026-12-14T01:30:00.000Z", evil),
        ("2026-12-14T01:30:00.000Z", "/var/log/a b+c"),
    ] {
        let doc = json!({"timestamp": at, "agent": {"id": "000"}, "location": location, "rule": {"id": "900001"}, "full_log": "it failed"});
        let index = format!("wazuh-alerts-4.x-{}", at[..10].replace('-', "."));
        b += &format!("{}\n{doc}\n", json!({"index": {"_index": index}}));
    }
    let (code, v) = s.send(ADMIN, "POST", "/_bulk?refresh=true", &b, None);
    assert_eq!((code, &v["errors"]), (200, &json!(false)), "{v}");
    let ask = |q: &str| s.send(READER, "GET", &format!("/_hushwatch/counts{q}"), "", None);

    let (code, v) = ask("?from=2026-12-01&to=2026-12-20&by=week_hour");
    assert_eq!(
        (code, &v["exact"], &v["counted"]),
        (200, &json!(true), &json!(5)),
        "{v}"
    );
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (&rows[0]["location"], &rows[0]["counts"]),
        (&json!(evil), &json!([[1, 3], [2, 1]]))
    );
    assert_eq!(rows[0]["template"].as_str().unwrap().len(), 16);
    assert_eq!(rows[0]["template"], rows[1]["template"]);

    // The end is not part of the range.
    let (_, v) = ask("?from=2026-12-07T01:00:00.000Z&to=2026-12-07T02:00:00.000Z");
    assert_eq!(v["rows"][0]["counts"], json!([[1_796_605_200_000i64, 2]]));
    let (_, v) = ask("?from=2026-12-01&by=day&agent=000&location=%2Fvar%2Flog%2Fa+b%2Bc");
    let n = v["rows"].as_array().unwrap().len();
    assert_eq!((&v["counted"], n), (&json!(1), 1), "{v}");
    let (_, v) = ask("?from=2026-12-01&agent=999");
    assert_eq!(v["rows"], json!([]));

    for bad in [
        "",
        "?from=x",
        "?from=2026-12-02&to=2026-12-01",
        "?from=2026-12-01&by=year",
        "?from=2026-12-01&size=1",
        "?from=-9223372036854775808&to=9223372036854775807",
    ] {
        assert_eq!(ask(bad).0, 400, "{bad}");
    }
    let path = "/_hushwatch/counts?from=2026-12-01";
    assert_eq!(s.send("", "GET", path, "", None).0, 401);
    s.stop();
}

/// Features of `serde_json` can give such names a meaning; see the test
/// `names.rs` of tw-ingest. The index must store and return what it was given.
#[test]
fn no_name_in_a_document_has_a_meaning_of_its_own() {
    let d = tempfile::tempdir().unwrap();
    let s = Server::start(d.path());
    let mut wrong = vec![];
    let mut n = 0;
    for name in [
        "$serde_json::private::RawValue",
        "$serde_json::private::Number",
    ] {
        for value in [
            json!(7),
            json!("{no json"),
            json!("8"),
            json!(r#"{"x":[1]}"#),
        ] {
            for doc in [
                format!(r#"{{"{name}":{value}}}"#),
                format!(r#"{{"{name}":{value},"b":2}}"#),
                format!(r#"{{"a":{{"{name}":{value},"b":2}}}}"#),
            ] {
                n += 1;
                let b = format!("{{\"index\":{{\"_index\":\"i\",\"_id\":\"{n}\"}}}}\n{doc}\n");
                let (code, r) = s.send(ADMIN, "POST", "/_bulk?refresh=true", &b, None);
                let (_, got) = s.send(ADMIN, "GET", &format!("/i/_source/{n}"), "", None);
                let got = got.to_string();
                if code != 200 || r["errors"] != json!(false) || got != doc {
                    wrong.push(format!("{doc}\n  {code} {r}\n  {got}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {n}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    s.stop();
}
