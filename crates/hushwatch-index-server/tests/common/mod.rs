//! A server of its own for each test, with made-up data.
#![allow(dead_code)]

use base64::Engine as _;
use hushwatch_index_server::auth::Users;
use hushwatch_index_server::{App, http};
use hushwatch_index_store::store::{Config, Store};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

pub const ADMIN: &str = "admin:correct-horse-1";
pub const READER: &str = "reader:battery-staple-2";
pub const OWNER: &str = "owner:staple-correct-3";
pub const ENGINE: &str = "engine:horse-battery-4";
const USERS: &str = "admin:admin:correct-horse-1\nreader:reader:battery-staple-2
owner:owner:staple-correct-3\nengine:engine:horse-battery-4\n";

pub struct Server {
    pub url: String,
    pub store: Arc<Store>,
    rt: Option<tokio::runtime::Runtime>,
}

impl Server {
    pub fn start(dir: &Path) -> Server {
        Server::with(Config::new(dir))
    }

    pub fn with(mut c: Config) -> Server {
        c.min_free = 0;
        c.keep_days = 0;
        let store = Store::open(c).unwrap();
        let users = Users::parse(USERS).unwrap();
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

    pub fn stop(mut self) {
        self.rt.take().unwrap().shutdown_background();
        self.store.close().unwrap();
    }

    pub fn send(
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

    pub fn ok(&self, method: &str, path: &str, body: Value) -> Value {
        let b = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let (s, v) = self.send(ADMIN, method, path, &b, None);
        assert!(s < 300, "{method} {path}: {s} {v}");
        v
    }

    pub fn load(&self) {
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
