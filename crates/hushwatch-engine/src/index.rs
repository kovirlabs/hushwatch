//! Writes detections and the engine's own counters to hushwatch-index.

use crate::config;
use base64::Engine as _;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::sync::Arc;
use std::time::Duration;
use tw_rules::Detection;
use ureq::tls::{PemItem, RootCerts, TlsConfig, parse_pem};

pub struct Client {
    agent: ureq::Agent,
    url: String,
    auth: String,
}

/// The day an index is named after, and the time as text.
fn time(ts_micros: i64) -> (String, String) {
    let t = jiff::Timestamp::from_microsecond(ts_micros).unwrap_or_default();
    (
        t.strftime("%Y.%m.%d").to_string(),
        t.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
    )
}

/// The same finding always gets the same id, so writing it twice stores it
/// once.
pub fn id(d: &Detection) -> String {
    let mut h = Sha1::new();
    h.update(format!("{}\n{}\n{}", d.rule, d.entity, d.ts_micros));
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn document(d: &Detection) -> Value {
    let mut v = serde_json::to_value(d).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        o.remove("ts_micros");
        o.insert("@timestamp".into(), time(d.ts_micros).1.into());
        o.insert("mode".into(), "log-only".into());
    }
    v
}

// `ring` is chosen for its licence; see the index server's `main.rs`.
#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

impl Client {
    pub fn new(c: &config::Index) -> Result<Client, String> {
        let read =
            |p: &std::path::Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
        let password =
            String::from_utf8(read(&c.password_file)?).map_err(|_| "the password is not UTF-8")?;
        let cas: Vec<_> = parse_pem(&read(&c.ca_file)?)
            .filter_map(|i| match i {
                Ok(PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect();
        if cas.is_empty() {
            return Err(format!("{} holds no certificate", c.ca_file.display()));
        }
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&cas))
            .unversioned_rustls_crypto_provider(Arc::new(provider()))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(60)))
            .http_status_as_error(false)
            .build()
            .into();
        let auth = format!("{}:{}", c.user, password.trim_end());
        Ok(Client {
            agent,
            url: c.url.trim_end_matches('/').to_string(),
            auth: format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(auth)
            ),
        })
    }

    fn send(&self, put: bool, path: &str, body: &str) -> Result<Value, String> {
        let url = format!("{}{path}", self.url);
        let r = if put {
            self.agent.put(url)
        } else {
            self.agent.post(url)
        };
        let mut r = r
            .header("authorization", &self.auth)
            .header("content-type", "application/json")
            .send(body)
            .map_err(|e| e.to_string())?;
        let status = r.status();
        let text = r.body_mut().read_to_string().map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!(
                "{status}: {}",
                text.chars().take(300).collect::<String>()
            ));
        }
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    /// Tells the index what the fields are. Evidence is kept but not
    /// indexed: it can hold any field of any source.
    pub fn prepare(&self) -> Result<(), String> {
        let word = json!({"type": "keyword"});
        let t = json!({
            "index_patterns": ["hushwatch-detections-*"],
            "template": {"mappings": {"properties": {
                "@timestamp": {"type": "date"}, "rule": word, "confidence": word, "entity": word,
                "summary": {"type": "text"}, "counted": word, "values": word, "mode": word,
                "observed": {"type": "long"}, "threshold": {"type": "long"}, "window_secs": {"type": "long"},
                "evidence": {"type": "object", "enabled": false}
            }}}
        });
        self.send(
            true,
            "/_index_template/hushwatch-detections",
            &t.to_string(),
        )
        .map(|_| ())
    }

    /// Returns once every detection is stored.
    pub fn write(&self, ds: &[Detection]) -> Result<(), String> {
        let mut body = String::new();
        for d in ds {
            let index = format!("hushwatch-detections-{}", time(d.ts_micros).0);
            body += &json!({"index": {"_index": index, "_id": id(d)}}).to_string();
            body.push('\n');
            body += &document(d).to_string();
            body.push('\n');
        }
        let r = self.send(false, "/_bulk", &body)?;
        if r["errors"] == false {
            return Ok(());
        }
        let first = r["items"]
            .as_array()
            .and_then(|i| i.iter().find_map(|i| i["index"].get("error")));
        Err(format!(
            "not every detection was stored: {}",
            first.unwrap_or(&Value::Null)
        ))
    }

    pub fn status(&self, v: &Value) -> Result<(), String> {
        self.send(true, "/hushwatch-engine-status/_doc/engine", &v.to_string())
            .map(|_| ())
    }
}
