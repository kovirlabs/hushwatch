//! HTTPS client for both systems.

use crate::docker::{Container, Res};
use base64::Engine as _;
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};
use ureq::tls::{PemItem, RootCerts, TlsConfig, parse_pem};

#[derive(Clone)]
pub struct Client {
    agent: ureq::Agent,
    url: String,
    auth: String,
}

// `ring` is chosen for its licence, as in the index server.
#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

impl Client {
    pub fn new(c: &Container) -> Res<Client> {
        let pem = std::fs::read(&c.ca).map_err(|e| e.to_string())?;
        let cas: Vec<_> = parse_pem(&pem)
            .filter_map(|i| match i {
                Ok(PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect();
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&cas))
            .unversioned_rustls_crypto_provider(Arc::new(provider()))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(300)))
            .http_status_as_error(false)
            .max_idle_connections_per_host(32)
            .build()
            .into();
        let auth =
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", c.auth.0, c.auth.1));
        Ok(Client {
            agent,
            url: c.url.clone(),
            auth: format!("Basic {auth}"),
        })
    }

    /// The answer as text, and how long it took to have all of it.
    pub fn raw(&self, method: &str, path: &str, body: &str) -> Res<(String, Duration)> {
        let r = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.url))
            .header("authorization", &self.auth)
            .header("content-type", "application/json")
            .body(body)
            .map_err(|e| e.to_string())?;
        let t = Instant::now();
        let mut a = self.agent.run(r).map_err(|e| e.to_string())?;
        let status = a.status();
        let text = a
            .body_mut()
            .with_config()
            .limit(1 << 30)
            .read_to_string()
            .map_err(|e| e.to_string())?;
        let took = t.elapsed();
        if !status.is_success() {
            return Err(format!(
                "{method} {path}: {status} {}",
                text.chars().take(400).collect::<String>()
            ));
        }
        Ok((text, took))
    }

    pub fn json(&self, method: &str, path: &str, body: &str) -> Res<Value> {
        serde_json::from_str(&self.raw(method, path, body)?.0).map_err(|e| e.to_string())
    }

    /// Fails unless every document was stored.
    pub fn bulk(&self, body: &str) -> Res<()> {
        let (t, _) = self.raw("POST", "/_bulk", body)?;
        // Looking at the start is enough and costs the same for both.
        if t.chars()
            .take(200)
            .collect::<String>()
            .contains("\"errors\":false")
        {
            return Ok(());
        }
        Err(format!(
            "a bulk write failed: {}",
            t.chars().take(600).collect::<String>()
        ))
    }

    /// Waits until `path` answers.
    pub fn wait(
        &self,
        path: &str,
        body: &str,
        max: Duration,
        good: impl Fn(&Value) -> bool,
    ) -> Res<Duration> {
        let t = Instant::now();
        loop {
            let last = match self.json(if body.is_empty() { "GET" } else { "POST" }, path, body) {
                Ok(v) if good(&v) => return Ok(t.elapsed()),
                Ok(v) => v.to_string(),
                Err(e) => e,
            };
            if t.elapsed() > max {
                return Err(format!("no right answer after {} s: {last}", max.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
