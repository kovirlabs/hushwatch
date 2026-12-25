//! Requests over HTTP, each over within a few seconds.

use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use ureq::http::{Method, Request};
use ureq::tls::{PemItem, RootCerts, TlsConfig, parse_pem};

/// No request takes longer, whatever the other side does.
pub const PATIENCE: Duration = Duration::from_secs(5);
/// Longest answer, in bytes.
const MOST: u64 = 8 << 20;

pub struct Http {
    agent: ureq::Agent,
    url: String,
}

/// Whether the address of a service is this machine itself.
fn here(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    let (name, port) = host.rsplit_once(':').unwrap_or((host, "80"));
    ["127.0.0.1", "[::1]", "localhost"].contains(&name) && port.parse::<u16>().is_ok()
}

// `ring` is chosen for its licence, as in the engine.
#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

impl Http {
    /// `plain`: also without encryption to another machine.
    pub fn new(url: &str, ca: Option<&Path>, plain: bool) -> Result<Http, String> {
        let url = url.trim_end_matches('/').to_string();
        let mut c = ureq::Agent::config_builder()
            .timeout_global(Some(PATIENCE))
            .http_status_as_error(false)
            // A redirect would send the key to somebody else.
            .max_redirects(0)
            // And so would a proxy named in the environment.
            .proxy(None);
        if url.starts_with("https://") {
            let p = ca.ok_or("https needs ca_file, the certificate to trust")?;
            let pem = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
            let cas: Vec<_> = parse_pem(&pem)
                .filter_map(|i| match i {
                    Ok(PemItem::Certificate(c)) => Some(c),
                    _ => None,
                })
                .collect();
            if cas.is_empty() {
                return Err(format!("{} holds no certificate", p.display()));
            }
            let ring = Arc::new(provider());
            let tls = TlsConfig::builder()
                .root_certs(RootCerts::new_with_certs(&cas))
                .unversioned_rustls_crypto_provider(ring)
                .build();
            c = c.tls_config(tls);
        } else if !(here(&url) || plain && url.starts_with("http://")) {
            return Err(format!("{url}: only https, or http on this machine"));
        }
        Ok(Http {
            agent: c.build().into(),
            url,
        })
    }

    /// The status and what was answered; not JSON is `null`.
    pub fn ask(
        &self,
        method: Method,
        path: &str,
        header: Option<(&str, &str)>,
        body: Option<&Value>,
    ) -> Result<(u16, Value), String> {
        let what = format!("{method} {path}");
        let named = |e: String| format!("{what}: {e}");
        let mut r = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.url))
            .header("user-agent", "tw-respond/1")
            .header("accept", "application/json");
        if let Some((k, v)) = header {
            r = r.header(k, v);
        }
        let text = body.map(Value::to_string);
        let r = match text {
            Some(t) => {
                let r = r.header("content-type", "application/json").body(t);
                self.agent.run(r.map_err(|e| named(e.to_string()))?)
            }
            None => self
                .agent
                .run(r.body(()).map_err(|e| named(e.to_string()))?),
        };
        let mut r = r.map_err(|e| named(e.to_string()))?;
        let text = r.body_mut().with_config().limit(MOST).read_to_string();
        let text = text.map_err(|e| named(e.to_string()))?;
        let v = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok((r.status().as_u16(), v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_do_not_travel_in_the_open() {
        let ok = |u: &str| Http::new(u, None, false).is_ok();
        for u in [
            "http://127.0.0.1:8080",
            "http://localhost:1/x",
            "http://[::1]:5",
        ] {
            assert!(ok(u), "{u}");
        }
        for u in [
            "http://10.0.0.1",
            "http://localhost.example.com:80",
            "http://127.0.0.1@example.com/",
            "http://127.0.0.1:80@example.com/",
            "https://10.0.0.1",
            "ftp://127.0.0.1",
            "",
        ] {
            assert!(!ok(u), "{u}");
        }
        assert!(Http::new("http://crowdsec:8080", None, true).is_ok());
    }
}
