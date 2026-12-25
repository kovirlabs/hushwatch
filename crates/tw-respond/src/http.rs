//! Requests over HTTP, each over within a few seconds.

use crate::pin::Pinned;
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use ureq::http::{Method, Request};
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{Connector, TcpConnector};

/// No request takes longer, whatever the other side does.
pub const PATIENCE: Duration = Duration::from_secs(5);
/// Longest answer, in bytes.
const MOST: u64 = 8 << 20;

pub struct Http {
    agent: ureq::Agent,
    url: String,
}

/// How to know that the other side is the right one.
#[derive(Clone, Copy)]
pub enum Trust<'a> {
    /// Encryption is not needed: the service is this machine itself.
    Here,
    /// Not encrypted, and also to another machine.
    Plain,
    /// Its certificate is signed by the one in this file.
    SignedBy(&'a Path),
    /// Its certificate is the one in this file.
    Is(&'a Path),
}

impl<'a> Trust<'a> {
    pub fn of(
        ca: Option<&'a Path>,
        own: Option<&'a Path>,
        plain: bool,
    ) -> Result<Trust<'a>, String> {
        match (ca, own, plain) {
            (None, None, false) => Ok(Trust::Here),
            (None, None, true) => Ok(Trust::Plain),
            (Some(p), None, false) => Ok(Trust::SignedBy(p)),
            (None, Some(p), false) => Ok(Trust::Is(p)),
            _ => Err("set only one of ca_file, certificate_file and plain_http".into()),
        }
    }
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
pub(crate) fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn certificates(p: &Path) -> Result<Vec<Certificate<'static>>, String> {
    let pem = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let one = |i| match i {
        Ok(PemItem::Certificate(c)) => Some(c),
        _ => None,
    };
    let all: Vec<_> = parse_pem(&pem).filter_map(one).collect();
    if all.is_empty() {
        return Err(format!("{} holds no certificate", p.display()));
    }
    Ok(all)
}

impl Http {
    pub fn new(url: &str, trust: Trust) -> Result<Http, String> {
        let url = url.trim_end_matches('/').to_string();
        let mut c = ureq::Agent::config_builder()
            .timeout_global(Some(PATIENCE))
            .http_status_as_error(false)
            // A redirect would send the key to somebody else.
            .max_redirects(0)
            // And so would a proxy named in the environment.
            .proxy(None);
        let agent = match trust {
            Trust::SignedBy(p) if url.starts_with("https://") => {
                let tls = TlsConfig::builder()
                    .root_certs(RootCerts::new_with_certs(&certificates(p)?))
                    .unversioned_rustls_crypto_provider(Arc::new(provider()))
                    .build();
                c = c.tls_config(tls);
                c.build().into()
            }
            Trust::Is(p) if url.starts_with("https://") => {
                // The first one in the file is the service's own.
                let pinned = Pinned::new(certificates(p)?[0].der(), provider())?;
                let connector = ().chain(TcpConnector::default()).chain(pinned);
                ureq::Agent::with_parts(c.build(), connector, DefaultResolver::default())
            }
            Trust::Here if here(&url) => c.build().into(),
            Trust::Plain if url.starts_with("http://") => c.build().into(),
            _ => {
                return Err(format!(
                    "{url}: needs https and ca_file or certificate_file, or http on this machine"
                ));
            }
        };
        Ok(Http { agent, url })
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
        let ok = |u: &str| Http::new(u, Trust::Here).is_ok();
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
        assert!(Http::new("http://crowdsec:8080", Trust::Plain).is_ok());
    }
}
