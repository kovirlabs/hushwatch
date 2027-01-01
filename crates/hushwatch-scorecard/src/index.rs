//! What is asked of hushwatch-index. Only reading: there is no call here that
//! could change anything, and the user it signs in with should not be able to either.

use base64::Engine as _;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tw_event::clean;
use ureq::tls::{PemItem, RootCerts, TlsConfig, parse_pem};

/// Most bytes of an answer. A page of reports with all their evidence is far less.
const ANSWER: u64 = 64 << 20;
/// Reports asked for at once, and most in all.
const PAGE: usize = 100;
/// The index gives no more to one search.
pub const MOST: usize = 10_000;

#[derive(Clone, Debug)]
pub struct Access {
    pub url: String,
    pub user: String,
    pub password_file: PathBuf,
    pub ca_file: PathBuf,
    pub timeout: Duration,
}

pub struct Index {
    agent: ureq::Agent,
    url: String,
    auth: String,
}

/// All documents of a search, or as many as could be had.
#[derive(Debug, Default)]
pub struct Found {
    pub hits: Vec<Value>,
    /// Nothing is missing.
    pub whole: bool,
}

// `ring` is chosen for its licence, as in the engine.
#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Whether the password would leave this machine in the clear.
fn unsafe_url(url: &str) -> bool {
    let plain = ["http://127.0.0.1:", "http://[::1]:"];
    let rest = plain.iter().find_map(|p| url.strip_prefix(p));
    // Nothing but a port may follow: `http://127.0.0.1:1@example.com` goes elsewhere.
    let local = rest.is_some_and(|p| p.trim_end_matches('/').parse::<u16>().is_ok());
    !(url.starts_with("https://") || local)
}

/// What is said if the index refuses this user.
pub const REFUSED: &str = "this user may not read that";

impl Index {
    pub fn new(a: &Access) -> Result<Index, String> {
        let read = |p: &PathBuf| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
        if unsafe_url(&a.url) {
            return Err("the address of the index must begin with https://".into());
        }
        if a.url.contains('@') {
            return Err("no name or password in the address of the index".into());
        }
        let password =
            String::from_utf8(read(&a.password_file)?).map_err(|_| "the password is not UTF-8")?;
        let cas: Vec<_> = parse_pem(&read(&a.ca_file)?)
            .filter_map(|i| match i {
                Ok(PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect();
        if cas.is_empty() {
            return Err(format!("{} holds no certificate", a.ca_file.display()));
        }
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&cas))
            .unversioned_rustls_crypto_provider(Arc::new(provider()))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(a.timeout))
            .http_status_as_error(false)
            // The password is for this one only.
            .max_redirects(0)
            .proxy(None)
            .build()
            .into();
        let auth = format!("{}:{}", a.user, password.trim_end());
        let auth = base64::engine::general_purpose::STANDARD.encode(auth);
        Ok(Index {
            agent,
            url: a.url.trim_end_matches('/').into(),
            auth: format!("Basic {auth}"),
        })
    }

    fn answer(
        r: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Option<Value>, String> {
        let mut r = r.map_err(|e| clean(&e.to_string(), 200))?;
        let status = r.status().as_u16();
        let text = r.body_mut().with_config().limit(ANSWER).read_to_string();
        match status {
            200 => {
                let text = text.map_err(|e| clean(&e.to_string(), 200))?;
                let v = serde_json::from_str(&text);
                v.map(Some).map_err(|_| "the answer makes no sense".into())
            }
            404 => Ok(None),
            401 => Err("the user or the password is wrong".into()),
            403 => Err(REFUSED.into()),
            s => Err(format!("the index answered with status {s}")),
        }
    }

    /// `None` if there is no such thing.
    pub fn get(&self, path: &str) -> Result<Option<Value>, String> {
        let r = self.agent.get(format!("{}{path}", self.url));
        Self::answer(r.header("authorization", &self.auth).call())
    }

    pub fn search(&self, index: &str, body: &Value) -> Result<Value, String> {
        let r = self.agent.post(format!("{}/{index}/_search", self.url));
        let r = r
            .header("authorization", &self.auth)
            .header("content-type", "application/json")
            .send(body.to_string());
        // Without any index of this name there is nothing to find.
        let v = Self::answer(r)?
            .unwrap_or_else(|| json!({"hits": {"total": {"value": 0}, "hits": []}}));
        if !v["hits"]["hits"].is_array() {
            return Err("the answer makes no sense".into());
        }
        Ok(v)
    }

    /// Everything that `query` finds, by time.
    pub fn all(&self, index: &str, query: &Value, source: &Value) -> Result<Found, String> {
        // Something can be stored between two pages and move the others.
        for _ in 0..3 {
            let mut f = Found::default();
            let mut ids = std::collections::HashSet::new();
            let mut total = 0;
            while f.hits.len() < MOST {
                let page = if *source == json!(false) { MOST } else { PAGE };
                let v = self.search(
                    index,
                    &json!({"query": query, "_source": source, "track_total_hits": true,
                        "sort": [{"@timestamp": "asc"}], "from": f.hits.len(),
                        "size": page.min(MOST - f.hits.len())}),
                )?;
                total = v["hits"]["total"]["value"].as_u64().unwrap_or(u64::MAX);
                let hits = v["hits"]["hits"].as_array().cloned().unwrap_or_default();
                if hits.is_empty() {
                    break;
                }
                for h in &hits {
                    ids.insert((h["_index"].to_string(), h["_id"].to_string()));
                }
                f.hits.extend(hits);
                if f.hits.len() as u64 >= total {
                    break;
                }
            }
            f.whole = f.hits.len() as u64 == total && ids.len() == f.hits.len();
            if f.whole || total > MOST as u64 {
                return Ok(f);
            }
        }
        Err("the reports changed while they were read; try again".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_do_not_go_out_in_the_clear() {
        for u in [
            "https://hushwatch-index:9200",
            "http://127.0.0.1:9200",
            "http://[::1]:9200/",
        ] {
            assert!(!unsafe_url(u), "{u}");
        }
        for u in [
            "http://192.0.2.1:9200",
            "http://127.0.0.1:1@example.com",
            "http://127.0.0.1.example.com:80",
            "http://localhost:9200",
            "ftp://x",
            "",
        ] {
            assert!(unsafe_url(u), "{u}");
        }
    }
}
