//! One question to a source, and its answer.

use crate::Settings;
use rustls::crypto::CryptoProvider;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use ureq::http::header::{
    CONTENT_ENCODING, CONTENT_LENGTH, DATE, ETAG, HeaderName, IF_MODIFIED_SINCE, IF_NONE_MATCH,
    LAST_MODIFIED, LOCATION, RETRY_AFTER, TRANSFER_ENCODING,
};
use ureq::http::{Response, Uri};
use ureq::tls::{PemItem, RootCerts, TlsConfig, parse_pem};
use ureq::{Agent, Body, Error, Proxy};

const AGENT: &str = concat!("hushwatch-lists/", env!("CARGO_PKG_VERSION"));
/// Times that a source can send on to another page of its own.
const HOPS: usize = 3;
/// Largest file of certificates.
const CERTIFICATES: u64 = 16 << 20;

/// Why there is no list. Without the address, which could hold a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub text: String,
    /// The number of the answer, if there was one.
    pub status: Option<u16>,
    /// The source does not want to be asked like this, and somebody has to look into it.
    pub refused: bool,
    /// How long the source wants to be left alone.
    pub wait: Option<Duration>,
}

impl Problem {
    fn new(text: impl Into<String>) -> Problem {
        Problem {
            text: text.into(),
            status: None,
            refused: false,
            wait: None,
        }
    }

    /// Asking again soon does not help. Microseconds.
    pub(crate) fn least_pause(&self) -> i64 {
        let hours = match self.status {
            Some(429) => 6,
            _ => 24,
        };
        hours * crate::HOUR
    }
}

pub enum Got {
    List {
        body: Vec<u8>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    NotModified,
}

pub struct Client {
    agent: Agent,
    max: usize,
    patience: Duration,
}

// `ring` is chosen for its licence; see the index server's `main.rs`.
#[allow(deprecated)]
fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

impl Client {
    pub fn new(set: &Settings) -> Result<Client, String> {
        for s in &set.sources {
            let a = Uri::try_from(&s.address);
            if !a.is_ok_and(|a| a.scheme_str() == Some("https") && a.host().is_some()) {
                return Err(format!(
                    "the address of {} does not begin with https://",
                    s.name
                ));
            }
        }
        let p = &set.ca_file;
        let says = |e: std::io::Error| format!("{}: {e}", p.display());
        let mut pem = vec![];
        let f = std::fs::File::open(p).map_err(says)?;
        f.take(CERTIFICATES).read_to_end(&mut pem).map_err(says)?;
        let all = parse_pem(&pem).filter_map(|i| match i {
            Ok(PemItem::Certificate(c)) => Some(c),
            _ => None,
        });
        let all: Vec<_> = all.collect();
        if all.is_empty() {
            return Err(format!("{} holds no certificate", p.display()));
        }
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&all))
            .unversioned_rustls_crypto_provider(Arc::new(provider()))
            .build();
        // What is wrong with it is not said in full: it may hold a password.
        let proxy = set.proxy.as_deref().map(Proxy::new).transpose();
        let proxy = proxy.map_err(|_| "the proxy is not of the form http://HOST:PORT")?;
        let agent = Agent::config_builder()
            .tls_config(tls)
            .https_only(true)
            .proxy(proxy)
            .user_agent(AGENT)
            // It is not unpacked here, so there is nothing small that becomes huge.
            .accept_encoding("identity")
            .http_status_as_error(false)
            // Where it may go on to is decided here.
            .max_redirects(0)
            .max_redirects_will_error(false)
            .max_idle_connections(0)
            .timeout_connect(Some(Duration::from_secs(30)))
            .build();
        Ok(Client {
            agent: agent.into(),
            max: set.max_bytes,
            patience: set.patience,
        })
    }

    /// Asks for what is at `address`. The other two are what the source called the version
    /// that is here already.
    pub fn get(
        &self,
        address: &str,
        etag: Option<&str>,
        last_modified: Option<&str>,
    ) -> Result<Got, Problem> {
        let end = Instant::now() + self.patience;
        let first = Uri::try_from(address).map_err(|_| Problem::new("its address is wrong"))?;
        let mut at = first.clone();
        for _ in 0..=HOPS {
            let left = end.saturating_duration_since(Instant::now());
            let mut q = self.agent.get(at.clone());
            if let Some(e) = etag {
                q = q.header(IF_NONE_MATCH, e);
            }
            if let Some(t) = last_modified {
                q = q.header(IF_MODIFIED_SINCE, t);
            }
            // At least a little: none at all would be for ever.
            let left = left.max(Duration::from_millis(1));
            let q = q.config().timeout_global(Some(left)).build();
            let r = q.call().map_err(|e| said(&e))?;
            if !matches!(r.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                return self.answer(r, etag.is_some() || last_modified.is_some());
            }
            at = next(&first, &r)?;
        }
        Err(Problem::new("it sends from one page to the next"))
    }

    fn answer(&self, mut r: Response<Body>, asked_for_newer: bool) -> Result<Got, Problem> {
        let status = r.status().as_u16();
        let headers = r.headers().clone();
        let text = |n: HeaderName| {
            let v = headers.get(n)?.to_str().ok()?;
            Some(v.trim().to_string())
        };
        let wait = text(RETRY_AFTER).and_then(|s| wait(&s, text(DATE).as_deref()));
        let bad = |t: String| Problem {
            status: Some(status),
            wait,
            refused: matches!(status, 401 | 403 | 410 | 429),
            ..Problem::new(t)
        };
        match status {
            200 => {}
            304 if asked_for_newer => return Ok(Got::NotModified),
            _ => {
                let why = match status {
                    401 | 403 => ": it does not let this program in",
                    410 => ": there is no such list any more",
                    429 => ": it was asked too often",
                    _ => "",
                };
                return Err(bad(format!("the server answered {status}{why}")));
            }
        }
        if text(CONTENT_ENCODING).is_some_and(|e| !e.eq_ignore_ascii_case("identity")) {
            return Err(bad("the answer is packed, which was not asked for".into()));
        }
        let (etag, last_modified) = (text(ETAG), text(LAST_MODIFIED));
        let says = r.body().content_length();
        if says.is_some_and(|n| n > self.max as u64) {
            return Err(bad(self.too_large()));
        }
        // The library takes any end of the connection for the end of such an answer, also
        // one that somebody on the way has made.
        let chunked = text(TRANSFER_ENCODING).is_some_and(|t| t.eq_ignore_ascii_case("chunked"));
        if !chunked && text(CONTENT_LENGTH).is_none() {
            return Err(bad(
                "the answer does not say how long it is, so it could be cut short".into(),
            ));
        }
        let mut body = vec![];
        let from = r.body_mut().as_reader();
        let read = from.take(self.max as u64 + 1).read_to_end(&mut body);
        if let Err(e) = read {
            let e = Error::from(e);
            return Err(match e {
                Error::Timeout(_) => bad(said(&e).text),
                _ => bad("the answer ended too early".into()),
            });
        }
        if body.len() > self.max {
            return Err(bad(self.too_large()));
        }
        if says.is_some_and(|n| n != body.len() as u64) {
            return Err(bad("the answer is not as long as it says".into()));
        }
        Ok(Got::List {
            body,
            etag,
            last_modified,
        })
    }

    fn too_large(&self) -> String {
        format!("the answer is larger than {} bytes", self.max)
    }
}

/// What `Retry-After` says: seconds, or a date. That is held against the date of the same
/// answer, because the clock here may be wrong.
fn wait(after: &str, date: Option<&str>) -> Option<Duration> {
    if let Ok(n) = after.parse() {
        return Some(Duration::from_secs(n));
    }
    let until = httpdate::parse_http_date(after).ok()?;
    let now = date.and_then(|d| httpdate::parse_http_date(d).ok());
    until
        .duration_since(now.unwrap_or_else(SystemTime::now))
        .ok()
}

/// Where a source sends on to. Only to itself: with another host, nobody checked its terms or
/// who it is, and a key would go there.
fn next(first: &Uri, r: &Response<Body>) -> Result<Uri, Problem> {
    let bad = |t: &str| Problem {
        status: Some(r.status().as_u16()),
        ..Problem::new(t)
    };
    let odd = || bad("it sends to a page whose address cannot be read");
    let to = r.headers().get(LOCATION).and_then(|l| l.to_str().ok());
    let to = to.ok_or_else(odd)?;
    let whole = match to.starts_with('/') && !to.starts_with("//") {
        true => format!(
            "https://{}{to}",
            first.authority().map_or("", |a| a.as_str())
        ),
        false => to.into(),
    };
    let to = Uri::try_from(whole).map_err(|_| odd())?;
    let port = |u: &Uri| u.port_u16().unwrap_or(443);
    let host = |u: &Uri| u.host().map(str::to_ascii_lowercase);
    if to.scheme_str() != Some("https") {
        return Err(bad("it sends to a page without HTTPS or on another host"));
    }
    if host(&to).is_none() || host(&to) != host(first) || port(&to) != port(first) {
        return Err(bad("it sends to another host"));
    }
    Ok(to)
}

/// What went wrong, in words of our own: those of the library can hold the address.
fn said(e: &Error) -> Problem {
    use std::io::ErrorKind;
    let tls = "no safe connection: the certificate is not good, or the clock or the file with the authorities is wrong";
    Problem::new(match e {
        Error::Timeout(_) => "no whole answer in time",
        Error::HostNotFound => "the name of its server was not found",
        Error::ConnectProxyFailed(_) => "the proxy does not let it through",
        Error::Tls(_) | Error::Rustls(_) => tls,
        Error::Io(e) => match e.kind() {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => "no whole answer in time",
            ErrorKind::InvalidData => tls,
            ErrorKind::ConnectionRefused => "its server takes no connection",
            _ => "it could not be reached, or the connection broke",
        },
        Error::Protocol(_) | Error::Http(_) | Error::LargeResponseHeader(..) => {
            "the answer cannot be understood"
        }
        _ => "it could not be asked",
    })
}
