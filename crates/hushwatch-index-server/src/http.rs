//! From an HTTP request to a [`Call`] and from a [`Reply`] back.

use crate::auth::User;
use crate::{App, api, ui};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use hushwatch_index_store::Error;
use hushwatch_index_store::mapping::glob;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Largest request body (OpenSearch's default too).
const MAX_BODY: usize = 100 << 20;

/// A request in the form the API code uses.
pub struct Call {
    pub method: Method,
    /// Decoded path segments.
    pub path: Vec<String>,
    pub query: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub user: User,
    /// The client asked for JSON where the default is text.
    pub json: bool,
    /// It carries a header that only a script of this site can send.
    pub on_purpose: bool,
}

impl Call {
    pub fn admin(&self) -> bool {
        self.user.role.writes()
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.query.get(k).map(String::as_str)
    }

    /// A flag in the URL; present with no value means true.
    pub fn flag(&self, k: &str, default: bool) -> bool {
        self.get(k).map_or(default, |v| v != "false")
    }

    /// The answer has to be a tree: it is filtered or laid out before it is
    /// sent.
    pub fn wants_tree(&self) -> bool {
        self.get("filter_path").is_some() || self.flag("pretty", false)
    }

    pub fn json_body(&self) -> Result<Value, Error> {
        if self.body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&self.body)
            .map_err(|e| Error::parsing(format!("request body is not JSON: {e}")))
    }
}

pub struct Reply {
    pub status: u16,
    pub body: Payload,
}

pub enum Payload {
    Json(Value),
    /// JSON that is already written out.
    Written(Vec<u8>),
    Text(String),
}

impl Reply {
    pub fn ok(v: Value) -> Reply {
        Reply::with(200, v)
    }
    pub fn with(status: u16, v: Value) -> Reply {
        Reply {
            status,
            body: Payload::Json(v),
        }
    }
    pub fn ack() -> Reply {
        Reply::ok(json!({"acknowledged": true}))
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new().fallback(handle).with_state(app)
}

pub fn decode(s: &str, plus: bool) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 2;
            }
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn header<'a>(h: &'a HeaderMap, k: &str) -> Option<&'a str> {
    h.get(k)?.to_str().ok()
}

fn text(status: StatusCode, s: &str) -> Response {
    let mut r = Response::new(Body::from(s.to_string()));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=UTF-8"),
    );
    r
}

/// A browser sends stored passwords along with requests that other sites
/// start. Such a request must not change anything here.
fn cross_site(m: &Method, h: &HeaderMap) -> bool {
    if matches!(*m, Method::GET | Method::HEAD) {
        return false;
    }
    if header(h, "sec-fetch-site").is_some_and(|s| s != "same-origin" && s != "none") {
        return true;
    }
    let host = header(h, "host").unwrap_or("");
    header(h, "origin").is_some_and(|o| o.split_once("://").is_none_or(|(_, o)| o != host))
}

async fn handle(State(app): State<Arc<App>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let h = &parts.headers;
    let opaque = h.get("x-opaque-id").cloned();
    let raw = parts.uri.path().trim_matches('/');
    // Only says that the process answers; for health checks.
    if raw == "_hushwatch/live" {
        let ok = app.store.log_failed().is_none();
        return text(
            if ok {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            if ok {
                "ok\n"
            } else {
                "the log cannot be written\n"
            },
        );
    }
    let Some(user) = app.users.check(header(h, "authorization")).cloned() else {
        // Slows down guessing without holding a thread.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let mut r = text(StatusCode::UNAUTHORIZED, "Unauthorized");
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"hushwatch-index\", charset=\"UTF-8\""),
        );
        return r;
    };
    if cross_site(&parts.method, h) {
        return text(StatusCode::FORBIDDEN, "cross-site request refused");
    }
    let path: Option<Vec<String>> = raw
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| decode(s, false))
        .collect();
    let query: Option<BTreeMap<String, String>> = parts
        .uri
        .query()
        .unwrap_or("")
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((decode(k, true)?, decode(v, true)?))
        })
        .collect();
    let (Some(path), Some(query)) = (path, query) else {
        return finish(
            error(&Error::illegal("the URL is not valid UTF-8")),
            false,
            false,
            opaque,
        );
    };
    let accept = header(h, "accept").unwrap_or("");
    let read = matches!(parts.method, Method::GET | Method::HEAD);
    if read && let Some(r) = ui::serve(&path, accept) {
        return r;
    }
    if header(h, "content-encoding").is_some_and(|e| e != "identity") {
        return finish(
            error(&Error::new(
                415,
                "unsupported_media_type",
                "compressed request bodies are not supported",
            )),
            false,
            false,
            opaque,
        );
    }
    let Ok(body) = to_bytes(body, MAX_BODY).await else {
        return finish(
            error(&Error::new(
                413,
                "content_too_long_exception",
                "the request body is larger than 100 MB or was cut off",
            )),
            false,
            false,
            opaque,
        );
    };
    let head = parts.method == Method::HEAD;
    let on_purpose = header(h, "x-hushwatch") == Some("change")
        && header(h, "content-type").is_some_and(|t| t.starts_with("application/json"));
    let filter = match query.get("filter_path").map(|f| Filter::parse(f)) {
        None => None,
        Some(Ok(f)) => Some(f),
        // Refused before the call is carried out, not after.
        Some(Err(e)) => return finish(error(&e), false, head, opaque),
    };
    let pretty = query.get("pretty").is_some_and(|v| v != "false");
    let call = Call {
        method: if head {
            Method::GET
        } else {
            parts.method.clone()
        },
        path,
        query,
        body: body.into(),
        user,
        json: accept.contains("application/json"),
        on_purpose,
    };
    let Ok(_slot) = app.slots.acquire().await else {
        return text(StatusCode::SERVICE_UNAVAILABLE, "stopping");
    };
    let work = app.clone();
    let reply = tokio::task::spawn_blocking(move || {
        let r = api::route(&work, &call).unwrap_or_else(|e| error(&e));
        // Writing out a large answer takes a while, and so does freeing it:
        // the few threads that serve connections must not do that.
        written(
            match (r.body, filter) {
                (Payload::Json(v), Some(f)) if r.status < 400 => Reply::with(r.status, f.apply(v)),
                (body, _) => Reply { body, ..r },
            },
            pretty,
        )
    })
    .await;
    let reply = reply.unwrap_or_else(|_| {
        error(&Error::internal(
            "the request failed inside the server; see its log",
        ))
    });
    finish(reply, pretty, head, opaque)
}

fn error(e: &Error) -> Reply {
    Reply::with(e.status, e.body())
}

/// The same reply with its JSON written out.
fn written(r: Reply, pretty: bool) -> Reply {
    let body = match r.body {
        Payload::Json(v) if pretty => Payload::Written(format!("{v:#}\n").into_bytes()),
        Payload::Json(v) => Payload::Written(v.to_string().into_bytes()),
        b => b,
    };
    Reply { body, ..r }
}

fn finish(r: Reply, pretty: bool, head: bool, opaque: Option<HeaderValue>) -> Response {
    const JSON: &str = "application/json; charset=UTF-8";
    let r = written(r, pretty);
    let (kind, body) = match r.body {
        Payload::Text(s) => ("text/plain; charset=UTF-8", s.into_bytes()),
        Payload::Written(b) => (JSON, b),
        Payload::Json(v) => (JSON, v.to_string().into_bytes()),
    };
    let n = body.len();
    let mut out = Response::new(if head {
        Body::empty()
    } else {
        Body::from(body)
    });
    *out.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = out.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if head {
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(n));
    }
    if let Some(o) = opaque {
        h.insert("x-opaque-id", o);
    }
    out
}

/// `filter_path`: dotted patterns with `*` (one level) and `**` (any number
/// of levels); a pattern that starts with `-` leaves out what it names.
///
/// The places reached in the patterns are kept as a set, so the work at each
/// value is bounded by the number of pattern parts, however they repeat.
struct Filter {
    keep: Vec<Vec<String>>,
    cut: Vec<Vec<String>>,
}

/// Most parts in all patterns together. The dashboard sends fewer than ten.
const MAX_FILTER_PARTS: usize = 256;

/// Places in the patterns: which pattern, and the part to match next.
type Places = Vec<(usize, usize)>;

impl Filter {
    fn parse(spec: &str) -> Result<Filter, Error> {
        let mut f = Filter {
            keep: vec![],
            cut: vec![],
        };
        let mut n = 0;
        for s in spec.split(',').filter(|s| !s.is_empty()) {
            let (list, s) = match s.strip_prefix('-') {
                Some(s) => (&mut f.cut, s),
                None => (&mut f.keep, s),
            };
            let mut parts: Vec<String> = Vec::new();
            for p in s.split('.') {
                n += 1;
                if n > MAX_FILTER_PARTS {
                    return Err(Error::illegal(format!(
                        "[filter_path] has more than {MAX_FILTER_PARTS} parts"
                    )));
                }
                // Several `**` in a row mean the same as one.
                if p != "**" || parts.last().is_none_or(|l| l != "**") {
                    parts.push(p.into());
                }
            }
            list.push(parts);
        }
        Ok(f)
    }

    fn apply(&self, v: Value) -> Value {
        let start = |l: &[Vec<String>]| -> Places { (0..l.len()).map(|i| (i, 0)).collect() };
        let mut v = if self.keep.is_empty() {
            v
        } else {
            keep(v, &self.keep, &start(&self.keep)).unwrap_or_else(|| json!({}))
        };
        if !self.cut.is_empty() {
            cut(&mut v, &self.cut, &start(&self.cut));
        }
        v
    }
}

/// The places after going down to `key`, or nothing if a pattern ends there.
fn step(pats: &[Vec<String>], at: &Places, key: &str) -> Option<Places> {
    let mut next = Places::new();
    for &(p, i) in at {
        let part = &pats[p][i];
        let any = part == "**";
        if any {
            next.push((p, i));
        }
        let i = i + usize::from(any);
        match pats[p].get(i) {
            None => return None,
            Some(q) if glob(q, key) => {
                if i + 1 == pats[p].len() {
                    return None;
                }
                next.push((p, i + 1));
            }
            Some(_) => {}
        }
    }
    next.sort_unstable();
    next.dedup();
    Some(next)
}

fn keep(v: Value, pats: &[Vec<String>], at: &Places) -> Option<Value> {
    match v {
        Value::Object(o) => {
            let part = o.into_iter().filter_map(|(k, x)| {
                let x = match step(pats, at, &k) {
                    None => Some(x),
                    Some(n) if n.is_empty() => None,
                    Some(n) => keep(x, pats, &n),
                };
                Some((k, x?))
            });
            let m: Map<String, Value> = part.collect();
            (!m.is_empty()).then_some(Value::Object(m))
        }
        Value::Array(a) => {
            let l: Vec<Value> = a.into_iter().filter_map(|x| keep(x, pats, at)).collect();
            (!l.is_empty()).then_some(Value::Array(l))
        }
        _ => None,
    }
}

fn cut(v: &mut Value, pats: &[Vec<String>], at: &Places) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(|x| cut(x, pats, at)),
        Value::Object(o) => o.retain(|k, x| match step(pats, at, k) {
            None => false,
            Some(n) => {
                if !n.is_empty() {
                    cut(x, pats, &n);
                }
                true
            }
        }),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_paths() {
        let filter_path = |v: &Value, f: &str| Filter::parse(f).unwrap().apply(v.clone());
        let v = json!({"nodes": {"a": {"version": "1", "ip": "x", "http": {"p": 1}}}, "z": 1});
        assert_eq!(
            filter_path(&v, "nodes.*.version,nodes.*.http.p"),
            json!({"nodes": {"a": {"version": "1", "http": {"p": 1}}}})
        );
        assert_eq!(
            filter_path(&v, "**.p"),
            json!({"nodes": {"a": {"http": {"p": 1}}}})
        );
        assert_eq!(filter_path(&v, "-nodes"), json!({"z": 1}));
        assert_eq!(filter_path(&v, "nope"), json!({}));
        assert_eq!(filter_path(&v, "**"), v);
        assert_eq!(filter_path(&v, "nodes.**"), json!({"nodes": v["nodes"]}));
        assert_eq!(filter_path(&v, "**.**.http.**.p"), filter_path(&v, "**.p"));
        assert_eq!(
            filter_path(&v, "nodes,-**.http,-**.ip"),
            json!({"nodes": {"a": {"version": "1"}}})
        );
        assert!(Filter::parse(&["a"; 257].join(".")).is_err());
    }

    #[test]
    fn urls() {
        assert_eq!(decode("a%2Fb+c%C3%A9", true).as_deref(), Some("a/b cé"));
        assert_eq!(decode("a+b", false).as_deref(), Some("a+b"));
        assert!(decode("%zz", false).is_none() && decode("%ff", false).is_none());
    }

    #[test]
    fn other_sites_cannot_write() {
        let h = |l: &[(&'static str, &'static str)]| {
            let mut m = HeaderMap::new();
            l.iter().for_each(|(k, v)| {
                m.insert(*k, HeaderValue::from_static(v));
            });
            m
        };
        assert!(cross_site(
            &Method::POST,
            &h(&[("sec-fetch-site", "cross-site")])
        ));
        assert!(cross_site(
            &Method::DELETE,
            &h(&[
                ("origin", "https://evil.example"),
                ("host", "localhost:9200")
            ])
        ));
        assert!(!cross_site(
            &Method::POST,
            &h(&[
                ("origin", "http://localhost:9200"),
                ("host", "localhost:9200")
            ])
        ));
        assert!(!cross_site(&Method::POST, &h(&[])));
        assert!(!cross_site(
            &Method::GET,
            &h(&[("sec-fetch-site", "cross-site")])
        ));
    }
}
