//! From an HTTP request to a [`Call`] and from a [`Reply`] back.

use crate::auth::{Role, User};
use crate::{App, api, ui};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use hushwatch_index_store::Error;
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
}

impl Call {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.query.get(k).map(String::as_str)
    }

    /// A flag in the URL; present with no value means true.
    pub fn flag(&self, k: &str, default: bool) -> bool {
        self.get(k).map_or(default, |v| v != "false")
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

/// What a user who may only search can call.
fn reader_may(m: &Method, path: &[String]) -> bool {
    match *m {
        Method::GET | Method::HEAD => !path
            .iter()
            .any(|p| p == "_refresh" || p == "_flush" || p == "_forcemerge"),
        Method::POST => matches!(
            path.last().map(String::as_str),
            Some(
                "_search" | "_msearch" | "_count" | "_mget" | "_field_caps" | "_analyze" | "scroll"
            )
        ),
        _ => false,
    }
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
            None,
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
    if user.role == Role::Reader && !reader_may(&parts.method, &path) {
        let e = Error::new(
            403,
            "security_exception",
            format!(
                "no permissions for this request and User [name={}, backend_roles=[reader], requestedTenant=null]",
                user.name
            ),
        );
        return finish(error(&e), None, false, false, opaque);
    }
    if header(h, "content-encoding").is_some_and(|e| e != "identity") {
        return finish(
            error(&Error::new(
                415,
                "unsupported_media_type",
                "compressed request bodies are not supported",
            )),
            None,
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
            None,
            false,
            false,
            opaque,
        );
    };
    let head = parts.method == Method::HEAD;
    let filter = query.get("filter_path").cloned();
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
    };
    let Ok(_slot) = app.slots.acquire().await else {
        return text(StatusCode::SERVICE_UNAVAILABLE, "stopping");
    };
    let work = app.clone();
    let reply = tokio::task::spawn_blocking(move || api::route(&work, &call)).await;
    let reply = match reply {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => error(&e),
        Err(_) => error(&Error::internal(
            "the request failed inside the server; see its log",
        )),
    };
    finish(reply, filter, pretty, head, opaque)
}

fn error(e: &Error) -> Reply {
    Reply::with(e.status, e.body())
}

fn finish(
    r: Reply,
    filter: Option<String>,
    pretty: bool,
    head: bool,
    opaque: Option<HeaderValue>,
) -> Response {
    let (kind, body) = match r.body {
        Payload::Text(s) => ("text/plain; charset=UTF-8", s),
        Payload::Json(v) => {
            let v = match &filter {
                Some(f) if r.status < 400 => filter_path(&v, f),
                _ => v,
            };
            let s = if pretty {
                format!("{v:#}\n")
            } else {
                v.to_string()
            };
            ("application/json; charset=UTF-8", s)
        }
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

/// `filter_path`: dotted patterns with `*` (one level) and `**` (any).
fn filter_path(v: &Value, spec: &str) -> Value {
    let (no, yes): (Vec<&str>, Vec<&str>) = spec
        .split(',')
        .filter(|s| !s.is_empty())
        .partition(|s| s.starts_with('-'));
    let split = |l: Vec<&str>| -> Vec<Vec<String>> {
        l.iter()
            .map(|p| {
                p.trim_start_matches('-')
                    .split('.')
                    .map(Into::into)
                    .collect()
            })
            .collect()
    };
    let mut out = if yes.is_empty() {
        Some(v.clone())
    } else {
        keep(v, &split(yes))
    };
    for p in split(no) {
        if let Some(o) = &mut out {
            cut(o, &p);
        }
    }
    out.unwrap_or_else(|| json!({}))
}

fn keep(v: &Value, pats: &[Vec<String>]) -> Option<Value> {
    if pats.iter().any(|p| p.is_empty()) {
        return Some(v.clone());
    }
    match v {
        Value::Object(o) => {
            let mut m = Map::new();
            for (k, x) in o {
                let mut next = Vec::new();
                for p in pats {
                    if p[0] == "**" {
                        next.push(p.clone());
                        if p.get(1)
                            .is_some_and(|q| hushwatch_index_store::mapping::glob(q, k))
                        {
                            next.push(p[2..].to_vec());
                        }
                    } else if hushwatch_index_store::mapping::glob(&p[0], k) {
                        next.push(p[1..].to_vec());
                    }
                }
                if !next.is_empty()
                    && let Some(x) = keep(x, &next)
                {
                    m.insert(k.clone(), x);
                }
            }
            (!m.is_empty()).then_some(Value::Object(m))
        }
        Value::Array(a) => {
            let l: Vec<Value> = a.iter().filter_map(|x| keep(x, pats)).collect();
            (!l.is_empty()).then_some(Value::Array(l))
        }
        _ => None,
    }
}

fn cut(v: &mut Value, p: &[String]) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(|x| cut(x, p)),
        Value::Object(o) => {
            if p.len() == 1 {
                o.retain(|k, _| !hushwatch_index_store::mapping::glob(&p[0], k));
            } else {
                o.iter_mut()
                    .filter(|(k, _)| hushwatch_index_store::mapping::glob(&p[0], k))
                    .for_each(|(_, x)| cut(x, &p[1..]));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_paths() {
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
