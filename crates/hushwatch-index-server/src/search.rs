//! `_search`, `_msearch`, `_count`, `scroll` and `_field_caps`.

use crate::App;
use crate::http::{Call, Payload, Reply};
use hushwatch_index_store::mapping::glob;
use hushwatch_index_store::search as run;
use hushwatch_index_store::store::{Lookup, now_ms};
use hushwatch_index_store::{Error, Result, query};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// An open scroll. Only the user who opened it can go on with it.
struct Open {
    at: Instant,
    keep: Duration,
    owner: String,
    cursor: Arc<Mutex<run::Cursor>>,
}

/// Open scrolls by id.
#[derive(Default)]
pub struct Cursors {
    open: BTreeMap<String, Open>,
    next: u64,
}

/// Most open scrolls of one user, and of all users together. One user at the
/// first limit leaves room for the others.
const MAX_CURSORS_OF_ONE: usize = 50;
const MAX_CURSORS: usize = 200;

impl Cursors {
    /// Ends the scrolls whose time is over and returns how many are left.
    /// The server calls this on a timer: an open scroll keeps the files of
    /// deleted documents on disk.
    pub fn sweep(&mut self) -> usize {
        self.open.retain(|_, o| o.at.elapsed() < o.keep);
        self.open.len()
    }
}

pub fn lookup(c: &Call) -> Lookup {
    Lookup {
        ignore_unavailable: c.flag("ignore_unavailable", false),
        allow_no_indices: c.flag("allow_no_indices", true),
        system: c.admin(),
    }
}

/// URL parameters of a search that go into the body, and those that change
/// nothing in the result.
const TO_BODY: [&str; 9] = [
    "from",
    "size",
    "track_total_hits",
    "version",
    "seq_no_primary_term",
    "timeout",
    "terminate_after",
    "_source",
    "docvalue_fields",
];
const INERT: [&str; 15] = [
    "ignore_unavailable",
    "allow_no_indices",
    "expand_wildcards",
    "ignore_throttled",
    "preference",
    "request_cache",
    "search_type",
    "batched_reduce_size",
    "max_concurrent_shard_requests",
    "pre_filter_shard_size",
    "ccs_minimize_roundtrips",
    "pretty",
    "human",
    "error_trace",
    "filter_path",
];

fn body_of(c: &Call) -> Result<Value> {
    let mut b = match c.json_body()? {
        Value::Null => json!({}),
        v @ Value::Object(_) => v,
        _ => return Err(Error::parsing("the search body must be an object")),
    };
    for (k, v) in &c.query {
        match k.as_str() {
            "from" | "size" | "terminate_after" => {
                b[k] = json!(v.parse::<u64>().map_err(|_| Error::illegal(format!(
                    "Failed to parse int parameter [{k}] with value [{v}]"
                )))?);
            }
            "track_total_hits" => b[k] = v.parse::<i64>().map_or(json!(v != "false"), |n| json!(n)),
            "version" | "seq_no_primary_term" => b[k] = json!(v != "false"),
            "_source" => {
                b[k] = if v == "true" || v == "false" {
                    json!(v == "true")
                } else {
                    json!(v.split(',').collect::<Vec<_>>())
                }
            }
            "docvalue_fields" => b[k] = json!(v.split(',').collect::<Vec<_>>()),
            "_source_includes" | "_source_excludes" => {
                if !b["_source"].is_object() {
                    b["_source"] = json!({});
                }
                b["_source"][k.trim_start_matches("_source_")] =
                    json!(v.split(',').collect::<Vec<_>>());
            }
            "sort" => b["sort"] = json!(v.split(',').collect::<Vec<_>>()),
            "q" => {
                let mut q = json!({"query": v});
                for (from, to) in [
                    ("df", "default_field"),
                    ("default_operator", "default_operator"),
                ] {
                    if let Some(x) = c.get(from) {
                        q[to] = json!(x);
                    }
                }
                if c.query.contains_key("lenient") {
                    q["lenient"] = json!(c.flag("lenient", true));
                }
                b["query"] = json!({"query_string": q});
            }
            "df"
            | "default_operator"
            | "lenient"
            | "analyze_wildcard"
            | "scroll"
            | "rest_total_hits_as_int"
            | "timeout" => {}
            k if INERT.contains(&k) || TO_BODY.contains(&k) => {}
            k => {
                return Err(Error::illegal(format!(
                    "request [/{}] contains unrecognized parameter: [{k}]",
                    c.path.join("/")
                )));
            }
        }
    }
    Ok(b)
}

fn total_as_int(v: &mut Value) {
    let t = v["hits"]["total"]["value"].clone();
    if !t.is_null() {
        v["hits"]["total"] = t;
    }
}

/// The answer to a search: a tree, or text if nothing is done with it after.
enum Out {
    Tree(Value),
    Text(run::Answer),
}

impl Out {
    fn of(targets: &[run::Target], b: &Value, tree: bool) -> Result<Out> {
        Ok(if tree {
            Out::Tree(run::search(targets, b, now_ms())?)
        } else {
            Out::Text(run::search_text(targets, b, now_ms())?)
        })
    }

    fn part(cur: &mut run::Cursor, tree: bool) -> Result<Out> {
        Ok(if tree {
            Out::Tree(cur.next_part()?)
        } else {
            Out::Text(cur.next_text()?)
        })
    }

    /// Everything but the hits, which may be missing here.
    fn rest(&mut self) -> &mut Value {
        match self {
            Out::Tree(v) => v,
            Out::Text(a) => &mut a.rest,
        }
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Out::Tree(v) => {
                out.extend_from_slice(v.to_string().as_bytes());
                Ok(())
            }
            Out::Text(a) => a.write(out),
        }
    }

    fn reply(self) -> Result<Reply> {
        let body = match self {
            Out::Tree(v) => Payload::Json(v),
            Out::Text(a) => {
                let mut out = Vec::new();
                a.write(&mut out)?;
                Payload::Written(out)
            }
        };
        Ok(Reply { status: 200, body })
    }
}

pub fn search(app: &App, c: &Call, expr: &str) -> Result<Reply> {
    let mut b = body_of(c)?;
    let as_int = c.flag("rest_total_hits_as_int", false);
    if as_int {
        b["track_total_hits"] = json!(true);
    }
    let targets = app.store.targets(expr, lookup(c))?;
    let mut out = match c.get("scroll") {
        None => Out::of(&targets, &b, c.wants_tree())?,
        Some(keep) => {
            let keep = keep_alive(keep)?;
            let mut cur = run::Cursor::open(targets, &b, now_ms())?;
            let mut r = Out::part(&mut cur, c.wants_tree())?;
            let mut l = app.cursors.lock().unwrap_or_else(|e| e.into_inner());
            let all = l.sweep();
            let own = l.open.values().filter(|o| o.owner == c.user.name);
            if all >= MAX_CURSORS || own.count() >= MAX_CURSORS_OF_ONE {
                return Err(Error::new(
                    429,
                    "too_many_scroll_contexts_exception",
                    format!(
                        "at most {MAX_CURSORS_OF_ONE} scrolls of one user and {MAX_CURSORS} in all can be open"
                    ),
                ));
            }
            l.next += 1;
            let id = format!("hw-{}-{}", l.next, now_ms());
            let open = Open {
                at: Instant::now(),
                keep,
                owner: c.user.name.clone(),
                cursor: Arc::new(Mutex::new(cur)),
            };
            l.open.insert(id.clone(), open);
            r.rest()["_scroll_id"] = json!(id);
            r
        }
    };
    if as_int {
        total_as_int(out.rest());
    }
    out.reply()
}

fn keep_alive(s: &str) -> Result<Duration> {
    hushwatch_index_store::index::parse_duration(s)
        .filter(|d| *d <= Duration::from_secs(86_400))
        .ok_or_else(|| Error::illegal(format!("bad scroll time [{s}]")))
}

pub fn scroll(app: &App, c: &Call, in_path: Option<&str>) -> Result<Reply> {
    let b = c.json_body()?;
    let text = |k: &str| b[k].as_str().or(c.get(k)).map(str::to_string);
    let mut l = app.cursors.lock().unwrap_or_else(|e| e.into_inner());
    l.sweep();
    if c.method == "DELETE" {
        let ids: Vec<String> = match (&b["scroll_id"], in_path) {
            (Value::Array(a), _) => a.iter().filter_map(|v| Some(v.as_str()?.into())).collect(),
            (Value::String(s), _) => vec![s.clone()],
            (_, Some(p)) => p.split(',').map(Into::into).collect(),
            _ => vec![],
        };
        let before = l.open.len();
        l.open.retain(|k, o| {
            let named = ids.contains(k) || ids.iter().any(|i| i == "_all");
            !(named && (c.admin() || o.owner == c.user.name))
        });
        let n = before - l.open.len();
        return Ok(Reply::with(
            if n > 0 { 200 } else { 404 },
            json!({"succeeded": true, "num_freed": n}),
        ));
    }
    let id = text("scroll_id")
        .or(in_path.map(Into::into))
        .ok_or_else(|| Error::illegal("scrollId is missing"))?;
    let Some(open) = l.open.get_mut(&id).filter(|o| o.owner == c.user.name) else {
        return Err(Error::new(
            404,
            "search_context_missing_exception",
            format!("No search context found for id [{id}]"),
        ));
    };
    if let Some(s) = text("scroll") {
        open.keep = keep_alive(&s)?;
    }
    open.at = Instant::now();
    // The search itself must not keep other users' scrolls waiting.
    let cursor = open.cursor.clone();
    drop(l);
    let mut r = {
        let mut cur = cursor.lock().unwrap_or_else(|e| e.into_inner());
        Out::part(&mut cur, c.wants_tree())?
    };
    r.rest()["_scroll_id"] = json!(id);
    if c.flag("rest_total_hits_as_int", false) {
        total_as_int(r.rest());
    }
    r.reply()
}

pub fn msearch(app: &App, c: &Call, expr: Option<&str>) -> Result<Reply> {
    let start = Instant::now();
    let as_int = c.flag("rest_total_hits_as_int", false);
    let lines: Vec<Value> = c
        .body
        .split(|b| *b == b'\n')
        .filter(|l| !l.iter().all(u8::is_ascii_whitespace))
        .map(|l| {
            serde_json::from_slice(l)
                .map_err(|e| Error::parsing(format!("a line is not JSON: {e}")))
        })
        .collect::<Result<_>>()?;
    if lines.is_empty() || !lines.len().is_multiple_of(2) {
        return Err(Error::illegal("a multi-search needs pairs of lines"));
    }
    let tree = c.wants_tree();
    let out: Vec<Out> = lines
        .chunks(2)
        .map(|p| {
            let one = || -> Result<Out> {
                let (h, mut b) = (&p[0], p[1].clone());
                let name = match &h["index"] {
                    Value::String(s) => s.clone(),
                    Value::Array(a) => a
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(","),
                    _ => expr.unwrap_or("").to_string(),
                };
                let mut how = lookup(c);
                if let Some(v) = h["ignore_unavailable"].as_bool() {
                    how.ignore_unavailable = v;
                }
                if as_int {
                    b["track_total_hits"] = json!(true);
                }
                let mut r = Out::of(&app.store.targets(&name, how)?, &b, tree)?;
                if as_int {
                    total_as_int(r.rest());
                }
                r.rest()["status"] = json!(200);
                Ok(r)
            };
            one().unwrap_or_else(|e| Out::Tree(e.body()))
        })
        .collect();
    let took = start.elapsed().as_millis() as u64;
    if tree {
        let list: Vec<Value> = out
            .into_iter()
            .map(|o| match o {
                Out::Tree(v) => Ok(v),
                Out::Text(_) => Err(Error::internal("a tree was asked for")),
            })
            .collect::<Result<_>>()?;
        return Ok(Reply::ok(json!({"took": took, "responses": list})));
    }
    let mut text = format!("{{\"took\":{took},\"responses\":[").into_bytes();
    for (i, o) in out.iter().enumerate() {
        if i > 0 {
            text.push(b',');
        }
        o.write(&mut text)?;
    }
    text.extend_from_slice(b"]}");
    Ok(Reply {
        status: 200,
        body: Payload::Written(text),
    })
}

pub fn count(app: &App, c: &Call, expr: &str) -> Result<Reply> {
    let b = body_of(c)?;
    if let Some(k) = b.as_object().and_then(|o| o.keys().find(|k| *k != "query")) {
        return Err(Error::parsing(format!("request does not support [{k}]")));
    }
    let q = b.get("query").map_or(Ok(query::Q::All), query::parse)?;
    let t = app.store.targets(expr, lookup(c))?;
    let n = run::count(&t, &q, now_ms())?;
    Ok(Reply::ok(json!({"count": n, "_shards": shards(t.len())})))
}

pub fn shards(n: usize) -> Value {
    json!({"total": n, "successful": n, "skipped": 0, "failed": 0})
}

/// Searchable, aggregatable, and in which indices.
type Cap = (bool, bool, Vec<String>);

/// Fields every index has: name, searchable, aggregatable.
const META: [(&str, bool, bool); 6] = [
    ("_id", true, false),
    ("_index", true, true),
    ("_source", false, false),
    ("_seq_no", false, false),
    ("_version", false, false),
    ("_ignored", false, false),
];

pub fn field_caps(app: &App, c: &Call, expr: &str) -> Result<Reply> {
    let b = c.json_body()?;
    if b.get("index_filter")
        .is_some_and(|f| f.as_object().is_none_or(|o| !o.is_empty()))
    {
        return Err(Error::unsupported("[index_filter] in _field_caps"));
    }
    let pats: Vec<String> = match (&b["fields"], c.get("fields")) {
        (Value::Array(a), _) => a.iter().filter_map(|v| Some(v.as_str()?.into())).collect(),
        (Value::String(s), _) => vec![s.clone()],
        (_, Some(f)) => f.split(',').map(Into::into).collect(),
        _ => return Err(Error::illegal("specified fields can't be null or empty")),
    };
    let wanted = |f: &str| pats.iter().any(|p| glob(p, f));
    let list = app.store.lookup(expr, lookup(c))?;
    // Field, then type, then the indices that have it so.
    let mut fields: BTreeMap<String, BTreeMap<String, Cap>> = BTreeMap::new();
    let mut names = Vec::new();
    for (i, _) in &list {
        let (name, m) = (i.name(), i.mapping());
        let mut add = |f: &str, t: &str, s: bool, a: bool| {
            if wanted(f) {
                let e = fields
                    .entry(f.into())
                    .or_default()
                    .entry(t.into())
                    .or_insert((true, true, vec![]));
                e.0 &= s;
                e.1 &= a;
                e.2.push(name.clone());
            }
        };
        for (f, d) in &m.fields {
            add(f, &d.ty, d.searchable, d.aggregatable);
        }
        for (f, o) in m.objects.iter().filter(|(f, _)| !f.is_empty()) {
            let nested = o.nested && m.nested_root(f) == Some(f.as_str());
            add(f, if nested { "nested" } else { "object" }, false, false);
        }
        for (f, s, a) in META {
            add(f, f, s, a);
        }
        names.push(name);
    }
    let out: Map<String, Value> = fields
        .into_iter()
        .map(|(f, types)| {
            let many = types.len() > 1;
            let t: Map<String, Value> = types
                .into_iter()
                .map(|(t, (s, a, idx))| {
                    let mut v = json!({"type": t, "searchable": s, "aggregatable": a});
                    if many {
                        v["indices"] = json!(idx);
                    }
                    (t, v)
                })
                .collect();
            (f, Value::Object(t))
        })
        .collect();
    Ok(Reply::ok(json!({"indices": names, "fields": out})))
}
