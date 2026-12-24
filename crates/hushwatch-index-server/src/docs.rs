//! `_bulk` and the calls for one document.

use crate::App;
use crate::http::{Call, Reply};
use hushwatch_index_store::index::Condition;
use hushwatch_index_store::search::filter_source;
use hushwatch_index_store::store::{Action, Done, Op};
use hushwatch_index_store::{Error, Result};
use serde_json::{Map, Value, json};
use std::time::Instant;

fn condition(get: impl Fn(&str) -> Option<Value>) -> Result<Condition> {
    let num = |k: &str| -> Result<Option<u64>> {
        get(k)
            .map(|v| {
                hushwatch_index_store::mapping::int_of(&v)
                    .and_then(|n| u64::try_from(n).ok())
                    .ok_or_else(|| Error::illegal(format!("bad [{k}]")))
            })
            .transpose()
    };
    let if_seq = num("if_seq_no")?;
    if if_seq.is_some() && num("if_primary_term")? != Some(1) {
        return Err(Error::new(
            409,
            "version_conflict_engine_exception",
            "version conflict, the primary term here is always [1]",
        ));
    }
    let external = match get("version_type").as_ref().and_then(Value::as_str) {
        Some("external" | "external_gt") => num("version")?,
        Some("external_gte") => return Err(Error::unsupported("[version_type] of [external_gte]")),
        _ if get("version").is_some() => {
            return Err(Error::illegal(
                "internal versioning can not be used for optimistic concurrency control. Please use `if_seq_no` and `if_primary_term` instead",
            ));
        }
        _ => None,
    };
    Ok(Condition {
        create: false,
        if_seq,
        external,
    })
}

fn item(d: &Done) -> Value {
    let mut o = json!({"_index": d.index, "_id": d.id});
    match &d.result {
        Ok(a) => {
            o["_version"] = json!(a.version);
            o["result"] = json!(if a.what == "dropped" { "noop" } else { a.what });
            o["_shards"] = json!({"total": 1, "successful": 1, "failed": 0});
            if a.what != "dropped" {
                o["_seq_no"] = json!(a.seq);
                o["_primary_term"] = json!(1);
            }
            o["status"] = json!(a.status);
        }
        Err(e) => {
            o["status"] = json!(e.status);
            o["error"] = e.cause();
        }
    }
    o
}

/// `refresh`, `refresh=true` or `refresh=wait_for`: make what was written
/// searchable before answering.
fn refresh(app: &App, c: &Call, done: &[Done]) -> Result<()> {
    if !c.flag("refresh", false) {
        return Ok(());
    }
    let mut names: Vec<&str> = done
        .iter()
        .filter(|d| d.result.is_ok())
        .map(|d| d.index.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    names
        .iter()
        .filter_map(|n| app.store.index(n))
        .try_for_each(|i| i.refresh())
}

pub fn bulk(app: &App, c: &Call, default_index: Option<&str>) -> Result<Reply> {
    let start = Instant::now();
    let ops = parse_bulk(&c.body, default_index, c.get("pipeline"))?;
    let done = app.store.bulk(ops);
    refresh(app, c, &done)?;
    let items: Vec<Value> = done
        .iter()
        .map(|d| json!({d.action.name(): item(d)}))
        .collect();
    let errors = done.iter().any(|d| d.result.is_err());
    Ok(Reply::ok(
        json!({"took": start.elapsed().as_millis() as u64, "errors": errors, "items": items}),
    ))
}

fn parse_bulk(body: &[u8], default_index: Option<&str>, pipeline: Option<&str>) -> Result<Vec<Op>> {
    let mut ops = Vec::new();
    let mut lines = body
        .split(|b| *b == b'\n')
        .enumerate()
        .filter(|(_, l)| !l.iter().all(u8::is_ascii_whitespace));
    while let Some((n, l)) = lines.next() {
        let bad = |why: String| {
            Error::illegal(format!("Malformed action/metadata line [{}], {why}", n + 1))
        };
        let v: Value = serde_json::from_slice(l).map_err(|e| bad(e.to_string()))?;
        let one = v
            .as_object()
            .filter(|o| o.len() == 1)
            .and_then(|o| o.iter().next());
        let (k, m) = one.ok_or_else(|| bad("expected an object with one key".into()))?;
        let action = match k.as_str() {
            "index" => Action::Index,
            "create" => Action::Create,
            "update" => Action::Update,
            "delete" => Action::Delete,
            k => {
                return Err(bad(format!(
                    "expected field [create], [delete], [index] or [update] but found [{k}]"
                )));
            }
        };
        let m = m
            .as_object()
            .ok_or_else(|| bad("expected an object".into()))?;
        let known = [
            "_index",
            "_id",
            "_type",
            "pipeline",
            "if_seq_no",
            "if_primary_term",
            "version",
            "version_type",
            "_version",
            "_version_type",
            "retry_on_conflict",
            "op_type",
        ];
        if let Some(k) = m.keys().find(|k| !known.contains(&k.as_str())) {
            return Err(Error::unsupported(format!(
                "[{k}] in a bulk action (line {})",
                n + 1
            )));
        }
        let text = |k: &str| {
            m.get(k)
                .filter(|v| !v.is_null())
                .map(|v| v.as_str().map_or_else(|| v.to_string(), Into::into))
        };
        let index = text("_index")
            .or(default_index.map(Into::into))
            .ok_or_else(|| bad("index is missing".into()))?;
        let body = if action == Action::Delete {
            vec![]
        } else {
            lines
                .next()
                .map(|(_, l)| l.to_vec())
                .ok_or_else(|| bad("the document line is missing".into()))?
        };
        let pipeline = text("pipeline").or(pipeline.map(Into::into));
        let cond = condition(|k| {
            m.get(k)
                .or_else(|| m.get(&format!("_{k}")))
                .filter(|v| !v.is_null())
                .cloned()
        })?;
        ops.push(Op {
            action,
            index,
            id: text("_id"),
            pipeline,
            cond,
            body,
        });
    }
    if ops.is_empty() {
        return Err(Error::new(
            400,
            "parse_exception",
            "request body is required",
        ));
    }
    Ok(ops)
}

/// `PUT|POST /{index}/_doc[/{id}]`, `_create/{id}` and `_update/{id}`.
pub fn write(app: &App, c: &Call, index: &str, action: Action, id: Option<&str>) -> Result<Reply> {
    let mut cond = condition(|k| c.get(k).map(|v| json!(v)))?;
    cond.create = c.get("op_type") == Some("create");
    let op = Op {
        action,
        index: index.into(),
        id: id.map(Into::into),
        pipeline: c.get("pipeline").map(Into::into),
        cond,
        body: c.body.clone(),
    };
    let done = app.store.bulk(vec![op]);
    refresh(app, c, &done)?;
    let d = &done[0];
    let a = d.result.as_ref().map_err(Clone::clone)?;
    let mut v = item(d);
    if let Some(o) = v.as_object_mut() {
        o.shift_remove("status");
    }
    if action == Action::Update
        && let Some((yes, inc, exc)) = source_wanted(c)
        && yes
    {
        let src: Value = a
            .source
            .as_ref()
            .map_or(Ok(json!({})), |s| serde_json::from_slice(s))
            .map_err(Error::internal)?;
        v["get"] = json!({"_seq_no": a.seq, "_primary_term": 1, "found": true, "_source": filter_source(&src, &inc, &exc)});
    }
    Ok(Reply::with(a.status, v))
}

/// Whether `_source` was asked for in the URL, and which parts.
fn source_wanted(c: &Call) -> Option<(bool, Vec<String>, Vec<String>)> {
    let list = |k: &str| {
        c.get(k).map_or(vec![], |v| {
            v.split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
    };
    let (inc, exc) = (list("_source_includes"), list("_source_excludes"));
    match c.get("_source") {
        Some("false") => Some((false, vec![], vec![])),
        Some("true" | "") => Some((true, inc, exc)),
        Some(_) => Some((true, list("_source"), exc)),
        None if c.query.contains_key("_source_includes")
            || c.query.contains_key("_source_excludes") =>
        {
            Some((true, inc, exc))
        }
        None => None,
    }
}

fn found(
    app: &App,
    c: &Call,
    index: &str,
    id: &str,
    want: &(bool, Vec<String>, Vec<String>),
) -> Result<Value> {
    let i = app.store.single(index)?;
    if !c.admin() && i.name().starts_with('.') {
        return Err(Error::index_not_found(index));
    }
    let mut o = Map::new();
    o.insert("_index".into(), json!(i.name()));
    o.insert("_id".into(), json!(id));
    match i.get(id)? {
        None => {
            o.insert("found".into(), json!(false));
        }
        Some(d) => {
            o.insert("_version".into(), json!(d.version));
            o.insert("_seq_no".into(), json!(d.seq));
            o.insert("_primary_term".into(), json!(1));
            o.insert("found".into(), json!(true));
            if want.0 {
                let src: Value = serde_json::from_slice(&d.source).map_err(Error::internal)?;
                o.insert("_source".into(), filter_source(&src, &want.1, &want.2));
            }
        }
    }
    Ok(Value::Object(o))
}

pub fn get(app: &App, c: &Call, index: &str, id: &str) -> Result<Reply> {
    let want = source_wanted(c).unwrap_or((true, vec![], vec![]));
    let v = found(app, c, index, id, &want)?;
    Ok(Reply::with(if v["found"] == true { 200 } else { 404 }, v))
}

pub fn source(app: &App, c: &Call, index: &str, id: &str) -> Result<Reply> {
    let want = source_wanted(c).unwrap_or((true, vec![], vec![]));
    let mut v = found(app, c, index, id, &want)?;
    if v["found"] != true {
        return Err(Error::new(
            404,
            "resource_not_found_exception",
            format!("Document not found [{index}]/[{id}]"),
        ));
    }
    Ok(Reply::ok(v["_source"].take()))
}

pub fn mget(app: &App, c: &Call, default_index: Option<&str>) -> Result<Reply> {
    let b = c.json_body()?;
    let url = source_wanted(c).unwrap_or((true, vec![], vec![]));
    let mut out = Vec::new();
    let ids = b["ids"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|i| json!({ "_id": i }));
    for d in b["docs"]
        .as_array()
        .into_iter()
        .flatten()
        .cloned()
        .chain(ids)
    {
        let index = d["_index"]
            .as_str()
            .or(default_index)
            .ok_or_else(|| Error::illegal("index is missing for doc 0"))?;
        let id = d["_id"]
            .as_str()
            .map_or_else(|| d["_id"].to_string(), Into::into);
        let list = |v: &Value| match v {
            Value::String(s) => vec![s.clone()],
            Value::Array(a) => a
                .iter()
                .filter_map(|x| Some(x.as_str()?.to_string()))
                .collect(),
            _ => vec![],
        };
        let want = match &d["_source"] {
            Value::Null => url.clone(),
            Value::Bool(b) => (*b, vec![], vec![]),
            Value::Object(o) => (
                true,
                o.get("includes").or(o.get("include")).map_or(vec![], list),
                o.get("excludes").or(o.get("exclude")).map_or(vec![], list),
            ),
            v => (true, list(v), vec![]),
        };
        out.push(
            found(app, c, index, &id, &want)
                .unwrap_or_else(|e| json!({"_index": index, "_id": id, "error": e.cause()})),
        );
    }
    Ok(Reply::ok(json!({ "docs": out })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_lines() {
        let b = b"{\"index\":{\"_index\":\"a\",\"_id\":1}}\n{\"x\":1}\n\n{\"delete\":{\"_id\":\"z\"}}\n{\"create\":{}}\n{}";
        let o = parse_bulk(b, Some("d"), None).unwrap();
        assert_eq!(o.len(), 3);
        assert_eq!(
            (o[0].index.as_str(), o[0].id.as_deref(), o[1].index.as_str()),
            ("a", Some("1"), "d")
        );
        for bad in [
            &b""[..],
            b"{\"index\":{}}\n{}",
            b"{\"wat\":{\"_index\":\"a\"}}\n{}",
            b"{\"index\":{\"_index\":\"a\"}}",
            b"{\"index\":{\"_index\":\"a\",\"routing\":\"x\"}}\n{}",
            b"nope\n{}",
        ] {
            assert!(
                parse_bulk(bad, None, None).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
