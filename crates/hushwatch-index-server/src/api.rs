//! Which code answers which call, and the calls about the cluster, indices,
//! templates and aliases. A call that is not known gets an error that says so.

use crate::http::{Call, Payload, Reply};
use crate::{App, attention, devices, docs, search, security};
use hushwatch_index_store::index::{Idx, flat_settings, nested_settings};
use hushwatch_index_store::mapping::glob;
use hushwatch_index_store::shares::Limits;
use hushwatch_index_store::store::{Action, Lookup, now_ms};
use hushwatch_index_store::templates::{Counts, MASK_VERSION};
use hushwatch_index_store::{Error, Result, dates, query};
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// The version Wazuh 4.14's indexer reports about its nodes, which the
/// dashboard checks against its own.
const NODE_VERSION: &str = "2.19.6";
/// The version on the front page, which Filebeat 7.10.2 needs.
const COMPAT_VERSION: &str = "7.10.2";

/// Answers a call. A user who may only search never gets to [`write`], so
/// what is not listed in [`read`] is refused for them, whatever its path.
pub fn route(app: &App, c: &Call) -> Result<Reply> {
    let p: Vec<&str> = c.path.iter().map(String::as_str).collect();
    // These have rules of their own about who may do what.
    if let ["_hushwatch", "devices", rest @ ..] = &p[..] {
        return devices::route(app, c, rest);
    }
    if let ["_hushwatch", "attention", rest @ ..] = &p[..] {
        return attention::route(app, c, rest);
    }
    if let Some(r) = read(app, c, &p)? {
        return Ok(r);
    }
    if !c.admin() {
        return Err(Error::new(
            403,
            "security_exception",
            format!(
                "no permissions for this request and User [name={}, backend_roles=[reader], requestedTenant=null]",
                c.user.name
            ),
        ));
    }
    write(app, c, &p)
}

/// Calls that change nothing but the caller's own scrolls. New ones belong
/// here only if that is true of them for every method they list.
fn read(app: &App, c: &Call, p: &[&str]) -> Result<Option<Reply>> {
    let store = &app.store;
    Ok(Some(match (c.method.as_str(), p) {
        ("GET", []) => Reply::ok(front(app)),
        ("GET", ["_nodes" | "_nodes_info", ..])
            if !p.contains(&"stats") && !p.contains(&"hot_threads") =>
        {
            Reply::ok(nodes(app))
        }
        ("GET", ["_cluster", "health", rest @ ..]) => {
            Reply::ok(health(app, rest.first().copied())?)
        }
        ("GET", ["_cluster", "settings"]) => Reply::ok(
            json!({"persistent": store.catalog().settings.as_object().cloned().unwrap_or_default(), "transient": {}}),
        ),
        ("GET", ["_cat", rest @ ..]) => cat(app, c, rest)?,
        ("GET", ["_hushwatch", "stats"]) => Reply::ok(stats(app)),
        ("GET", ["_hushwatch", "counts"]) => crate::counts::reply(app, c)?,

        (
            "GET",
            [
                "_template" | "_index_template" | "_component_template",
                rest @ ..,
            ],
        ) if rest.len() < 2 => templates(app, c, p[0], rest.first().copied())?,
        ("GET", ["_ingest", "pipeline", rest @ ..]) if rest.len() < 2 => {
            pipelines(app, c, rest.first().copied())?
        }

        ("GET", ["_aliases" | "_alias"]) => Reply::ok(aliases(app, c, "*", None)?.0),
        ("GET", ["_alias", name]) => alias_reply(app, c, "*", name)?,
        ("GET", ["_mapping" | "_mappings"]) => Reply::ok(mappings(app, c, "*")?),
        ("GET", ["_settings"]) => Reply::ok(settings(app, c, "*")?),
        ("GET" | "POST", ["_mget"]) => docs::mget(app, c, None)?,
        ("GET" | "POST", ["_search"]) => search::search(app, c, "*")?,
        ("GET" | "POST" | "DELETE", ["_search", "scroll", rest @ ..]) => {
            search::scroll(app, c, rest.first().copied())?
        }
        ("GET" | "POST", ["_msearch"]) => search::msearch(app, c, None)?,
        ("GET" | "POST", ["_count"]) => search::count(app, c, "*")?,
        ("GET" | "POST", ["_field_caps"]) => search::field_caps(app, c, "*")?,
        ("GET", ["_resolve", "index", e]) => Reply::ok(resolve(app, c, e)?),
        ("GET", ["_plugins" | "_opendistro", "_security", rest @ ..]) => security::route(c, rest)?,

        ("GET" | "POST", ["_analyze"]) => analyze(c)?,
        // Retention is by age and size here, so there are no policies.
        ("GET", ["_plugins" | "_opendistro", "_ism", "policies"]) => {
            Reply::ok(json!({"policies": [], "total_policies": 0}))
        }

        (_, [first, rest @ ..])
            if first.starts_with('_') && (*first != "_all" || rest.is_empty()) =>
        {
            return Ok(None);
        }

        ("GET", [i, "_aliases" | "_alias"]) => Reply::ok(aliases(app, c, i, None)?.0),
        ("GET", [i, "_alias" | "_aliases", name]) => alias_reply(app, c, i, name)?,
        ("GET", [i, "_mapping" | "_mappings"]) => Reply::ok(mappings(app, c, i)?),
        ("GET", [i, "_settings"]) => Reply::ok(settings(app, c, i)?),
        ("GET" | "POST", [i, "_mget"]) => docs::mget(app, c, Some(i))?,
        ("GET" | "POST", [_, "_analyze"]) => analyze(c)?,
        ("GET" | "POST", [i, "_search"]) => search::search(app, c, i)?,
        ("GET" | "POST", [i, "_msearch"]) => search::msearch(app, c, Some(i))?,
        ("GET" | "POST", [i, "_count"]) => search::count(app, c, i)?,
        ("GET" | "POST", [i, "_field_caps"]) => search::field_caps(app, c, i)?,
        ("GET", [i, "_stats", ..]) => Reply::ok(index_stats(app, c, i)?),
        ("GET", [i, "_doc", id]) => docs::get(app, c, i, id)?,
        ("GET", [i, "_source", id]) => docs::source(app, c, i, id)?,

        ("GET", [i]) => {
            let mut out = Map::new();
            for (i, _) in store.lookup(i, search::lookup(c))? {
                let m = i.meta();
                out.insert(m.name.clone(), json!({"aliases": m.aliases, "mappings": shown(&m.mapping), "settings": index_settings(&i)}));
            }
            Reply::ok(Value::Object(out))
        }
        _ => return Ok(None),
    }))
}

fn write(app: &App, c: &Call, p: &[&str]) -> Result<Reply> {
    let store = &app.store;
    Ok(match (c.method.as_str(), p) {
        (
            "PUT" | "POST" | "DELETE",
            [
                "_template" | "_index_template" | "_component_template",
                rest @ ..,
            ],
        ) if rest.len() < 2 => templates(app, c, p[0], rest.first().copied())?,
        ("PUT" | "DELETE", ["_ingest", "pipeline", rest @ ..]) if rest.len() < 2 => {
            pipelines(app, c, rest.first().copied())?
        }

        ("POST", ["_aliases"]) => {
            let b = c.json_body()?;
            store.alias_actions(
                b["actions"]
                    .as_array()
                    .ok_or_else(|| Error::parsing("[actions] is missing"))?,
            )?;
            Reply::ack()
        }
        ("POST" | "PUT", ["_bulk"]) => docs::bulk(app, c, None)?,
        ("GET" | "POST", ["_refresh"]) => refresh(app, c, "*")?,
        ("GET" | "POST", ["_flush"]) => flush(app, c, "*")?,

        (_, ["_plugins" | "_opendistro", "_security", rest @ ..]) => security::route(c, rest)?,

        (_, [first, rest @ ..])
            if first.starts_with('_') && (*first != "_all" || rest.is_empty()) =>
        {
            return Err(unknown(c));
        }

        ("PUT" | "POST", [i, "_alias" | "_aliases", name]) => {
            let mut a = c.json_body()?.as_object().cloned().unwrap_or_default();
            a.insert("index".into(), json!(i));
            a.insert("alias".into(), json!(name));
            store.alias_actions(&[json!({ "add": a })])?;
            Reply::ack()
        }
        ("DELETE", [i, "_alias" | "_aliases", name]) => {
            store.alias_actions(&[json!({"remove": {"index": i, "alias": name}})])?;
            Reply::ack()
        }

        ("PUT" | "POST", [i, "_mapping" | "_mappings"]) => {
            let b = c.json_body()?;
            for (i, _) in store.lookup(
                i,
                Lookup {
                    allow_no_indices: false,
                    ..search::lookup(c)
                },
            )? {
                i.change(|_, m| m.merge(&b))?;
            }
            Reply::ack()
        }
        ("PUT", [i, "_settings"]) => {
            store.put_settings(
                i,
                Lookup {
                    allow_no_indices: false,
                    ..search::lookup(c)
                },
                &c.json_body()?,
            )?;
            Reply::ack()
        }

        ("POST" | "PUT", [i, "_bulk"]) => docs::bulk(app, c, Some(i))?,
        ("GET" | "POST", [i, "_refresh"]) => refresh(app, c, i)?,
        ("GET" | "POST", [i, "_flush"]) => flush(app, c, i)?,
        ("POST", [i, "_forcemerge"]) => {
            let l = store.lookup(i, search::lookup(c))?;
            l.iter().try_for_each(|(i, _)| i.force_merge())?;
            Reply::ok(json!({"_shards": search::shards(l.len())}))
        }
        ("POST", [i, "_delete_by_query"]) => {
            let start = std::time::Instant::now();
            let b = c.json_body()?;
            if let Some(k) = b.as_object().and_then(|o| o.keys().find(|k| *k != "query")) {
                return Err(Error::unsupported(format!("[{k}] in _delete_by_query")));
            }
            // Never everything because a query was forgotten.
            let q = query::parse(
                b.get("query")
                    .ok_or_else(|| Error::illegal("query is missing"))?,
            )?;
            let n = store.delete_matching(i, search::lookup(c), &q)?;
            if c.flag("refresh", false) {
                refresh(app, c, i)?;
            }
            Reply::ok(
                json!({"took": start.elapsed().as_millis() as u64, "timed_out": false, "total": n, "deleted": n, "batches": u8::from(n > 0),
                "throttled_millis": 0, "requests_per_second": -1.0, "throttled_until_millis": 0,
                "version_conflicts": 0, "noops": 0, "retries": {"bulk": 0, "search": 0}, "failures": []}),
            )
        }

        ("PUT" | "POST", [i, "_doc"]) => docs::write(app, c, i, Action::Index, None)?,
        ("PUT" | "POST", [i, "_doc", id]) => docs::write(app, c, i, Action::Index, Some(id))?,
        ("PUT" | "POST", [i, "_create", id]) => docs::write(app, c, i, Action::Create, Some(id))?,
        ("POST", [i, "_update", id]) => docs::write(app, c, i, Action::Update, Some(id))?,
        ("DELETE", [i, "_doc", id]) => docs::write(app, c, i, Action::Delete, Some(id))?,
        ("PUT", [i]) => {
            store.create_index(i, &body_or_empty(c)?)?;
            Reply::ok(json!({"acknowledged": true, "shards_acknowledged": true, "index": i}))
        }
        ("DELETE", [i]) => {
            if *i == "_all" || i.contains('*') {
                return Err(Error::illegal(
                    "Wildcard expressions or all indices are not allowed",
                ));
            }
            let mut names = Vec::new();
            for n in i.split(',') {
                if store.index(n).is_none() && !c.flag("ignore_unavailable", false) {
                    return Err(match store.single(n) {
                        Ok(_) => Error::illegal(format!(
                            "The provided expression [{n}] matches an alias, specify the corresponding concrete indices instead."
                        )),
                        Err(e) => e,
                    });
                }
                names.push(n);
            }
            for n in names {
                match store.delete_index(n) {
                    Err(e) if e.status != 404 => return Err(e),
                    _ => {}
                }
            }
            Reply::ack()
        }

        _ => return Err(unknown(c)),
    })
}

fn unknown(c: &Call) -> Error {
    Error::unsupported(format!("[{} /{}]", c.method, c.path.join("/")))
}

fn body_or_empty(c: &Call) -> Result<Value> {
    Ok(match c.json_body()? {
        Value::Null => json!({}),
        v => v,
    })
}

fn front(app: &App) -> Value {
    json!({
        "name": app.node,
        "cluster_name": app.cluster,
        "cluster_uuid": app.store.uuid(),
        "version": {
            "number": COMPAT_VERSION,
            "build_type": "hushwatch",
            "build_hash": "unknown",
            "build_date": "2026-01-01T00:00:00Z",
            "build_snapshot": false,
            "lucene_version": "9.12.3",
            "minimum_wire_compatibility_version": "7.10.0",
            "minimum_index_compatibility_version": "7.0.0",
        },
        "hushwatch_index": env!("CARGO_PKG_VERSION"),
        "tagline": "hushwatch-index: part of the OpenSearch API, in Rust",
    })
}

fn nodes(app: &App) -> Value {
    let ip = app
        .address
        .rsplit_once(':')
        .map_or(app.address.as_str(), |a| a.0);
    json!({
        "_nodes": {"total": 1, "successful": 1, "failed": 0},
        "cluster_name": app.cluster,
        "nodes": {app.store.uuid(): {
            "name": app.node, "transport_address": app.address, "host": ip, "ip": ip, "version": NODE_VERSION,
            "build_type": "hushwatch", "roles": ["cluster_manager", "data", "ingest"], "attributes": {},
            "http": {"bound_address": [app.address], "publish_address": app.address, "max_content_length_in_bytes": 104_857_600},
            "plugins": [], "modules": [],
        }},
    })
}

fn status(app: &App) -> &'static str {
    if app.store.log_failed().is_some() {
        "red"
    } else if app.store.low_disk() || !app.store.quarantine.is_empty() {
        "yellow"
    } else {
        "green"
    }
}

fn health(app: &App, expr: Option<&str>) -> Result<Value> {
    let n = app
        .store
        .lookup(expr.unwrap_or("*"), Lookup::default())?
        .len();
    Ok(json!({
        "cluster_name": app.cluster, "status": status(app), "timed_out": false, "number_of_nodes": 1, "number_of_data_nodes": 1,
        "discovered_master": true, "discovered_cluster_manager": true, "active_primary_shards": n, "active_shards": n,
        "relocating_shards": 0, "initializing_shards": 0, "unassigned_shards": 0, "delayed_unassigned_shards": 0,
        "number_of_pending_tasks": 0, "number_of_in_flight_fetch": 0, "task_max_waiting_in_queue_millis": 0,
        "active_shards_percent_as_number": 100.0,
    }))
}

/// What only this server has: disk use, the log, and how many documents
/// were taken, refused and dropped.
fn stats(app: &App) -> Value {
    let s = &app.store;
    let k = &s.counters;
    let get = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
    let (log_bytes, syncs) = s.log_stats();
    // Added up over the indices there are now, since the program started.
    let mut t = Counts::default();
    let limits = Limits::new(s.cfg.max_templates, s.cfg.max_template_sources);
    let list: Vec<Value> = s
        .all()
        .iter()
        .map(|i| {
            let mut v = json!({"index": i.name(), "docs": i.docs(), "bytes": i.disk_bytes(), "segments": i.searcher().segment_readers().len(), "queued_bytes": get(&i.queued_bytes)});
            let c = i.template_counts();
            t.no_message += c.no_message;
            t.over_limit += c.over_limit;
            t.text_cut += c.text_cut;
            if let Some(n) = c.distinct {
                v["templates"] = json!(n);
            }
            if let Some(h) = i.template_shares() {
                v["template_sources"] = json!({
                    "places_taken": h.sources,
                    "ran_out": h.ran_out.iter().map(|r| json!({"agent": r.source.agent, "location": r.source.location, "templates": r.templates, "alerts_over_limit": r.over_limit})).collect::<Vec<_>>(),
                    "ran_out_not_listed": h.ran_out_more,
                    "all_others": {"templates": h.rest.templates, "alerts_over_limit": h.rest.over_limit},
                });
            }
            v
        })
        .collect();
    json!({
        "status": status(app), "low_disk": s.low_disk(), "bytes": s.disk_bytes(), "max_bytes": s.cfg.max_bytes, "keep_days": s.cfg.keep_days,
        "log": {"bytes": log_bytes, "syncs": syncs, "failed": s.log_failed()},
        "documents": {"indexed": get(&k.indexed), "deleted": get(&k.deleted), "refused": get(&k.refused), "dropped_by_pipeline": get(&k.dropped), "values_not_searchable": get(&k.ignored)},
        "templates": {
            "limit_per_index": limits.total, "places_for_sources": limits.places, "share_of_a_place": limits.share, "share_of_all_others": limits.rest,
            "mask_version": MASK_VERSION, "alerts_over_limit": t.over_limit,
            "alerts_without_message": t.no_message, "texts_cut": t.text_cut,
        },
        "set_aside": {
            "indices": s.quarantine.indices.iter().map(|(dir, why)| json!({"folder": dir, "why": why})).collect::<Vec<_>>(),
            "logged_writes": s.quarantine.records, "log_tail_bytes": s.quarantine.tail_bytes,
        },
        "open_scrolls": app.cursors.lock().unwrap_or_else(|e| e.into_inner()).sweep(),
        "indices_expired": get(&k.expired), "indices": list,
    })
}

fn size(n: u64) -> String {
    let mut v = n as f64;
    for u in ["b", "kb", "mb", "gb"] {
        if v < 1024.0 {
            return if u == "b" {
                format!("{n}b")
            } else {
                format!("{v:.1}{u}")
            };
        }
        v /= 1024.0;
    }
    format!("{v:.1}tb")
}

fn cat(app: &App, c: &Call, p: &[&str]) -> Result<Reply> {
    let pattern = p.get(1).copied().unwrap_or("*");
    let fits = |n: &str| pattern.split(',').any(|q| glob(q, n));
    let mut rows: Vec<Vec<(&str, String)>> = Vec::new();
    match p.first().copied().unwrap_or("") {
        "health" => {
            let now = now_ms();
            let n = app.store.names().len().to_string();
            rows.push(vec![
                ("epoch", (now / 1000).to_string()),
                (
                    "timestamp",
                    dates::format(now, "HH:mm:ss", &jiff::tz::TimeZone::UTC),
                ),
                ("cluster", app.cluster.clone()),
                ("status", status(app).into()),
                ("node.total", "1".into()),
                ("node.data", "1".into()),
                ("discovered_cluster_manager", "true".into()),
                ("shards", n.clone()),
                ("pri", n),
                ("relo", "0".into()),
                ("init", "0".into()),
                ("unassign", "0".into()),
                ("pending_tasks", "0".into()),
                ("max_task_wait_time", "-".into()),
                ("active_shards_percent", "100.0%".into()),
            ]);
        }
        "indices" => {
            for (i, _) in app.store.lookup(pattern, search::lookup(c))? {
                let (n, b) = (i.docs().to_string(), size(i.disk_bytes()));
                rows.push(vec![
                    ("health", status(app).into()),
                    ("status", "open".into()),
                    ("index", i.name()),
                    ("uuid", i.uuid.clone()),
                    ("pri", "1".into()),
                    ("rep", "0".into()),
                    ("docs.count", n),
                    (
                        "docs.deleted",
                        (i.searcher()
                            .segment_readers()
                            .iter()
                            .map(|s| u64::from(s.num_deleted_docs()))
                            .sum::<u64>())
                        .to_string(),
                    ),
                    ("store.size", b.clone()),
                    ("pri.store.size", b),
                ]);
            }
        }
        "templates" => {
            let cat = app.store.catalog();
            let pats = |t: &Value| {
                format!(
                    "[{}]",
                    t["index_patterns"].as_array().map_or(String::new(), |a| a
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", "))
                )
            };
            for (k, key, l) in [
                (&cat.templates, "order", ""),
                (&cat.index_templates, "priority", "[]"),
            ] {
                for (n, t) in k.iter().filter(|(n, _)| fits(n)) {
                    rows.push(vec![
                        ("name", n.clone()),
                        ("index_patterns", pats(t)),
                        ("order", t[key].as_i64().unwrap_or(0).to_string()),
                        (
                            "version",
                            t["version"]
                                .as_i64()
                                .map_or(String::new(), |v| v.to_string()),
                        ),
                        ("composed_of", l.into()),
                    ]);
                }
            }
        }
        "aliases" => {
            for i in app.store.all() {
                for (a, _) in i
                    .with_meta(|m| m.aliases.clone())
                    .iter()
                    .filter(|(a, _)| fits(a))
                {
                    rows.push(vec![
                        ("alias", a.clone()),
                        ("index", i.name()),
                        ("filter", "-".into()),
                        ("routing.index", "-".into()),
                        ("routing.search", "-".into()),
                        ("is_write_index", "-".into()),
                    ]);
                }
            }
        }
        "count" => {
            let n: u64 = app
                .store
                .lookup(pattern, search::lookup(c))?
                .iter()
                .map(|(i, _)| i.docs())
                .sum();
            rows.push(vec![
                ("epoch", (now_ms() / 1000).to_string()),
                ("count", n.to_string()),
            ]);
        }
        "nodes" => rows.push(vec![
            ("ip", app.address.clone()),
            ("node.role", "dim".into()),
            ("name", app.node.clone()),
        ]),
        "plugins" => {}
        _ => return Err(unknown(c)),
    }
    if let Some(h) = c.get("h") {
        let want: Vec<&str> = h.split(',').collect();
        for r in &mut rows {
            r.retain(|(k, _)| want.contains(k));
        }
    }
    let as_json = c
        .get("format")
        .map_or(c.json, |f| f.eq_ignore_ascii_case("json"));
    if as_json {
        let l = rows
            .into_iter()
            .map(|r| {
                Value::Object(
                    r.into_iter()
                        .map(|(k, v)| (k.to_string(), json!(v)))
                        .collect(),
                )
            })
            .collect();
        return Ok(Reply::ok(Value::Array(l)));
    }
    let mut lines: Vec<Vec<String>> = Vec::new();
    if let (true, Some(r)) = (c.flag("v", false), rows.first()) {
        lines.push(r.iter().map(|(k, _)| k.to_string()).collect());
    }
    lines.extend(
        rows.into_iter()
            .map(|r| r.into_iter().map(|(_, v)| v).collect()),
    );
    let cols = lines.first().map_or(0, Vec::len);
    let width: Vec<usize> = (0..cols)
        .map(|i| lines.iter().map(|l| l[i].len()).max().unwrap_or(0))
        .collect();
    let text: String = lines
        .iter()
        .map(|l| {
            l.iter()
                .zip(&width)
                .map(|(s, w)| format!("{s:w$}"))
                .collect::<Vec<_>>()
                .join(" ")
                .trim_end()
                .to_string()
                + "\n"
        })
        .collect();
    Ok(Reply {
        status: 200,
        body: Payload::Text(text),
    })
}

fn templates(app: &App, c: &Call, kind: &str, name: Option<&str>) -> Result<Reply> {
    let pick = |cat: hushwatch_index_store::store::Catalog| match kind {
        "_template" => cat.templates,
        "_index_template" => cat.index_templates,
        _ => cat.components,
    };
    match (c.method.as_str(), name) {
        ("GET", n) => {
            let fits = |k: &str| n.is_none_or(|n| n.split(',').any(|p| glob(p, k)));
            let all: Vec<(String, Value)> = pick(app.store.catalog())
                .into_iter()
                .filter(|(k, _)| fits(k))
                .collect();
            let exact = n.is_some_and(|n| !n.contains('*'));
            if kind == "_template" {
                let status = if exact && all.is_empty() { 404 } else { 200 };
                return Ok(Reply::with(
                    status,
                    Value::Object(all.into_iter().collect()),
                ));
            }
            if exact && all.is_empty() {
                return Err(Error::new(
                    404,
                    "resource_not_found_exception",
                    format!(
                        "{} matching [{}] not found",
                        kind.trim_start_matches('_').replace('_', " "),
                        n.unwrap_or("")
                    ),
                ));
            }
            let (list, one) = if kind == "_index_template" {
                ("index_templates", "index_template")
            } else {
                ("component_templates", "component_template")
            };
            Ok(Reply::ok(
                json!({list: all.into_iter().map(|(k, v)| json!({"name": k, one: v})).collect::<Vec<_>>()}),
            ))
        }
        ("PUT" | "POST", Some(n)) => {
            let mut b = c.json_body()?;
            let o = b
                .as_object_mut()
                .ok_or_else(|| Error::parsing("a template must be an object"))?;
            if kind != "_component_template" {
                let p = o
                    .get("index_patterns")
                    .cloned()
                    .map(|p| if p.is_string() { json!([p]) } else { p });
                let ok = p
                    .as_ref()
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_string));
                if !ok {
                    return Err(Error::illegal("index patterns are missing"));
                }
                o.insert("index_patterns".into(), p.unwrap_or_default());
            }
            let known: &[&str] = match kind {
                "_template" => &[
                    "order",
                    "index_patterns",
                    "settings",
                    "mappings",
                    "aliases",
                    "version",
                ],
                "_index_template" => &[
                    "index_patterns",
                    "template",
                    "priority",
                    "composed_of",
                    "version",
                    "_meta",
                ],
                _ => &["template", "version", "_meta"],
            };
            if let Some(k) = o.keys().find(|k| !known.contains(&k.as_str())) {
                return Err(Error::unsupported(format!("[{k}] in {kind}")));
            }
            if kind == "_template" {
                o.entry("order").or_insert(json!(0));
                o.entry("mappings").or_insert(json!({}));
                o.entry("aliases").or_insert(json!({}));
                let s = nested_settings(&flat_settings(o.get("settings").unwrap_or(&Value::Null)));
                o.insert("settings".into(), s);
            }
            // A mapping that cannot be used is refused now, not on the first write.
            let m = if kind == "_template" {
                &b["mappings"]
            } else {
                &b["template"]["mappings"]
            };
            hushwatch_index_store::mapping::Mapping::new(m.clone(), usize::MAX)?;
            app.store.change_catalog(|cat| {
                if kind == "_index_template" {
                    for n in b["composed_of"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                        if !cat.components.contains_key(n) {
                            return Err(Error::illegal(format!("index template refers to component template [{n}], which does not exist")));
                        }
                    }
                }
                let t = match kind {
                    "_template" => &mut cat.templates,
                    "_index_template" => &mut cat.index_templates,
                    _ => &mut cat.components,
                };
                t.insert(n.into(), b);
                Ok(())
            })?;
            Ok(Reply::ack())
        }
        ("DELETE", Some(n)) => {
            let had = app.store.change_catalog(|cat| {
                let t = match kind {
                    "_template" => &mut cat.templates,
                    "_index_template" => &mut cat.index_templates,
                    _ => &mut cat.components,
                };
                Ok(t.remove(n).is_some())
            })?;
            if !had {
                return Err(Error::new(
                    404,
                    "index_template_missing_exception",
                    format!("index_template [{n}] missing"),
                ));
            }
            Ok(Reply::ack())
        }
        _ => Err(unknown(c)),
    }
}

fn pipelines(app: &App, c: &Call, name: Option<&str>) -> Result<Reply> {
    match (c.method.as_str(), name) {
        ("GET", n) => {
            let fits = |k: &str| n.is_none_or(|n| n.split(',').any(|p| glob(p, k)));
            let all: Map<String, Value> = app
                .store
                .catalog()
                .pipelines
                .into_iter()
                .filter(|(k, _)| fits(k))
                .collect();
            let missing = all.is_empty() && n.is_some_and(|n| !n.contains('*'));
            Ok(Reply::with(
                if missing { 404 } else { 200 },
                Value::Object(all),
            ))
        }
        ("PUT", Some(n)) => {
            app.store.put_pipeline(n, c.json_body()?)?;
            Ok(Reply::ack())
        }
        ("DELETE", Some(n)) => {
            if !app.store.delete_pipeline(n)? {
                return Err(Error::new(
                    404,
                    "resource_not_found_exception",
                    format!("pipeline [{n}] is missing"),
                ));
            }
            Ok(Reply::ack())
        }
        _ => Err(unknown(c)),
    }
}

/// Aliases by index, and whether any had the wanted name.
fn aliases(app: &App, c: &Call, expr: &str, name: Option<&str>) -> Result<(Value, bool)> {
    let mut out = Map::new();
    for (i, _) in app.store.lookup(expr, search::lookup(c))? {
        let (index, all) = i.with_meta(|m| (m.name.clone(), m.aliases.clone()));
        let a: Map<String, Value> = all
            .into_iter()
            .filter(|(a, _)| name.is_none_or(|n| n.split(',').any(|p| p == "_all" || glob(p, a))))
            .collect();
        if name.is_none() || !a.is_empty() {
            out.insert(index, json!({ "aliases": a }));
        }
    }
    let any = !out.is_empty();
    Ok((Value::Object(out), any))
}

fn alias_reply(app: &App, c: &Call, expr: &str, name: &str) -> Result<Reply> {
    let (v, any) = aliases(app, c, expr, Some(name))?;
    if !any && !name.contains('*') {
        return Ok(Reply::with(
            404,
            json!({"error": format!("alias [{name}] missing"), "status": 404}),
        ));
    }
    Ok(Reply::ok(v))
}

/// A mapping as the stock indexer writes it back: `dynamic` as a word, and
/// no empty lists of fields.
fn shown(m: &Value) -> Value {
    let Value::Object(o) = m else {
        return m.clone();
    };
    let part = o.iter().filter_map(|(k, v)| match v {
        Value::Bool(b) if k == "dynamic" => Some((k.clone(), json!(b.to_string()))),
        Value::Object(p) if k == "properties" && p.is_empty() => None,
        v => Some((k.clone(), shown(v))),
    });
    Value::Object(part.collect())
}

fn mappings(app: &App, c: &Call, expr: &str) -> Result<Value> {
    let l = app.store.lookup(expr, search::lookup(c))?;
    Ok(Value::Object(
        l.iter()
            .map(|(i, _)| (i.name(), json!({"mappings": shown(&i.mapping().json)})))
            .collect(),
    ))
}

fn index_settings(i: &Arc<Idx>) -> Value {
    let s = i.with_meta(|m| {
        let mut s = m.settings.clone();
        s.insert(
            "index.creation_date".into(),
            json!(m.created_ms.to_string()),
        );
        s.insert("index.uuid".into(), json!(m.uuid));
        s.insert("index.provided_name".into(), json!(m.name));
        s
    });
    nested_settings(&s)
}

fn settings(app: &App, c: &Call, expr: &str) -> Result<Value> {
    let l = app.store.lookup(expr, search::lookup(c))?;
    Ok(Value::Object(
        l.iter()
            .map(|(i, _)| (i.name(), json!({"settings": index_settings(i)})))
            .collect(),
    ))
}

fn refresh(app: &App, c: &Call, expr: &str) -> Result<Reply> {
    let l = app.store.lookup(expr, search::lookup(c))?;
    l.iter().try_for_each(|(i, _)| i.refresh())?;
    Ok(Reply::ok(json!({"_shards": search::shards(l.len())})))
}

fn flush(app: &App, c: &Call, expr: &str) -> Result<Reply> {
    let l = app.store.lookup(expr, search::lookup(c))?;
    app.store.harden()?;
    Ok(Reply::ok(json!({"_shards": search::shards(l.len())})))
}

fn index_stats(app: &App, c: &Call, expr: &str) -> Result<Value> {
    let l = app.store.lookup(expr, search::lookup(c))?;
    let one = |docs: u64, bytes: u64| json!({"docs": {"count": docs, "deleted": 0}, "store": {"size_in_bytes": bytes}});
    let (mut d, mut b) = (0, 0);
    let mut out = Map::new();
    for (i, _) in &l {
        let (x, y) = (i.docs(), i.disk_bytes());
        (d, b) = (d + x, b + y);
        out.insert(
            i.name(),
            json!({"uuid": i.uuid, "primaries": one(x, y), "total": one(x, y)}),
        );
    }
    Ok(
        json!({"_shards": search::shards(l.len()), "_all": {"primaries": one(d, b), "total": one(d, b)}, "indices": out}),
    )
}

fn resolve(app: &App, c: &Call, expr: &str) -> Result<Value> {
    let part = |p: &str, n: &str| p.split(',').any(|q| glob(q, n));
    let mut idx = Vec::new();
    let mut al: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    if !expr.contains(':') {
        for i in app.store.all() {
            let m = i.meta();
            if !c.admin() && m.name.starts_with('.') {
                continue;
            }
            for a in m.aliases.keys().filter(|a| part(expr, a)) {
                al.entry(a.clone()).or_default().push(m.name.clone());
            }
            if part(expr, &m.name) {
                let mut v = json!({"name": m.name});
                if !m.aliases.is_empty() {
                    v["aliases"] = json!(m.aliases.keys().collect::<Vec<_>>());
                }
                v["attributes"] = json!(["open"]);
                idx.push(v);
            }
        }
    }
    let al: Vec<Value> = al
        .into_iter()
        .map(|(a, i)| json!({"name": a, "indices": i}))
        .collect();
    Ok(json!({"indices": idx, "aliases": al, "data_streams": []}))
}

fn analyze(c: &Call) -> Result<Reply> {
    let b = c.json_body()?;
    if b["analyzer"].as_str().is_some_and(|a| a != "standard")
        || b.get("tokenizer").is_some()
        || b.get("field").is_some()
    {
        return Err(Error::unsupported(
            "_analyze with anything but the standard analyzer",
        ));
    }
    let texts: Vec<&str> = match &b["text"] {
        Value::String(s) => vec![s],
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
        _ => return Err(Error::illegal("text is missing")),
    };
    let t: Vec<Value> = texts
        .iter()
        .flat_map(|t| hushwatch_index_store::text::words_at(t))
        .enumerate()
        .map(|(i, (a, b, w))| json!({"token": w, "start_offset": a, "end_offset": b, "type": "<ALPHANUM>", "position": i}))
        .collect();
    Ok(Reply::ok(json!({ "tokens": t })))
}
