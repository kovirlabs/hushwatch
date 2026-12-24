//! What baselines by hour cost: counted from the columns, and as a search
//! (step T4). In this process, without a server or a container, so that the
//! parts of a search can be timed by themselves.

use crate::corpus::{DAYS, Rng, SPAN, START, alert, time};
use crate::docker::{Res, run};
use crate::queries::SHAPES;
use hushwatch_index_store::bits::Bits;
use hushwatch_index_store::counts::{Ask, By, counts};
use hushwatch_index_store::index::Condition;
use hushwatch_index_store::search::{Scope, Target};
use hushwatch_index_store::store::{Action, Config, Lookup, Op, Store};
use hushwatch_index_store::templates::{self, Tag};
use hushwatch_index_store::{aggs, query, search};
use rayon::prelude::*;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// Counts of each template of each source by hour: what a baseline is made
/// of.
pub fn baseline() -> Value {
    json!({"agent": {"terms": {"field": "agent.id", "size": 1000}, "aggs": {
        "location": {"terms": {"field": "location", "size": 1000}, "aggs": {
            "template": {"terms": {"field": templates::FIELD, "size": 20_000}, "aggs": {
                "hour": {"date_histogram": {"field": "timestamp", "fixed_interval": "1h", "min_doc_count": 1}}}}}}}}})
}

/// The alerts of the benchmark, or with more log files and messages: 8 files
/// on each agent and up to 200 kinds of message, a few of them most of the
/// time.
fn made(i: u64, n: u64, varied: bool) -> Value {
    let mut a = alert(i, n);
    if varied {
        let mut r = Rng(i ^ 0x7661_7269);
        let word: String = format!("{:03}", r.skewed(200))
            .bytes()
            .map(|b| char::from(b - b'0' + b'k'))
            .collect();
        a["location"] = json!(format!("/var/log/app{}.log", r.skewed(8)));
        a["full_log"] = json!(format!(
            "service {word}: {}",
            a["full_log"].as_str().unwrap_or("")
        ));
    }
    a
}

fn mapping() -> Value {
    let kw = json!({"type": "keyword"});
    json!({"settings": {"index.refresh_interval": "5s"}, "mappings": {"properties": {
        "timestamp": {"type": "date"}, "full_log": {"type": "text"}, "location": kw, "id": kw,
        "agent": {"properties": {"id": kw, "name": kw, "ip": kw}},
        "manager": {"properties": {"name": kw}}, "decoder": {"properties": {"name": kw}},
        "rule": {"properties": {"id": kw, "level": {"type": "long"}, "description": kw, "groups": kw,
            "firedtimes": {"type": "long"}, "mail": {"type": "boolean"}, "pci_dss": kw, "gdpr": kw,
            "mitre": {"properties": {"id": kw, "technique": kw, "tactic": kw}}}},
        "data": {"properties": {"srcip": kw, "srcuser": kw, "srcport": kw, "dstport": kw}}}}})
}

pub fn index_of(ms: i64) -> String {
    format!("wazuh-alerts-4.x-{}", time(ms)[..10].replace('-', "."))
}

fn config(dir: &Path) -> Config {
    Config {
        min_free: 0,
        keep_days: 0,
        ..Config::new(dir)
    }
}

pub fn load(dir: &Path, n: u64, varied: bool) -> Res<Arc<Store>> {
    let s = Store::open(config(dir)).map_err(|e| e.to_string())?;
    for d in 0..DAYS {
        s.create_index(&index_of(START + d * 86_400_000), &mapping())
            .map_err(|e| e.to_string())?;
    }
    for from in (0..n).step_by(20_000) {
        let ops: Vec<Op> = (from..(from + 20_000).min(n))
            .into_par_iter()
            .map(|i| Op {
                action: Action::Index,
                index: index_of(START + (i as i128 * SPAN as i128 / n as i128) as i64),
                id: None,
                pipeline: None,
                cond: Condition::default(),
                body: made(i, n, varied).to_string().into_bytes(),
            })
            .collect();
        for d in s.bulk(ops) {
            d.result.map_err(|e| e.to_string())?;
        }
    }
    s.harden().map_err(|e| e.to_string())?;
    Ok(s)
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    (v[v.len() / 2] * 1000.0).round() / 1000.0
}

/// Median milliseconds of the whole search, of finding what matches, and of
/// the aggregations.
fn parts(targets: &[Target], bodies: &[Value]) -> Res<Value> {
    let (mut all, mut find, mut count) = (vec![], vec![], vec![]);
    let ms = |t: Instant| t.elapsed().as_secs_f64() * 1000.0;
    for (i, b) in bodies.iter().enumerate() {
        let t = Instant::now();
        let r = search::search_text(targets, b, 0).map_err(|e| e.to_string())?;
        std::hint::black_box(&r);
        let whole = ms(t);
        let scope = Scope::new(targets, 0);
        let q = query::parse(&b["query"]).map_err(|e| e.to_string())?;
        let t = Instant::now();
        let sets = scope.matches(&q).map_err(|e| e.to_string())?;
        let found = ms(t);
        let mut counted = 0.0;
        if let Some(a) = b.get("aggs") {
            let a = aggs::parse(a, 0).map_err(|e| e.to_string())?;
            let docs = std::cell::OnceCell::new();
            let t = Instant::now();
            aggs::run(&scope, &a, &sets, || {
                docs.get_or_init(|| sets.iter().map(Bits::to_vec).collect())
            })
            .map_err(|e| e.to_string())?;
            counted = ms(t);
        }
        // The first ones fill caches.
        if i >= bodies.len() / 4 {
            all.push(whole);
            find.push(found);
            count.push(counted);
        }
    }
    Ok(json!({"whole_ms": median(all), "matching_ms": median(find), "counting_ms": median(count)}))
}

/// Alerts for each cell of a table by time, source, template and rule.
fn cells(n: u64, varied: bool) -> Value {
    let keys: Vec<(i64, u64, u64)> = (0..n)
        .into_par_iter()
        .map(|i| {
            let a = made(i, n, varied);
            let ms = START + (i as i128 * SPAN as i128 / n as i128) as i64;
            let (mut id, mut source) = (0, String::new());
            if let Tag::Of {
                id: t, source: s, ..
            } = templates::tag(&a)
            {
                id = t;
                source = format!("{s:?}{}", a["rule"]["id"]);
            }
            use std::hash::{DefaultHasher, Hash, Hasher};
            let mut h = DefaultHasher::new();
            source.hash(&mut h);
            (ms, id, h.finish())
        })
        .collect();
    let of = |unit: i64| {
        keys.iter()
            .map(|k| (k.0 / unit, k.1, k.2))
            .collect::<HashSet<_>>()
            .len()
    };
    let kinds: HashSet<u64> = keys.iter().map(|k| k.1).collect();
    let pairs = of(i64::MAX);
    json!({"templates": kinds.len(), "sources_with_template_and_rule": pairs,
        "minute": of(60_000), "hour": of(3_600_000), "day": of(86_400_000)})
}

/// Kilobytes this process has allocated and touched; files it reads are not
/// in it.
fn memory() -> i64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            let n = l.strip_prefix("RssAnon:")?;
            n.split_whitespace().next()?.parse().ok()
        })
        .unwrap_or(0)
}

const ASKED: [(&str, By, bool); 3] = [
    ("all_by_hour", By::Hour, false),
    ("all_by_day", By::Day, false),
    ("one_agent_by_hour_of_week", By::WeekHour, true),
];

fn ask(i: i64, by: By, one: bool) -> Ask {
    Ask {
        from: START + i * 60_000,
        to: START + SPAN,
        by,
        agent: one.then(|| "001".into()),
        location: None,
    }
}

/// How much one question adds at most, looked at every millisecond. For a
/// process of its own: in one that has done other work, what that left behind
/// would be used again and nothing would be seen.
pub fn peak(dir: &str, name: &str) -> Res<()> {
    let (_, by, one) = ASKED
        .into_iter()
        .find(|a| a.0 == name)
        .ok_or("no such question")?;
    let store = Store::open(config(Path::new(dir))).map_err(|e| e.to_string())?;
    let targets = store
        .targets("wazuh-alerts-*", Lookup::default())
        .map_err(|e| e.to_string())?;
    let before = memory();
    let most = std::thread::scope(|s| {
        let work = s.spawn(|| counts(&targets, &ask(0, by, one)));
        let mut most = 0;
        while !work.is_finished() {
            most = most.max(memory());
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        most
    });
    println!("{}", most.max(memory()) - before);
    Ok(())
}

/// Time of the counts, and that each alert is in them once.
fn asked(targets: &[Target], by: By, one: bool, alerts: u64) -> Res<Value> {
    let first = counts(targets, &ask(0, by, one)).map_err(|e| e.to_string())?;
    let n: usize = first.rows.iter().map(|r| r.1.len()).sum();
    let sum: u64 = first.rows.iter().flat_map(|r| &r.1).map(|c| c.1).sum();
    if !one && sum != alerts {
        return Err(format!("{sum} of {alerts} alerts were counted"));
    }
    let mut ms = Vec::new();
    for i in 0..15 {
        let t = Instant::now();
        counts(targets, &ask(i, by, one)).map_err(|e| e.to_string())?;
        ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    Ok(json!({"ms": median(ms), "rows": first.rows.len(), "counts": n}))
}

pub fn measure(sizes: &[u64], machine: &str, samples: u64, work: &Path, busy: bool) -> Res<Value> {
    let e = |e: std::io::Error| e.to_string();
    let load_before = std::fs::read_to_string("/proc/loadavg").map_err(e)?;
    let line = |c: &str, a: &[&str]| run(c, a).unwrap_or_default().trim().to_string();
    // Before the work, in case the files change meanwhile.
    let commit = line("git", &["describe", "--always", "--dirty"]);
    let mut results = Vec::new();
    for n in sizes {
        for varied in [false, true] {
            let dir = work.join(format!("summaries-{}-{n}-{varied}", std::process::id()));
            let store = load(&dir, *n, varied)?;
            let targets = store
                .targets("wazuh-alerts-*", Lookup::default())
                .map_err(|e| e.to_string())?;
            let segments: usize = targets
                .iter()
                .map(|t| t.searcher.segment_readers().len())
                .sum();
            let mut shapes = serde_json::Map::new();
            for q in &SHAPES {
                let b: Vec<Value> = (0..samples)
                    .map(|i| serde_json::from_str(&q.body(i)).unwrap_or_default())
                    .collect();
                shapes.insert(q.name.into(), parts(&targets, &b)?);
            }
            // Slow, so fewer of them.
            let b: Vec<Value> = (0..5)
                .map(|i| json!({"size": 0, "query": {"range": {"timestamp": {"gte": START + i as i64 * 60_000}}}, "aggs": baseline()}))
                .collect();
            let v = parts(&targets, &b).unwrap_or_else(|e| json!({"refused": e}));
            shapes.insert("baseline_by_hour".into(), v);
            let mut answers = serde_json::Map::new();
            for (name, by, one) in ASKED {
                let v = asked(&targets, by, one, *n).unwrap_or_else(|e| json!({"refused": e}));
                answers.insert(name.into(), v);
            }
            drop(targets);
            store.close().map_err(|e| e.to_string())?;
            drop(store);
            let me = std::env::current_exe().map_err(e)?;
            for (name, ..) in ASKED {
                let a = ["counts-memory", &dir.to_string_lossy(), name].map(String::from);
                let kb = run(&me.to_string_lossy(), &a.each_ref().map(String::as_str))?;
                answers[name]["peak_extra_kb"] = json!(kb.trim().parse::<i64>().unwrap_or(-1));
            }
            results.push(
                json!({"alerts": n, "varied": varied, "days": DAYS, "segments": segments,
                "cells": cells(*n, varied), "searches": shapes, "counts": answers}),
            );
            std::fs::remove_dir_all(&dir).map_err(e)?;
            eprintln!("{n} alerts, varied {varied}: done");
        }
    }
    // How far alerts fold needs no store and does not depend on what else
    // the machine does.
    let folding: Vec<Value> = [20_000, 200_000, 1_000_000]
        .iter()
        .flat_map(|n| {
            [false, true]
                .map(|v| json!({"alerts": n, "varied": v, "days": DAYS, "cells": cells(*n, v)}))
        })
        .collect();
    Ok(json!({
        "what": "parts of a search, in process, and how far alerts fold into cells by time, source, template and rule",
        "machine": machine,
        "os": line("uname", &["-srm"]),
        "rust": line("rustc", &["--version"]),
        "commit": commit,
        "command": format!("cargo run --release -p hushwatch-index-bench -- counts --machine {machine} --sizes {}{} --work DIR",
            sizes.iter().map(u64::to_string).collect::<Vec<_>>().join(","), if busy { " --busy-ok" } else { "" }),
        "samples": samples,
        "load_before": load_before.trim(),
        "load_after": std::fs::read_to_string("/proc/loadavg").map_err(e)?.trim(),
        "note": if busy {
            "busy machine, other work was running: times only show proportions and no speed may be claimed from them"
        } else {
            "said to be a quiet machine; see the load"
        },
        "threads": rayon::current_num_threads(),
        "store_on": line("stat", &["-f", "-c", "%T", &work.to_string_lossy()]),
        "results": results,
        "folding": folding,
    }))
}
