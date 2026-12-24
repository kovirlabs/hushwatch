//! The searches: the shapes the stock Wazuh dashboard was recorded sending
//! (docs/index-api-capture.md), with time ranges that never repeat, so that
//! neither system answers from a result cache.

use crate::corpus::{Rng, SPAN, START, time};
use serde_json::{Value, json};

pub struct Shape {
    pub name: &'static str,
    /// Counts that are estimates by design are compared with a margin.
    pub estimate: bool,
    body: fn(Vec<Value>) -> Value,
    extra: fn(&mut Rng) -> Vec<Value>,
}

fn none(_: &mut Rng) -> Vec<Value> {
    vec![]
}

fn wrap(filter: Vec<Value>) -> Value {
    json!({"bool": {"must": [], "filter": filter, "should": [], "must_not": []}})
}

fn aggs(filter: Vec<Value>, a: Value) -> Value {
    json!({"size": 0, "track_total_hits": true, "stored_fields": ["*"], "script_fields": {},
        "_source": {"excludes": ["@timestamp"]}, "query": wrap(filter), "aggs": a})
}

fn terms(f: &str, n: u32) -> Value {
    json!({"field": f, "order": {"_count": "desc"}, "size": n})
}

fn over_time(interval: &str) -> Value {
    json!({"date_histogram": {"field": "timestamp", "fixed_interval": interval, "time_zone": "UTC", "min_doc_count": 1}})
}

pub const SHAPES: [Shape; 9] = [
    // The event list: newest 500, with the histogram above it.
    Shape {
        name: "event_list",
        estimate: false,
        body: |f| {
            json!({"size": 500, "version": true, "track_total_hits": true,
                "sort": [{"timestamp": {"order": "desc", "unmapped_type": "boolean"}}],
                "stored_fields": ["*"], "script_fields": {}, "_source": {"excludes": ["@timestamp"]},
                "docvalue_fields": [{"field": "timestamp", "format": "date_time"}],
                "query": wrap(f), "aggs": {"2": over_time("3h")}})
        },
        extra: none,
    },
    Shape {
        name: "histogram",
        estimate: false,
        body: |f| aggs(f, json!({"2": over_time("30m")})),
        extra: none,
    },
    Shape {
        name: "top_agents",
        estimate: false,
        body: |f| aggs(f, json!({"2": {"terms": terms("agent.name", 5)}})),
        extra: none,
    },
    Shape {
        name: "top_techniques",
        estimate: false,
        body: |f| {
            aggs(
                f,
                json!({"2": {"terms": terms("rule.mitre.technique", 10)}}),
            )
        },
        extra: none,
    },
    Shape {
        name: "levels_over_time",
        estimate: false,
        body: |f| {
            aggs(
                f,
                json!({"3": {"terms": terms("rule.level", 10), "aggs": {"2": over_time("30m")}}}),
            )
        },
        extra: none,
    },
    Shape {
        name: "top_sources",
        estimate: false,
        body: |f| aggs(f, json!({"2": {"terms": terms("data.srcip", 10)}})),
        extra: none,
    },
    Shape {
        name: "distinct_sources",
        estimate: true,
        body: |f| aggs(f, json!({"2": {"cardinality": {"field": "data.srcip"}}})),
        extra: none,
    },
    // Words typed into the search bar.
    Shape {
        name: "typed_search",
        estimate: false,
        body: |f| json!({"size": 100, "track_total_hits": true, "sort": [{"timestamp": {"order": "desc"}}], "query": wrap(f)}),
        extra: |r| {
            let q = format!(
                "full_log:(failed AND user{}) AND rule.level:>=5",
                r.below(40)
            );
            vec![
                json!({"query_string": {"query": q, "analyze_wildcard": true, "time_zone": "UTC"}}),
            ]
        },
    },
    // A filter pinned from a value, and one negated.
    Shape {
        name: "filtered_list",
        estimate: false,
        body: |f| json!({"size": 100, "track_total_hits": true, "sort": [{"timestamp": {"order": "desc"}}], "query": wrap(f)}),
        extra: |r| {
            vec![
                json!({"match_phrase": {"agent.name": {"query": format!("host-{:02}", 1 + r.below(12))}}}),
                json!({"bool": {"must_not": [{"match_phrase": {"rule.groups": "firewall"}}]}}),
            ]
        },
    },
];

impl Shape {
    /// The search with the time range (and words) of number `i`.
    pub fn body(&self, seed: u64) -> String {
        let mut r = Rng(seed);
        // Between one day and all of it, as people choose.
        let len = SPAN / 10 + r.below((SPAN * 9 / 10) as u64) as i64;
        let from = START + r.below((SPAN - len + 1) as u64) as i64;
        let mut f = vec![
            json!({"match_all": {}}),
            json!({"range": {"timestamp": {"gte": time(from).replace("+0000", "Z"), "lte": time(from + len).replace("+0000", "Z"), "format": "strict_date_optional_time"}}}),
        ];
        f.extend((self.extra)(&mut r));
        (self.body)(f).to_string()
    }
}

/// The parts of an answer that must be the same in both systems.
pub fn essence(v: &Value) -> Value {
    let hits: Vec<Value> = v["hits"]["hits"]
        .as_array()
        .map(|h| {
            h.iter()
                .map(|h| json!([h["_index"], h["_source"], h["sort"]]))
                .collect()
        })
        .unwrap_or_default();
    json!({"total": v["hits"]["total"], "hits": hits, "aggregations": v["aggregations"], "timed_out": v["timed_out"], "failed": v["_shards"]["failed"]})
}

/// Differences between two answers, as text. `a` is the stock one.
///
/// The stock system counts the largest terms per shard and says how far off
/// it may be; a difference within what it says is not one.
pub fn differ(a: &Value, b: &Value, margin: f64, at: &str, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let bound = |m: &serde_json::Map<String, Value>| {
                m.get("doc_count_error_upper_bound").and_then(Value::as_u64)
            };
            if bound(x).is_some_and(|n| n > 0) {
                out.push(format!(
                    "~{at}: the stock counts are estimates here (error up to {})",
                    bound(x).unwrap_or(0)
                ));
                return;
            }
            for k in x.keys().chain(y.keys().filter(|k| !x.contains_key(*k))) {
                let none = &Value::Null;
                differ(
                    x.get(k).unwrap_or(none),
                    y.get(k).unwrap_or(none),
                    margin,
                    &format!("{at}.{k}"),
                    out,
                );
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            if x.len() != y.len() {
                out.push(format!("{at}: {} against {} entries", x.len(), y.len()));
            }
            for (i, (p, q)) in x.iter().zip(y).enumerate() {
                differ(p, q, margin, &format!("{at}[{i}]"), out);
            }
        }
        (Value::Number(x), Value::Number(y)) => {
            let (p, q) = (x.as_f64().unwrap_or(0.0), y.as_f64().unwrap_or(0.0));
            if (p - q).abs() > margin * p.abs() {
                out.push(format!("{at}: {p} against {q}"));
            }
        }
        _ if a == b => {}
        _ => out.push(format!("{at}: {} against {}", short(a), short(b))),
    }
}

fn short(v: &Value) -> String {
    v.to_string().chars().take(80).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differences_are_found() {
        let a = json!({"n": 10, "l": [1, 2], "s": "x"});
        let mut out = vec![];
        differ(&a, &a, 0.0, "", &mut out);
        assert!(out.is_empty());
        differ(
            &a,
            &json!({"n": 11, "l": [1], "s": "y", "z": 1}),
            0.0,
            "",
            &mut out,
        );
        assert_eq!(out.len(), 4, "{out:?}");
        out.clear();
        differ(&json!({"n": 100}), &json!({"n": 103}), 0.05, "", &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn searches_do_not_repeat() {
        for s in &SHAPES {
            let mut v: Vec<String> = (0..500).map(|i| s.body(i)).collect();
            v.sort();
            v.dedup();
            assert_eq!(v.len(), 500, "{}", s.name);
        }
    }
}
