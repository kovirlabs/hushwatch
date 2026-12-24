//! Which documents a search returns, in which order, and as what text. The
//! answers are compared with a plain sort of all documents, on generated
//! data.

use hushwatch_index_store::index::Condition;
use hushwatch_index_store::search;
use hushwatch_index_store::store::{Action, Config, Lookup, Op, Store};
use serde_json::{Value, json};
use std::cmp::Ordering;
use std::path::Path;
use std::sync::Arc;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % n
    }
}

fn open(dir: &Path) -> Arc<Store> {
    Store::open(Config {
        threads: 1,
        thread_bytes: 16 << 20,
        min_free: 0,
        ..Config::new(dir)
    })
    .unwrap()
}

fn op(action: Action, index: &str, id: &str, body: Vec<u8>) -> Op {
    Op {
        action,
        index: index.into(),
        id: Some(id.into()),
        pipeline: None,
        cond: Condition::default(),
        body,
    }
}

fn refresh(s: &Store) {
    s.all().iter().for_each(|i| i.refresh().unwrap());
}

/// The answer, after checking that the text form says the same.
fn ask(s: &Store, body: &Value) -> Value {
    let t = s.targets("*", Lookup::default()).unwrap();
    let mut tree = search::search(&t, body, 0).unwrap();
    let mut text = search::search_text(&t, body, 0).unwrap();
    tree["took"] = json!(0);
    text.rest["took"] = json!(0);
    let mut out = Vec::new();
    text.write(&mut out).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), tree.to_string(), "{body}");
    tree
}

/// Three indices of several segments, with ties, gaps, lists, documents
/// written again and documents deleted. `c` has no field `n`.
fn fill(s: &Store, r: &mut Rng, docs: u64) {
    for i in ["a", "b", "c"] {
        let mut p = json!({"t": {"type": "date"}, "f": {"type": "double"},
            "k": {"type": "keyword"}, "b": {"type": "boolean"}, "id": {"type": "long"}});
        if i != "c" {
            p["n"] = json!({"type": "long"});
        }
        s.create_index(i, &json!({"mappings": {"dynamic": false, "properties": p}}))
            .unwrap();
    }
    for part in 0..4 {
        for i in ["a", "b", "c"] {
            let ops = (0..docs).map(|d| {
                let id = part * docs + d;
                let mut v = json!({"id": id});
                // In the order of time, but for a few.
                let t = 1_700_000_000_000 + id / 3 * 1000 - r.below(8) / 7 * r.below(90_000);
                if r.below(20) > 0 {
                    v["t"] = json!(t);
                }
                match r.below(4) {
                    0 => {}
                    1 => v["n"] = json!([r.below(9), r.below(9) as i64 - 4]),
                    _ => v["n"] = json!(r.below(12) as i64 - 6),
                }
                if r.below(5) > 0 {
                    v["f"] = json!((r.below(40) as f64 - 19.5) / 4.0);
                }
                match r.below(5) {
                    0 => {}
                    1 => v["k"] = json!([format!("k{}", r.below(9)), format!("k{}", r.below(9))]),
                    _ => v["k"] = json!(format!("k{}", r.below(30))),
                }
                v["b"] = json!(r.below(2) == 1);
                op(
                    Action::Index,
                    i,
                    &format!("{i}{id}"),
                    v.to_string().into_bytes(),
                )
            });
            assert!(s.bulk(ops.collect()).iter().all(|d| d.result.is_ok()));
        }
        refresh(s);
    }
    let gone = (0..docs / 4).map(|_| {
        let i = ["a", "b", "c"][r.below(3) as usize];
        let id = r.below(docs * 4);
        op(Action::Delete, i, &format!("{i}{id}"), vec![])
    });
    s.bulk(gone.collect());
    refresh(s);
}

/// The value a document is sorted by; nothing if it has none.
fn key(src: &Value, index: &str, f: &str, max: bool) -> Option<Value> {
    if f == "n" && index == "c" {
        return None;
    }
    let l = match src.get(f)? {
        Value::Array(a) => a.clone(),
        v => vec![v.clone()],
    };
    l.into_iter().reduce(|a, b| {
        if (cmp(&a, &b) == Ordering::Less) == max {
            b
        } else {
            a
        }
    })
}

fn cmp(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::String(a), Value::String(b)) => a.cmp(b),
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        _ => a.as_f64().partial_cmp(&b.as_f64()).unwrap(),
    }
}

struct By {
    field: &'static str,
    desc: bool,
    first: bool,
    max: bool,
}

fn order(by: &[By], a: &[Option<Value>], b: &[Option<Value>]) -> Ordering {
    for ((s, a), b) in by.iter().zip(a).zip(b) {
        let o = match (a, b) {
            (None, None) => Ordering::Equal,
            (None, _) if s.first => Ordering::Less,
            (None, _) => Ordering::Greater,
            (_, None) if s.first => Ordering::Greater,
            (_, None) => Ordering::Less,
            (Some(a), Some(b)) if s.desc => cmp(b, a),
            (Some(a), Some(b)) => cmp(a, b),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

fn ids(v: &Value) -> Vec<String> {
    let l = v["hits"]["hits"].as_array().unwrap();
    l.iter()
        .map(|h| h["_id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn the_first_documents_are_those_of_a_full_sort() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    let mut r = Rng(0x2545_f491_4f6c_dd1d);
    // More than one stride of documents in a segment.
    fill(&s, &mut r, 700);
    // By segment, then document: the order of ties.
    let all = ask(
        &s,
        &json!({"size": 10_000, "sort": ["_doc"], "track_total_hits": true}),
    );
    let all: Vec<(&str, &str, &Value)> = all["hits"]["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            (
                h["_id"].as_str().unwrap(),
                h["_index"].as_str().unwrap(),
                &h["_source"],
            )
        })
        .collect();
    assert!(all.len() > 7000 && all.len() < 8400);
    let mut paged = 0;
    for round in 0..160 {
        let by: Vec<By> = (0..if round % 2 == 0 { 1 } else { 1 + r.below(3) })
            .map(|_| {
                let desc = r.below(2) == 0;
                By {
                    field: ["t", "t", "n", "f", "k", "b"][r.below(6) as usize],
                    desc,
                    first: r.below(3) == 0,
                    max: if r.below(3) == 0 { !desc } else { desc },
                }
            })
            .collect();
        let sort: Vec<Value> = by
            .iter()
            .map(|b| {
                json!({b.field: {"order": if b.desc { "desc" } else { "asc" },
                    "missing": if b.first { "_first" } else { "_last" },
                    "mode": if b.max { "max" } else { "min" }, "unmapped_type": "long"}})
            })
            .collect();
        let low = r.below(3) * r.below(1300);
        let mut want: Vec<(Vec<Option<Value>>, &str)> = all
            .iter()
            .filter(|(_, _, v)| v["id"].as_u64().unwrap() >= low)
            .map(|(id, i, v)| {
                let k = by.iter().map(|b| key(v, i, b.field, b.max)).collect();
                (k, *id)
            })
            .collect();
        want.sort_by(|a, b| order(&by, &a.0, &b.0));
        let (from, size) = (r.below(3) * r.below(40), 1 + r.below(300));
        let mut body = json!({"from": from, "size": size, "sort": sort,
            "query": {"range": {"id": {"gte": low}}}});
        let got = ask(&s, &body);
        let expect: Vec<&str> = want
            .iter()
            .skip(from as usize)
            .take(size as usize)
            .map(|w| w.1)
            .collect();
        assert_eq!(ids(&got), expect, "{body}");

        // The page after some document. What sorts the same as it is passed
        // over, as in OpenSearch.
        let (k, _) = &want[r.below(want.len() as u64) as usize];
        body["search_after"] = k
            .iter()
            .map(|v| match v {
                Some(Value::Bool(b)) => json!(i64::from(*b)),
                Some(v) => v.clone(),
                None => Value::Null,
            })
            .collect();
        body["from"] = json!(0);
        let expect: Vec<&str> = want
            .iter()
            .filter(|w| order(&by, &w.0, k) == Ordering::Greater)
            .take(size as usize)
            .map(|w| w.1)
            .collect();
        assert_eq!(ids(&ask(&s, &body)), expect, "{body}");
        paged += usize::from(!expect.is_empty());
    }
    assert!(paged > 100);
}

#[test]
fn a_scroll_gives_every_document_once_in_order() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    fill(&s, &mut Rng(77), 100);
    let body = json!({"size": 10_000, "sort": [{"t": "desc"}, "k"], "version": true});
    let whole = ids(&ask(&s, &body));
    for text in [false, true] {
        let t = s.targets("*", Lookup::default()).unwrap();
        let mut b = body.clone();
        b["size"] = json!(97);
        let mut c = search::Cursor::open(t, &b, 0).unwrap();
        let mut got = Vec::new();
        loop {
            let part = if text {
                let mut out = Vec::new();
                c.next_text().unwrap().write(&mut out).unwrap();
                serde_json::from_slice(&out).unwrap()
            } else {
                c.next_part().unwrap()
            };
            if ids(&part).is_empty() {
                break;
            }
            got.extend(ids(&part));
        }
        assert_eq!(got, whole);
    }
}

#[test]
fn sources_and_values_are_the_same_as_text() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    let maps = json!({"properties": {
        "t": {"type": "date"}, "ip": {"type": "ip"}, "p": {"type": "geo_point"},
        "o": {"properties": {"n": {"type": "long"}, "x": {"type": "float"},
            "s": {"type": "text", "fields": {"raw": {"type": "keyword"}}}}},
        "l": {"type": "nested", "properties": {"n": {"type": "long"}}}}});
    s.create_index("w", &json!({"mappings": maps})).unwrap();
    let raw: [&[u8]; 9] = [
        br#"{ "t" : "2026-12-01T10:00:00.5+0100", "o": {"n": [3, 1, 2], "x": 1.10, "s": "Some words"} }"#,
        br#"{"t":["2026-12-02","2026-12-01"],"o":{"n":"7","s":["b","a","b"]},"ip":"::ffff:192.0.2.1"}"#,
        br#"{"o.n":5,"o":{"n":6},"p":{"lat":1,"lon":2},"l":[{"n":1},{"n":2,"m":"x"}]}"#,
        // A name twice: the last value counts.
        br#"{"t":"2026-12-03","o":{"n":1,"n":2},"t":"2026-12-04"}"#,
        br#"{"o":{"s":"\u00e9\/\ud83d\ude00\u0001 words"},"e":{},"a":[],"z":null}"#,
        br#"{"t":"not a date","o":7}"#,
        br#"{"a":[{"b":1,"c":[{"b":2}]},[{"b":3}],4],"o":{"x":123456789012345678901234567890}}"#,
        br#"{}"#,
        br#"{"o":{"x":-0.0,"n":1e3},"big":18446744073709551615}"#,
    ];
    for (i, b) in raw.iter().enumerate() {
        let r = s.bulk(vec![op(Action::Index, "w", &i.to_string(), b.to_vec())]);
        assert!(r[0].result.is_ok());
    }
    // Damaged on disk, as far as a search can tell.
    let i = s.index("w").unwrap();
    let whole = json!({"t": "2026-12-05", "o": {"n": 4}});
    for (id, bad) in [
        ("cut", &br#"{"t":"2026-12-05","o":{"n"#[..]),
        ("bytes", b"{\"t\":\"2026-12-05\",\"o\":\"\xff\"}"),
        ("list", b"[1,2]"),
    ] {
        i.put(
            id,
            true,
            Condition::default(),
            Arc::new(bad.to_vec()),
            &whole,
            None,
            |_, _| Ok(1_000_000),
        )
        .unwrap();
    }
    refresh(&s);
    let sources = [
        Value::Null,
        json!(false),
        json!(["o.*", "a.b"]),
        json!({"excludes": ["t"]}),
        json!({"excludes": ["*.n", "a.c"]}),
        json!({"includes": ["o", "a"], "excludes": ["o.s"]}),
    ];
    let values = [
        json!([]),
        json!([{"field": "t", "format": "date_time"}]),
        json!(["o.n", "ip", "p", "l.n"]),
        json!(["*"]),
        json!([{"field": "o.*"}, "t"]),
    ];
    let check = || {
        let mut shown = 0;
        for src in &sources {
            for v in &values {
                for light in [false, true] {
                    let mut b = json!({"size": 50, "docvalue_fields": v, "version": true,
                        "seq_no_primary_term": true, "sort": [{"t": {"order": "desc", "format": "epoch_millis"}}]});
                    if !src.is_null() {
                        b["_source"] = src.clone();
                    }
                    if light {
                        b["query"] = json!({"bool": {"should": [{"match_all": {}}, {"match": {"o.s": "words"}}]}});
                        b["highlight"] = json!({"fields": {"*": {}}});
                    }
                    let a = ask(&s, &b);
                    let l = a["hits"]["hits"].as_array().unwrap();
                    assert_eq!(l.len(), raw.len() + 3);
                    shown += l.iter().filter(|h| h.get("fields").is_some()).count();
                    let bad = l.iter().find(|h| h["_id"] == "cut").unwrap();
                    if src.is_null() {
                        assert!(bad["_source"]["hushwatch_index_error"].is_string());
                    }
                }
            }
        }
        shown
    };
    assert!(check() > 100);
    let a = ask(
        &s,
        &json!({"size": 50, "query": {"ids": {"values": ["3"]}}, "docvalue_fields": ["t", "o.n"]}),
    );
    let h = &a["hits"]["hits"][0];
    assert_eq!(h["_source"], json!({"t": "2026-12-04", "o": {"n": 2}}));
    assert_eq!(h["fields"]["o.n"], json!([2]));
    // A mapping that refuses unknown fields now, and documents that have
    // some: their values cannot be read, in either form.
    i.change(|_, m| m.merge(&json!({"dynamic": "strict"})))
        .unwrap();
    check();
}
