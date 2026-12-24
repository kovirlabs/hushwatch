//! Template numbers on alerts: what gets one, what may ask for it, and what
//! happens when somebody floods the index with new messages.

use hushwatch_index_store::index::Condition;
use hushwatch_index_store::store::{Action, Config, Lookup, Op, Store};
use hushwatch_index_store::templates::{self, FIELD, TEXT, VERSION};
use hushwatch_index_store::{Result, search};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

const INDEX: &str = "wazuh-alerts-4.x-2026.12.01";

fn open(dir: &Path, max: usize) -> Arc<Store> {
    Store::open(Config {
        threads: 1,
        thread_bytes: 16 << 20,
        min_free: 0,
        keep_days: 0,
        max_templates: max,
        // One limit for all; for shares see `shares.rs`.
        max_template_sources: 0,
        ..Config::new(dir)
    })
    .unwrap()
}

fn op(action: Action, index: &str, id: &str, body: &Value) -> Op {
    Op {
        action,
        index: index.into(),
        id: Some(id.into()),
        pipeline: None,
        cond: Condition::default(),
        body: body.to_string().into_bytes(),
    }
}

fn put(s: &Store, id: &str, body: Value) {
    s.bulk(vec![op(Action::Index, INDEX, id, &body)])
        .remove(0)
        .result
        .unwrap();
}

fn refresh(s: &Store) {
    s.all().iter().for_each(|i| i.refresh().unwrap());
}

fn try_ask(s: &Store, body: Value) -> Result<Value> {
    refresh(s);
    search::search(&s.targets("*", Lookup::default())?, &body, 0)
}

fn ask(s: &Store, body: Value) -> Value {
    try_ask(s, body).unwrap()
}

/// The groups: number, text, count, first and last time.
fn groups(s: &Store) -> Vec<(String, String, u64, i64, i64)> {
    let a = ask(
        s,
        json!({"size": 0, "aggs": {"g": {"terms": {"field": FIELD, "size": 100_000}, "aggs": {
            "text": {"terms": {"field": TEXT, "size": 1}},
            "first": {"min": {"field": "timestamp"}}, "last": {"max": {"field": "timestamp"}}}}}}),
    );
    let ms = |v: &Value| v["value"].as_f64().map_or(-1, |x| x as i64);
    let b = a["aggregations"]["g"]["buckets"].as_array().unwrap();
    b.iter()
        .map(|b| {
            (
                b["key"].as_str().unwrap().to_string(),
                b["text"]["buckets"][0]["key"].as_str().unwrap().to_string(),
                b["doc_count"].as_u64().unwrap(),
                ms(&b["first"]),
                ms(&b["last"]),
            )
        })
        .collect()
}

fn found(s: &Store, q: Value) -> Vec<String> {
    let r = ask(s, json!({"size": 1000, "_source": false, "query": q}));
    let mut v: Vec<String> = r["hits"]["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["_id"].as_str().unwrap().into())
        .collect();
    v.sort();
    v
}

fn login(word: &str, user: &str, at: &str) -> Value {
    json!({"timestamp": format!("2026-12-01T10:{at}.000Z"), "data": {"srcuser": user},
        "full_log": format!("{word} password for {user} from 192.0.2.5 port 51515 ssh2")})
}

#[test]
fn alerts_are_grouped_filtered_and_counted() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 100);
    put(&s, "1", login("Failed", "bob", "00:01"));
    put(&s, "2", login("Failed", "alice", "00:09"));
    put(&s, "3", login("Accepted", "bob", "00:05"));
    put(&s, "4", login("Failed", "carol", "00:04"));
    let t = 1_796_119_200_000;
    let failed = tw_template::template(
        "Failed password for bob from 192.0.2.5 port 51515 ssh2",
        &[tw_template::Field::new("data.srcuser", "bob")],
    );
    let g = groups(&s);
    assert_eq!(g.len(), 2);
    assert_eq!(
        g[0],
        (failed.id.to_string(), failed.text, 3, t + 1000, t + 9000)
    );
    assert_eq!(g[0].0, "0b9c56396e46cdfd");
    assert_eq!((g[1].2, g[1].3), (1, t + 5000));
    for q in [
        json!({"term": {FIELD: g[0].0}}),
        json!({"term": {FIELD: {"value": g[0].0}}}),
        json!({"terms": {FIELD: [g[0].0, "0000000000000000"]}}),
        json!({"match_phrase": {FIELD: g[0].0}}),
        json!({"bool": {"must": {"exists": {"field": FIELD}}, "must_not": {"term": {FIELD: g[1].0}}}}),
    ] {
        assert_eq!(found(&s, q.clone()), ["1", "2", "4"], "{q}");
    }
    // From an alert to its group.
    let r = ask(
        &s,
        json!({"query": {"ids": {"values": ["3"]}}, "docvalue_fields": [FIELD, TEXT, VERSION]}),
    );
    let h = &r["hits"]["hits"][0];
    assert_eq!(
        h["fields"],
        json!({FIELD: [g[1].0], TEXT: [g[1].1], VERSION: [tw_template::MASK_VERSION]})
    );
    assert_eq!(h["_source"], login("Accepted", "bob", "00:05"));
    // Chosen buckets, and how many different ones.
    let r = ask(
        &s,
        json!({"size": 0, "aggs": {"n": {"cardinality": {"field": FIELD}},
        "g": {"terms": {"field": FIELD, "include": [g[1].0]}}, "m": {"terms": {"field": FIELD, "exclude": g[1].0}},
        "k": {"terms": {"field": FIELD, "order": {"last": "desc"}}, "aggs": {"last": {"max": {"field": "timestamp"}}}}}}),
    );
    let a = &r["aggregations"];
    assert_eq!(a["n"]["value"], 2);
    assert_eq!(a["g"]["buckets"], json!([{"key": g[1].0, "doc_count": 1}]));
    assert_eq!(a["m"]["buckets"], json!([{"key": g[0].0, "doc_count": 3}]));
    assert_eq!(a["k"]["buckets"][0]["key"], g[0].0);
    s.close().unwrap();
}

/// A number is 64 bits. None of it may get lost on the way through JSON.
#[test]
fn what_makes_no_sense_for_a_number_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 100);
    put(&s, "1", login("Failed", "bob", "00:01"));
    for q in [
        json!({"query": {"term": {FIELD: 5}}}),
        json!({"query": {"term": {FIELD: "b9c56396e46cdfd"}}}),
        json!({"query": {"term": {FIELD: "+b9c56396e46cdfd"}}}),
        json!({"query": {"range": {FIELD: {"gte": "0000000000000000"}}}}),
        json!({"query": {"prefix": {FIELD: "0b"}}}),
        json!({"sort": [FIELD]}),
        json!({"aggs": {"a": {"sum": {"field": FIELD}}}}),
        json!({"aggs": {"a": {"histogram": {"field": FIELD, "interval": 5}}}}),
        json!({"aggs": {"a": {"date_histogram": {"field": FIELD, "fixed_interval": "1d"}}}}),
        json!({"aggs": {"a": {"range": {"field": FIELD, "ranges": [{"from": 0}]}}}}),
        json!({"aggs": {"a": {"percentiles": {"field": FIELD}}}}),
        json!({"aggs": {"a": {"terms": {"field": FIELD, "missing": 7}}}}),
    ] {
        let r = try_ask(&s, q.clone());
        assert_eq!(r.map_err(|e| e.status), Err(400), "{q}");
    }
    s.close().unwrap();
}

#[test]
fn which_text_is_the_message() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 100);
    let odd = [
        json!(null),
        json!(""),
        json!(" \n\t"),
        json!(5),
        json!(true),
        json!({"a": "b"}),
        json!(["Failed password"]),
    ];
    for (i, v) in odd.iter().enumerate() {
        put(
            &s,
            &format!("odd{i}"),
            json!({"full_log": v, "rule": {"description": "disk 5 is full"}}),
        );
    }
    put(
        &s,
        "gone",
        json!({"rule": {"description": "disk 6 is full"}}),
    );
    for (i, v) in odd.iter().enumerate() {
        put(
            &s,
            &format!("none{i}"),
            json!({"full_log": v, "rule": {"description": v}}),
        );
    }
    put(&s, "rule", json!({"rule": "x"}));
    let g = groups(&s);
    assert_eq!((g.len(), &g[0].1[..], g[0].2), (1, "disk <n> is full", 8));
    let c = s.index(INDEX).unwrap().template_counts();
    assert_eq!((c.no_message, c.over_limit), (8, 0));
    assert_eq!(found(&s, json!({"exists": {"field": VERSION}})).len(), 8);
    s.close().unwrap();
}

#[test]
fn every_decoded_field_is_used() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 100);
    let names = ["quibble", "wombat"];
    for (i, n) in names.iter().enumerate() {
        put(
            &s,
            &i.to_string(),
            json!({
            "full_log": format!("x {n}-a y {n}-b z {n}-c {n}-d {n}-e"),
            "data": {"win": {"eventdata": {"targetUserName": format!("{n}-a")}}, "dhost": [format!("{n}-b"), 5, null],
                "list": [{"user": format!("{n}-c")}]},
            "predecoder": {"hostname": format!("{n}-d")}, "agent": {"name": format!("{n}-e")}}),
        );
    }
    let g = groups(&s);
    assert_eq!(g[0].1, "x <user> y <host> z <user> <host> <host>");
    assert_eq!(g[0].2, 2);
    s.close().unwrap();
}

/// Only alerts have a number, and nobody can put one in a document.
#[test]
fn a_document_cannot_bring_its_own_number() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 100);
    let forged = json!({FIELD: "0b9c56396e46cdfd", TEXT: "forged", VERSION: 9, "a": {FIELD: 1}});
    put(&s, "1", forged.clone());
    let o = op(Action::Index, "other", "2", &forged);
    s.bulk(vec![o]).remove(0).result.unwrap();
    let o = op(
        Action::Index,
        "other",
        "3",
        &login("Failed", "bob", "00:01"),
    );
    s.bulk(vec![o]).remove(0).result.unwrap();
    assert!(groups(&s).is_empty());
    for f in [FIELD, TEXT, VERSION] {
        assert!(found(&s, json!({"exists": {"field": f}})).is_empty(), "{f}");
    }
    // Nor by saying in the mapping that it is another kind of field.
    let i = s.index(INDEX).unwrap();
    let m = json!({"properties": {FIELD: {"type": "keyword"}}});
    let _ = i.change(|_, x| x.merge(&m));
    put(&s, "4", login("Failed", "bob", "00:01"));
    assert_eq!(groups(&s).len(), 1);
    s.close().unwrap();
}

#[test]
fn hostile_messages() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 100);
    let evil = "<script>alert(1)</script> \u{0}\u{1b}[31m \u{202e}x\ny";
    put(&s, "html", json!({"full_log": evil}));
    // As a client may send it: escapes that are half a character.
    let raw = br#"{"full_log": "a \ud800 b"}"#.to_vec();
    let o = Op {
        body: raw,
        ..op(Action::Index, INDEX, "half", &json!({}))
    };
    assert_eq!(s.bulk(vec![o]).remove(0).result.unwrap_err().status, 400);
    let raw = b"{\"full_log\": \"a \xff b\"}".to_vec();
    let o = Op {
        body: raw,
        ..op(Action::Index, INDEX, "bytes", &json!({}))
    };
    assert_eq!(s.bulk(vec![o]).remove(0).result.unwrap_err().status, 400);
    let huge = "word ".repeat(1 << 20);
    put(&s, "huge", json!({"full_log": huge}));
    put(&s, "wide", json!({"full_log": "\u{1f600}".repeat(5000)}));
    put(&s, "less", json!({"full_log": "<".repeat(5000)}));
    // As many fields as fit.
    let many: serde_json::Map<String, Value> = (0..5000)
        .map(|i| (format!("user{i}"), json!("x")))
        .collect();
    put(
        &s,
        "many",
        json!({"full_log": "five words are in this", "data": many}),
    );
    let g = groups(&s);
    assert_eq!(g.len(), 5);
    for x in &g {
        assert!(
            x.1.len() <= templates::MAX_TEXT + "<cut>".len(),
            "{}",
            x.1.len()
        );
    }
    let html = g.iter().find(|x| x.1.contains("script")).unwrap();
    assert!(html.1.starts_with("<<script>"), "{:?}", html.1);
    assert_eq!(s.index(INDEX).unwrap().template_counts().text_cut, 3);
    s.close().unwrap();
}

/// Words that no mask catches: every message is a template of its own.
fn random_words(i: u64) -> String {
    let mut n = i.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1 << 63;
    let mut w = String::from("noise ");
    while n > 0 {
        w.push(char::from(b'g' + (n % 20) as u8));
        n /= 20;
    }
    w
}

#[test]
fn a_flood_stays_within_the_limit_and_is_counted() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 50);
    put(&s, "a", login("Failed", "bob", "00:01"));
    let flood = |from: u64, n: u64| {
        (from..from + n)
            .map(|i| {
                op(
                    Action::Index,
                    INDEX,
                    &format!("f{i}"),
                    &json!({"full_log": random_words(i)}),
                )
            })
            .collect::<Vec<_>>()
    };
    assert!(s.bulk(flood(0, 3000)).iter().all(|d| d.result.is_ok()));
    // Those that are known go on being counted.
    put(&s, "b", login("Failed", "alice", "00:02"));
    let check = |s: &Store, over: u64| {
        let g = groups(s);
        assert_eq!((g.len(), g[0].2), (50, 2));
        // The alerts themselves are all there, and it can be told why they
        // have no number.
        let q = json!({"bool": {"must": {"exists": {"field": VERSION}}, "must_not": {"exists": {"field": FIELD}}}});
        let r = ask(s, json!({"size": 0, "track_total_hits": true, "query": q}));
        assert_eq!(r["hits"]["total"]["value"], over);
    };
    check(&s, 2951);
    let c = s.index(INDEX).unwrap().template_counts();
    assert_eq!((c.over_limit, c.distinct), (2951, Some(50)));
    // The same after a restart: what is stored counts towards the limit.
    s.close().unwrap();
    drop(s);
    let s = open(d.path(), 50);
    assert!(s.bulk(flood(3000, 10)).iter().all(|d| d.result.is_ok()));
    check(&s, 2961);
    s.close().unwrap();
}

#[test]
fn updates_and_deletes() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 100);
    put(&s, "1", login("Failed", "bob", "00:01"));
    put(&s, "2", login("Failed", "bob", "00:02"));
    put(&s, "3", login("Failed", "bob", "00:03"));
    refresh(&s);
    let u =
        json!({"doc": {"full_log": "Accepted password for bob from 192.0.2.5 port 51515 ssh2"}});
    s.bulk(vec![
        op(Action::Update, INDEX, "1", &u),
        op(Action::Delete, INDEX, "2", &Value::Null),
    ]);
    let g = groups(&s);
    assert_eq!(g.iter().map(|g| g.2).collect::<Vec<_>>(), [1, 1]);
    // An update that leaves the message alone keeps the number.
    let u = json!({"doc": {"rule": {"level": 3}}});
    s.bulk(vec![op(Action::Update, INDEX, "3", &u)]);
    assert_eq!(groups(&s), g);
    s.bulk(vec![op(Action::Delete, INDEX, "3", &Value::Null)]);
    assert_eq!(groups(&s).len(), 1);
    s.close().unwrap();
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), t).unwrap();
        }
    }
}

/// What the disk holds at some moment is what a crash leaves behind.
#[test]
fn a_crash_between_writes_loses_no_number() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 10);
    let off = json!({"settings": {"index.refresh_interval": "-1"}});
    s.create_index(INDEX, &off).unwrap();
    let write = |from: u32| {
        for i in from..from + 8 {
            put(
                &s,
                &i.to_string(),
                login("Failed", "bob", &format!("00:{:02}", i % 60)),
            );
            put(
                &s,
                &format!("n{i}"),
                json!({"timestamp": "2026-12-01T10:00:00Z", "full_log": random_words(u64::from(i))}),
            );
        }
    };
    // Synced; then searchable but not synced; then only in the log.
    write(0);
    s.harden().unwrap();
    write(100);
    s.index(INDEX).unwrap().refresh().unwrap();
    write(200);
    let crash = tempfile::tempdir().unwrap();
    copy_dir(d.path(), crash.path());
    let want = groups(&s);
    assert_eq!((want.len(), want[0].2), (10, 24));
    s.close().unwrap();
    for _ in 0..2 {
        let s = open(crash.path(), 10);
        assert_eq!(groups(&s), want);
        s.close().unwrap();
    }
}

/// `max_templates: 0` switches the column off.
#[test]
fn it_can_be_switched_off() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 0);
    put(&s, "1", login("Failed", "bob", "00:01"));
    assert!(groups(&s).is_empty());
    assert!(found(&s, json!({"exists": {"field": VERSION}})).is_empty());
    s.close().unwrap();
    drop(s);
    // And on again.
    let s = open(d.path(), 100);
    put(&s, "2", login("Failed", "bob", "00:02"));
    assert_eq!(groups(&s)[0].2, 1);
    s.close().unwrap();
}

/// After the masks have changed, the same message has another number. Both
/// are found, side by side, and the versions show why there are two.
#[test]
fn numbers_of_another_mask_version_stay_apart() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), 100);
    put(&s, "new", login("Failed", "bob", "00:01"));
    let i = s.index(INDEX).unwrap();
    // As the program would have written it with other masks.
    let old = login("Failed", "bob", "00:02");
    let m = i.mapping();
    let mut p = m.parse(&old).unwrap();
    let text = "Failed password for <user> from <ip> port <n> ssh2".to_string();
    p.template = Some(templates::Tag::Of {
        version: 0,
        id: u64::MAX,
        text: text.clone(),
        cut: false,
        source: Default::default(),
    });
    let src = Arc::new(old.to_string().into_bytes());
    // The log is not part of this test, but its numbers must go on.
    i.put(
        "old",
        true,
        Condition::default(),
        src,
        &old,
        Some((m, p)),
        |_, _| Ok(1000),
    )
    .unwrap();
    let g = groups(&s);
    assert_eq!(
        g.iter().map(|g| (&g.1, g.2)).collect::<Vec<_>>(),
        [(&text, 1), (&text, 1)]
    );
    assert_eq!(
        found(&s, json!({"term": {FIELD: "ffffffffffffffff"}})),
        ["old"]
    );
    let r = ask(
        &s,
        json!({"size": 0, "aggs": {"v": {"terms": {"field": VERSION}}}}),
    );
    assert_eq!(
        r["aggregations"]["v"]["buckets"].as_array().unwrap().len(),
        2
    );
    s.close().unwrap();
}
