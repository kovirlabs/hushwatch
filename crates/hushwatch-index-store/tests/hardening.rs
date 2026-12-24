//! Input that tries to crash the store, use up its memory, or lose data.
//! Log text is written by whoever can reach a monitored machine, so all of
//! this can come from outside.

use hushwatch_index_store::index::Condition;
use hushwatch_index_store::store::{Action, Config, Done, Lookup, Op, Store};
use hushwatch_index_store::wal::{Record, Wal};
use hushwatch_index_store::{query, search};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

fn open(dir: &Path) -> Arc<Store> {
    try_open(dir).unwrap()
}

fn try_open(dir: &Path) -> hushwatch_index_store::Result<Arc<Store>> {
    Store::open(Config {
        threads: 1,
        thread_bytes: 16 << 20,
        min_free: 0,
        ..Config::new(dir)
    })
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

fn write(s: &Store, index: &str, id: &str, body: Value) -> Done {
    s.bulk(vec![op(Action::Index, index, id, &body)]).remove(0)
}

fn ask(s: &Store, index: &str, body: Value) -> hushwatch_index_store::Result<Value> {
    for i in s.all() {
        i.refresh()?;
    }
    search::search(&s.targets(index, Lookup::default())?, &body, 0)
}

/// `{"a":{"a":...1}}`, `n` objects deep.
fn deep(n: usize) -> Value {
    (0..n).fold(json!(1), |v, _| json!({ "a": v }))
}

#[test]
fn f1_long_query_strings_are_refused_not_nested() {
    for kind in ["simple_query_string", "query_string"] {
        let q = |s: String| query::parse(&json!({kind: {"query": s, "fields": ["f"]}}));
        assert!(q("a ".repeat(1000)).is_ok(), "{kind}");
        assert!(q("a ".repeat(200_000)).is_err(), "{kind}");
        // Clauses of several strings add up.
        let many = json!({"bool": {"should": vec![json!({kind: {"query": "a ".repeat(900), "fields": ["f"]}}); 5]}});
        assert!(query::parse(&many).is_err(), "{kind}");
    }
    // Operators that change each time cannot be made flat.
    let q = json!({"simple_query_string": {"query": "a + b | ".repeat(500), "fields": ["f"]}});
    assert!(query::parse(&q).is_err());
}

#[test]
fn f2_the_bucket_limit_is_for_the_whole_response() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    s.create_index(
        "t",
        &json!({"mappings": {"properties": {"p": {"type": "geo_point"}}}}),
    )
    .unwrap();
    let docs = (0..400).map(|i| {
        op(
            Action::Index,
            "t",
            &i.to_string(),
            &json!({"n": i, "p": {"lat": f64::from(i) / 10.0, "lon": 1.0}, "at": "2026-01-01T00:00:00Z"}),
        )
    });
    assert!(s.bulk(docs.collect()).iter().all(|d| d.result.is_ok()));
    let kind = |r: hushwatch_index_store::Result<Value>| r.map(|_| ()).map_err(|e| e.kind);
    let too_many = Err("too_many_buckets_exception".to_string());
    let inner: Vec<(&str, Value)> = vec![
        (
            "empty days",
            json!({"date_histogram": {"field": "at", "fixed_interval": "1h", "min_doc_count": 0,
            "extended_bounds": {"min": "2026-01-01T00:00:00Z", "max": "2026-02-01T00:00:00Z"}}}),
        ),
        (
            "empty steps",
            json!({"histogram": {"field": "n", "interval": 1, "min_doc_count": 0, "extended_bounds": {"min": 0, "max": 700}}}),
        ),
        (
            "filters",
            json!({"filters": {"filters": vec![json!({"match_all": {}}); 300]}}),
        ),
        (
            "ranges",
            json!({"range": {"field": "n", "ranges": (0..300).map(|i| json!({"from": i})).collect::<Vec<_>>()}}),
        ),
    ];
    for (name, a) in inner {
        let body = |size: usize| json!({"size": 0, "aggs": {"o": {"terms": {"field": "n", "size": size}, "aggs": {"i": a}}}});
        assert_eq!(kind(ask(&s, "t", body(2))), Ok(()), "{name}");
        assert_eq!(kind(ask(&s, "t", body(400))), too_many, "{name}");
    }
    // Many buckets of which few are shown.
    let by_mean = json!({"terms": {"field": "n", "size": 1, "order": {"m": "asc"}}, "aggs": {"m": {"avg": {"field": "n"}}}});
    for (name, a) in [
        ("terms by a metric", by_mean),
        (
            "geohash",
            json!({"geohash_grid": {"field": "p", "precision": 9, "size": 1}}),
        ),
    ] {
        let body = |n: usize| json!({"size": 0, "aggs": {"o": {"filters": {"filters": vec![json!({"match_all": {}}); n]}, "aggs": {"i": a}}}});
        assert_eq!(kind(ask(&s, "t", body(2))), Ok(()), "{name}");
        assert_eq!(kind(ask(&s, "t", body(300))), too_many, "{name}");
    }
    s.close().unwrap();
}

#[test]
fn f3_alias_actions_need_names() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    for n in ["one", "two"] {
        assert!(write(&s, n, "1", json!({"a": 1})).result.is_ok());
    }
    s.alias_actions(&[json!({"add": {"index": "one", "alias": "al"}})])
        .unwrap();
    for bad in [
        json!({"remove_index": {}}),
        json!({"remove_index": {"index": ""}}),
        json!({"remove_index": {"index": []}}),
        json!({"remove_index": {"index": [1]}}),
        json!({"remove_index": {"indices": ["one", ""]}}),
        json!({"remove_index": {"index": "*"}}),
        json!({"remove_index": {"index": "_all"}}),
        json!({"remove_index": {"index": "o*"}}),
        json!({"remove_index": {"index": "one,two"}}),
        json!({"remove_index": {"index": "al"}}),
        json!({"add": {"alias": "x"}}),
        json!({"add": {"index": "one"}}),
        json!({"add": {"index": "one", "alias": ""}}),
        json!({"remove": {"alias": "al"}}),
        json!({"remove": {"index": "one"}}),
    ] {
        assert!(
            s.alias_actions(std::slice::from_ref(&bad)).is_err(),
            "{bad}"
        );
        assert_eq!(s.names(), ["one", "two"], "{bad}");
        assert_eq!(s.index("one").unwrap().meta().aliases.len(), 1, "{bad}");
    }
    s.alias_actions(&[json!({"remove_index": {"index": "one"}})])
        .unwrap();
    assert_eq!(s.names(), ["two"]);
    s.close().unwrap();
}

#[test]
fn f4_deep_field_names_are_refused() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    let name = |n: usize| vec!["a"; n].join(".");
    let body = |n: usize| json!({"mappings": {"properties": {name(n): {"type": "keyword"}}}});
    assert!(s.create_index("ok", &body(20)).is_ok());
    assert!(s.create_index("no", &body(21)).is_err());
    assert!(s.create_index("no", &body(300_000)).is_err());
    // Free-form parts of a mapping may not make it unreadable either.
    let _ = s.create_index("meta", &json!({"mappings": {"_meta": deep(125)}}));
    s.close().unwrap();
    drop(s);
    open(d.path()).close().unwrap();
}

#[test]
fn f4_one_damaged_index_does_not_stop_the_store() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    for n in ["bad", "good"] {
        assert!(write(&s, n, "1", json!({"a": 1})).result.is_ok());
    }
    let uuid = s.index("bad").unwrap().uuid.clone();
    s.close().unwrap();
    drop(s);
    let file = d.path().join("indices").join(&uuid).join("index.json");
    std::fs::write(&file, b"{").unwrap();
    let s = open(d.path());
    assert_eq!(s.names(), ["good"]);
    assert_eq!(s.index("good").unwrap().docs(), 1);
    // What is there is kept for repair.
    assert!(file.exists());
    assert_eq!(s.quarantine.indices.len(), 1);
    assert_eq!(s.quarantine.indices[0].0, uuid);
    s.close().unwrap();
}

#[test]
fn f5_a_pipeline_cannot_store_a_document_that_cannot_be_read_back() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    s.put_pipeline(
        "p",
        json!({"processors": [{"json": {"field": "m", "target_field": "x.y.z"}}]}),
    )
    .unwrap();
    let mut o = op(
        Action::Index,
        "t",
        "deep",
        &json!({"m": deep(126).to_string()}),
    );
    o.pipeline = Some("p".into());
    assert_eq!(s.bulk(vec![o]).remove(0).result.unwrap_err().status, 400);
    assert!(write(&s, "t", "fine", json!({"a": 1})).result.is_ok());
    // Reopened from the log alone, as after a crash.
    let copy = tempfile::tempdir().unwrap();
    copy_dir(d.path(), copy.path());
    let s2 = open(copy.path());
    assert_eq!(s2.index("t").unwrap().docs(), 1);
    s2.close().unwrap();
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

/// Adds records to the log of a closed store.
fn add_to_log(dir: &Path, records: Vec<Record>) {
    let w = Wal::open(&dir.join("log"), 64 << 20, 1000, |_| Ok(()), |_, _| Ok(())).unwrap();
    for r in records {
        w.sync(w.append(r).unwrap()).unwrap();
    }
    w.stop();
}

fn record(index: &str, id: &str, seq: u64, source: String) -> Record {
    Record {
        lsn: 0,
        index: index.into(),
        id: id.into(),
        seq,
        version: 1,
        source: Some(source.into_bytes()),
    }
}

#[test]
fn f5_logged_writes_that_cannot_be_applied_are_kept_and_counted() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    for n in ["t", "damaged"] {
        assert!(write(&s, n, "1", json!({"a": 1})).result.is_ok());
    }
    let t = s.index("t").unwrap().uuid.clone();
    let damaged = s.index("damaged").unwrap().uuid.clone();
    s.close().unwrap();
    drop(s);
    add_to_log(
        d.path(),
        vec![
            record(&t, "deep", 1, deep(200).to_string()),
            record(&t, "after", 2, json!({"a": 2}).to_string()),
            record(&damaged, "2", 1, json!({"a": 3}).to_string()),
        ],
    );
    std::fs::write(
        d.path().join("indices").join(&damaged).join("index.json"),
        b"{",
    )
    .unwrap();
    // The same however often it is opened.
    for _ in 0..3 {
        let s = open(d.path());
        assert_eq!(s.index("t").unwrap().docs(), 2, "the write after it counts");
        // Two for the damaged index: it cannot say that it holds the first.
        assert_eq!(s.quarantine.records, 3);
        assert_eq!(s.quarantine.indices.len(), 1);
        s.close().unwrap();
    }
    let kept = std::fs::read_to_string(d.path().join("quarantine/records.ndjson")).unwrap();
    let kept: Vec<Value> = kept
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(kept.len(), 3);
    assert_eq!(kept[1]["source"], deep(200).to_string());
    assert_eq!(
        (&kept[2]["index"], &kept[2]["id"]),
        (&json!(damaged), &json!("2"))
    );
}

#[test]
fn f5_a_mapping_made_strict_later_does_not_lose_older_writes() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    assert!(write(&s, "t", "1", json!({"a": 1})).result.is_ok());
    let uuid = s.index("t").unwrap().uuid.clone();
    s.index("t")
        .unwrap()
        .change(|_, m| m.merge(&json!({"dynamic": "strict"})))
        .unwrap();
    assert!(write(&s, "t", "2", json!({"new": 1})).result.is_err());
    s.close().unwrap();
    drop(s);
    add_to_log(
        d.path(),
        vec![record(&uuid, "2", 1, json!({"new": 1}).to_string())],
    );
    let s = open(d.path());
    assert_eq!((s.index("t").unwrap().docs(), s.quarantine.records), (2, 0));
    s.close().unwrap();
}

#[test]
fn f5_one_damaged_document_does_not_hide_the_others() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    assert!(write(&s, "t", "1", json!({"a": 1})).result.is_ok());
    let i = s.index("t").unwrap();
    let bad = Arc::new(b"{\"a\": ".to_vec());
    i.put(
        "2",
        true,
        Condition::default(),
        bad,
        &json!({"a": 2}),
        None,
        |_, _| Ok(999),
    )
    .unwrap();
    let r = ask(&s, "t", json!({"sort": ["a"]})).unwrap();
    let hits = r["hits"]["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0]["_source"], json!({"a": 1}));
    assert_eq!(hits[1]["_source"]["raw"], "{\"a\": ");
    assert!(hits[1]["_source"]["hushwatch_index_error"].is_string());
}

#[test]
fn f6_the_size_limit_is_for_the_document_as_stored() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(Config {
        max_doc: 1000,
        min_free: 0,
        ..Config::new(d.path())
    })
    .unwrap();
    let text = "x".repeat(600);
    let status = |d: Done| d.result.map(|a| a.status).unwrap_or_else(|e| e.status);
    assert_eq!(status(write(&s, "t", "1", json!({"a": text}))), 201);
    assert_eq!(
        status(write(&s, "t", "2", json!({"a": text, "b": text}))),
        413
    );
    // Made larger by a pipeline.
    s.put_pipeline(
        "p",
        json!({"processors": [{"set": {"field": "b", "value": "{{a}}{{a}}"}}]}),
    )
    .unwrap();
    let mut o = op(Action::Index, "t", "3", &json!({"a": text}));
    o.pipeline = Some("p".into());
    assert_eq!(status(s.bulk(vec![o]).remove(0)), 413);
    // Made larger by an update.
    let o = op(Action::Update, "t", "1", &json!({"doc": {"b": text}}));
    assert_eq!(status(s.bulk(vec![o]).remove(0)), 413);
    assert_eq!(
        s.index("t").unwrap().next_seq(),
        1,
        "nothing refused took a number"
    );
    s.close().unwrap();
}

#[test]
fn f6_a_cut_off_log_tail_is_kept() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    assert!(write(&s, "t", "1", json!({"a": 1})).result.is_ok());
    s.close().unwrap();
    drop(s);
    let mut files: Vec<_> = std::fs::read_dir(d.path().join("log"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    let mut b = std::fs::read(files.last().unwrap()).unwrap();
    b.extend([9, 0, 0, 0, 1, 2]);
    std::fs::write(files.last().unwrap(), b).unwrap();
    for _ in 0..2 {
        let s = open(d.path());
        assert_eq!(
            (s.index("t").unwrap().docs(), s.quarantine.tail_bytes),
            (1, 6)
        );
        s.close().unwrap();
    }
}

/// A date in an index name comes from an event and may be any date.
#[test]
fn f11_an_index_named_after_the_future_is_not_kept_for_ever() {
    const DAY: i64 = 86_400_000;
    let d = tempfile::tempdir().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let day = |ms| hushwatch_index_store::dates::format(ms, "yyyy.MM.dd", &jiff::tz::TimeZone::UTC);
    let today = format!("a-{}", day(now));
    let tomorrow = format!("a-{}", day(now + DAY));
    let names = [today.as_str(), &tomorrow, "a-2099.01.01", "b-2099.52w"];

    // By age: counted from the day it was made.
    let s = open(d.path());
    for n in names {
        s.create_index(n, &serde_json::json!({})).unwrap();
    }
    assert_eq!(s.expire(now).unwrap(), Vec::<String>::new());
    assert_eq!(s.expire(now + 13 * DAY).unwrap(), Vec::<String>::new());
    let mut gone = s.expire(now + 15 * DAY).unwrap();
    gone.sort();
    assert_eq!(
        gone,
        [&today, "a-2099.01.01", "b-2099.52w"].map(String::from)
    );
    drop(s);

    // By size: they go, and today's index stays.
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(Config {
        max_bytes: 1,
        ..Config::new(d.path())
    })
    .unwrap();
    for n in names {
        s.create_index(n, &serde_json::json!({})).unwrap();
    }
    s.expire(now).unwrap();
    let mut left = s.names();
    left.sort();
    assert_eq!(left, [today, tomorrow]);
}

/// Two servers on one data folder would both write its log.
#[test]
fn a_data_folder_has_one_store_at_a_time() {
    let d = tempfile::tempdir().unwrap();
    let cfg = || Config {
        lock_wait: std::time::Duration::from_millis(200),
        threads: 1,
        thread_bytes: 16 << 20,
        min_free: 0,
        ..Config::new(d.path())
    };
    let first = Store::open(cfg()).unwrap();
    assert!(write(&first, "a", "1", json!({"x": 1})).result.is_ok());
    let e = Store::open(cfg()).err().expect("a second store was let in");
    assert!(e.reason.contains("in use"), "{}", e.reason);

    // A server that is still stopping is waited for.
    let waits = std::thread::spawn({
        let c = Config {
            lock_wait: std::time::Duration::from_secs(20),
            ..cfg()
        };
        move || Store::open(c).map(|s| s.targets("a", Lookup::default()).unwrap().len())
    });
    std::thread::sleep(std::time::Duration::from_millis(300));
    first.close().unwrap();
    assert_eq!(waits.join().unwrap().unwrap(), 1);
}
