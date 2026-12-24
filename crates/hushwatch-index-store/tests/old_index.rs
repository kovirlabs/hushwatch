//! A data folder written before alerts had template numbers.
//!
//! `testdata/t2/index-134f722` was written by the code of commit 134f722,
//! the last one on `main` without the column, by running
//! `make_the_old_index` below on that commit. All of it is made up. It is
//! the state after a crash: 40 alerts in the index, and in the log a delete,
//! an update and five more alerts.
//!
//! `index-c441900` was made in the same way by commit c441900: its alerts
//! have template numbers, but nothing says which source brought them.

use hushwatch_index_store::counts::{Ask, By, counts};
use hushwatch_index_store::index::Condition;
use hushwatch_index_store::store::{Action, Config, Lookup, Op, Store};
use hushwatch_index_store::{search, templates};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const INDEX: &str = "wazuh-alerts-4.x-2026.12.01";

fn fixture(commit: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../testdata/t2/index-{commit}"))
}

fn open(dir: &Path) -> Arc<Store> {
    Store::open(Config {
        threads: 1,
        thread_bytes: 16 << 20,
        min_free: 0,
        keep_days: 0,
        ..Config::new(dir)
    })
    .unwrap()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), to).unwrap();
        }
    }
}

fn alert(i: u32) -> Value {
    let user = format!("user{i}");
    let log = if i.is_multiple_of(4) {
        format!(
            "Accepted password for {user} from 192.0.2.{i} port {} ssh2",
            40_000 + i
        )
    } else {
        format!(
            "Failed password for {user} from 192.0.2.{i} port {} ssh2",
            40_000 + i
        )
    };
    json!({"timestamp": format!("2026-12-01T10:00:{i:02}.000+0000"), "full_log": log,
        "rule": {"id": "900001", "level": 5, "description": "generated"},
        "data": {"srcuser": user, "srcip": format!("192.0.2.{i}")}, "location": "/var/log/generated"})
}

fn op(action: Action, id: &str, body: Value) -> Op {
    Op {
        action,
        index: INDEX.into(),
        id: Some(id.into()),
        pipeline: None,
        cond: Condition::default(),
        body: body.to_string().into_bytes(),
    }
}

fn write(s: &Store, ops: Vec<Op>) {
    for d in s.bulk(ops) {
        d.result.unwrap();
    }
}

#[test]
#[ignore = "made the test data once, on commit 134f722"]
fn make_the_old_index() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    let word = json!({"type": "keyword"});
    s.create_index(
        INDEX,
        &json!({"settings": {"index.refresh_interval": "-1"}, "mappings": {"properties": {
            "timestamp": {"type": "date"}, "full_log": {"type": "text"}, "location": word,
            "rule": {"properties": {"id": word, "level": {"type": "long"}, "description": word}},
            "data": {"properties": {"srcuser": word, "srcip": word}}}}}),
    )
    .unwrap();
    let new = |r: std::ops::Range<u32>| r.map(|i| op(Action::Index, &format!("a{i}"), alert(i)));
    write(&s, new(0..40).collect());
    s.harden().unwrap();
    let mut later = vec![
        op(Action::Delete, "a1", Value::Null),
        op(Action::Update, "a2", json!({"doc": {"rule": {"level": 9}}})),
    ];
    later.extend(new(40..45));
    write(&s, later);
    let to = fixture("134f722");
    assert!(!to.exists());
    copy_dir(d.path(), &to);
    std::fs::remove_file(to.join("lock")).unwrap();
    s.close().unwrap();
}

fn ask(s: &Store, body: Value) -> Value {
    for i in s.all() {
        i.refresh().unwrap();
    }
    search::search(
        &s.targets("wazuh-alerts-*", Lookup::default()).unwrap(),
        &body,
        0,
    )
    .unwrap()
}

/// The old alerts have no number; those the log still held get one.
#[test]
fn an_index_from_before_the_column_works_as_it_did() {
    let d = tempfile::tempdir().unwrap();
    copy_dir(&fixture("134f722"), d.path());
    let s = open(d.path());
    let searches = [
        json!({"size": 50, "sort": [{"timestamp": "asc"}], "version": true, "query": {"match": {"full_log": "accepted"}}}),
        json!({"size": 0, "aggs": {"l": {"terms": {"field": "rule.level"}}, "u": {"cardinality": {"field": "data.srcuser"}}}}),
        json!({"size": 0, "aggs": {"t": {"date_histogram": {"field": "timestamp", "fixed_interval": "10s"}}}}),
    ];
    let before: Vec<Value> = searches.iter().map(|q| ask(&s, q.clone())).collect();
    assert_eq!(before[0]["hits"]["total"]["value"], 12);
    assert_eq!(
        before[1]["aggregations"]["l"]["buckets"],
        json!([{"key": 5, "doc_count": 43}, {"key": 9, "doc_count": 1}])
    );
    let first = &before[0]["hits"]["hits"][0];
    assert_eq!(
        (&first["_id"], &first["_source"]),
        (&json!("a0"), &alert(0))
    );

    let groups = json!({"size": 0, "aggs": {
        "g": {"terms": {"field": templates::FIELD}, "aggs": {"first": {"min": {"field": "timestamp"}}}},
        "none": {"missing": {"field": templates::FIELD}}}});
    // a2 and a40 to a44.
    let g = ask(&s, groups.clone());
    let counts = |g: &Value| -> Vec<u64> {
        let b = g["aggregations"]["g"]["buckets"].as_array().unwrap();
        b.iter().map(|b| b["doc_count"].as_u64().unwrap()).collect()
    };
    assert_eq!(
        (counts(&g), &g["aggregations"]["none"]["doc_count"]),
        (vec![4, 2], &json!(38))
    );

    // New alerts go next to the old ones, and segments of both kinds merge.
    write(
        &s,
        (45..50)
            .map(|i| op(Action::Index, &format!("a{i}"), alert(i)))
            .collect(),
    );
    let g = ask(&s, groups.clone());
    assert_eq!(
        (counts(&g), &g["aggregations"]["none"]["doc_count"]),
        (vec![8, 3], &json!(38))
    );
    s.index(INDEX).unwrap().force_merge().unwrap();
    let merged = ask(&s, groups.clone());
    assert_eq!(merged["aggregations"], g["aggregations"]);
    write(
        &s,
        (45..50)
            .map(|i| op(Action::Delete, &format!("a{i}"), Value::Null))
            .collect(),
    );
    for (q, b) in searches.iter().zip(&before) {
        let a = ask(&s, q.clone());
        assert_eq!(
            (&a["hits"], a.get("aggregations")),
            (&b["hits"], b.get("aggregations"))
        );
    }
    s.close().unwrap();
    drop(s);
    let s = open(d.path());
    let g = ask(&s, groups);
    assert_eq!(
        (counts(&g), &g["aggregations"]["none"]["doc_count"]),
        (vec![4, 2], &json!(38))
    );
    s.close().unwrap();
}

/// Templates from before there were shares count towards the common part,
/// and each source gets its own share all the same.
#[test]
fn an_index_from_before_the_shares_works_as_it_did() {
    let d = tempfile::tempdir().unwrap();
    copy_dir(&fixture("c441900"), d.path());
    let s = open(d.path());
    let groups = json!({"size": 0, "aggs": {
        "g": {"terms": {"field": templates::FIELD}, "aggs": {"from": {"terms": {"field": "location"}}}},
        "none": {"missing": {"field": templates::FIELD}}}});
    let check = |s: &Store, more: usize| {
        let g = ask(s, groups.clone());
        let b = g["aggregations"]["g"]["buckets"].as_array().unwrap();
        assert_eq!(b.len(), 2 + more);
        assert_eq!(
            (&b[0]["doc_count"], &b[1]["doc_count"]),
            (&json!(32), &json!(12))
        );
        assert_eq!(g["aggregations"]["none"]["doc_count"], 0);
    };
    check(&s, 0);
    let mut new = alert(50);
    new["full_log"] = json!("something else");
    write(&s, vec![op(Action::Index, "new", new)]);
    check(&s, 1);
    let i = s.index(INDEX).unwrap();
    let h = i.template_shares().unwrap();
    assert_eq!((h.sources, h.rest.templates), (1, 2));
    i.force_merge().unwrap();
    s.close().unwrap();
    drop(s);
    check(&open(d.path()), 1);
}

/// Counts by hour need nothing that an older version would have to have
/// written; alerts without a template number are counted as such.
#[test]
fn old_indices_can_be_counted_by_hour() {
    for (commit, want) in [("134f722", vec![38, 4, 2]), ("c441900", vec![12, 32])] {
        let d = tempfile::tempdir().unwrap();
        copy_dir(&fixture(commit), d.path());
        let s = open(d.path());
        for i in s.all() {
            i.refresh().unwrap();
        }
        // 2026-12-01T10:00:00Z.
        let at = 1_796_119_200_000;
        let q = Ask {
            from: at,
            to: at + 3_600_000,
            by: By::Hour,
            agent: None,
            location: Some("/var/log/generated".into()),
        };
        let c = counts(&s.targets("wazuh-alerts-*", Lookup::default()).unwrap(), &q).unwrap();
        let mut got: Vec<u64> = c.rows.iter().map(|r| r.1[0].1).collect();
        let mut want = want;
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want, "{commit}");
        assert!(c.rows.iter().all(|r| r.1.len() == 1 && r.1[0].0 == at));
        s.close().unwrap();
    }
}
