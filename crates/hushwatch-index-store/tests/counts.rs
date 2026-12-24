//! Counts by hour, source, template and rule against a plain count of the
//! same documents. All data is made up here.

use hushwatch_index_store::counts::{Ask, By, Counts, Row, counts};
use hushwatch_index_store::index::Condition;
use hushwatch_index_store::mapping::glob;
use hushwatch_index_store::search::{self, Cursor};
use hushwatch_index_store::store::{Action, Config, Lookup, Op, Store};
use hushwatch_index_store::templates::{self, Tag};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
/// 2026-12-01T00:00:00Z.
const START: i64 = 1_796_083_200_000;
const ALL: &str = "wazuh-alerts-*";

/// A small generator (xorshift), so that a failure can be repeated.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: i64) -> i64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 8) as i64 % n
    }
    fn one_in(&mut self, n: i64) -> bool {
        self.below(n) == 0
    }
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

fn index(day: i64) -> String {
    format!("wazuh-alerts-4.x-2026.12.{:02}", day + 1)
}

fn create(s: &Store, days: i64) {
    let kw = json!({"type": "keyword"});
    for d in 0..days {
        // Refreshed by hand, so that the test knows what can be searched.
        s.create_index(&index(d), &json!({"settings": {"index.refresh_interval": "-1"},
            "mappings": {"properties": {"timestamp": {"type": "date"}, "location": kw, "full_log": {"type": "text"},
            "agent": {"properties": {"id": kw}}, "rule": {"properties": {"id": kw, "level": {"type": "long"}}}}}}))
            .unwrap();
    }
}

/// An alert of `day`, now and then late, early, or with parts missing or
/// double.
fn alert(r: &mut Rng, day: i64, several_times: bool) -> Value {
    let mut t = START + day * DAY + r.below(DAY);
    if r.one_in(20) {
        t += r.below(6 * DAY) - 3 * DAY;
    }
    if r.one_in(10) {
        // Right on an hour, or one off.
        t = t.div_euclid(HOUR) * HOUR + r.below(3) - 1;
    }
    let kind = r.below(3);
    let word = ["accepted", "failed", "closed"][kind as usize];
    let kind = if r.one_in(50) { r.below(3) } else { kind };
    let mut a = json!({
        "timestamp": t,
        "agent": {"id": format!("{:03}", r.below(2))},
        "location": format!("/var/log/{}", r.below(3)),
        "rule": {"id": format!("9000{kind}"), "level": r.below(10)},
        "full_log": format!("{word} port {}", r.below(9999)),
    });
    if r.one_in(30) {
        let part = ["timestamp", "agent", "location", "rule", "full_log"][r.below(5) as usize];
        a.as_object_mut().unwrap().remove(part);
    }
    if r.one_in(40) {
        a["location"] = json!(["/var/log/0", "/var/log/2", "/var/log/0"]);
    }
    if several_times && r.one_in(50) {
        a["timestamp"] = json!([t, t + 1, t + HOUR, t + 30 * HOUR]);
    }
    a
}

/// The values of a field, each once; one `None` if there are none.
fn each(v: &Value) -> BTreeSet<Option<String>> {
    let text = |v: &Value| v.as_str().map(str::to_string);
    match v {
        Value::Array(a) => a.iter().map(text).collect(),
        v => [text(v)].into(),
    }
}

type Plain = BTreeMap<(Row, i64), u64>;

fn plain<'a>(docs: impl Iterator<Item = &'a Value>, ask: &Ask) -> Plain {
    let mut out = Plain::new();
    for d in docs {
        let times: Vec<i64> = match &d["timestamp"] {
            Value::Array(a) => a.iter().filter_map(Value::as_i64).collect(),
            v => v.as_i64().into_iter().collect(),
        };
        let at: BTreeSet<i64> = times
            .into_iter()
            .filter(|t| ask.from <= *t && *t < ask.to)
            .map(|t| match ask.by {
                By::Hour => t.div_euclid(HOUR) * HOUR,
                By::Day => t.div_euclid(DAY) * DAY,
                // START is a Tuesday.
                By::WeekHour => (t - START + DAY).rem_euclid(7 * DAY) / HOUR,
            })
            .collect();
        let template = match templates::tag(d) {
            Tag::Of { id, .. } => Some(id as i64),
            Tag::NoMessage => None,
        };
        for agent in each(&d["agent"]["id"]) {
            for location in each(&d["location"]) {
                for rule in each(&d["rule"]["id"]) {
                    let other =
                        |want: &Option<String>, is: &Option<String>| want.is_some() && want != is;
                    if other(&ask.agent, &agent) || other(&ask.location, &location) {
                        continue;
                    }
                    let part = |s: &Option<String>| s.as_deref().map(Arc::from);
                    let row = Row {
                        agent: part(&agent),
                        location: part(&location),
                        rule: part(&rule),
                        template,
                    };
                    for t in &at {
                        *out.entry((row.clone(), *t)).or_default() += 1;
                    }
                }
            }
        }
    }
    out
}

fn flat(c: &Counts) -> Plain {
    let n: usize = c.rows.iter().map(|r| r.1.len()).sum();
    let p: Plain = c
        .rows
        .iter()
        .flat_map(|(r, l)| l.iter().map(|(t, n)| ((r.clone(), *t), *n)))
        .collect();
    assert_eq!(p.len(), n, "a row or time is there twice");
    p
}

fn ask(r: &mut Rng) -> Ask {
    let edge = |r: &mut Rng| {
        let t = START - 3 * DAY + r.below(9 * DAY);
        match r.below(3) {
            // On an hour, or one off.
            0 => t.div_euclid(HOUR) * HOUR,
            1 => t.div_euclid(HOUR) * HOUR + r.below(3) - 1,
            _ => t,
        }
    };
    let (a, b) = (edge(r), edge(r));
    let to = match r.below(6) {
        // Within an hour, and across one edge.
        0 => a + 1 + r.below(HOUR),
        1 => a + 1,
        _ => a.max(b) + 1,
    };
    let from = if to <= a.min(b) + 1 { to - 1 } else { a.min(b) };
    let from = if to - a <= HOUR && to > a { a } else { from };
    Ask {
        from,
        to,
        by: [By::Hour, By::Day, By::WeekHour][r.below(3) as usize],
        agent: r.one_in(4).then(|| format!("{:03}", r.below(3))),
        location: r.one_in(4).then(|| format!("/var/log/{}", r.below(4))),
    }
}

type Model = BTreeMap<(String, String), Value>;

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

fn refresh(s: &Store) {
    s.all().iter().for_each(|i| i.refresh().unwrap());
}

/// Compares some random questions.
fn compare(s: &Store, m: &Model, r: &mut Rng, what: &str) {
    for _ in 0..6 {
        let expr = if r.one_in(3) {
            index(r.below(3))
        } else {
            ALL.into()
        };
        let how = Lookup {
            ignore_unavailable: true,
            ..Lookup::default()
        };
        let q = ask(r);
        let got = counts(&s.targets(&expr, how).unwrap(), &q).unwrap();
        let docs = m.iter().filter(|(k, _)| glob(&expr, &k.0)).map(|x| x.1);
        assert_eq!(flat(&got), plain(docs, &q), "{what}: {expr} {q:?}");
    }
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

#[test]
fn the_same_as_a_plain_count_whatever_happens() {
    for seed in 1..=3u64 {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut dir = tempfile::tempdir().unwrap();
        let mut s = open(dir.path());
        create(&s, 3);
        let mut m = Model::new();
        for step in 0..12 {
            // The first steps fill the indices.
            let what = if step < 4 { 0 } else { r.below(8) };
            match what {
                0 | 1 => {
                    let day = step % 3;
                    let n = if step < 4 { 2000 } else { r.below(1500) + 1 };
                    let mut ops = Vec::new();
                    for i in 0..n {
                        let (x, id) = (index(day), format!("{step}-{i}"));
                        let a = alert(&mut r, day, seed == 3 && day == 1);
                        ops.push(op(Action::Index, &x, &id, &a));
                        m.insert((x, id), a);
                    }
                    assert!(s.bulk(ops).iter().all(|d| d.result.is_ok()));
                }
                // Deletes and changes; a few, or many.
                2..=4 => {
                    let one_in = if r.one_in(3) { 2 } else { 60 };
                    let keys: Vec<_> = m.keys().filter(|_| r.one_in(one_in)).cloned().collect();
                    let mut ops = Vec::new();
                    for k in keys {
                        if r.one_in(2) {
                            ops.push(op(Action::Delete, &k.0, &k.1, &Value::Null));
                            m.remove(&k);
                        } else {
                            let a = alert(&mut r, 0, false);
                            ops.push(op(Action::Index, &k.0, &k.1, &a));
                            m.insert(k, a);
                        }
                    }
                    assert!(s.bulk(ops).iter().all(|d| d.result.is_ok()));
                }
                5 => s.all().iter().for_each(|i| i.force_merge().unwrap()),
                // Stopped and started, or gone without a word: the files as
                // they are are all that is left.
                6 => {
                    s.close().unwrap();
                    drop(s);
                    s = open(dir.path());
                }
                _ => {
                    let d = tempfile::tempdir().unwrap();
                    copy_dir(dir.path(), d.path());
                    s.close().unwrap();
                    drop(s);
                    s = open(d.path());
                    dir = d;
                }
            }
            refresh(&s);
            compare(
                &s,
                &m,
                &mut r,
                &format!("seed {seed} step {step} did {what}"),
            );
        }
        // The oldest day is removed.
        s.delete_index(&index(0)).unwrap();
        m.retain(|k, _| k.0 != index(0));
        compare(&s, &m, &mut r, "after a day was removed");
        s.close().unwrap();
    }
}

#[test]
fn the_same_as_a_search_says() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path());
    create(&s, 1);
    let mut r = Rng(99);
    let ops = (0..3000)
        .map(|i| {
            op(
                Action::Index,
                &index(0),
                &i.to_string(),
                &alert(&mut r, 0, false),
            )
        })
        .collect();
    assert!(s.bulk(ops).iter().all(|d| d.result.is_ok()));
    refresh(&s);
    let t = s.targets(ALL, Lookup::default()).unwrap();
    let q = Ask {
        from: START + 1,
        to: START + 20 * HOUR + 1,
        by: By::Hour,
        agent: Some("001".into()),
        location: None,
    };
    let c = counts(&t, &q).unwrap();
    let mut by: BTreeMap<(String, i64), u64> = BTreeMap::new();
    for ((row, at), n) in flat(&c) {
        if let (Some(t), Some(l)) = (row.template, row.location) {
            *by.entry((format!("{} {l}", templates::show(t)), at))
                .or_default() += n;
        }
    }
    let v = search::search(&t, &json!({"size": 0, "query": {"bool": {"filter": [
            {"term": {"agent.id": "001"}}, {"range": {"timestamp": {"gte": q.from, "lt": q.to}}}]}},
        "aggs": {"t": {"terms": {"field": templates::FIELD, "size": 100}, "aggs": {
            "l": {"terms": {"field": "location", "size": 100}, "aggs": {
            "h": {"date_histogram": {"field": "timestamp", "fixed_interval": "1h", "min_doc_count": 1}}}}}}}}), 0).unwrap();
    let list = |v: &Value| v["buckets"].as_array().unwrap().clone();
    let mut want = BTreeMap::new();
    for t in list(&v["aggregations"]["t"]) {
        for l in list(&t["l"]) {
            let name = format!(
                "{} {}",
                t["key"].as_str().unwrap(),
                l["key"].as_str().unwrap()
            );
            for h in list(&l["h"]) {
                want.insert(
                    (name.clone(), h["key"].as_i64().unwrap()),
                    h["doc_count"].as_u64().unwrap(),
                );
            }
        }
    }
    // A template a location has twice in one alert is one row there too.
    assert_eq!(by, want);
    s.close().unwrap();
}

/// An alert with several times is found by one of them; the others count only
/// if they are asked for too.
#[test]
fn an_alert_at_several_times() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path());
    create(&s, 1);
    let a =
        json!({"timestamp": [START, START + 1, START + HOUR, START + DAY], "agent": {"id": "000"}});
    assert!(
        s.bulk(vec![op(Action::Index, &index(0), "a", &a)])[0]
            .result
            .is_ok()
    );
    refresh(&s);
    let t = s.targets(ALL, Lookup::default()).unwrap();
    let ask = |to, by| {
        let q = Ask {
            from: START,
            to,
            by,
            agent: None,
            location: None,
        };
        counts(&t, &q).unwrap().rows[0].1.clone()
    };
    assert_eq!(ask(START + HOUR, By::Hour), [(START, 1)]);
    assert_eq!(
        ask(START + HOUR + 1, By::Hour),
        [(START, 1), (START + HOUR, 1)]
    );
    assert_eq!(ask(START + DAY, By::Day), [(START, 1)]);
    s.close().unwrap();
}

/// An alias shows only some alerts, and its counts are of those.
#[test]
fn an_alias_with_a_filter() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path());
    create(&s, 1);
    let mut r = Rng(5);
    let docs: Vec<Value> = (0..2000).map(|_| alert(&mut r, 0, false)).collect();
    let ops = docs.iter().enumerate();
    let ops = ops.map(|(i, a)| op(Action::Index, &index(0), &i.to_string(), a));
    assert!(s.bulk(ops.collect()).iter().all(|d| d.result.is_ok()));
    refresh(&s);
    s.alias_actions(&[json!({"add": {"index": index(0), "alias": "some",
        "filter": {"range": {"rule.level": {"gte": 7}}}}})])
        .unwrap();
    let q = Ask {
        from: START,
        to: START + DAY,
        by: By::Hour,
        agent: None,
        location: None,
    };
    let c = counts(&s.targets("some", Lookup::default()).unwrap(), &q).unwrap();
    let seen = docs
        .iter()
        .filter(|d| d["rule"]["level"].as_i64() >= Some(7));
    assert_eq!(flat(&c), plain(seen, &q));
    s.close().unwrap();
}

const CHILD: &str = "HUSHWATCH_TEST_SUMMARIES_DIR";

/// Not a test: what the next one starts and kills.
#[test]
fn child_that_writes() {
    let Ok(dir) = std::env::var(CHILD) else {
        return;
    };
    let s = open(Path::new(&dir));
    if s.names().is_empty() {
        create(&s, 3);
    }
    let mut r = Rng(u64::from(std::process::id()) << 20 | 1);
    for n in 0.. {
        let mut ops = Vec::new();
        for i in 0..400 {
            let day = r.below(3);
            let id = format!("{}-{n}-{i}", std::process::id());
            ops.push(op(
                Action::Index,
                &index(day),
                &id,
                &alert(&mut r, day, false),
            ));
        }
        let ids: Vec<String> = ops.iter().filter_map(|o| o.id.clone()).collect();
        assert!(s.bulk(ops).iter().all(|d| d.result.is_ok()));
        let gone = (n > 0).then(|| op(Action::Delete, &index(0), &ids[0], &Value::Null));
        s.bulk(gone.into_iter().collect());
        // In one step, so that a kill leaves no half of an id.
        let part = Path::new(&dir).join("part");
        std::fs::write(&part, ids[1..].join("\n")).unwrap();
        std::fs::rename(part, Path::new(&dir).join("acknowledged")).unwrap();
        if n % 3 == 2 {
            refresh(&s);
            counts(&s.targets(ALL, Lookup::default()).unwrap(), &ask(&mut r)).unwrap();
        }
        if n % 5 == 4 {
            s.harden().unwrap();
        }
    }
}

#[test]
fn killed_in_the_middle_of_writes() {
    let dir = tempfile::tempdir().unwrap();
    let mut r = Rng(31);
    for round in 0..4 {
        let done = dir.path().join("acknowledged");
        let _ = std::fs::remove_file(&done);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_that_writes"])
            .env(CHILD, dir.path())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        while !done.exists() {
            assert!(child.try_wait().unwrap().is_none(), "it stopped by itself");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::thread::sleep(std::time::Duration::from_millis(200 + r.below(1500) as u64));
        child.kill().unwrap();
        child.wait().unwrap();

        let s = open(dir.path());
        refresh(&s);
        let t = s.targets(ALL, Lookup::default()).unwrap();
        let mut docs = Vec::new();
        let mut ids = BTreeSet::new();
        let mut cur = Cursor::open(t, &json!({"size": 5000}), 0).unwrap();
        loop {
            let v = cur.next_part().unwrap();
            let hits = v["hits"]["hits"].as_array().unwrap();
            if hits.is_empty() {
                break;
            }
            for h in hits {
                assert!(ids.insert(h["_id"].as_str().unwrap().to_string()));
                docs.push(h["_source"].clone());
            }
        }
        let acked = std::fs::read_to_string(&done).unwrap();
        for id in acked.lines() {
            assert!(ids.contains(id), "round {round}: {id} is missing");
        }
        for i in 0..12 {
            if i == 6 {
                s.all().iter().for_each(|i| i.force_merge().unwrap());
            }
            let q = ask(&mut r);
            let got = counts(&s.targets(ALL, Lookup::default()).unwrap(), &q).unwrap();
            assert_eq!(flat(&got), plain(docs.iter(), &q), "round {round} {q:?}");
        }
        s.close().unwrap();
    }
}
