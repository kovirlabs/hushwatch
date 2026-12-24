//! The room for templates in an index is shared out by source, so that one
//! source cannot use up what others need.

use hushwatch_index_store::index::Condition;
use hushwatch_index_store::search;
use hushwatch_index_store::shares::{Shares, Source, Spent};
use hushwatch_index_store::store::{Action, Config, Lookup, Op, Store};
use hushwatch_index_store::templates::{FIELD, VERSION};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

const DAY1: &str = "wazuh-alerts-4.x-2026.12.01";
const DAY2: &str = "wazuh-alerts-4.x-2026.12.02";
const DAY3: &str = "wazuh-alerts-4.x-2026.12.03";

/// 100 templates and 8 sources: 10 for each source, and 20 for the rest.
fn open(dir: &Path) -> Arc<Store> {
    Store::open(Config {
        threads: 1,
        thread_bytes: 16 << 20,
        min_free: 0,
        keep_days: 0,
        max_templates: 100,
        max_template_sources: 8,
        ..Config::new(dir)
    })
    .unwrap()
}

/// Words that no mask catches.
fn words(n: u64) -> String {
    let mut n = n.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1 << 63;
    let mut w = String::from("noise ");
    while n > 0 {
        w.push(char::from(b'g' + (n % 20) as u8));
        n /= 20;
    }
    w
}

fn send(s: &Store, index: &str, list: Vec<Value>) {
    let ops = list
        .into_iter()
        .map(|v| Op {
            action: Action::Index,
            index: index.into(),
            id: None,
            pipeline: None,
            cond: Condition::default(),
            body: v.to_string().into_bytes(),
        })
        .collect();
    for d in s.bulk(ops) {
        d.result.unwrap();
    }
}

fn alert(agent: &str, location: &str, message: &str) -> Value {
    json!({"agent": {"id": agent, "name": "generated"}, "location": location, "full_log": message})
}

/// Different messages from one source.
fn flood(agent: &str, location: &str, n: std::ops::Range<u64>) -> Vec<Value> {
    n.map(|i| alert(agent, location, &words(i))).collect()
}

/// Alerts of a source with a number, and those whose number was dropped.
fn seen(s: &Store, index: &str, agent: &str, location: &str) -> (u64, u64) {
    let count = |exists: bool| {
        s.index(index).unwrap().refresh().unwrap();
        let has = json!({"exists": {"field": FIELD}});
        let mut b = json!({"filter": [{"term": {"agent.id.keyword": agent}}, {"term": {"location.keyword": location}}, {"exists": {"field": VERSION}}]});
        b[if exists { "must" } else { "must_not" }] = has;
        let q = json!({"size": 0, "track_total_hits": true, "query": {"bool": b}});
        let t = s.targets(index, Lookup::default()).unwrap();
        search::search(&t, &q, 0).unwrap()["hits"]["total"]["value"]
            .as_u64()
            .unwrap()
    };
    (count(true), count(false))
}

fn shares(s: &Store, index: &str) -> Shares {
    s.index(index).unwrap().template_shares().unwrap()
}

fn source(agent: &str, location: &str) -> Source {
    Source {
        agent: agent.into(),
        location: location.into(),
    }
}

#[test]
fn a_flood_from_one_source_leaves_the_others_their_room() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    send(&s, DAY1, flood("001", "/var/log/a", 0..3000));
    send(&s, DAY1, flood("001", "/var/log/b", 5000..5001));
    // The same file on another agent is another source.
    send(&s, DAY1, flood("002", "/var/log/a", 6000..6010));
    assert_eq!(seen(&s, DAY1, "001", "/var/log/a"), (10, 2990));
    assert_eq!(seen(&s, DAY1, "001", "/var/log/b"), (1, 0));
    // Exactly as many as its share.
    assert_eq!(seen(&s, DAY1, "002", "/var/log/a"), (10, 0));
    let h = shares(&s, DAY1);
    let ran_out = Spent {
        source: source("001", "/var/log/a"),
        templates: 10,
        over_limit: 2990,
    };
    assert_eq!(
        (h.ran_out, h.sources, h.rest.over_limit),
        (vec![ran_out], 3, 0)
    );
    // One more.
    send(&s, DAY1, flood("002", "/var/log/a", 6010..6011));
    assert_eq!(seen(&s, DAY1, "002", "/var/log/a"), (10, 1));
    // What another source has brought costs a source nothing.
    send(&s, DAY1, flood("001", "/var/log/b", 0..10));
    assert_eq!(seen(&s, DAY1, "001", "/var/log/b"), (11, 0));
    s.close().unwrap();
}

#[test]
fn forged_sources_share_one_part() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    let forged: Vec<Value> = (0..5000)
        .map(|i| alert("000", &format!("198.51.100.{i}"), &words(i)))
        .collect();
    send(&s, DAY1, forged);
    let h = shares(&s, DAY1);
    // One agent gets half of the places; the rest of its sources the common part.
    assert_eq!(
        (h.sources, h.rest.templates, h.rest.over_limit),
        (4, 20, 4976)
    );
    assert!(h.ran_out.is_empty());
    // Sources of other agents still find a place.
    send(&s, DAY1, flood("001", "/var/log/a", 9000..9010));
    send(&s, DAY1, flood("002", "/var/log/a", 9100..9110));
    assert_eq!(seen(&s, DAY1, "001", "/var/log/a"), (10, 0));
    assert_eq!(seen(&s, DAY1, "002", "/var/log/a"), (10, 0));
    s.close().unwrap();
}

/// A source that was there the day before has its place before anybody
/// forges others, also after a restart and when it only sent what others
/// had sent before it.
#[test]
fn yesterdays_sources_keep_their_place() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    send(&s, DAY1, flood("000", "192.0.2.1", 0..2));
    send(&s, DAY1, flood("000", "192.0.2.2", 0..1));
    let forged = |from: u64| -> Vec<Value> {
        (from..from + 1000)
            .map(|i| alert("000", &format!("198.51.100.{i}"), &words(i)))
            .collect()
    };
    let check = |s: &Store, day: &str, from: u64| {
        send(s, day, forged(from));
        for l in ["192.0.2.1", "192.0.2.2"] {
            send(s, day, flood("000", l, from + 5000..from + 5005));
            assert_eq!(seen(s, day, "000", l), (5, 0), "{day} {l}");
        }
    };
    check(&s, DAY2, 10_000);
    s.close().unwrap();
    drop(s);
    let s = open(d.path());
    check(&s, DAY3, 20_000);
    // Forged sources of yesterday may stay too, but never more than half.
    assert_eq!(shares(&s, DAY3).sources, 4);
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

/// The shares are read back from the index, after a clean stop and after a
/// crash with writes that were synced, only searchable, and only logged.
#[test]
fn shares_survive_a_restart_and_a_crash() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    let off = json!({"settings": {"index.refresh_interval": "-1"}});
    s.create_index(DAY1, &off).unwrap();
    send(&s, DAY1, flood("001", "a", 0..6));
    send(&s, DAY1, flood("000", "x", 100..104));
    s.harden().unwrap();
    send(&s, DAY1, flood("001", "a", 6..8));
    s.index(DAY1).unwrap().refresh().unwrap();
    let forged: Vec<Value> = (200..230)
        .map(|i| alert("000", &format!("f{i}"), &words(i)))
        .collect();
    send(&s, DAY1, forged);
    send(&s, DAY1, flood("001", "a", 8..12));
    let crash = tempfile::tempdir().unwrap();
    copy_dir(d.path(), crash.path());
    let want = shares(&s, DAY1);
    assert_eq!(
        (want.sources, want.rest.templates, want.rest.over_limit),
        (5, 20, 7)
    );
    s.close().unwrap();
    drop(s);
    for dir in [d.path(), crash.path()] {
        let s = open(dir);
        send(&s, DAY1, flood("001", "a", 50..51));
        send(&s, DAY1, flood("000", "x", 104..111));
        send(&s, DAY1, flood("000", "new", 300..301));
        assert_eq!(seen(&s, DAY1, "001", "a"), (10, 3));
        assert_eq!(seen(&s, DAY1, "000", "x"), (10, 1));
        assert_eq!(seen(&s, DAY1, "000", "new"), (0, 1));
        let h = shares(&s, DAY1);
        assert_eq!((h.sources, h.rest.templates), (5, 20));
        // Merging segments loses nothing either.
        s.index(DAY1).unwrap().force_merge().unwrap();
        s.close().unwrap();
        drop(s);
        let s = open(dir);
        send(&s, DAY1, flood("001", "a", 60..61));
        assert_eq!(seen(&s, DAY1, "001", "a"), (10, 4));
        s.close().unwrap();
    }
}

#[test]
fn a_missing_or_odd_agent_or_location() {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    let log = |i: u64| words(i);
    send(
        &s,
        DAY1,
        vec![
            json!({"full_log": log(1)}),
            json!({"full_log": log(2), "agent": null, "location": 5}),
            json!({"full_log": log(3), "agent": {"id": ["001"]}, "location": ""}),
            json!({"full_log": log(4), "agent": {"id": "001"}}),
            json!({"full_log": log(5), "location": "/var/log/a"}),
            // Said by the message, not by Wazuh.
            json!({"full_log": log(6), "data": {"agent": {"id": "009"}, "location": "x"}}),
        ],
    );
    // Names that would be alike if they were cut or joined carelessly.
    let long = "l".repeat(5000);
    send(
        &s,
        DAY1,
        vec![
            alert("001", &format!("{long}a"), &log(7)),
            alert("001", &format!("{long}b"), &log(8)),
        ],
    );
    let h = shares(&s, DAY1);
    assert_eq!((h.sources, h.rest.templates), (5, 0));
    s.close().unwrap();
    drop(s);
    let s = open(d.path());
    send(&s, DAY1, vec![json!({"full_log": log(9)})]);
    assert_eq!(shares(&s, DAY1).sources, 5);
    s.close().unwrap();
}

/// Stats must stay small, whatever names there are.
#[test]
fn the_list_of_sources_is_bounded() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(Config {
        max_templates: 200,
        max_template_sources: 100,
        min_free: 0,
        keep_days: 0,
        ..Config::new(d.path())
    })
    .unwrap();
    for a in 0..100 {
        let mut v = flood(
            &format!("{a:03}"),
            &"\u{1f600}<b>".repeat(1000),
            a * 10..a * 10 + 3,
        );
        v.truncate(if a == 50 { 3 } else { 2 });
        send(&s, DAY1, v);
    }
    let h = shares(&s, DAY1);
    assert_eq!((h.sources, h.ran_out.len(), h.ran_out_more), (100, 20, 80));
    assert_eq!(
        (&h.ran_out[0].source.agent[..], h.ran_out[0].over_limit),
        ("050", 2)
    );
    assert!(h.ran_out.iter().all(|r| r.source.location.len() <= 300));
    s.close().unwrap();
}

/// Without places for sources there is one limit for all, as at first.
#[test]
fn no_places_means_one_common_part() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(Config {
        max_templates: 30,
        max_template_sources: 0,
        min_free: 0,
        keep_days: 0,
        ..Config::new(d.path())
    })
    .unwrap();
    send(&s, DAY1, flood("001", "a", 0..31));
    send(&s, DAY1, flood("002", "a", 50..51));
    let h = shares(&s, DAY1);
    assert_eq!((h.sources, h.rest.templates, h.rest.over_limit), (0, 30, 2));
    s.close().unwrap();
}
