//! Events of the decoy kit (`deploy/decoys`), as its watcher writes them to
//! `events/*.jsonl`: `v`, `id`, `tree`, `kind`, `src`, `dport`, `user`, `code`, `ts`,
//! `allowlisted`, `charge`, `confirmed`. Passwords are not in it.
//!
//! They name the visitor and the decoy, but not the decoy's address, so there is no
//! flow.

use crate::Reject;
use crate::util::{addr, id_string, s};
use serde_json::Value;
use tw_event::{Event, Source, clean};

/// What a visitor did.
const VISITS: [&str; 5] = [
    "touch",
    "sweep",
    "interaction",
    "login_attempt",
    "lead_used",
];
/// What the kit says about itself. It sends alerts about these on its own.
const OWN: [&str; 6] = [
    "flood",
    "suppressed",
    "unreadable",
    "tree_silent",
    "tree_recovered",
    "alerts_not_sent",
];

pub fn read(v: Value) -> Result<Event, Reject> {
    match v.get("v").and_then(Value::as_u64) {
        Some(1) => {}
        Some(_) => return Err(Reject::BadValue("v")),
        None => return Err(Reject::MissingField("v")),
    }
    let kind = s(v.get("kind")).ok_or(Reject::MissingField("kind"))?;
    if OWN.contains(&kind) {
        return Err(Reject::Skipped(kind.into()));
    }
    if !VISITS.contains(&kind) {
        return Err(Reject::BadValue("kind"));
    }
    addr(v.get("src"), "src")?;
    let ts = v.get("ts").ok_or(Reject::MissingField("ts"))?;
    let ts = ts.as_f64().filter(|t| (0.0..1e11).contains(t));
    let ts = (ts.ok_or(Reject::BadValue("ts"))? * 1e6).round() as i64;
    let tree = s(v.get("tree")).ok_or(Reject::MissingField("tree"))?;
    let summary = format!("decoy {}: {kind}", clean(tree, 64));
    let (tree, kind) = (tree.to_string(), format!("decoy.{kind}"));
    let user = s(v.get("user")).map(str::to_string);
    let id = id_string(v.get("id"));
    let mut e = Event::new(Source::Decoys, kind, v);
    e.ts_micros = Some(ts);
    e.host = Some(tree);
    e.account = user;
    e.source_id = id;
    e.summary = Some(summary);
    Ok(e)
}

#[cfg(test)]
mod tests {
    use crate::{Format, Reject, read_line};
    use serde_json::{Value, json};

    fn line(more: Value) -> String {
        let mut v = json!({"v": 1, "id": "0123456789abcdef", "tree": "nas", "src": "192.0.2.10",
            "kind": "login_attempt", "dport": 22, "user": "root", "code": 4002,
            "ts": 1796119200.25, "allowlisted": false, "charge": 6.0, "confirmed": 6.0});
        let more = more.as_object().unwrap().clone();
        v.as_object_mut().unwrap().extend(more);
        v.to_string()
    }

    #[test]
    fn a_login_names_the_visitor_and_the_decoy() {
        let e = read_line(Format::Decoys, &line(json!({}))).unwrap();
        assert_eq!(e.kind, "decoy.login_attempt");
        assert_eq!(e.ts_micros, Some(1_796_119_200_250_000));
        assert_eq!(
            (e.host.as_deref(), e.account.as_deref()),
            (Some("nas"), Some("root"))
        );
        assert!(e.flow.is_none());
        assert_eq!(e.raw["src"], "192.0.2.10");
    }

    #[test]
    fn what_is_no_visit_is_counted_and_what_is_wrong_refused() {
        let read = |v| read_line(Format::Decoys, &line(v)).map(|_| ());
        let own = json!({"kind": "tree_silent", "src": null});
        assert_eq!(read(own), Err(Reject::Skipped("tree_silent".into())));
        assert_eq!(
            read(json!({"kind": "dance"})),
            Err(Reject::BadValue("kind"))
        );
        assert_eq!(read(json!({"v": 2})), Err(Reject::BadValue("v")));
        assert_eq!(read(json!({"src": null})), Err(Reject::MissingField("src")));
        assert_eq!(read(json!({"src": "nas"})), Err(Reject::BadValue("src")));
        assert_eq!(read(json!({"ts": -1})), Err(Reject::BadValue("ts")));
        assert_eq!(read(json!({"ts": "now"})), Err(Reject::BadValue("ts")));
        assert_eq!(
            read(json!({"tree": null})),
            Err(Reject::MissingField("tree"))
        );
    }
}
