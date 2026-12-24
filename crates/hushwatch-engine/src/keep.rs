//! A stored report never gets weaker.
//!
//! After a restart the engine reads only the last lines again, so it can find
//! the same thing with less behind it: one hit where there were ten. The id is
//! the same, and writing it would replace the stronger report. So what is
//! stored is looked up first, and the two are put together.
//!
//! The index is asked, and not a file of the engine's own: a file can be older
//! than the index after a crash, or lost, and this holds for all rules.
//!
//! Evidence comes from strangers, but [`tw_rules::keep`] has limited its depth
//! and size before it gets here.

use serde::Deserialize;
use serde_json::{Map, Value, json};

/// Values, original events and bytes of these up to which a report is filled
/// with what the other one had.
const VALUES: usize = 20;
const EVENTS: usize = 20;
const EVENT_BYTES: usize = 64 << 10;
/// Summaries of versions that said something else.
const EARLIER: usize = 5;

/// What of a report is compared or put together. The rest is only carried on.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Report {
    confidence: String,
    observed: u64,
    /// See [`tw_rules::Detection::weight`].
    weight: Vec<u64>,
    summary: String,
    values: Vec<String>,
    evidence: Vec<Value>,
    earlier: Vec<String>,
}

impl Report {
    fn rank(&self) -> usize {
        let all = ["low", "medium", "high"];
        all.iter().position(|c| self.confidence == *c).unwrap_or(0)
    }

    /// Whether nothing in it is less than in the other one.
    fn covers(&self, o: &Report) -> bool {
        self.rank() >= o.rank()
            && self.observed >= o.observed
            && (0..o.weight.len()).all(|i| at(&self.weight, i) >= o.weight[i])
    }
}

fn at(v: &[u64], i: usize) -> u64 {
    v.get(i).copied().unwrap_or(0)
}

/// Adds what is missing, up to some number.
fn fill(to: &mut Vec<String>, from: &[String], most: usize) {
    for v in from {
        if to.len() < most && !to.contains(v) {
            to.push(v.clone());
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Kept {
    /// The stored one says it all.
    Stored,
    /// Write the new one.
    New,
    /// Write this instead.
    Both(Value),
}

/// Compares a report with the stored one of the same id. Fails if one of them
/// is no report.
pub fn keep(new: &str, stored: &Value) -> serde_json::Result<Kept> {
    let new: Map<String, Value> = serde_json::from_str(new)?;
    let old: Map<String, Value> = Deserialize::deserialize(stored)?;
    let n: Report = Deserialize::deserialize(&Value::from(new.clone()))?;
    let s: Report = Deserialize::deserialize(stored)?;
    let (more, less) = (n.covers(&s), s.covers(&n));
    let has = |a: &Report, b: &Report| b.values.iter().all(|v| a.values.contains(v));
    if less && (has(&s, &n) || s.values.len() >= VALUES) {
        return Ok(Kept::Stored);
    }
    if more && has(&n, &s) && s.earlier.is_empty() {
        return Ok(Kept::New);
    }
    // The stronger one tells the story. If neither is, the new one does, and
    // what the stored one said is kept beside it.
    let (mut out, mut a, b) = if less { (old, s, n) } else { (new, n, s) };
    if a.rank() < b.rank() {
        out.insert("confidence".into(), b.confidence.clone().into());
    }
    out.insert("observed".into(), a.observed.max(b.observed).into());
    let len = a.weight.len().max(b.weight.len());
    let weight = (0..len).map(|i| at(&a.weight, i).max(at(&b.weight, i)));
    out.insert("weight".into(), weight.collect());
    fill(&mut a.values, &b.values, VALUES);
    out.insert("values".into(), a.values.into());
    fill(&mut a.earlier, &b.earlier, EARLIER);
    if !more && !less && a.summary != b.summary {
        fill(&mut a.earlier, &[b.summary], EARLIER);
    }
    if !a.earlier.is_empty() {
        out.insert("earlier".into(), a.earlier.into());
    }
    let mut bytes: usize = a.evidence.iter().map(|e| e.to_string().len()).sum();
    for e in b.evidence {
        if a.evidence.contains(&e) {
            continue;
        }
        bytes += e.to_string().len();
        if a.evidence.len() >= EVENTS || bytes > EVENT_BYTES {
            break;
        }
        a.evidence.push(e);
    }
    out.insert("evidence".into(), a.evidence.into());
    Ok(Kept::Both(out.into()))
}

/// What the index has under each of these ids, from its answer: `Ok(None)` if
/// nothing, and an error if it does not say.
pub fn stored(answer: &str, ids: &[&str]) -> Vec<Result<Option<Value>, ()>> {
    let mut answer: Value = serde_json::from_str(answer).unwrap_or_default();
    let docs = match answer.get_mut("docs").map(Value::take) {
        Some(Value::Array(d)) if d.len() == ids.len() => d,
        _ => return vec![Err(()); ids.len()],
    };
    let one = |(mut d, id): (Value, &&str)| {
        if d["_id"] != **id {
            return Err(());
        }
        match (d["found"].as_bool(), d["error"]["type"].as_str()) {
            (Some(true), None) if d["_source"].is_object() => Ok(Some(d["_source"].take())),
            (Some(false), None) | (_, Some("index_not_found_exception")) => Ok(None),
            _ => Err(()),
        }
    };
    docs.into_iter().zip(ids).map(one).collect()
}

/// The same report without its evidence, for when that is refused.
pub fn bare(report: &Value) -> String {
    let mut v = report.clone();
    v["evidence"] = json!([]);
    v["evidence_refused"] = true.into();
    v.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(confidence: &str, observed: u64, weight: &[u64], values: &[&str]) -> Value {
        let evidence: Vec<Value> = values.iter().map(|v| json!({ "event": v })).collect();
        json!({"rule": "r", "confidence": confidence, "observed": observed, "weight": weight,
            "summary": format!("{observed} {confidence}"), "values": values, "evidence": evidence})
    }

    fn both(new: &Value, stored: &Value) -> Value {
        match keep(&new.to_string(), stored).unwrap() {
            Kept::Both(b) => b,
            k => panic!("{k:?}"),
        }
    }

    #[test]
    fn the_stronger_one_stays() {
        let strong = report("high", 10, &[254, 1], &["a", "b"]);
        let weak = report("medium", 1, &[252, 0], &["a"]);
        let kept = |new: &Value, old: &Value| keep(&new.to_string(), old).unwrap();
        assert_eq!(kept(&weak, &strong), Kept::Stored);
        assert_eq!(kept(&strong, &strong), Kept::Stored);
        assert_eq!(kept(&strong, &weak), Kept::New);
        // Reports from before there was a weight.
        let old = json!({"confidence": "high", "observed": 10, "values": ["a"]});
        assert_eq!(kept(&strong, &old), Kept::New);
        assert!(matches!(kept(&weak, &old), Kept::Both(_)));
    }

    #[test]
    fn what_each_has_more_of_is_kept() {
        let a = report("medium", 10, &[252, 0, 10], &["a", "b"]);
        let b = report("high", 1, &[254, 1, 1], &["c"]);
        let r = both(&b, &a);
        assert_eq!(r["confidence"], "high");
        assert_eq!(
            (&r["observed"], &r["weight"]),
            (&json!(10), &json!([254, 1, 10]))
        );
        assert_eq!(r["values"], json!(["c", "a", "b"]));
        assert_eq!(r["evidence"].as_array().unwrap().len(), 3);
        assert_eq!(
            (&r["summary"], &r["earlier"]),
            (&json!("1 high"), &json!(["10 medium"]))
        );
        // The same again changes nothing, and neither does either of them.
        for x in [&r, &a, &b] {
            assert_eq!(keep(&x.to_string(), &r).unwrap(), Kept::Stored);
        }
        // One that is stronger than both still names what was known.
        let c = report("high", 12, &[254, 1, 12], &["d"]);
        let r = both(&c, &r);
        assert_eq!(
            (&r["summary"], &r["observed"]),
            (&json!("12 high"), &json!(12))
        );
        assert_eq!(r["values"], json!(["d", "c", "a", "b"]));
        assert_eq!(r["earlier"], json!(["10 medium"]));
    }

    #[test]
    fn a_weaker_one_adds_only_what_it_names() {
        let a = report("high", 10, &[254], &["a"]);
        let r = both(&report("low", 1, &[252], &["b"]), &a);
        assert_eq!(
            (&r["confidence"], &r["summary"]),
            (&json!("high"), &json!("10 high"))
        );
        assert_eq!(r["values"], json!(["a", "b"]));
        assert_eq!(r["earlier"], Value::Null);
    }

    #[test]
    fn it_does_not_grow_without_end() {
        let mut stored = report("low", 1, &[1, 1], &["x"]);
        for i in 0..200u64 {
            let name = format!("n{i}");
            let mut new = report("low", 1, &[i % 7 * i, 1000 - i], &[&name]);
            new["summary"] = name.clone().into();
            new["evidence"] = json!(["e".repeat(5000) + &name]);
            if let Kept::Both(b) = keep(&new.to_string(), &stored).unwrap() {
                stored = b;
            }
        }
        let n = |f: &str| stored[f].as_array().unwrap().len();
        assert_eq!((n("values"), n("earlier")), (VALUES, EARLIER));
        assert!(n("evidence") <= EVENTS && stored.to_string().len() < EVENT_BYTES + 4000);
    }

    #[test]
    fn odd_reports_are_no_panic() {
        let a = report("low", 9, &[1], &["a"]).to_string();
        for odd in [
            json!(null),
            json!(7),
            json!([]),
            json!({"observed": -1}),
            json!({"values": [1]}),
            json!({"observed": "9"}),
        ] {
            assert!(keep(&a, &odd).is_err(), "{odd}");
        }
        assert_eq!(keep(&a, &json!({})).unwrap(), Kept::New);
        // Deeper than a parser goes. Nothing the engine writes is.
        let deep = format!(r#"{{"evidence":{}{}}}"#, "[".repeat(5000), "]".repeat(5000));
        assert!(keep(&deep, &json!({})).is_err());
    }

    #[test]
    fn an_answer_is_believed_only_if_it_makes_sense() {
        for odd in [
            "",
            "{}",
            "no",
            r#"{"docs":[]}"#,
            r#"{"docs":[{"_id":"2","found":false}]}"#,
            r#"{"docs":[{"_id":"1","found":true}]}"#,
            r#"{"docs":[{"_id":"1","error":{"type":"other"}}]}"#,
        ] {
            assert_eq!(stored(odd, &["1"]), [Err(())], "{odd}");
        }
        for none in [
            r#"{"docs":[{"_id":"1","found":false}]}"#,
            r#"{"docs":[{"_id":"1","error":{"type":"index_not_found_exception"}}]}"#,
        ] {
            assert_eq!(stored(none, &["1"]), [Ok(None)], "{none}");
        }
    }
}
