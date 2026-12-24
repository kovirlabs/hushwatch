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
//! Evidence is copied as text and never taken apart: it comes from strangers,
//! and can be nested deeper than a parser goes.

use serde::{Deserialize, Serialize};
use serde_json::value::{RawValue, to_raw_value};
use std::collections::BTreeMap;

/// Values, original events and bytes of these up to which a report is filled
/// with what the other one had.
const VALUES: usize = 20;
const EVENTS: usize = 20;
const EVENT_BYTES: usize = 64 << 10;
/// Summaries of versions that said something else.
const EARLIER: usize = 5;

type Fields = BTreeMap<String, Box<RawValue>>;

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
    evidence: Vec<Box<RawValue>>,
    earlier: Vec<String>,
}

impl Report {
    fn rank(&self) -> usize {
        let all = ["low", "medium", "high"];
        all.iter().position(|c| self.confidence == *c).unwrap_or(0)
    }

    /// Whether nothing in it is less than in the other one.
    fn covers(&self, o: &Report) -> bool {
        let at = |v: &[u64], i| v.get(i).copied().unwrap_or(0);
        self.rank() >= o.rank()
            && self.observed >= o.observed
            && (0..o.weight.len()).all(|i| at(&self.weight, i) >= o.weight[i])
    }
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
    Both(String),
}

fn raw(v: &impl Serialize) -> serde_json::Result<Box<RawValue>> {
    to_raw_value(v)
}

/// Compares a report with the stored one of the same id. Fails if one of them
/// is no report.
pub fn keep(new: &str, stored: &str) -> serde_json::Result<Kept> {
    let (n, s): (Report, Report) = (serde_json::from_str(new)?, serde_json::from_str(stored)?);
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
    let (text, mut a, b) = if less { (stored, s, n) } else { (new, n, s) };
    let mut out: Fields = serde_json::from_str(text)?;
    if a.rank() < b.rank() {
        out.insert("confidence".into(), raw(&b.confidence)?);
    }
    out.insert("observed".into(), raw(&a.observed.max(b.observed))?);
    let len = a.weight.len().max(b.weight.len());
    let at = |v: &[u64], i| v.get(i).copied().unwrap_or(0);
    let weight: Vec<u64> = (0..len)
        .map(|i| at(&a.weight, i).max(at(&b.weight, i)))
        .collect();
    out.insert("weight".into(), raw(&weight)?);
    fill(&mut a.values, &b.values, VALUES);
    out.insert("values".into(), raw(&a.values)?);
    fill(&mut a.earlier, &b.earlier, EARLIER);
    if !more && !less && a.summary != b.summary {
        fill(&mut a.earlier, &[b.summary], EARLIER);
    }
    if !a.earlier.is_empty() {
        out.insert("earlier".into(), raw(&a.earlier)?);
    }
    let mut bytes: usize = a.evidence.iter().map(|e| e.get().len()).sum();
    for e in b.evidence {
        bytes += e.get().len();
        if a.evidence.len() >= EVENTS || bytes > EVENT_BYTES {
            break;
        }
        if !a.evidence.iter().any(|x| x.get() == e.get()) {
            a.evidence.push(e);
        }
    }
    out.insert("evidence".into(), raw(&a.evidence)?);
    let out = serde_json::to_string(&out)?;
    // As it was stored before, when nothing more fits in.
    let same = less && serde_json::to_string(&serde_json::from_str::<Fields>(stored)?)? == out;
    Ok(if same { Kept::Stored } else { Kept::Both(out) })
}

/// The same report without its evidence.
pub fn bare(body: &str) -> serde_json::Result<String> {
    let mut f: Fields = serde_json::from_str(body)?;
    f.insert("evidence".into(), raw(&[(); 0])?);
    f.insert("evidence_refused".into(), raw(&true)?);
    serde_json::to_string(&f)
}

/// The answer to a look at several documents.
#[derive(Deserialize)]
struct Answer {
    docs: Vec<Found>,
}

#[derive(Deserialize)]
struct Found {
    #[serde(rename = "_id")]
    id: String,
    #[serde(default)]
    found: bool,
    #[serde(rename = "_source")]
    source: Option<Box<RawValue>>,
    error: Option<Error>,
}

#[derive(Deserialize)]
struct Error {
    #[serde(rename = "type", default)]
    kind: String,
}

/// What the index has under each of these ids: `Ok(None)` if nothing, and an
/// error if it does not say.
pub fn stored(answer: &str, ids: &[&str]) -> Vec<Result<Option<String>, ()>> {
    let docs = serde_json::from_str(answer).map_or(vec![], |a: Answer| a.docs);
    if docs.len() != ids.len() {
        return vec![Err(()); ids.len()];
    }
    let one = |(d, id): (Found, &&str)| match (d.source, d.error) {
        _ if d.id != **id => Err(()),
        (Some(s), None) if d.found => Ok(Some(s.get().to_string())),
        (None, None) if !d.found => Ok(None),
        (None, Some(e)) if e.kind == "index_not_found_exception" => Ok(None),
        _ => Err(()),
    };
    docs.into_iter().zip(ids).map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn report(confidence: &str, observed: u64, weight: &[u64], values: &[&str]) -> Value {
        let evidence: Vec<Value> = values.iter().map(|v| json!({ "event": v })).collect();
        json!({"rule": "r", "confidence": confidence, "observed": observed, "weight": weight,
            "summary": format!("{observed} {confidence}"), "values": values, "evidence": evidence})
    }

    fn both(new: &Value, stored: &Value) -> Value {
        match keep(&new.to_string(), &stored.to_string()).unwrap() {
            Kept::Both(b) => serde_json::from_str(&b).unwrap(),
            k => panic!("{k:?}"),
        }
    }

    #[test]
    fn the_stronger_one_stays() {
        let strong = report("high", 10, &[254, 1], &["a", "b"]).to_string();
        let weak = report("medium", 1, &[252, 0], &["a"]).to_string();
        assert_eq!(keep(&weak, &strong).unwrap(), Kept::Stored);
        assert_eq!(keep(&strong, &strong).unwrap(), Kept::Stored);
        assert_eq!(keep(&strong, &weak).unwrap(), Kept::New);
        // Reports from before there was a weight.
        let old = json!({"confidence": "high", "observed": 10, "values": ["a"]}).to_string();
        assert_eq!(keep(&strong, &old).unwrap(), Kept::New);
        assert!(matches!(keep(&weak, &old).unwrap(), Kept::Both(_)));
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
            assert_eq!(keep(&x.to_string(), &r.to_string()).unwrap(), Kept::Stored);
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
            if let Kept::Both(b) = keep(&new.to_string(), &stored.to_string()).unwrap() {
                stored = serde_json::from_str(&b).unwrap();
            }
        }
        let n = |f: &str| stored[f].as_array().unwrap().len();
        assert_eq!((n("values"), n("earlier")), (VALUES, EARLIER));
        assert!(n("evidence") <= EVENTS && stored.to_string().len() < EVENT_BYTES + 4000);
    }

    #[test]
    fn evidence_of_any_depth_is_copied_and_odd_reports_are_no_panic() {
        let deep = "[".repeat(5000) + &"]".repeat(5000);
        let with = |observed: u64, confidence: &str, v: &str| {
            format!(
                r#"{{"confidence":"{confidence}","observed":{observed},"values":["{v}"],"evidence":[{deep}]}}"#
            )
        };
        let (a, b) = (with(9, "low", "a"), with(1, "high", "b"));
        let Kept::Both(r) = keep(&a, &b).unwrap() else {
            panic!()
        };
        assert!(r.contains(&deep) && r.contains(r#""observed":9"#));
        assert!(bare(&r).unwrap().len() < 300);
        let answer = format!(r#"{{"docs":[{{"_id":"1","found":true,"_source":{a}}}]}}"#);
        assert_eq!(stored(&answer, &["1"]), [Ok(Some(a.clone()))]);
        for odd in [
            "",
            "7",
            "{}}",
            r#"{"observed":-1}"#,
            r#"{"values":[1]}"#,
            r#"{"observed":"9"}"#,
        ] {
            assert!(keep(&a, odd).is_err(), "{odd}");
        }
        assert_eq!(keep(&a, "{}").unwrap(), Kept::New);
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
