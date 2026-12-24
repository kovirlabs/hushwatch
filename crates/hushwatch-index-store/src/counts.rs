//! Counts of alerts by hour, source (agent and `location`), template and
//! rule, exact, for any range of time: the baseline of a detector.
//!
//! They are counted from the columns when they are asked for. Tables of counts
//! by hour, kept for each segment, were built and measured and are not here:
//! they hardly saved anything (`docs/status/T4.md`). So there is nothing that
//! could be out of date after a late or deleted alert, a merge or a crash.

use crate::aggs;
use crate::bits::Bits;
use crate::column::{Col, usable};
use crate::error::{Error, Result};
use crate::mapping::Kind;
use crate::query;
use crate::search::{Scope, Target};
use crate::templates;
use rayon::prelude::*;
use serde_json::json;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use tantivy::columnar::StrColumn;

const HOUR: i64 = 3_600_000;
/// Most counts in an answer.
pub const MAX_COUNTS: usize = 500_000;
/// Bytes of names, counted again in each row.
const MAX_TEXT: usize = 32 << 20;
/// Segments counted at once. Each may need room for as many counts as the
/// answer.
const AT_ONCE: usize = 4;
/// Times that can be asked for: the years 1900 to 2200.
const TIMES: std::ops::RangeInclusive<i64> = -2_208_988_800_000..=7_258_118_400_000;
/// "This document has no such value."
const NONE: u32 = u32::MAX;

const TIME: &str = "timestamp";
/// Agent, location and rule.
const TEXTS: [&str; 3] = ["agent.id", "location", "rule.id"];

/// What the counts are split by, besides source, template and rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    /// The start of the hour, in milliseconds.
    Hour,
    /// The start of the day in UTC, in milliseconds.
    Day,
    /// The hour of the week in UTC: 0 is Monday from 00:00, 167 is Sunday
    /// from 23:00.
    WeekHour,
}

impl By {
    fn of(self, hour: i64) -> i64 {
        match self {
            By::Hour => hour * HOUR,
            By::Day => hour.div_euclid(24) * 24 * HOUR,
            // Hour 0 was on a Thursday.
            By::WeekHour => (hour + 72).rem_euclid(168),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Ask {
    /// Times from this one, to before that one, in milliseconds.
    pub from: i64,
    pub to: i64,
    pub by: By,
    /// Only this agent, only this location.
    pub agent: Option<String>,
    pub location: Option<String>,
}

/// What is counted. A part is `None` for alerts that do not have it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Row {
    pub agent: Option<Arc<str>>,
    pub location: Option<Arc<str>>,
    pub rule: Option<Arc<str>>,
    /// As it is stored; [`templates::show`] gives its text.
    pub template: Option<i64>,
}

#[derive(Debug, Default)]
pub struct Counts {
    /// Sorted, each with its counts by time, sorted too.
    pub rows: Vec<(Row, Vec<(i64, u64)>)>,
}

/// A row, by the numbers of its texts in the segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Ords {
    texts: [u32; 3],
    template: Option<i64>,
}

struct Cols {
    time: Col,
    template: Col,
    texts: [Option<StrColumn>; 3],
}

type Sums = HashMap<(Ords, i64), u64>;

impl Cols {
    fn open(s: &Scope, i: usize) -> Result<Cols> {
        let col = |f: &str| match s.field(f)? {
            Some(d) => s.col(i, f, &d),
            None => Ok(Col::None),
        };
        let text = |f: &str| {
            Ok::<_, Error>(match col(f)? {
                Col::Str(c) => Some(c),
                _ => None,
            })
        };
        Ok(Cols {
            time: col(TIME)?,
            template: col(templates::FIELD)?,
            texts: [text(TEXTS[0])?, text(TEXTS[1])?, text(TEXTS[2])?],
        })
    }

    /// Counts the documents in `docs` at the times asked for. A document with
    /// several values counts once for each, as it does in a `terms`
    /// aggregation.
    fn count(&self, docs: &Bits, ask: &Ask, want: &Want, room: usize) -> Result<Sums> {
        let mut sums = Sums::new();
        let mut times: Vec<i64> = Vec::new();
        let mut templates: Vec<Option<i64>> = Vec::new();
        let mut texts: [Vec<u32>; 3] = Default::default();
        for d in docs.iter() {
            times.clear();
            self.time.ints(d, |v| {
                if ask.from <= v && v < ask.to {
                    times.push(ask.by.of(v.div_euclid(HOUR)));
                }
            });
            // Two times in one bucket are one alert in it.
            times.sort_unstable();
            times.dedup();
            if times.is_empty() {
                continue;
            }
            for (k, (c, l)) in self.texts.iter().zip(&mut texts).enumerate() {
                l.clear();
                l.extend(c.iter().flat_map(|c| c.term_ords(d)).map(|o| o as u32));
                l.sort_unstable();
                l.dedup();
                if l.is_empty() {
                    l.push(NONE);
                }
                l.retain(|o| want.has(k, *o));
            }
            templates.clear();
            self.template.ints(d, |v| templates.push(Some(v)));
            if templates.is_empty() {
                templates.push(None);
            }
            for a in &texts[0] {
                for l in &texts[1] {
                    for r in &texts[2] {
                        for t in &templates {
                            let row = Ords {
                                texts: [*a, *l, *r],
                                template: *t,
                            };
                            for at in &times {
                                *sums.entry((row, *at)).or_default() += 1;
                            }
                            if sums.len() > room {
                                return Err(too_many());
                            }
                        }
                    }
                }
            }
        }
        Ok(sums)
    }
}

/// The agent and location asked for, as a segment numbers them.
#[derive(Default)]
struct Want([Option<u32>; 2]);

impl Want {
    /// `None` if the segment does not have them.
    fn of(ask: &Ask, c: &Cols) -> Result<Option<Want>> {
        let mut w = Want::default();
        for (k, v) in [&ask.agent, &ask.location].into_iter().enumerate() {
            let Some(v) = v else { continue };
            let ord = match &c.texts[k] {
                Some(c) => c.dictionary().term_ord(v.as_bytes())?,
                None => None,
            };
            match ord {
                Some(o) => w.0[k] = Some(o as u32),
                None => return Ok(None),
            }
        }
        Ok(Some(w))
    }

    fn has(&self, k: usize, ord: u32) -> bool {
        self.0.get(k).copied().flatten().is_none_or(|w| w == ord)
    }
}

fn too_many() -> Error {
    Error::new(
        400,
        "too_many_buckets_exception",
        format!(
            "this has more than {MAX_COUNTS} counts or {MAX_TEXT} bytes of names; ask for one agent or location, a shorter time, or by day"
        ),
    )
}

/// The counts of one segment. `None` if it has nothing that is asked for.
fn segment(
    s: &Scope,
    i: usize,
    docs: &Bits,
    ask: &Ask,
    room: usize,
) -> Result<Option<(Cols, Sums)>> {
    if docs.is_empty() {
        return Ok(None);
    }
    let cols = Cols::open(s, i)?;
    let Some(want) = Want::of(ask, &cols)? else {
        return Ok(None);
    };
    let sums = cols.count(docs, ask, &want, room)?;
    Ok(Some((cols, sums)))
}

/// The answer as it is put together from the segments.
#[derive(Default)]
struct All {
    rows: HashMap<Row, HashMap<i64, u64>>,
    counts: usize,
    text: usize,
}

impl All {
    fn add(&mut self, cols: &Cols, sums: Sums, room: usize) -> Result<()> {
        let mut names: [HashMap<u32, Arc<str>>; 3] = Default::default();
        for (k, names) in names.iter_mut().enumerate() {
            let Some(c) = &cols.texts[k] else { continue };
            let mut ords: Vec<u64> = sums
                .keys()
                .map(|x| x.0.texts[k])
                .filter(|o| *o != NONE)
                .map(u64::from)
                .collect();
            ords.sort_unstable();
            ords.dedup();
            // In parts, so that the limit is noticed in time. Each of them is
            // in at least one row.
            let mut text = 0;
            for part in ords.chunks(1000) {
                for (o, name) in part.iter().zip(aggs::names(c, part)?) {
                    text += name.len();
                    names.insert(*o as u32, name.into());
                }
                if text > MAX_TEXT {
                    return Err(too_many());
                }
            }
        }
        for ((o, time), n) in sums {
            let name = |k: usize| names[k].get(&o.texts[k]).cloned();
            let row = Row {
                agent: name(0),
                location: name(1),
                rule: name(2),
                template: o.template,
            };
            let row = match self.rows.entry(row) {
                Entry::Occupied(r) => r.into_mut(),
                Entry::Vacant(r) => {
                    // Written out, a row has its names in full.
                    let k = r.key();
                    self.text += [&k.agent, &k.location, &k.rule]
                        .into_iter()
                        .flatten()
                        .map(|s| s.len())
                        .sum::<usize>();
                    r.insert(HashMap::new())
                }
            };
            let to = row.entry(time);
            if matches!(to, Entry::Vacant(_)) {
                self.counts += 1;
            }
            *to.or_default() += n;
            if self.counts > room || self.text > MAX_TEXT {
                return Err(too_many());
            }
        }
        Ok(())
    }
}

/// Counts the alerts in `targets`. Alerts without a time are in no answer.
pub fn counts(targets: &[Target], ask: &Ask) -> Result<Counts> {
    up_to(targets, ask, MAX_COUNTS)
}

fn up_to(targets: &[Target], ask: &Ask, room: usize) -> Result<Counts> {
    if !TIMES.contains(&ask.from) || !TIMES.contains(&ask.to) || ask.from >= ask.to {
        return Err(Error::illegal(
            "[from] must be before [to], and both between the years 1900 and 2200",
        ));
    }
    let s = Scope::new(targets, 0);
    for t in targets {
        let wrong =
            |f: &str, ty: &str| Error::illegal(format!("[{f}] is of type [{ty}] in [{}]", t.name));
        for f in TEXTS {
            if let Some(d) = t.mapping.field(f) {
                usable(f, d)?;
                if d.kind != Kind::Keyword {
                    return Err(wrong(f, &d.ty));
                }
            }
        }
        if let Some(d) = t.mapping.field(TIME).filter(|d| d.kind != Kind::Date) {
            return Err(wrong(TIME, &d.ty));
        }
    }
    let q = query::parse(&json!({"range": {TIME: {"gte": ask.from, "lt": ask.to,
        "format": "strict_date_optional_time||epoch_millis"}}}))?;
    let docs = s.matches(&q)?;
    let next = AtomicUsize::new(0);
    let all = Mutex::new(All::default());
    (0..AT_ONCE)
        .into_par_iter()
        .try_for_each(|_| -> Result<()> {
            loop {
                let i = next.fetch_add(1, Relaxed);
                let Some(docs) = docs.get(i) else {
                    return Ok(());
                };
                if let Some((cols, sums)) = segment(&s, i, docs, ask, room)? {
                    let mut all = all.lock().unwrap_or_else(PoisonError::into_inner);
                    all.add(&cols, sums, room)?;
                }
            }
        })?;
    let all = all.into_inner().unwrap_or_else(PoisonError::into_inner);
    let mut rows: Vec<(Row, Vec<(i64, u64)>)> = all
        .rows
        .into_iter()
        .map(|(r, c)| {
            let mut c: Vec<(i64, u64)> = c.into_iter().collect();
            c.sort_unstable();
            (r, c)
        })
        .collect();
    rows.sort_unstable();
    Ok(Counts { rows })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::Condition;
    use crate::store::{Action, Config, Lookup, Op, Store};

    /// Texts and times somebody chose so that nothing folds.
    #[test]
    fn a_flood_stays_within_the_limits() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(Config {
            threads: 1,
            min_free: 0,
            keep_days: 0,
            ..Config::new(dir.path())
        })
        .unwrap();
        let name = "wazuh-alerts-4.x-2026.12.01";
        let kw = json!({"type": "keyword"});
        s.create_index(name, &json!({"mappings": {"properties": {"timestamp": {"type": "date"},
            "location": kw, "agent": {"properties": {"id": kw}}, "rule": {"properties": {"id": kw}}}}})).unwrap();
        let at = 1_796_083_200_000i64;
        let ops = (0..3000)
            .map(|i| Op {
                action: Action::Index,
                index: name.into(),
                id: None,
                pipeline: None,
                cond: Condition::default(),
                body: json!({"timestamp": at + i, "location": format!("{i}{}", "x".repeat(2000)),
                    "agent": {"id": "000"}, "full_log": "a"})
                .to_string()
                .into_bytes(),
            })
            .collect();
        assert!(s.bulk(ops).iter().all(|d| d.result.is_ok()));
        s.index(name).unwrap().force_merge().unwrap();
        let t = s.targets(name, Lookup::default()).unwrap();
        let ask = Ask {
            from: at,
            to: at + HOUR,
            by: By::Hour,
            agent: None,
            location: None,
        };
        assert_eq!(up_to(&t, &ask, 3000).unwrap().rows.len(), 3000);
        assert_eq!(up_to(&t, &ask, 2999).unwrap_err().status, 400);
        // One of them can be asked for all the same.
        let one = Ask {
            location: Some(format!("7{}", "x".repeat(2000))),
            ..ask
        };
        assert_eq!(up_to(&t, &one, 1).unwrap().rows.len(), 1);
    }

    /// One long name is written in each of many rows.
    #[test]
    fn a_long_name_in_many_rows() {
        let row = |i: u32| Ords {
            texts: [NONE, NONE, NONE],
            template: Some(i64::from(i)),
        };
        let none = || Cols {
            time: Col::None,
            template: Col::None,
            texts: [None, None, None],
        };
        // The same rows again, from another segment, are nothing new.
        let mut all = All::default();
        for _ in 0..3 {
            let sums = (0..100).map(|i| ((row(i), 0), 1)).collect();
            all.add(&none(), sums, 100).unwrap();
        }
        assert_eq!((all.counts, all.text), (100, 0));

        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(Config {
            threads: 1,
            min_free: 0,
            keep_days: 0,
            ..Config::new(dir.path())
        })
        .unwrap();
        let kw = json!({"type": "keyword"});
        s.create_index(
            "a",
            &json!({"mappings": {"properties": {"timestamp": {"type": "date"},
            "location": kw, "rule": {"properties": {"id": kw}}}}}),
        )
        .unwrap();
        let ops = |n: std::ops::Range<u32>| {
            n.map(|i| Op {
                action: Action::Index,
                index: "a".into(),
                id: None,
                pipeline: None,
                cond: Condition::default(),
                body: json!({"timestamp": 5, "location": "x".repeat(20_000), "rule": {"id": i.to_string()}})
                    .to_string()
                    .into_bytes(),
            })
            .collect::<Vec<_>>()
        };
        let ask = Ask {
            from: 0,
            to: HOUR,
            by: By::Hour,
            agent: None,
            location: None,
        };
        let rows = |n| {
            assert!(s.bulk(ops(n)).iter().all(|d| d.result.is_ok()));
            s.index("a").unwrap().refresh().unwrap();
            counts(&s.targets("a", Lookup::default()).unwrap(), &ask).map(|c| c.rows.len())
        };
        assert_eq!(rows(0..1000).unwrap(), 1000);
        // Three times the names, but not three times the rows.
        assert_eq!(rows(0..1000).unwrap(), 1000);
        assert_eq!(rows(0..1000).unwrap(), 1000);
        assert_eq!(rows(1000..2000).unwrap_err().status, 400);
    }

    #[test]
    fn hours_of_the_week() {
        // 2026-12-07 was a Monday.
        let monday = 1_796_601_600_000 / HOUR;
        assert_eq!(By::WeekHour.of(monday), 0);
        assert_eq!(By::WeekHour.of(monday - 1), 167);
        assert_eq!(By::WeekHour.of(monday + 25 + 7 * 168), 25);
        assert_eq!(By::Day.of(-1), -24 * HOUR);
    }
}
