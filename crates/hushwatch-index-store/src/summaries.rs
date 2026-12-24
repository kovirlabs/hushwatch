//! Counts of alerts by hour, source (agent and `location`), template and
//! rule, exact, for any range of time.
//!
//! Each segment has a table of its counts by whole hour, made on first use
//! and kept in memory like the zone maps ([`crate::zones`]). Nothing is on
//! disk, so a crash, a restart, a merge or the removal of old days needs no
//! bookkeeping, and an older version of the program can use the same data.
//!
//! What a table cannot say is counted from the documents: the parts of an
//! hour at the ends of a range, deleted documents (which are taken off
//! again, as a table counts all that were ever in the segment), segments
//! that are small, hardly fold or have several times in an alert, and indices reached through an alias with
//! a filter. The answer is the same either way.
//!
//! A table refers to texts by their number in the segment's own dictionary,
//! so its size does not depend on what somebody writes in a log.

use crate::aggs;
use crate::bits::{BLOCK, Bits};
use crate::column::{Col, usable};
use crate::error::{Error, Result};
use crate::kept::Cache;
use crate::mapping::Kind;
use crate::query::{self, Q};
use crate::search::{Scope, Target};
use crate::templates;
use rayon::prelude::*;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tantivy::columnar::{ColumnIndex, StrColumn};

const HOUR: i64 = 3_600_000;
/// Most bytes of tables kept for the whole process.
pub const LIMIT: usize = 16 << 20;
/// Smaller segments are read whole; that is as fast.
const MIN_DOCS: u32 = 4 * BLOCK;
/// Most counts in an answer, and most bytes of texts in it.
pub const MAX_COUNTS: usize = 500_000;
const MAX_TEXT: usize = 32 << 20;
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
    /// Segments answered with a table, and from the documents alone.
    pub from_tables: usize,
    pub from_documents: usize,
}

/// A row, by the numbers of its texts in the segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Ords {
    texts: [u32; 3],
    template: Option<i64>,
}

#[derive(Debug)]
struct Table {
    rows: Vec<Ords>,
    /// Hour, row and count, sorted by hour.
    cells: Vec<(i64, u32, u32)>,
}

/// `None` for a segment whose alerts hardly fold.
static CACHE: Mutex<Option<Cache<Option<Table>>>> = Mutex::new(None);

fn cache() -> MutexGuard<'static, Option<Cache<Option<Table>>>> {
    CACHE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Bytes of tables in memory now, and for how many segments.
pub fn in_memory() -> (usize, usize) {
    cache().get_or_insert_default().size()
}

struct Cols {
    time: Col,
    template: Col,
    texts: [Option<StrColumn>; 3],
}

/// Counts by row and time. Taking off is adding -1.
type Sums = HashMap<(Ords, i64), i64>;

/// Too many different counts for the room there is.
struct Full;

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

    /// Adds `add` for every row and hour of the documents whose time is
    /// `inside`. A document with several values counts once for each, as it
    /// does in a `terms` aggregation.
    #[allow(clippy::too_many_arguments)]
    fn count(
        &self,
        docs: &Bits,
        inside: impl Fn(i64) -> bool,
        time: impl Fn(i64) -> i64,
        want: &Want,
        add: i64,
        room: usize,
        sums: &mut Sums,
    ) -> std::result::Result<(), Full> {
        let mut times: Vec<i64> = Vec::new();
        let mut templates: Vec<Option<i64>> = Vec::new();
        let mut texts: [Vec<u32>; 3] = Default::default();
        for d in docs.iter() {
            times.clear();
            self.time.ints(d, |v| {
                if inside(v) {
                    times.push(time(v.div_euclid(HOUR)));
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
                                *sums.entry((row, *at)).or_default() += add;
                            }
                            if sums.len() > room {
                                return Err(Full);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn table(&self, docs: u32) -> Option<Table> {
        // Below two alerts to a count, the documents are as good.
        let room = (docs as usize / 2).min(LIMIT / 4 / (size_of::<Ords>() + 16));
        let mut sums = Sums::new();
        let all = Bits::all(docs);
        self.count(&all, |_| true, |h| h, &Want::default(), 1, room, &mut sums)
            .ok()?;
        let mut rows: HashMap<Ords, u32> = HashMap::new();
        let mut cells: Vec<(i64, u32, u32)> = sums
            .into_iter()
            .map(|((row, hour), n)| {
                let next = rows.len() as u32;
                (hour, *rows.entry(row).or_insert(next), n as u32)
            })
            .collect();
        cells.sort_unstable();
        cells.shrink_to_fit();
        let mut list: Vec<(u32, Ords)> = rows.into_iter().map(|(r, i)| (i, r)).collect();
        list.sort_unstable_by_key(|x| x.0);
        Some(Table {
            rows: list.into_iter().map(|x| x.1).collect(),
            cells,
        })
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

fn between(from: i64, to: i64) -> Result<Q> {
    query::parse(
        &json!({"range": {TIME: {"gte": from, "lt": to, "format": "strict_date_optional_time||epoch_millis"}}}),
    )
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

/// The counts of one segment, and whether a table was used. `None` if it has
/// nothing in the range.
fn segment(
    s: &Scope,
    i: usize,
    ask: &Ask,
    room: usize,
    tables: bool,
) -> Result<Option<(Cols, Sums, bool)>> {
    let cols = Cols::open(s, i)?;
    match &cols.time {
        Col::None => return Ok(None),
        Col::Int(c) if c.max_value() < ask.from || c.min_value() >= ask.to => return Ok(None),
        _ => {}
    }
    let Some(want) = Want::of(ask, &cols)? else {
        return Ok(None);
    };
    let target = &s.targets[s.segs[i].0];
    let seg = s.seg(i);
    let filter = |mut b: Bits| -> Result<Bits> {
        if let Some(f) = &target.filter {
            b.and(&seg.bits(f)?);
        }
        Ok(b)
    };
    let time = |h: i64| ask.by.of(h);
    let mut sums = Sums::new();
    // The whole hours in the range.
    let first = -(-ask.from).div_euclid(HOUR);
    let last = ask.to.div_euclid(HOUR);
    let docs = seg.reader.max_doc();
    // A document with two times in one day is one alert of that day, which
    // hours do not tell.
    let one_time =
        matches!(&cols.time, Col::Int(c) if !matches!(c.index, ColumnIndex::Multivalued(_)));
    let table = if tables && target.filter.is_none() && first < last && docs >= MIN_DOCS && one_time
    {
        kept(&cols, seg.reader.segment_id(), docs)
    } else {
        Arc::new(None)
    };
    let Some(t) = &*table else {
        let live = filter(seg.matches(&between(ask.from, ask.to)?)?)?;
        let inside = |v: i64| ask.from <= v && v < ask.to;
        cols.count(&live, inside, time, &want, 1, room, &mut sums)
            .map_err(|Full| too_many())?;
        return Ok(Some((cols, sums, false)));
    };
    let from = t.cells.partition_point(|c| c.0 < first);
    for (hour, row, n) in t.cells[from..].iter().take_while(|c| c.0 < last) {
        let row = t.rows[*row as usize];
        if (0..2).all(|k| want.has(k, row.texts[k])) {
            *sums.entry((row, time(*hour))).or_default() += i64::from(*n);
        }
    }
    // Rows and times that only deleted documents had go away below, so the
    // room is checked after.
    let (a, b) = (first * HOUR, last * HOUR);
    if seg.reader.has_deletes() {
        let mut gone = Bits::all(docs);
        gone.and_not(&seg.matches(&Q::All)?);
        let inside = |v: i64| a <= v && v < b;
        cols.count(&gone, inside, time, &want, -1, usize::MAX, &mut sums)
            .map_err(|Full| too_many())?;
        sums.retain(|_, n| *n != 0);
    }
    for (x, y) in [(ask.from, a), (b, ask.to)] {
        if x < y {
            let live = seg.matches(&between(x, y)?)?;
            let inside = |v: i64| x <= v && v < y;
            cols.count(&live, inside, time, &want, 1, room, &mut sums)
                .map_err(|Full| too_many())?;
        }
    }
    Ok(Some((cols, sums, true)))
}

fn kept(cols: &Cols, id: tantivy::index::SegmentId, docs: u32) -> Arc<Option<Table>> {
    if let Some(t) = cache().get_or_insert_default().get(id, "") {
        return t;
    }
    // Made without the lock. Two searches may do it at once; both are right.
    let t = Arc::new(cols.table(docs));
    let bytes = t.as_ref().as_ref().map_or(0, |t| {
        t.rows.len() * size_of::<Ords>() + t.cells.len() * size_of::<(i64, u32, u32)>()
    });
    cache()
        .get_or_insert_default()
        .put(id, "", t.clone(), bytes, LIMIT);
    t
}

/// The answer as it is put together from the segments.
#[derive(Default)]
struct All {
    rows: HashMap<Row, HashMap<i64, u64>>,
    counts: usize,
    text: usize,
    tables: usize,
    documents: usize,
}

impl All {
    fn add(&mut self, cols: &Cols, sums: Sums, table: bool, room: usize) -> Result<()> {
        if table {
            self.tables += 1;
        } else {
            self.documents += 1;
        }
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
            // In parts, so that the limit is noticed in time.
            for part in ords.chunks(1000) {
                for (o, name) in part.iter().zip(aggs::names(c, part)?) {
                    self.text += name.len();
                    names.insert(*o as u32, name.into());
                }
                if self.text > MAX_TEXT {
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
            let to = self.rows.entry(row).or_default().entry(time);
            if matches!(to, std::collections::hash_map::Entry::Vacant(_)) {
                self.counts += 1;
            }
            *to.or_default() += n as u64;
            if self.counts > room {
                return Err(too_many());
            }
        }
        Ok(())
    }
}

/// Counts the alerts in `targets`. Alerts without a time are in no answer.
pub fn counts(targets: &[Target], ask: &Ask) -> Result<Counts> {
    up_to(targets, ask, MAX_COUNTS, true)
}

/// The same without the tables, to compare with.
pub fn counts_from_documents(targets: &[Target], ask: &Ask) -> Result<Counts> {
    up_to(targets, ask, MAX_COUNTS, false)
}

fn up_to(targets: &[Target], ask: &Ask, room: usize, tables: bool) -> Result<Counts> {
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
    let all = Mutex::new(All::default());
    (0..s.segs.len()).into_par_iter().try_for_each(|i| {
        let Some((cols, sums, table)) = segment(&s, i, ask, room, tables)? else {
            return Ok(());
        };
        let mut all = all.lock().unwrap_or_else(PoisonError::into_inner);
        all.add(&cols, sums, table, room)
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
    Ok(Counts {
        rows,
        from_tables: all.tables,
        from_documents: all.documents,
    })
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
        // Not worth a table, and that is remembered in a few bytes.
        let id = t[0].searcher.segment_reader(0).segment_id();
        let c = up_to(&t, &ask, 3000, true).unwrap();
        assert_eq!(
            (c.rows.len(), c.from_tables, c.from_documents),
            (3000, 0, 1)
        );
        let known = cache().get_or_insert_default().get(id, "");
        assert!(known.is_some_and(|t| t.is_none()));
        assert_eq!(up_to(&t, &ask, 2999, true).unwrap_err().status, 400);
        // One of them can be asked for all the same.
        let one = Ask {
            location: Some(format!("7{}", "x".repeat(2000))),
            ..ask
        };
        assert_eq!(up_to(&t, &one, 1, true).unwrap().rows.len(), 1);
        assert!(in_memory().0 <= LIMIT);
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
