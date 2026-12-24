//! Counts buckets straight from the match bitsets, without lists of
//! documents.
//!
//! Handles trees of `terms`, `date_histogram` and `cardinality` in their
//! common forms. Every value of a segment is given a small number, its slot:
//! a string's place in the dictionary, a whole number's distance from the
//! smallest, a time's place in a table of bucket boundaries. Counting is then
//! adding to an array. A level below another counts into a table of (row of
//! the parent, slot).
//!
//! Anything unusual (an option, a type, a size, any error) gives `None`, and
//! `aggs` works the aggregation out in the general way, which is also what
//! the tests compare this with.

use crate::aggs::{
    Agg, By, Key, Op, Step, What, bucket_limit, date_rows, keyed_or_list, term_head, terms_answer,
};
use crate::bits::{BLOCK, Bits};
use crate::column::Col;
use crate::dates::{self, Unit};
use crate::error::{Error, Result};
use crate::mapping::Kind;
use crate::search::Scope;
use crate::zones::{self, Zones};
use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use rayon::prelude::*;
use serde_json::{Map, Value, json};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use tantivy::columnar::{Column, ColumnIndex, StrColumn};

/// Most cells of the tables of one aggregation below another.
const MAX_CELLS: usize = 4 << 20;
/// Most pieces of time a histogram is cut into, and most distinct whole
/// numbers counted in an array.
const MAX_SLOTS: usize = 100_000;
/// Times this code works with: the years 1900 to 2200.
const TIMES: std::ops::Range<i64> = -2_208_988_800_000..7_258_118_400_000;
/// "This document has no slot", or "this slot has no row".
const NONE: u32 = u32::MAX;

/// Works out one aggregation over the matching documents of each segment.
pub fn run(s: &Scope, a: &Agg, sets: &[Bits]) -> Option<Value> {
    if !supported(s, a) {
        return None;
    }
    let t = Tally {
        s,
        sets,
        spent: AtomicUsize::new(0),
    };
    let whole = sets
        .iter()
        .map(|b| (!b.is_empty()).then(Part::whole))
        .collect();
    let v = t.eval(a, whole, 1).ok()??.pop()?;
    s.buckets.fetch_add(t.spent.load(Relaxed), Relaxed);
    Some(v)
}

fn supported(s: &Scope, a: &Agg) -> bool {
    let kind = |f: &str| s.field(f).ok().flatten().map(|d| d.kind);
    let countable = |f: &str| {
        matches!(
            kind(f),
            Some(Kind::Keyword | Kind::Ip | Kind::Int | Kind::Bool)
        )
    };
    (match &a.kind {
        What::Terms {
            field,
            order,
            min,
            missing: None,
            include: None,
            exclude: None,
            ..
        } => {
            *min > 0
                && field != "_index"
                && order.iter().all(|(b, _)| !matches!(b, By::Sub(..)))
                && countable(field)
        }
        What::DateHist {
            field,
            desc,
            missing: None,
            offset,
            ..
        } => {
            !matches!(desc, Some((By::Sub(..), _)))
                && offset.unsigned_abs() < 1 << 40
                && kind(field) == Some(Kind::Date)
        }
        What::Metric {
            op: Op::Cardinality,
            field,
            ..
        } => countable(field),
        _ => false,
    }) && a.subs.iter().all(|(_, a)| supported(s, a))
}

/// What one segment's documents are split by.
enum Source {
    Ord(Column<u64>),
    /// Whole numbers, and the one with slot 0.
    Int(Column<i64>, i64),
    Big(Column<u64>, u64),
    /// Times, and the first piece of time the segment can touch.
    Time(Column<i64>, Option<Arc<Zones>>, Arc<Pieces>, usize),
}

/// One level of splitting: the row of each (parent row, slot).
struct Level {
    source: Source,
    width: usize,
    /// The first row of the parent that `to` covers.
    first: u32,
    to: Vec<u32>,
}

/// How the documents of one segment are spread over the rows of a level.
#[derive(Clone)]
struct Part {
    levels: Vec<Arc<Level>>,
    /// The rows that occur are from `first`, `rows` of them at most.
    first: u32,
    rows: usize,
}

impl Part {
    /// Every matching document in row 0.
    fn whole() -> Part {
        Part {
            levels: vec![],
            first: 0,
            rows: 1,
        }
    }
}

/// A segment's counts by (row, slot).
struct Counts {
    first: u32,
    width: usize,
    n: Vec<u32>,
}

/// The slots of the documents of a block.
enum Shape {
    Nothing,
    /// All have this one.
    One(u32),
    /// `Buf::each` has one or `NONE` for each.
    Each,
    /// `Buf::many`, from `Buf::from[i]` to `Buf::from[i + 1]`.
    Many,
}

struct Buf {
    raw64: [u64; BLOCK as usize],
    raw: [i64; BLOCK as usize],
    each: [u32; BLOCK as usize],
    many: Vec<u32>,
    from: [u32; BLOCK as usize + 1],
}

impl Buf {
    fn new() -> Buf {
        Buf {
            raw64: [0; BLOCK as usize],
            raw: [0; BLOCK as usize],
            each: [0; BLOCK as usize],
            many: Vec::new(),
            from: [0; BLOCK as usize + 1],
        }
    }

    /// The slots of one document, for `Shape::Many`.
    fn of(&self, i: u8) -> &[u32] {
        let i = usize::from(i);
        &self.many[self.from[i] as usize..self.from[i + 1] as usize]
    }
}

/// Reads the slots of the documents `at` (places in the block that starts at
/// `start`) into the buffer.
#[allow(clippy::too_many_arguments)]
fn read<T: Copy + PartialOrd + std::fmt::Debug + Send + Sync + 'static>(
    c: &Column<T>,
    start: u32,
    len: usize,
    at: &[u8],
    raw: &mut [T; BLOCK as usize],
    each: &mut [u32; BLOCK as usize],
    many: &mut Vec<u32>,
    from: &mut [u32; BLOCK as usize + 1],
    mut slot: impl FnMut(T) -> u32,
) -> Shape {
    match &c.index {
        ColumnIndex::Empty { .. } => Shape::Nothing,
        ColumnIndex::Full if at.len() * 8 >= len => {
            c.values.get_range(u64::from(start), &mut raw[..len]);
            if at.len() == len {
                for (e, v) in each.iter_mut().zip(&raw[..len]) {
                    *e = slot(*v);
                }
            } else {
                for i in at {
                    each[usize::from(*i)] = slot(raw[usize::from(*i)]);
                }
            }
            Shape::Each
        }
        ColumnIndex::Optional(o) if at.len() * 8 >= len => {
            let rows = c.index.docid_range_to_rowids(start..start + len as u32);
            let raw = &mut raw[..rows.len()];
            c.values.get_range(u64::from(rows.start), raw);
            many.clear();
            many.extend(rows);
            o.select_batch(many);
            each[..len].fill(NONE);
            if at.len() == len {
                for (d, v) in many.iter().zip(raw) {
                    each[(d - start) as usize] = slot(*v);
                }
            } else {
                // `slot` takes only the values of matching documents.
                let mut want = [false; BLOCK as usize];
                at.iter().for_each(|i| want[usize::from(*i)] = true);
                for (d, v) in many.iter().zip(raw) {
                    let i = (d - start) as usize;
                    if want[i] {
                        each[i] = slot(*v);
                    }
                }
            }
            Shape::Each
        }
        ColumnIndex::Full | ColumnIndex::Optional(_) => {
            for i in at {
                let v = c.first(start + u32::from(*i));
                each[usize::from(*i)] = v.map_or(NONE, &mut slot);
            }
            Shape::Each
        }
        ColumnIndex::Multivalued(_) => {
            many.clear();
            for i in at {
                let n = many.len();
                many.extend(c.values_for_doc(start + u32::from(*i)).map(&mut slot));
                // A document counts once for each value it has.
                if many.len() - n > 1 {
                    many[n..].sort_unstable();
                    let mut k = n + 1;
                    for j in n + 1..many.len() {
                        if many[j] != many[k - 1] {
                            many[k] = many[j];
                            k += 1;
                        }
                    }
                    many.truncate(k);
                }
                from[usize::from(*i)] = n as u32;
                from[usize::from(*i) + 1] = many.len() as u32;
            }
            Shape::Many
        }
    }
}

/// Counts every value of a run of documents that all match, if none can have
/// two. Which document has which value does not matter.
fn add_run<T: Copy + PartialOrd + std::fmt::Debug + Send + Sync + 'static>(
    c: &Column<T>,
    start: u32,
    len: usize,
    raw: &mut [T; BLOCK as usize],
    n: &mut [u32],
    slot: impl Fn(T) -> usize,
) -> bool {
    if matches!(c.index, ColumnIndex::Multivalued(_)) {
        return false;
    }
    let rows = c.index.docid_range_to_rowids(start..start + len as u32);
    let raw = &mut raw[..rows.len()];
    c.values.get_range(u64::from(rows.start), raw);
    raw.iter().for_each(|v| n[slot(*v)] += 1);
    true
}

impl Source {
    /// `add_run` for the whole block; false if it has to be done by document.
    fn add_block(&self, block: usize, len: usize, b: &mut Buf, n: &mut [u32]) -> bool {
        let start = block as u32 * BLOCK;
        match self {
            Source::Ord(c) => add_run(c, start, len, &mut b.raw64, n, |v| v as usize),
            Source::Int(c, min) => add_run(c, start, len, &mut b.raw, n, |v| (v - min) as usize),
            Source::Big(c, min) => add_run(c, start, len, &mut b.raw64, n, |v| (v - min) as usize),
            Source::Time(..) => false,
        }
    }

    fn slots(&self, block: usize, len: usize, at: &[u8], b: &mut Buf) -> Shape {
        let start = block as u32 * BLOCK;
        let Buf {
            raw64,
            raw,
            each,
            many,
            from,
        } = b;
        match self {
            Source::Ord(c) => read(c, start, len, at, raw64, each, many, from, |v| v as u32),
            Source::Int(c, min) => read(c, start, len, at, raw, each, many, from, |v| {
                (v - min) as u32
            }),
            Source::Big(c, min) => read(c, start, len, at, raw64, each, many, from, |v| {
                (v - min) as u32
            }),
            Source::Time(c, zones, pieces, first) => {
                let mut k = *first;
                if let Some((min, max)) = zones.as_ref().map(|z| z[block]) {
                    // Some documents of the block match, so its smallest
                    // value is in the pieces, and so is its largest.
                    k = pieces.of(min);
                    let last = k + pieces.starts[k..].partition_point(|s| *s <= max) - 1;
                    let low = (k - first) as u32;
                    if last == k {
                        return Shape::One(low);
                    }
                    // Mixed times are hard to guess, so count the boundaries
                    // passed instead of branching on them.
                    let ends = &pieces.starts[k + 1..=last];
                    if let [a] = *ends {
                        return read(c, start, len, at, raw, each, many, from, |v| {
                            low + u32::from(v >= a)
                        });
                    }
                    if ends.len() <= 4 {
                        return read(c, start, len, at, raw, each, many, from, |v| {
                            low + ends.iter().map(|e| u32::from(v >= *e)).sum::<u32>()
                        });
                    }
                }
                read(c, start, len, at, raw, each, many, from, |v| {
                    if !pieces.holds(k, v) {
                        k = pieces.of(v);
                    }
                    (k - first) as u32
                })
            }
        }
    }
}

/// Time cut where the bucket changes. Two pieces may have the same key: the
/// clocks can go back over the start of a bucket.
struct Pieces {
    starts: Vec<i64>,
    keys: Vec<i64>,
    /// The end of the last piece.
    end: i64,
}

impl Pieces {
    fn of(&self, v: i64) -> usize {
        self.starts.partition_point(|s| *s <= v).saturating_sub(1)
    }

    fn holds(&self, k: usize, v: i64) -> bool {
        self.starts[k] <= v && v < self.starts.get(k + 1).copied().unwrap_or(self.end)
    }

    /// Cuts `lo..=hi`. `key` gives the bucket of a time; this only has to
    /// know where it can change: at the ends of units on the local clock, and
    /// where the clock is moved.
    fn cut(
        lo: i64,
        hi: i64,
        step: Step,
        tz: &TimeZone,
        offset: i64,
        key: impl Fn(i64) -> i64,
    ) -> Option<Pieces> {
        if !TIMES.contains(&lo) || !TIMES.contains(&hi) {
            return None;
        }
        let unit = match step {
            Step::Fixed(i) => i,
            Step::Calendar(Unit::Second) => 1000,
            Step::Calendar(Unit::Minute) => 60_000,
            Step::Calendar(Unit::Hour) => 3_600_000,
            Step::Calendar(_) => 86_400_000,
        };
        if (hi - lo) / unit > MAX_SLOTS as i64 {
            return None;
        }
        let mut p = Pieces {
            starts: vec![],
            keys: vec![],
            end: lo,
        };
        let utc = *tz == TimeZone::UTC;
        let mut moved = i64::MIN;
        let mut off = 0;
        while p.end <= hi {
            let at = p.end;
            let x = at - offset;
            if x >= moved {
                if utc {
                    moved = i64::MAX;
                } else {
                    let t = Timestamp::from_millisecond(x).ok()?;
                    off = i64::from(tz.to_offset(t).seconds()) * 1000;
                    moved = tz
                        .following(t)
                        .next()
                        .map_or(i64::MAX, |t| t.timestamp().as_millisecond());
                }
            }
            let end = match step {
                Step::Calendar(Unit::Second) => unit_end(x, 1000)?,
                Step::Calendar(Unit::Minute) => unit_end(x, 60_000)?,
                s => local_end(x + off, s)?.checked_sub(off)?,
            };
            let end = end.min(moved);
            if end <= x || p.starts.len() >= 2 * MAX_SLOTS {
                return None;
            }
            p.starts.push(at);
            p.keys.push(key(at));
            p.end = end.checked_add(offset)?;
        }
        Some(p)
    }
}

fn unit_end(x: i64, unit: i64) -> Option<i64> {
    x.div_euclid(unit).checked_add(1)?.checked_mul(unit)
}

/// The end of the unit that holds a time, both on the local clock.
fn local_end(x: i64, step: Step) -> Option<i64> {
    const DAY: i64 = 86_400_000;
    let u = match step {
        Step::Fixed(i) => return unit_end(x, i),
        Step::Calendar(u) => u,
    };
    let d = Timestamp::from_millisecond(x)
        .ok()?
        .to_zoned_datetime(TimeZone::UTC)
        .date();
    let start = |y: i16, m: i8| -> Option<i64> {
        let z = Date::new(y, m, 1)
            .ok()?
            .to_zoned_datetime(TimeZone::UTC)
            .ok()?;
        Some(z.timestamp().as_millisecond())
    };
    let month = |m: i8| {
        if m > 12 {
            start(d.year() + 1, m - 12)
        } else {
            start(d.year(), m)
        }
    };
    match u {
        Unit::Second => unit_end(x, 1000),
        Unit::Minute => unit_end(x, 60_000),
        Unit::Hour => unit_end(x, 3_600_000),
        Unit::Day => unit_end(x, DAY),
        Unit::Week => {
            let left = 7 - i64::from(d.weekday().to_monday_zero_offset());
            Some((x.div_euclid(DAY) + left) * DAY)
        }
        Unit::Month => month(d.month() + 1),
        Unit::Quarter => month((d.month() - 1) / 3 * 3 + 4),
        Unit::Year => start(d.year() + 1, 1),
    }
}

/// Counts one segment's documents by (row, slot).
fn count(set: &Bits, part: &Part, source: &Source, width: usize) -> Counts {
    let mut n = vec![0u32; part.rows * width];
    let mut buf = Buf::new();
    // Matching documents of a block, by their place in it, and their rows.
    let mut at: Vec<u8> = Vec::with_capacity(BLOCK as usize);
    let mut rows = [0u32; BLOCK as usize];
    // Documents with their rows once a field with several values has put
    // some of them in more than one.
    let mut pairs: Vec<(u8, u32)> = Vec::new();
    let mut next: Vec<(u8, u32)> = Vec::new();
    let docs = set.len() as usize;
    for (block, words) in set.blocks().enumerate() {
        let some: u32 = words.iter().map(|w| w.count_ones()).sum();
        if some == 0 {
            continue;
        }
        let len = (docs - block * BLOCK as usize).min(BLOCK as usize);
        at.clear();
        if some as usize == len {
            if part.levels.is_empty() && source.add_block(block, len, &mut buf, &mut n) {
                continue;
            }
            at.extend((0..len).map(|i| i as u8));
        } else {
            for (i, w) in words.iter().enumerate() {
                let mut w = *w;
                while w != 0 {
                    at.push((i as u32 * 64 + w.trailing_zeros()) as u8);
                    w &= w - 1;
                }
            }
        }
        rows.fill(0);
        let mut paired = false;
        for l in &part.levels {
            let shape = l.source.slots(block, len, &at, &mut buf);
            let to = |row: u32, slot: u32| match slot {
                NONE => NONE,
                k => l.to[(row - l.first) as usize * l.width + k as usize],
            };
            if !paired && !matches!(shape, Shape::Many) {
                match shape {
                    Shape::One(k) => {
                        for i in &at {
                            let r = &mut rows[usize::from(*i)];
                            *r = to(*r, k);
                        }
                    }
                    Shape::Each => {
                        for i in &at {
                            let i = usize::from(*i);
                            rows[i] = to(rows[i], buf.each[i]);
                        }
                    }
                    _ => at.clear(),
                }
                at.retain(|i| rows[usize::from(*i)] != NONE);
            } else {
                if !paired {
                    paired = true;
                    pairs.clear();
                    pairs.extend(at.iter().map(|i| (*i, rows[usize::from(*i)])));
                }
                next.clear();
                for (i, r) in &pairs {
                    match shape {
                        Shape::Nothing => {}
                        Shape::One(k) => next.push((*i, to(*r, k))),
                        Shape::Each => next.push((*i, to(*r, buf.each[usize::from(*i)]))),
                        Shape::Many => next.extend(buf.of(*i).iter().map(|k| (*i, to(*r, *k)))),
                    }
                }
                next.retain(|p| p.1 != NONE);
                std::mem::swap(&mut pairs, &mut next);
                // Later levels read only documents still in some row.
                at.clear();
                at.extend(pairs.iter().map(|p| p.0));
                at.dedup();
            }
            if at.is_empty() {
                break;
            }
        }
        if at.is_empty() {
            continue;
        }
        let shape = source.slots(block, len, &at, &mut buf);
        let row = |r: u32| (r - part.first) as usize * width;
        if paired {
            for (i, r) in &pairs {
                match shape {
                    Shape::Nothing => {}
                    Shape::One(k) => n[row(*r) + k as usize] += 1,
                    Shape::Each => match buf.each[usize::from(*i)] {
                        NONE => {}
                        k => n[row(*r) + k as usize] += 1,
                    },
                    Shape::Many => {
                        for k in buf.of(*i) {
                            n[row(*r) + *k as usize] += 1;
                        }
                    }
                }
            }
            continue;
        }
        match shape {
            Shape::Nothing => {}
            Shape::One(k) if part.levels.is_empty() => n[k as usize] += some,
            Shape::One(k) => {
                for i in &at {
                    n[row(rows[usize::from(*i)]) + k as usize] += 1;
                }
            }
            Shape::Each => {
                for i in &at {
                    let i = usize::from(*i);
                    if buf.each[i] != NONE {
                        n[row(rows[i]) + buf.each[i] as usize] += 1;
                    }
                }
            }
            Shape::Many => {
                for i in &at {
                    for k in buf.of(*i) {
                        n[row(rows[usize::from(*i)]) + *k as usize] += 1;
                    }
                }
            }
        }
    }
    Counts {
        first: part.first,
        width,
        n,
    }
}

/// The strings of some slots of one segment, end to end.
struct Names {
    text: Vec<u8>,
    ends: Vec<u32>,
    hash: Vec<u64>,
}

impl Names {
    fn get(&self, i: usize) -> &[u8] {
        let from = if i == 0 { 0 } else { self.ends[i - 1] };
        &self.text[from as usize..self.ends[i] as usize]
    }
}

/// A string with its hash worked out before.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Hashed<'a>(u64, &'a [u8]);

impl Hash for Hashed<'_> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write_u64(self.0);
    }
}

#[derive(Default)]
struct Ready(u64);

impl Hasher for Ready {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        b.iter()
            .for_each(|b| self.0 = self.0.rotate_left(8) ^ u64::from(*b));
    }
    fn write_u64(&mut self, h: u64) {
        self.0 = h;
    }
}

/// The distinct values of a field over all segments, numbered.
struct Values {
    n: usize,
    /// For each segment, the number of each of its slots; `NONE` if unused.
    of: Vec<Vec<u32>>,
    names: Labels,
}

enum Labels {
    /// The first of a run of whole numbers.
    Ints(i64),
    /// Where each string is: segment and place in its `Names`.
    Strs(Vec<Names>, Vec<(u32, u32)>),
}

impl Values {
    fn cmp(&self, a: u32, b: u32) -> Ordering {
        match &self.names {
            Labels::Ints(_) => a.cmp(&b),
            Labels::Strs(n, at) => {
                let get = |i: u32| {
                    let (s, i) = at[i as usize];
                    n[s as usize].get(i as usize)
                };
                get(a).cmp(get(b))
            }
        }
    }

    fn key(&self, a: u32) -> Key {
        match &self.names {
            Labels::Ints(from) => Key::I(from + i64::from(a)),
            Labels::Strs(n, at) => {
                let (s, i) = at[a as usize];
                Key::S(String::from_utf8_lossy(n[s as usize].get(i as usize)).into_owned())
            }
        }
    }
}

/// Gives equal strings of different segments one number. The work is shared
/// out by hash, so that each thread has its own strings.
fn unite(names: &[Names]) -> (Vec<(u32, u32)>, Vec<Vec<u32>>) {
    const SHARES: usize = 16;
    let total: usize = names.iter().map(|n| n.ends.len()).sum();
    let shares = if total < 4096 { 1 } else { SHARES };
    let share = |h: u64| (h >> 32) as usize % shares;
    // Per segment, the places of its strings by share.
    let sorted: Vec<Vec<Vec<u32>>> = names
        .par_iter()
        .map(|n| {
            let mut out = vec![Vec::with_capacity(n.hash.len() / shares * 5 / 4); shares];
            for (i, h) in n.hash.iter().enumerate() {
                out[share(*h)].push(i as u32);
            }
            out
        })
        .collect();
    type Share = (Vec<(u32, u32)>, Vec<Vec<u32>>);
    let done: Vec<Share> = (0..shares)
        .into_par_iter()
        .map(|p| {
            let mut m: HashMap<Hashed, u32, BuildHasherDefault<Ready>> = HashMap::default();
            let mut first = Vec::new();
            let ids = sorted
                .iter()
                .zip(names)
                .enumerate()
                .map(|(s, (places, n))| {
                    places[p]
                        .iter()
                        .map(|i| {
                            let k = Hashed(n.hash[*i as usize], n.get(*i as usize));
                            *m.entry(k).or_insert_with(|| {
                                first.push((s as u32, *i));
                                first.len() as u32 - 1
                            })
                        })
                        .collect()
                })
                .collect();
            (first, ids)
        })
        .collect();
    let mut from = Vec::new();
    let mut at = Vec::new();
    for (first, _) in &done {
        from.push(at.len() as u32);
        at.extend_from_slice(first);
    }
    let ids = (0..names.len())
        .into_par_iter()
        .map(|s| {
            let mut out = vec![0; names[s].hash.len()];
            for (p, (_, ids)) in done.iter().enumerate() {
                for (i, id) in sorted[s][p].iter().zip(&ids[s]) {
                    out[*i as usize] = from[p] + id;
                }
            }
            out
        })
        .collect();
    (at, ids)
}

/// Rows of a bucket aggregation before their contents: head and count, for
/// each parent row.
type Heads = Vec<Vec<(String, Map<String, Value>, u64)>>;

struct Tally<'a> {
    s: &'a Scope<'a>,
    sets: &'a [Bits],
    spent: AtomicUsize,
}

fn too_much() -> Error {
    Error::internal("too much for a table")
}

impl Tally<'_> {
    fn spend(&self, n: usize) -> Result<()> {
        let spent = self.spent.fetch_add(n, Relaxed).saturating_add(n);
        let all = self.s.buckets.load(Relaxed).saturating_add(spent);
        if all > bucket_limit(self.s) {
            // The general way raises the error with the right numbers.
            return Err(too_much());
        }
        Ok(())
    }

    /// Runs `f` on every segment that has documents left.
    fn each<T: Send, U: Sync>(
        &self,
        on: &[Option<U>],
        f: impl Fn(usize, &U) -> Result<Option<T>> + Sync,
    ) -> Result<Vec<Option<T>>> {
        on.par_iter()
            .enumerate()
            .map(|(i, p)| p.as_ref().map_or(Ok(None), |p| f(i, p)))
            .collect()
    }

    /// The answer of `a` for each of the `rows` rows its documents are in.
    fn eval(&self, a: &Agg, parts: Vec<Option<Part>>, rows: usize) -> Result<Option<Vec<Value>>> {
        match &a.kind {
            What::Terms {
                field,
                size,
                order,
                min,
                format,
                ..
            } => {
                let Some((sources, counts, values)) = self.values(field, &parts)? else {
                    return Ok(None);
                };
                let table = self.table(&counts, &values, rows)?;
                let d = self.s.field(field)?.ok_or_else(too_much)?;
                let fmt = format.as_deref().unwrap_or(&d.format);
                let g = values.n;
                let mut to = if a.subs.is_empty() {
                    vec![]
                } else {
                    vec![NONE; rows * g]
                };
                let mut heads: Heads = Vec::with_capacity(rows);
                let mut others = Vec::with_capacity(rows);
                let mut made = 0;
                for r in 0..rows {
                    let row = &table[r * g..][..g];
                    let sum: u64 = row.iter().sum();
                    let mut best: Vec<(u32, u64)> = (0u32..)
                        .zip(row)
                        .filter(|(_, n)| **n >= *min)
                        .map(|(k, n)| (k, *n))
                        .collect();
                    let cmp = |x: &(u32, u64), y: &(u32, u64)| {
                        for (by, desc) in order {
                            let o = match by {
                                By::Count => x.1.cmp(&y.1),
                                _ => values.cmp(x.0, y.0),
                            };
                            if o != Ordering::Equal {
                                return if *desc { o.reverse() } else { o };
                            }
                        }
                        Ordering::Equal
                    };
                    if best.len() > *size {
                        best.select_nth_unstable_by(*size, cmp);
                        best.truncate(*size);
                    }
                    best.sort_unstable_by(cmp);
                    self.spend(best.len())?;
                    others.push(sum - best.iter().map(|b| b.1).sum::<u64>());
                    let mut list = Vec::with_capacity(best.len());
                    for (k, n) in best {
                        if let Some(t) = to.get_mut(r * g + k as usize) {
                            *t = made;
                        }
                        made += 1;
                        list.push((String::new(), term_head(&values.key(k), d.kind, fmt), n));
                    }
                    heads.push(list);
                }
                let below = |i: usize, r: usize, slot: usize| match values.of[i][slot] {
                    NONE => NONE,
                    k => to[r * g + k as usize],
                };
                let lists = self.fill(a, heads, parts, sources, &counts, below, made as usize)?;
                Ok(lists.map(|l| {
                    l.into_iter()
                        .zip(others)
                        .map(|(l, other)| {
                            let l: Vec<Value> = l.into_iter().map(|x| x.1).collect();
                            terms_answer(other, l)
                        })
                        .collect()
                }))
            }
            What::Metric { field, .. } => {
                let Some((_, counts, values)) = self.values(field, &parts)? else {
                    return Ok(None);
                };
                let g = values.n;
                let distinct: Vec<usize> = if rows == 1 && matches!(values.names, Labels::Strs(..))
                {
                    // Only strings that are used were numbered.
                    vec![g]
                } else {
                    let t = self.table(&counts, &values, rows)?;
                    (0..rows)
                        .map(|r| t[r * g..][..g].iter().filter(|n| **n > 0).count())
                        .collect()
                };
                Ok(Some(
                    distinct.iter().map(|n| json!({ "value": n })).collect(),
                ))
            }
            What::DateHist { .. } => self.dates(a, parts, rows),
            _ => Ok(None),
        }
    }

    fn dates(&self, a: &Agg, parts: Vec<Option<Part>>, rows: usize) -> Result<Option<Vec<Value>>> {
        let What::DateHist {
            field,
            step,
            tz,
            offset,
            format,
            min,
            bounds,
            keyed,
            desc,
            ..
        } = &a.kind
        else {
            return Ok(None);
        };
        let d = self.s.field(field)?.ok_or_else(too_much)?;
        let fmt = format.as_deref().unwrap_or(&d.format);
        // The columns, and the first and last time each segment can hold.
        type Times = (Column<i64>, Option<Arc<Zones>>, i64, i64);
        let cols = self.each(&parts, |i, _| {
            let c = match self.s.col(i, field, &d)? {
                Col::None => return Ok(None),
                Col::Int(c) if !matches!(c.index, ColumnIndex::Multivalued(_)) => c,
                _ => return Err(too_much()),
            };
            if c.values.num_vals() == 0 {
                return Ok(None);
            }
            let (t, s) = self.s.segs[i];
            let id = self.s.targets[t].searcher.segment_reader(s as u32);
            let z = zones::of(id.segment_id(), field, &c);
            let (lo, hi) = match &z {
                None => (c.min_value(), c.max_value()),
                Some(z) => self.sets[i]
                    .blocks()
                    .zip(z.iter())
                    .filter(|(w, _)| w.iter().any(|w| *w != 0))
                    .fold((i64::MAX, i64::MIN), |(lo, hi), (_, z)| {
                        (lo.min(z.0), hi.max(z.1))
                    }),
            };
            Ok(Some((c, z, lo, hi)))
        })?;
        let mut parts = parts;
        for (p, c) in parts.iter_mut().zip(&cols) {
            if c.is_none() {
                *p = None;
            }
        }
        let floor = |ms: i64| crate::aggs::round_date(ms - offset, *step, tz) + offset;
        let lo = cols.iter().flatten().map(|c: &Times| c.2).min();
        let hi = cols.iter().flatten().map(|c| c.3).max();
        let pieces = match (lo, hi) {
            (Some(lo), Some(hi)) => {
                Pieces::cut(lo, hi, *step, tz, *offset, floor).ok_or_else(too_much)?
            }
            _ => Pieces {
                starts: vec![],
                keys: vec![],
                end: 0,
            },
        };
        let pieces = Arc::new(pieces);
        let sources: Vec<Option<(Source, usize)>> = cols
            .into_iter()
            .map(|c| {
                c.map(|(c, z, lo, hi)| {
                    let (a, b) = (pieces.of(lo), pieces.of(hi));
                    (Source::Time(c, z, pieces.clone(), a), b - a + 1)
                })
            })
            .collect();
        let counts = self.count(&parts, &sources)?;
        let g = pieces.starts.len();
        if rows > 1 && rows * g > MAX_CELLS {
            return Err(too_much());
        }
        let mut table = vec![0u64; rows * g];
        for (c, s) in counts.iter().zip(&sources) {
            let (Some(c), Some((Source::Time(_, _, _, from), _))) = (c, s) else {
                continue;
            };
            for (r, n) in c.n.chunks_exact(c.width).enumerate() {
                let to = &mut table[(c.first as usize + r) * g + from..][..c.width];
                to.iter_mut().zip(n).for_each(|(t, n)| *t += u64::from(*n));
            }
        }
        let mut to = if a.subs.is_empty() {
            vec![]
        } else {
            vec![NONE; rows * g]
        };
        let parents: Vec<_> = table.chunks(g.max(1)).take(rows).collect();
        // The same buckets come up for every parent row.
        let mut keys: Vec<i64> = pieces.keys.clone();
        keys.sort_unstable();
        keys.dedup();
        let names: Vec<String> = keys.iter().map(|k| dates::format(*k, fmt, tz)).collect();
        type Row = Vec<(String, Map<String, Value>, u64)>;
        let done: Vec<(Vec<i64>, Row)> = (0..rows)
            .into_par_iter()
            .map(|r| {
                let mut m: BTreeMap<i64, u64> = BTreeMap::new();
                for (k, n) in pieces
                    .keys
                    .iter()
                    .zip(parents.get(r).copied().unwrap_or(&[]))
                {
                    if *n > 0 {
                        *m.entry(*k).or_default() += n;
                    }
                }
                self.spend(m.len())?;
                let list = date_rows(
                    self.s,
                    m,
                    |n| *n,
                    || 0,
                    |n| self.spend(n),
                    *min,
                    bounds.as_ref(),
                    *step,
                    tz,
                    *offset,
                    fmt,
                    desc.as_ref(),
                )?;
                let row = list
                    .iter()
                    .map(|(k, n)| {
                        let name = match keys.binary_search(k) {
                            Ok(i) => names[i].clone(),
                            Err(_) => dates::format(*k, fmt, tz),
                        };
                        let mut b = Map::with_capacity(3 + a.subs.len());
                        b.insert("key_as_string".into(), Value::String(name.clone()));
                        b.insert("key".into(), json!(k));
                        (if *keyed { name } else { String::new() }, b, *n)
                    })
                    .collect();
                Ok((list.into_iter().map(|x| x.0).collect(), row))
            })
            .collect::<Result<_>>()?;
        let mut heads: Heads = Vec::with_capacity(rows);
        let mut made = 0u32;
        for (r, (list, row)) in done.into_iter().enumerate() {
            let n = list.len() as u32;
            if !to.is_empty() {
                let mut at: Vec<(i64, u32)> = list.into_iter().zip(made..).collect();
                at.sort_unstable();
                for (k, t) in pieces.keys.iter().zip(&mut to[r * g..]) {
                    if let Ok(i) = at.binary_search_by_key(k, |x| x.0) {
                        *t = at[i].1;
                    }
                }
            }
            made += n;
            heads.push(row);
        }
        let firsts: Vec<usize> = sources
            .iter()
            .map(|s| match s {
                Some((Source::Time(_, _, _, from), _)) => *from,
                _ => 0,
            })
            .collect();
        let below = |i: usize, r: usize, slot: usize| to[r * g + firsts[i] + slot];
        let lists = self.fill(a, heads, parts, sources, &counts, below, made as usize)?;
        Ok(lists.map(|l| l.into_iter().map(|l| keyed_or_list(l, *keyed)).collect()))
    }

    fn count(
        &self,
        parts: &[Option<Part>],
        sources: &[Option<(Source, usize)>],
    ) -> Result<Vec<Option<Counts>>> {
        let cells: usize = parts
            .iter()
            .zip(sources)
            .filter_map(|(p, s)| {
                // At the top this is no more than the general way takes.
                let p = p.as_ref().filter(|p| !p.levels.is_empty())?;
                Some(p.rows * s.as_ref()?.1)
            })
            .sum();
        if cells > MAX_CELLS {
            return Err(too_much());
        }
        self.each(parts, |i, p| {
            Ok(sources[i]
                .as_ref()
                .map(|(s, width)| count(&self.sets[i], p, s, *width)))
        })
    }

    /// Counts a field's values, and numbers them alike in all segments.
    #[allow(clippy::type_complexity)]
    fn values(
        &self,
        field: &str,
        parts: &[Option<Part>],
    ) -> Result<Option<(Vec<Option<(Source, usize)>>, Vec<Option<Counts>>, Values)>> {
        let d = self.s.field(field)?.ok_or_else(too_much)?;
        let cols = self.each(parts, |i, _| {
            Ok(match self.s.col(i, field, &d)? {
                Col::None => None,
                Col::Float(_) => return Err(too_much()),
                c => Some(c),
            })
        })?;
        if matches!(d.kind, Kind::Keyword | Kind::Ip) {
            let mut sources = Vec::new();
            let mut strs: Vec<Option<StrColumn>> = Vec::new();
            for c in cols {
                let c = match c {
                    Some(Col::Str(c)) if c.num_terms() > 0 => Some(c),
                    Some(Col::Str(_)) | None => None,
                    _ => return Err(too_much()),
                };
                sources.push(
                    c.as_ref()
                        .map(|c| (Source::Ord(c.ords().clone()), c.num_terms())),
                );
                strs.push(c);
            }
            let counts = self.count(parts, &sources)?;

            let hash = RandomState::new();
            let read: Vec<(Vec<u64>, Names)> = counts
                .par_iter()
                .zip(&strs)
                .map(|(c, s)| {
                    let mut n = Names {
                        text: vec![],
                        ends: vec![],
                        hash: vec![],
                    };
                    let (Some(c), Some(s)) = (c, s) else {
                        return Ok((vec![], n));
                    };
                    let mut used = vec![false; c.width];
                    for row in c.n.chunks_exact(c.width) {
                        used.iter_mut().zip(row).for_each(|(u, n)| *u |= *n > 0);
                    }
                    let ords: Vec<u64> = (0u64..)
                        .zip(&used)
                        .filter(|(_, u)| **u)
                        .map(|(o, _)| o)
                        .collect();
                    n.ends.reserve_exact(ords.len());
                    n.hash.reserve_exact(ords.len());
                    let ok = s.dictionary().sorted_ords_to_term_cb(&ords, |t| {
                        n.text.extend_from_slice(t);
                        n.ends.push(n.text.len() as u32);
                        n.hash.push(hash.hash_one(t));
                    })?;
                    if !ok || n.ends.len() != ords.len() || n.text.len() > u32::MAX as usize {
                        return Err(too_much());
                    }
                    Ok((ords, n))
                })
                .collect::<Result<_>>()?;
            let (ords, names): (Vec<_>, Vec<_>) = read.into_iter().unzip();
            let (at, ids) = unite(&names);
            let of = ords
                .iter()
                .zip(&ids)
                .zip(&counts)
                .map(|((ords, ids), c)| {
                    let mut of = vec![NONE; c.as_ref().map_or(0, |c| c.width)];
                    for (o, id) in ords.iter().zip(ids) {
                        of[*o as usize] = *id;
                    }
                    of
                })
                .collect();
            return Ok(Some((
                sources,
                counts,
                Values {
                    n: at.len(),
                    of,
                    names: Labels::Strs(names, at),
                },
            )));
        }
        // Whole numbers: an array from the smallest to the largest.
        let mut range: Vec<Option<(i64, i64)>> = Vec::new();
        for c in &cols {
            range.push(match c {
                Some(Col::Int(c)) if c.values.num_vals() > 0 => {
                    Some((c.min_value(), c.max_value()))
                }
                Some(Col::Big(c)) if c.values.num_vals() > 0 => {
                    let max = i64::try_from(c.max_value()).map_err(|_| too_much())?;
                    Some((c.min_value() as i64, max))
                }
                Some(Col::Int(_) | Col::Big(_)) | None => None,
                _ => return Err(too_much()),
            });
        }
        let lo = range.iter().flatten().map(|r| r.0).min().unwrap_or(0);
        let hi = range.iter().flatten().map(|r| r.1).max().unwrap_or(0);
        let n = hi
            .checked_sub(lo)
            .filter(|n| *n < MAX_SLOTS as i64)
            .ok_or_else(too_much)? as usize
            + 1;
        let mut sources = Vec::new();
        let mut of = Vec::new();
        for (c, r) in cols.into_iter().zip(range) {
            let source = match (c, r) {
                (Some(Col::Int(c)), Some((a, b))) => Some((Source::Int(c, a), a, b)),
                (Some(Col::Big(c)), Some((a, b))) => Some((Source::Big(c, a as u64), a, b)),
                _ => None,
            };
            of.push(source.as_ref().map_or(vec![], |(_, a, b)| {
                ((a - lo) as u32..=(b - lo) as u32).collect()
            }));
            sources.push(source.map(|(s, a, b)| (s, (b - a) as usize + 1)));
        }
        let counts = self.count(parts, &sources)?;
        let names = Labels::Ints(lo);
        Ok(Some((sources, counts, Values { n, of, names })))
    }

    /// Adds up the segments' counts by (row, value).
    fn table(&self, counts: &[Option<Counts>], v: &Values, rows: usize) -> Result<Vec<u64>> {
        if rows > 1 && rows * v.n > MAX_CELLS {
            return Err(too_much());
        }
        let mut t = vec![0u64; rows * v.n];
        for (c, of) in counts.iter().zip(&v.of) {
            let Some(c) = c else { continue };
            for (r, n) in c.n.chunks_exact(c.width).enumerate() {
                let to = &mut t[(c.first as usize + r) * v.n..][..v.n];
                for (n, k) in n.iter().zip(of) {
                    if *n > 0 {
                        to[*k as usize] += u64::from(*n);
                    }
                }
            }
        }
        Ok(t)
    }

    /// Works out what is inside each bucket. `below` gives the row of a
    /// segment's (parent row, slot), or `NONE`; `made` is how many there are.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn fill(
        &self,
        a: &Agg,
        heads: Heads,
        parts: Vec<Option<Part>>,
        sources: Vec<Option<(Source, usize)>>,
        counts: &[Option<Counts>],
        below: impl Fn(usize, usize, usize) -> u32,
        made: usize,
    ) -> Result<Option<Vec<Vec<(String, Value)>>>> {
        let mut inside: Vec<(&str, std::vec::IntoIter<Value>)> = Vec::new();
        if !a.subs.is_empty() && made > 0 {
            let mut next = Vec::new();
            for (i, (p, s)) in parts.into_iter().zip(sources).enumerate() {
                let (Some(mut p), Some((source, width)), Some(c)) = (p, s, &counts[i]) else {
                    next.push(None);
                    continue;
                };
                let (mut lo, mut hi) = (NONE, 0);
                let to: Vec<u32> =
                    c.n.iter()
                        .enumerate()
                        .map(|(j, n)| {
                            if *n == 0 {
                                return NONE;
                            }
                            let k = below(i, c.first as usize + j / width, j % width);
                            if k != NONE {
                                (lo, hi) = (lo.min(k), hi.max(k));
                            }
                            k
                        })
                        .collect();
                if lo == NONE {
                    next.push(None);
                    continue;
                }
                p.levels.push(Arc::new(Level {
                    source,
                    width,
                    first: c.first,
                    to,
                }));
                next.push(Some(Part {
                    levels: p.levels,
                    first: lo,
                    rows: (hi - lo) as usize + 1,
                }));
            }
            for (name, sub) in &a.subs {
                let Some(mut v) = self.eval(sub, next.clone(), made)? else {
                    return Ok(None);
                };
                if let Some(m) = &sub.meta {
                    v.iter_mut().for_each(|v| v["meta"] = m.clone());
                }
                inside.push((name, v.into_iter()));
            }
        }
        Ok(Some(
            heads
                .into_iter()
                .map(|l| {
                    l.into_iter()
                        .map(|(name, mut b, n)| {
                            b.insert("doc_count".into(), json!(n));
                            for (name, v) in &mut inside {
                                b.extend(v.next().map(|v| (name.to_string(), v)));
                            }
                            (name, Value::Object(b))
                        })
                        .collect()
                })
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggs::{one, parse};
    use crate::index::Condition;
    use crate::query;
    use crate::store::{Action, Config, Lookup, Op, Store};

    /// A small generator (xorshift), so that a failure can be repeated.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: i64) -> i64 {
            (self.next() >> 8) as i64 % n
        }
        fn one_in(&mut self, n: i64) -> bool {
            self.below(n) == 0
        }
        fn pick<T: Clone>(&mut self, v: &[T]) -> T {
            v[self.below(v.len() as i64) as usize].clone()
        }
    }

    const HOUR: i64 = 3_600_000;
    const DAY: i64 = 24 * HOUR;

    const ZONES: [&str; 12] = [
        "UTC",
        "UTC",
        "+05:30",
        "-03:00",
        "America/New_York",
        "Europe/London",
        // Clocks change at midnight.
        "America/Havana",
        // Changed at one minute past midnight, back into the day before.
        "America/St_Johns",
        // Half an hour.
        "Australia/Lord_Howe",
        // Left out 30 December 2011.
        "Pacific/Apia",
        "Africa/Cairo",
        "Asia/Kathmandu",
    ];

    /// Middles of the periods the documents are from: clock changes, the
    /// start of the epoch, a turn of a year.
    const WHEN: [i64; 9] = [
        1_796_083_200_000,
        1_772_953_200_000,
        1_793_512_800_000,
        1_793_250_000_000,
        1_162_692_060_000,
        1_325_239_200_000,
        0,
        -1_000_000_000_000,
        1_798_761_600_000,
    ];

    fn doc(r: &mut Rng, t: i64, index: i64) -> Value {
        let mut d = json!({
            "t": t,
            "k": format!("k{}", r.below(5) * r.below(5)),
            "many": format!("v{}", r.below(3000) * r.below(3000) / 3000),
            "level": r.below(12) + index,
            "flag": r.one_in(3),
        });
        if !r.one_in(4) {
            d["late"] = json!(t + r.below(3 * DAY));
            d["opt"] = json!(r.pick(&["a", "b", "c", "\u{e9}"]));
        }
        if index != 1 && !r.one_in(3) {
            let n = r.below(4);
            d["tags"] = (0..n).map(|_| format!("g{}", r.below(6))).collect();
            d["nums"] = (0..n).map(|_| r.below(9) - 4).collect();
            d["times"] = (0..n).map(|_| t + r.below(DAY)).collect();
            d["ip"] = json!(format!("192.0.2.{}", r.below(40)));
        }
        // Whole in one index, not in another; wide in all.
        d["mix"] = if index == 2 {
            json!(r.below(9) as f64 / 2.0)
        } else {
            json!(r.below(9))
        };
        d["wide"] = json!(r.next() as i64 >> r.below(60));
        d
    }

    fn store(dir: &std::path::Path, r: &mut Rng) -> Arc<Store> {
        let s = Store::open(Config {
            threads: 1,
            thread_bytes: 16 << 20,
            min_free: 0,
            ..Config::new(dir)
        })
        .unwrap();
        for index in 0..4 {
            let kw = json!({"type": "keyword"});
            let mut p = json!({
                "t": {"type": "date"}, "late": {"type": "date"}, "times": {"type": "date"},
                "k": kw, "many": kw, "opt": kw, "tags": kw, "ip": {"type": "ip"},
                "level": {"type": "long"}, "nums": {"type": "long"}, "wide": {"type": "long"},
                "flag": {"type": "boolean"},
                "mix": {"type": if index == 2 { "double" } else { "long" }},
            });
            if index == 1 {
                for k in ["tags", "nums", "ip", "times"] {
                    p.as_object_mut().unwrap().remove(k);
                }
            }
            let name = format!("x-{index}");
            s.create_index(&name, &json!({"mappings": {"properties": p}}))
                .unwrap();
            // The last index stays empty.
            let segments = [3, 2, 2, 0][index as usize];
            let mut ids: Vec<String> = Vec::new();
            for seg in 0..segments {
                let n = r.pick(&[1, 70, 300, 1500, 2600]);
                let mid = r.pick(&WHEN);
                let span = r.pick(&[HOUR, 2 * DAY, 9 * DAY]);
                let jitter = r.pick(&[1, HOUR, span]);
                let ops = (0..n)
                    .map(|i| {
                        let t = mid - span / 2 + span * i / n + r.below(jitter);
                        let id = format!("{seg}-{i}");
                        ids.push(id.clone());
                        Op {
                            action: Action::Index,
                            index: name.clone(),
                            id: Some(id),
                            pipeline: None,
                            cond: Condition::default(),
                            body: doc(r, t, index).to_string().into_bytes(),
                        }
                    })
                    .collect();
                assert!(s.bulk(ops).iter().all(|d| d.result.is_ok()));
                s.index(&name).unwrap().refresh().unwrap();
            }
            if index != 1 {
                let gone: Vec<String> = ids.into_iter().filter(|_| r.one_in(9)).collect();
                let q = query::parse(&json!({"ids": {"values": gone}})).unwrap();
                s.delete_matching(&name, Lookup::default(), &q).unwrap();
                s.index(&name).unwrap().refresh().unwrap();
            }
        }
        s
    }

    fn agg(r: &mut Rng, depth: i64) -> Value {
        let kind = r.below(if depth == 0 { 9 } else { 11 });
        let field = r.pick(&[
            "k", "k", "many", "opt", "tags", "tags", "ip", "level", "level", "nums", "flag", "mix",
            "wide", "none",
        ]);
        let mut a = match kind {
            0..=3 => {
                let mut o = json!({"field": field, "size": r.pick(&[1, 3, 10, 50])});
                let dir = r.pick(&["asc", "desc"]);
                match r.below(4) {
                    0 => o["order"] = json!({"_key": dir}),
                    1 => o["order"] = json!({"_count": dir}),
                    2 => o["order"] = json!([{"_count": dir}, {"_key": "desc"}]),
                    _ => {}
                }
                if r.one_in(4) {
                    o["min_doc_count"] = json!(r.below(5) + 1);
                }
                if r.one_in(12) {
                    o["missing"] = json!("7");
                }
                json!({ "terms": o })
            }
            4..=8 => {
                let mut o = json!({
                    "field": r.pick(&["t", "t", "t", "late", "times", "none"]),
                    "time_zone": r.pick(&ZONES),
                    "min_doc_count": r.pick(&[0, 1, 1, 1, 3]),
                });
                if r.one_in(2) {
                    let i = r.pick(&["1m", "1h", "1d", "1w", "1M", "1q", "1y"]);
                    o["calendar_interval"] = json!(i);
                } else {
                    let i = r.pick(&["30m", "90m", "3h", "1d", "7d", "1000d"]);
                    o["fixed_interval"] = json!(i);
                }
                if r.one_in(4) {
                    o["offset"] = json!(r.pick(&["+6h", "-90m", "1d", "-7ms"]));
                }
                if r.one_in(4) {
                    o["keyed"] = json!(true);
                }
                if r.one_in(3) {
                    let by = r.pick(&["_key", "_count"]);
                    o["order"] = json!({by: r.pick(&["asc", "desc"])});
                }
                if r.one_in(5) {
                    let a = r.pick(&WHEN);
                    o["extended_bounds"] = json!({"min": a, "max": a + 5 * DAY});
                }
                json!({ "date_histogram": o })
            }
            _ => json!({"cardinality": {"field": field}}),
        };
        if kind < 9 && depth < 2 && !r.one_in(3) {
            a["aggs"] = json!({"x": agg(r, depth + 1)});
            if r.one_in(3) {
                a["aggs"]["y"] = agg(r, depth + 1);
                a["aggs"]["y"]["meta"] = json!({"m": 1});
            }
        }
        a
    }

    fn filter(r: &mut Rng) -> Value {
        let mid = r.pick(&WHEN);
        let (a, b) = (mid - r.below(2 * DAY), mid + r.below(2 * DAY));
        match r.below(5) {
            0 => json!({"match_all": {}}),
            1 => json!({"range": {"t": {"gte": a}}}),
            2 => json!({"range": {"t": {"gt": a, "lt": b}}}),
            3 => json!({"bool": {
                "filter": [{"range": {"t": {"lte": b}}}, {"term": {"k": "k0"}}]}}),
            _ => json!({"bool": {
                "must_not": [{"range": {"t": {"gte": a, "lte": b}}}]}}),
        }
    }

    #[test]
    fn the_same_as_the_general_way() {
        let (mut counted, mut all) = (0, 0);
        for seed in 1..=4u64 {
            let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let dir = tempfile::tempdir().unwrap();
            let store = store(dir.path(), &mut r);
            for _ in 0..150 {
                // One index alone too: fewer types meet.
                let expr = r.pick(&["x-*", "x-0", "x-1", "x-0,x-1", "x-3"]);
                let targets = store.targets(expr, Lookup::default()).unwrap();
                let q = filter(&mut r);
                let body = json!({ "a": agg(&mut r, 0) });
                let what = format!("seed {seed} {expr} {q} {body}");
                let q = query::parse(&q).unwrap();
                let a = &parse(&body, 0).unwrap()[0].1;
                let fast = Scope::new(&targets, 0);
                let sets = fast.matches(&q).unwrap();
                all += 1;
                let Some(v) = run(&fast, a, &sets) else {
                    assert_eq!(fast.buckets.load(Relaxed), 0, "{what}");
                    continue;
                };
                counted += 1;
                let slow = Scope::new(&targets, 0);
                let docs = sets.iter().map(Bits::to_vec).collect();
                let want = one(&slow, a, &docs).unwrap_or_else(|e| panic!("{what}: {e:?}"));
                assert_eq!(v.to_string(), want.to_string(), "{what}");
                let n = |s: &Scope| s.buckets.load(Relaxed);
                assert_eq!(n(&fast), n(&slow), "{what}");
            }
        }
        // The rest have a field, an option or a size it leaves alone.
        assert!(counted * 3 > all, "{counted} of {all}");
    }

    #[test]
    fn time_ranges_find_what_a_plain_comparison_finds() {
        for seed in 1..=6u64 {
            let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let dir = tempfile::tempdir().unwrap();
            let store = store(dir.path(), &mut r);
            let targets = store.targets("x-*", Lookup::default()).unwrap();
            let s = Scope::new(&targets, 0);
            let live = s.matches(&query::Q::All).unwrap();
            for _ in 0..100 {
                let mid = r.pick(&WHEN);
                let a = mid - r.below(3 * DAY);
                let b = a + r.below(4 * DAY);
                for f in ["t", "late", "times"] {
                    let q = json!({"range": {f: {"gte": a, "lt": b}}});
                    let got = s.matches(&query::parse(&q).unwrap()).unwrap();
                    let d = s.field(f).unwrap().unwrap();
                    for (i, (got, live)) in got.iter().zip(&live).enumerate() {
                        let c = s.col(i, f, &d).unwrap();
                        let want: Vec<u32> = live
                            .iter()
                            .filter(|doc| {
                                let mut any = false;
                                c.ints(*doc, |v| any |= a <= v && v < b);
                                any
                            })
                            .collect();
                        assert_eq!(got.to_vec(), want, "seed {seed} segment {i} {q}");
                    }
                }
            }
        }
    }

    /// Every piece has one bucket, and the pieces leave out no change.
    #[test]
    fn pieces_agree_with_rounding() {
        let units = ["1m", "1h", "1d", "1w", "1M", "1q", "1y"].map(|u| Unit::parse(u).unwrap());
        let mut r = Rng(77);
        for zone in ZONES {
            let tz = dates::zone(zone).unwrap();
            let steps = units.map(Step::Calendar).into_iter();
            for step in
                steps.chain([30, 60, 90, 720, 1440, 10_080].map(|m| Step::Fixed(m * 60_000)))
            {
                for mid in WHEN {
                    let offset = r.pick(&[0, 0, 6 * HOUR, -7]);
                    let key = |ms: i64| crate::aggs::round_date(ms - offset, step, &tz) + offset;
                    let (lo, hi) = (mid - 2 * DAY - 1, mid + 2 * DAY);
                    let p = Pieces::cut(lo, hi, step, &tz, offset, key).unwrap();
                    assert!(p.starts.is_sorted() && p.starts[0] == lo && p.end > hi);
                    let edges = p.starts.iter().flat_map(|s| [*s, s - 1, s + 1]);
                    let some: Vec<i64> = (0..300).map(|_| lo + r.below(hi - lo)).collect();
                    for v in edges.chain(some).filter(|v| (lo..=hi).contains(v)) {
                        assert_eq!(p.keys[p.of(v)], key(v), "{zone} {v} {offset}");
                    }
                }
            }
        }
    }

    #[test]
    fn too_many_buckets_are_refused_with_the_same_words() {
        let mut r = Rng(5);
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path(), &mut r);
        let targets = store.targets("x-*", Lookup::default()).unwrap();
        for (min, inner) in [(0, "1h"), (1, "1m")] {
            let a = json!({
                "a": {"terms": {"field": "k"}},
                "b": {"terms": {"field": "many", "size": 3000}, "aggs": {"t": {"date_histogram":
                    {"field": "t", "fixed_interval": inner, "min_doc_count": min}}}},
                "c": {"date_histogram":
                    {"field": "t", "fixed_interval": "10m", "min_doc_count": min}},
            });
            let a = parse(&a, 0).unwrap();
            let s = Scope::new(&targets, 0);
            let sets = s.matches(&query::Q::All).unwrap();
            let docs: crate::aggs::Docs = sets.iter().map(Bits::to_vec).collect();
            let fast = crate::aggs::run(&s, &a, &sets, || &docs);
            let s = Scope::new(&targets, 0);
            let slow: Result<Map<String, Value>> = a
                .iter()
                .map(|(n, a)| Ok((n.clone(), one(&s, a, &docs)?)))
                .collect();
            assert_eq!(format!("{fast:?}"), format!("{slow:?}"));
            assert_eq!(fast.is_err(), min == 0);
        }
    }
}
