//! Aggregations, worked out exactly.
//!
//! The common ones are counted by [`tally`] straight from the match bitsets.
//! What follows here is the general way. The matching documents are held as a
//! list per segment. A bucket aggregation splits those lists and runs its sub-aggregations on each
//! part. Nothing is estimated: `terms` counts every value (so its error
//! bound is always 0) and `cardinality` counts distinct values.

use crate::bits::Bits;
use crate::column::{Col, usable};
use crate::dates::{self, Unit};
use crate::error::{Error, Result};
use crate::eval::cmp_f64;
use crate::mapping::{FieldDef, Kind, bool_of, float_of, int_of};
use crate::query::{self, Q};
use crate::search::{Fetch, Scope, SortBy, parse_sort};
use crate::tally;
use crate::templates;
use jiff::tz::TimeZone;
use rayon::prelude::*;
use serde_json::{Map, Value, json};
use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Matching documents of every segment, in the order of `Scope::segs`.
pub type Docs = Vec<Vec<u32>>;

/// Most buckets in one response (OpenSearch's default too).
const MAX_BUCKETS: usize = 65_535;

pub struct Agg {
    pub(crate) kind: What,
    pub(crate) subs: Vec<(String, Agg)>,
    pub(crate) meta: Option<Value>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum By {
    Count,
    Key,
    Sub(String, String),
}

pub(crate) enum What {
    Terms {
        field: String,
        size: usize,
        order: Vec<(By, bool)>,
        min: u64,
        missing: Option<Value>,
        include: Option<Pick>,
        exclude: Option<Pick>,
        format: Option<String>,
    },
    DateHist {
        field: String,
        step: Step,
        tz: TimeZone,
        offset: i64,
        format: Option<String>,
        min: u64,
        bounds: Option<(Value, Value)>,
        keyed: bool,
        desc: Option<(By, bool)>,
        missing: Option<Value>,
    },
    Hist {
        field: String,
        interval: f64,
        offset: f64,
        min: u64,
        bounds: Option<(f64, f64)>,
        keyed: bool,
    },
    Filter(Q),
    Filters {
        list: Vec<(Option<String>, Q)>,
        other: Option<String>,
    },
    Range {
        field: String,
        ranges: Vec<(Option<String>, Option<Value>, Option<Value>)>,
        keyed: bool,
        date: bool,
        format: Option<String>,
        tz: TimeZone,
    },
    Missing(String),
    Metric {
        op: Op,
        field: String,
        missing: Option<f64>,
    },
    Percentiles {
        field: String,
        percents: Vec<f64>,
        keyed: bool,
    },
    TopHits {
        fetch: Box<Fetch>,
        sort: Vec<SortBy>,
        from: usize,
        size: usize,
    },
    GeoGrid {
        field: String,
        precision: usize,
        size: usize,
    },
    GeoCentroid(String),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Op {
    Min,
    Max,
    Avg,
    Sum,
    Count,
    Stats,
    ExtendedStats,
    Cardinality,
}

#[derive(Clone, Copy)]
pub(crate) enum Step {
    Fixed(i64),
    Calendar(Unit),
}

/// `include` or `exclude`: a list of exact values, or a pattern.
pub(crate) enum Pick {
    List(HashSet<String>),
    Pattern(regex::Regex),
}

impl Pick {
    fn has(&self, s: &str) -> bool {
        match self {
            Pick::List(l) => l.contains(s),
            Pick::Pattern(r) => r.is_match(s),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Key {
    S(String),
    I(i64),
    /// Bits of an `f64` changed so that they sort as the numbers do.
    F(u64),
}

fn f_key(f: f64) -> Key {
    let b = f.to_bits();
    Key::F(if b >> 63 == 1 { !b } else { b | 1 << 63 })
}

fn key_f(b: u64) -> f64 {
    f64::from_bits(if b >> 63 == 1 { b & !(1 << 63) } else { !b })
}

struct Opts<'a> {
    what: String,
    o: &'a Map<String, Value>,
}

impl<'a> Opts<'a> {
    fn new(name: &str, kind: &str, v: &'a Value, known: &[&str]) -> Result<Opts<'a>> {
        let what = format!("[{kind}] aggregation [{name}]");
        let o = v
            .as_object()
            .ok_or_else(|| Error::parsing(format!("{what} must be an object")))?;
        if let Some(k) = o.keys().find(|k| !known.contains(&k.as_str())) {
            return Err(Error::unsupported(format!("[{k}] in {what}")));
        }
        Ok(Opts { what, o })
    }
    fn bad(&self, k: &str) -> Error {
        Error::parsing(format!("bad [{k}] in {}", self.what))
    }
    fn field(&self) -> Result<String> {
        self.text("field")?.ok_or_else(|| {
            Error::illegal(format!(
                "Required one of fields [field, script], but none were specified in {}",
                self.what
            ))
        })
    }
    fn text(&self, k: &str) -> Result<Option<String>> {
        match self.o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(v @ Value::Number(_)) => Ok(Some(v.to_string())),
            _ => Err(self.bad(k)),
        }
    }
    fn int(&self, k: &str, default: i64) -> Result<i64> {
        self.o
            .get(k)
            .map_or(Ok(default), |v| int_of(v).ok_or_else(|| self.bad(k)))
    }
    fn count(&self, k: &str, default: i64) -> Result<usize> {
        usize::try_from(self.int(k, default)?).map_err(|_| self.bad(k))
    }
    fn flag(&self, k: &str, default: bool) -> Result<bool> {
        self.o
            .get(k)
            .map_or(Ok(default), |v| bool_of(v).ok_or_else(|| self.bad(k)))
    }
    fn zone(&self) -> Result<TimeZone> {
        self.text("time_zone")?
            .map_or(Ok(TimeZone::UTC), |z| dates::zone(&z))
    }
    fn missing(&self) -> Option<Value> {
        self.o.get("missing").filter(|v| !v.is_null()).cloned()
    }
    fn order(&self) -> Result<Vec<(By, bool)>> {
        let one = |v: &Value| -> Result<Vec<(By, bool)>> {
            let o = v.as_object().ok_or_else(|| self.bad("order"))?;
            o.iter()
                .map(|(k, d)| {
                    let desc = match d.as_str().map(str::to_lowercase).as_deref() {
                        Some("asc") => false,
                        Some("desc") => true,
                        _ => return Err(self.bad("order")),
                    };
                    let by = match k.as_str() {
                        "_count" => By::Count,
                        "_key" | "_term" | "_time" => By::Key,
                        p if p.contains('>') => {
                            return Err(Error::unsupported("ordering by a nested aggregation"));
                        }
                        p => {
                            let (a, m) = p.split_once('.').unwrap_or((p, "value"));
                            By::Sub(a.into(), m.into())
                        }
                    };
                    Ok((by, desc))
                })
                .collect()
        };
        match self.o.get("order") {
            None => Ok(vec![]),
            Some(Value::Array(a)) => Ok(a.iter().map(one).collect::<Result<Vec<_>>>()?.concat()),
            Some(v) => one(v),
        }
    }
    fn pick(&self, k: &str) -> Result<Option<Pick>> {
        Ok(match self.o.get(k) {
            None => None,
            Some(Value::Array(a)) => Some(Pick::List(
                a.iter()
                    .map(|v| v.as_str().map_or_else(|| v.to_string(), Into::into))
                    .collect(),
            )),
            Some(Value::String(s)) => Some(Pick::Pattern(
                regex::Regex::new(&format!("^(?:{s})$")).map_err(|_| self.bad(k))?,
            )),
            Some(_) => {
                return Err(Error::unsupported(format!(
                    "this form of [{k}] in {}",
                    self.what
                )));
            }
        })
    }
}

/// Reads the `aggs` object of a request.
pub fn parse(v: &Value, depth: usize) -> Result<Vec<(String, Agg)>> {
    if depth > 10 {
        return Err(Error::illegal("aggregations are nested too deeply"));
    }
    let o = v
        .as_object()
        .ok_or_else(|| Error::parsing("[aggs] must be an object"))?;
    o.iter()
        .map(|(name, body)| {
            let b = body
                .as_object()
                .ok_or_else(|| Error::parsing(format!("aggregation [{name}] must be an object")))?;
            let mut kind = None;
            let mut subs = Vec::new();
            let mut meta = None;
            for (k, v) in b {
                match k.as_str() {
                    "aggs" | "aggregations" => subs = parse(v, depth + 1)?,
                    "meta" => meta = Some(v.clone()),
                    _ if kind.is_some() => {
                        return Err(Error::parsing(format!(
                            "Found two aggregation type definitions in [{name}]"
                        )));
                    }
                    _ => kind = Some(parse_kind(name, k, v)?),
                }
            }
            let kind = kind.ok_or_else(|| {
                Error::parsing(format!("Missing definition for aggregation [{name}]"))
            })?;
            let bucket = !matches!(
                kind,
                What::Metric { .. }
                    | What::Percentiles { .. }
                    | What::TopHits { .. }
                    | What::GeoCentroid(_)
            );
            if !bucket && !subs.is_empty() {
                return Err(Error::illegal(format!(
                    "Aggregator [{name}] cannot accept sub-aggregations"
                )));
            }
            Ok((name.clone(), Agg { kind, subs, meta }))
        })
        .collect()
}

fn parse_kind(name: &str, kind: &str, v: &Value) -> Result<What> {
    let opts = |known: &[&str]| Opts::new(name, kind, v, known);
    Ok(match kind {
        "terms" => {
            let o = opts(&[
                "field",
                "size",
                "shard_size",
                "order",
                "min_doc_count",
                "shard_min_doc_count",
                "missing",
                "include",
                "exclude",
                "show_term_doc_count_error",
                "format",
                "collect_mode",
                "execution_hint",
                "value_type",
            ])?;
            let mut order = o.order()?;
            if order.is_empty() {
                order.push((By::Count, true));
            }
            if order.iter().all(|(b, _)| *b != By::Key) {
                order.push((By::Key, false));
            }
            let size = o.count("size", 10)?;
            if size == 0 {
                return Err(Error::illegal(format!(
                    "[size] must be greater than 0. Found [0] in [{name}]"
                )));
            }
            What::Terms {
                field: o.field()?,
                size,
                order,
                min: o.count("min_doc_count", 1)? as u64,
                missing: o.missing(),
                include: o.pick("include")?,
                exclude: o.pick("exclude")?,
                format: o.text("format")?,
            }
        }
        "date_histogram" => {
            let o = opts(&[
                "field",
                "interval",
                "fixed_interval",
                "calendar_interval",
                "time_zone",
                "offset",
                "format",
                "min_doc_count",
                "extended_bounds",
                "keyed",
                "order",
                "missing",
            ])?;
            let step = match (
                o.text("calendar_interval")?,
                o.text("fixed_interval")?,
                o.text("interval")?,
            ) {
                (Some(c), _, _) => {
                    Step::Calendar(calendar(&c).ok_or_else(|| o.bad("calendar_interval"))?)
                }
                (_, Some(f), _) => {
                    Step::Fixed(dates::fixed_interval(&f).ok_or_else(|| o.bad("fixed_interval"))?)
                }
                (_, _, Some(i)) => match calendar(&i) {
                    Some(u) => Step::Calendar(u),
                    None => {
                        Step::Fixed(dates::fixed_interval(&i).ok_or_else(|| o.bad("interval"))?)
                    }
                },
                _ => {
                    return Err(Error::illegal(format!(
                        "Invalid interval specified, must be non-null and non-empty in [{name}]"
                    )));
                }
            };
            if matches!(step, Step::Fixed(i) if i <= 0) {
                return Err(o.bad("interval"));
            }
            let offset = match o.text("offset")? {
                None => 0,
                Some(s) => {
                    let (neg, s) = s
                        .strip_prefix('-')
                        .map_or((false, s.trim_start_matches('+')), |s| (true, s));
                    let n = dates::fixed_interval(s).ok_or_else(|| o.bad("offset"))?;
                    if neg { -n } else { n }
                }
            };
            What::DateHist {
                field: o.field()?,
                step,
                tz: o.zone()?,
                offset,
                format: o.text("format")?,
                min: o.count("min_doc_count", 0)? as u64,
                bounds: bounds(&o)?,
                keyed: o.flag("keyed", false)?,
                desc: o.order()?.into_iter().next(),
                missing: o.missing(),
            }
        }
        "histogram" => {
            let o = opts(&[
                "field",
                "interval",
                "offset",
                "min_doc_count",
                "extended_bounds",
                "keyed",
            ])?;
            let num = |k: &str| o.o.get(k).and_then(float_of);
            let interval = num("interval")
                .filter(|i| *i > 0.0)
                .ok_or_else(|| o.bad("interval"))?;
            let b = match bounds(&o)? {
                None => None,
                Some((a, b)) => Some((
                    float_of(&a).ok_or_else(|| o.bad("extended_bounds"))?,
                    float_of(&b).ok_or_else(|| o.bad("extended_bounds"))?,
                )),
            };
            What::Hist {
                field: o.field()?,
                interval,
                offset: num("offset").unwrap_or(0.0),
                min: o.count("min_doc_count", 0)? as u64,
                bounds: b,
                keyed: o.flag("keyed", false)?,
            }
        }
        "filter" => What::Filter(query::parse(v)?),
        "filters" => {
            let o = opts(&["filters", "other_bucket", "other_bucket_key"])?;
            let list = match o.o.get("filters") {
                Some(Value::Object(m)) => m
                    .iter()
                    .map(|(k, v)| Ok((Some(k.clone()), query::parse(v)?)))
                    .collect::<Result<_>>()?,
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|v| Ok((None, query::parse(v)?)))
                    .collect::<Result<_>>()?,
                _ => return Err(o.bad("filters")),
            };
            let key = o.text("other_bucket_key")?;
            let other = if o.flag("other_bucket", key.is_some())? {
                Some(key.unwrap_or("_other_".into()))
            } else {
                None
            };
            What::Filters { list, other }
        }
        "range" | "date_range" => {
            let o = opts(&["field", "ranges", "keyed", "format", "time_zone"])?;
            let r =
                o.o.get("ranges")
                    .and_then(Value::as_array)
                    .ok_or_else(|| o.bad("ranges"))?;
            let ranges = r
                .iter()
                .map(|r| {
                    let get = |k: &str| r.get(k).filter(|v| !v.is_null()).cloned();
                    Ok((
                        get("key").and_then(|k| k.as_str().map(Into::into)),
                        get("from"),
                        get("to"),
                    ))
                })
                .collect::<Result<_>>()?;
            What::Range {
                field: o.field()?,
                ranges,
                keyed: o.flag("keyed", false)?,
                date: kind == "date_range",
                format: o.text("format")?,
                tz: o.zone()?,
            }
        }
        "missing" => What::Missing(opts(&["field"])?.field()?),
        "min" | "max" | "avg" | "sum" | "value_count" | "stats" | "extended_stats"
        | "cardinality" => {
            let o = opts(&["field", "missing", "precision_threshold", "format"])?;
            if o.o.contains_key("format") {
                return Err(Error::unsupported(format!("[format] in {}", o.what)));
            }
            let op = match kind {
                "min" => Op::Min,
                "max" => Op::Max,
                "avg" => Op::Avg,
                "sum" => Op::Sum,
                "value_count" => Op::Count,
                "stats" => Op::Stats,
                "extended_stats" => Op::ExtendedStats,
                _ => Op::Cardinality,
            };
            let missing = match o.missing() {
                None => None,
                Some(_) if op == Op::Cardinality => {
                    return Err(Error::unsupported(format!("[missing] in {}", o.what)));
                }
                Some(v) => Some(float_of(&v).ok_or_else(|| o.bad("missing"))?),
            };
            What::Metric {
                op,
                field: o.field()?,
                missing,
            }
        }
        "percentiles" => {
            let o = opts(&["field", "percents", "keyed", "tdigest", "hdr"])?;
            let percents = match o.o.get("percents") {
                None => vec![1.0, 5.0, 25.0, 50.0, 75.0, 95.0, 99.0],
                Some(v) => v
                    .as_array()
                    .and_then(|a| a.iter().map(float_of).collect())
                    .ok_or_else(|| o.bad("percents"))?,
            };
            What::Percentiles {
                field: o.field()?,
                percents,
                keyed: o.flag("keyed", true)?,
            }
        }
        "top_hits" => {
            let o = opts(&[
                "size",
                "from",
                "sort",
                "_source",
                "docvalue_fields",
                "version",
                "seq_no_primary_term",
                "highlight",
                "script_fields",
                "stored_fields",
            ])?;
            What::TopHits {
                size: o.count("size", 3)?,
                from: o.count("from", 0)?,
                sort: o.o.get("sort").map_or(Ok(vec![]), parse_sort)?,
                fetch: Box::new(Fetch::parse(o.o)?),
            }
        }
        "geohash_grid" => {
            let o = opts(&["field", "precision", "size", "shard_size"])?;
            let precision = o.count("precision", 5)?;
            if !(1..=12).contains(&precision) {
                return Err(o.bad("precision"));
            }
            What::GeoGrid {
                field: o.field()?,
                precision,
                size: o.count("size", 10_000)?,
            }
        }
        "geo_centroid" => What::GeoCentroid(opts(&["field"])?.field()?),
        k => return Err(Error::unsupported(format!("aggregation [{k}]"))),
    })
}

fn bounds(o: &Opts) -> Result<Option<(Value, Value)>> {
    let Some(b) = o.o.get("extended_bounds") else {
        return Ok(None);
    };
    match (b.get("min"), b.get("max")) {
        (Some(a), Some(b)) => Ok(Some((a.clone(), b.clone()))),
        _ => Err(Error::unsupported(format!(
            "[extended_bounds] without both ends in {}",
            o.what
        ))),
    }
}

fn calendar(s: &str) -> Option<Unit> {
    Some(match s {
        "1s" | "second" => Unit::Second,
        "1m" | "minute" => Unit::Minute,
        "1h" | "hour" => Unit::Hour,
        "1d" | "day" => Unit::Day,
        "1w" | "week" => Unit::Week,
        "1M" | "month" => Unit::Month,
        "1q" | "quarter" => Unit::Quarter,
        "1y" | "year" => Unit::Year,
        _ => return None,
    })
}

/// Works out the aggregations of a search. Most are counted straight from the
/// sets; `lists` gives the same documents as lists, for those that are not.
pub fn run<'d>(
    s: &Scope,
    aggs: &[(String, Agg)],
    sets: &[Bits],
    lists: impl Fn() -> &'d Docs,
) -> Result<Map<String, Value>> {
    each(aggs, |a| match tally::run(s, a, sets) {
        Some(v) => Ok(v),
        None => one(s, a, lists()),
    })
}

/// The general way: any aggregation, from lists of documents.
fn listed(s: &Scope, aggs: &[(String, Agg)], docs: &Docs) -> Result<Map<String, Value>> {
    each(aggs, |a| one(s, a, docs))
}

fn each(aggs: &[(String, Agg)], f: impl Fn(&Agg) -> Result<Value>) -> Result<Map<String, Value>> {
    aggs.iter()
        .map(|(name, a)| {
            let mut v = f(a)?;
            if let Some(m) = &a.meta {
                v["meta"] = m.clone();
            }
            Ok((name.clone(), v))
        })
        .collect()
}

fn total(d: &Docs) -> u64 {
    d.iter().map(|v| v.len() as u64).sum()
}

/// A bucket: its fields first, then its count and sub-aggregations.
fn bucket(s: &Scope, a: &Agg, mut b: Map<String, Value>, docs: &Docs) -> Result<Value> {
    b.insert("doc_count".into(), json!(total(docs)));
    b.extend(listed(s, &a.subs, docs)?);
    Ok(Value::Object(b))
}

/// Most lists of documents held for buckets: each bucket has one per segment.
const MAX_LISTS: usize = 8 << 20;

/// Most buckets in one response.
pub(crate) fn bucket_limit(s: &Scope) -> usize {
    MAX_BUCKETS.min(MAX_LISTS / s.segs.len().max(1))
}

/// Counts `n` more buckets of this response, before they are made. The limit
/// is for all aggregations and all levels together.
fn spend(s: &Scope, n: usize) -> Result<()> {
    let max = bucket_limit(s);
    let before = s.buckets.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    let now = before.saturating_add(n);
    if now > max {
        return Err(Error::new(
            400,
            "too_many_buckets_exception",
            format!(
                "Trying to create too many buckets. Must be less than or equal to: [{max}] but was [{now}]"
            ),
        ));
    }
    Ok(())
}

/// Splits documents by key. A document with several keys is in several
/// parts, once each.
fn split<K: Ord + Clone + Send>(
    s: &Scope,
    docs: &Docs,
    f: impl Fn(usize, &[u32]) -> Result<Vec<(K, Vec<u32>)>> + Sync,
) -> Result<BTreeMap<K, Docs>> {
    let parts: Vec<Vec<(K, Vec<u32>)>> = docs
        .par_iter()
        .enumerate()
        .map(|(i, d)| if d.is_empty() { Ok(vec![]) } else { f(i, d) })
        .collect::<Result<_>>()?;
    let mut out: BTreeMap<K, Docs> = BTreeMap::new();
    for (i, part) in parts.into_iter().enumerate() {
        for (k, d) in part {
            match out.entry(k) {
                Entry::Occupied(mut e) => e.get_mut()[i] = d,
                Entry::Vacant(e) => {
                    spend(s, 1)?;
                    e.insert(vec![vec![]; s.segs.len()])[i] = d;
                }
            }
        }
    }
    Ok(out)
}

/// Groups one segment's documents by an integer key.
fn group(
    col: &Col,
    docs: &[u32],
    missing: Option<i64>,
    key: impl Fn(i64) -> i64,
) -> Vec<(i64, Vec<u32>)> {
    let mut m: HashMap<i64, Vec<u32>> = HashMap::new();
    let mut keys = Vec::new();
    // Neighbours usually share a key, so remember the last one.
    let mut last: Option<(i64, Vec<u32>)> = None;
    for &d in docs {
        keys.clear();
        col.ints(d, |v| keys.push(key(v)));
        if keys.is_empty() {
            keys.extend(missing.map(&key));
        }
        keys.sort_unstable();
        keys.dedup();
        for &k in &keys {
            match &mut last {
                Some((lk, v)) if *lk == k => v.push(d),
                _ => {
                    if let Some((lk, v)) = last.take() {
                        m.insert(lk, v);
                    }
                    let mut v = m.remove(&k).unwrap_or_default();
                    v.push(d);
                    last = Some((k, v));
                }
            }
        }
    }
    m.extend(last);
    m.into_iter().collect()
}

pub(crate) fn one(s: &Scope, a: &Agg, docs: &Docs) -> Result<Value> {
    match &a.kind {
        What::Terms {
            field,
            size,
            order,
            min,
            missing,
            include,
            exclude,
            format: _,
        } if field == "_index" => {
            if min.max(&1) != &1 || missing.is_some() || include.is_some() || exclude.is_some() {
                return Err(Error::unsupported("options of [terms] on [_index]"));
            }
            index_terms(s, a, docs, *size, order)
        }
        What::Terms {
            field,
            size,
            order,
            min,
            missing,
            include,
            exclude,
            format,
        } => terms(
            s,
            a,
            docs,
            field,
            *size,
            order,
            *min,
            missing.as_ref(),
            include.as_ref(),
            exclude.as_ref(),
            format.as_deref(),
        ),
        What::DateHist {
            field,
            step,
            tz,
            offset,
            format,
            min,
            bounds,
            keyed,
            desc,
            missing,
        } => {
            let d = s.quantity(field)?;
            let fmt = format.clone().unwrap_or_else(|| {
                d.as_ref()
                    .map_or(dates::DEFAULT_FORMAT.into(), |d| d.format.clone())
            });
            let miss = match missing {
                None => None,
                Some(v) => Some(dates::math(&plain(v), &fmt, tz, s.now, false)?),
            };
            let floor = |ms: i64| round_date(ms - offset, *step, tz) + offset;
            let parts = match &d {
                None => BTreeMap::new(),
                Some(d) => split(s, docs, |i, docs| {
                    Ok(group(&s.col(i, field, d)?, docs, miss, floor))
                })?,
            };
            let rows = date_rows(
                s,
                parts,
                total,
                || vec![vec![]; docs.len()],
                |n| spend(s, n),
                *min,
                bounds.as_ref(),
                *step,
                tz,
                *offset,
                &fmt,
                desc.as_ref(),
            )?;
            let list = rows
                .into_iter()
                .map(|(k, d)| {
                    let name = dates::format(k, &fmt, tz);
                    let mut b = Map::new();
                    b.insert("key_as_string".into(), json!(name));
                    b.insert("key".into(), json!(k));
                    Ok((name, bucket(s, a, b, &d)?))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(keyed_or_list(list, *keyed))
        }
        What::Hist {
            field,
            interval,
            offset,
            min,
            bounds,
            keyed,
        } => {
            let d = s.quantity(field)?;
            let floor = |v: f64| ((v - offset) / interval).floor() as i64;
            let mut parts = match &d {
                None => BTreeMap::new(),
                Some(d) => split(s, docs, |i, docs| {
                    let col = s.col(i, field, d)?;
                    let mut m: HashMap<i64, Vec<u32>> = HashMap::new();
                    for &doc in docs {
                        col.numbers(doc, |v| {
                            let e = m.entry(floor(v)).or_default();
                            if e.last() != Some(&doc) {
                                e.push(doc);
                            }
                        });
                    }
                    Ok(m.into_iter().collect())
                })?,
            };
            parts.retain(|_, d| total(d) >= *min);
            if *min == 0 {
                let mut lo = parts.keys().next().copied();
                let mut hi = parts.keys().next_back().copied();
                if let Some((a, b)) = bounds {
                    lo = Some(lo.unwrap_or(i64::MAX).min(floor(*a)));
                    hi = Some(hi.unwrap_or(i64::MIN).max(floor(*b)));
                }
                if let (Some(lo), Some(hi)) = (lo, hi) {
                    for k in lo..=hi {
                        if let Entry::Vacant(e) = parts.entry(k) {
                            spend(s, 1)?;
                            e.insert(vec![vec![]; docs.len()]);
                        }
                    }
                }
            }
            let list = parts
                .into_iter()
                .map(|(k, d)| {
                    let key = k as f64 * interval + offset;
                    let mut b = Map::new();
                    b.insert("key".into(), json!(key));
                    Ok((java_double(key), bucket(s, a, b, &d)?))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(keyed_or_list(list, *keyed))
        }
        What::Filter(q) => {
            spend(s, 1)?;
            let d = s.narrow(q, docs)?;
            bucket(s, a, Map::new(), &d)
        }
        What::Filters { list, other } => {
            spend(s, list.len() + usize::from(other.is_some()))?;
            let mut rows = Vec::new();
            let mut left: Vec<HashSet<u32>> = if other.is_some() {
                docs.iter().map(|d| d.iter().copied().collect()).collect()
            } else {
                vec![]
            };
            for (k, q) in list {
                let d = s.narrow(q, docs)?;
                for (l, d) in left.iter_mut().zip(&d) {
                    d.iter().for_each(|x| {
                        l.remove(x);
                    });
                }
                rows.push((k.clone(), bucket(s, a, Map::new(), &d)?));
            }
            if let Some(k) = other {
                let d: Docs = left
                    .into_iter()
                    .map(|l| {
                        let mut v: Vec<u32> = l.into_iter().collect();
                        v.sort_unstable();
                        v
                    })
                    .collect();
                let named = list.iter().any(|(k, _)| k.is_some());
                rows.push((named.then(|| k.clone()), bucket(s, a, Map::new(), &d)?));
            }
            if rows.iter().any(|(k, _)| k.is_some()) {
                let m: Map<String, Value> = rows
                    .into_iter()
                    .map(|(k, v)| (k.unwrap_or_default(), v))
                    .collect();
                Ok(json!({ "buckets": m }))
            } else {
                Ok(json!({"buckets": rows.into_iter().map(|r| r.1).collect::<Vec<_>>()}))
            }
        }
        What::Range {
            field,
            ranges,
            keyed,
            date,
            format,
            tz,
        } => {
            let d = s.quantity(field)?;
            spend(s, ranges.len())?;
            let is_date = *date || d.as_ref().is_some_and(|d| d.kind == Kind::Date);
            let fmt = format.clone().unwrap_or_else(|| {
                d.as_ref()
                    .map_or(dates::DEFAULT_FORMAT.into(), |d| d.format.clone())
            });
            let mut rows = Vec::new();
            for (key, from, to) in ranges {
                let end = |v: &Option<Value>| -> Result<Option<f64>> {
                    match v {
                        None => Ok(None),
                        Some(v) if is_date => {
                            Ok(Some(dates::math(&plain(v), &fmt, tz, s.now, false)? as f64))
                        }
                        Some(v) => float_of(v)
                            .map(Some)
                            .ok_or_else(|| Error::parsing("bad end of a range")),
                    }
                };
                let (lo, hi) = (end(from)?, end(to)?);
                let part = match &d {
                    None => vec![vec![]; docs.len()],
                    Some(d) => keep(s, docs, field, d, |v| {
                        lo.is_none_or(|x| v >= x) && hi.is_none_or(|x| v < x)
                    })?,
                };
                let show = |v: Option<f64>| match v {
                    None => "*".to_string(),
                    Some(v) if is_date => dates::format(v as i64, &fmt, tz),
                    Some(v) => java_double(v),
                };
                let name = key
                    .clone()
                    .unwrap_or_else(|| format!("{}-{}", show(lo), show(hi)));
                let mut b = Map::new();
                if !keyed {
                    b.insert("key".into(), json!(name));
                }
                for (k, v) in [("from", lo), ("to", hi)] {
                    if let Some(x) = v {
                        b.insert(k.into(), json!(x));
                        if is_date {
                            b.insert(format!("{k}_as_string"), json!(show(v)));
                        }
                    }
                }
                rows.push((lo, hi, name, bucket(s, a, b, &part)?));
            }
            rows.sort_by(|a, b| {
                let k = |v: Option<f64>, none| v.unwrap_or(none);
                cmp_f64(k(a.0, f64::NEG_INFINITY), k(b.0, f64::NEG_INFINITY))
                    .then(cmp_f64(k(a.1, f64::INFINITY), k(b.1, f64::INFINITY)))
            });
            Ok(keyed_or_list(
                rows.into_iter().map(|r| (r.2, r.3)).collect(),
                *keyed,
            ))
        }
        What::Missing(field) => {
            spend(s, 1)?;
            let part = match s.field(field)? {
                None => docs.clone(),
                Some(d) => docs
                    .par_iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let c = s.col(i, field, &d)?;
                        Ok(v.iter().copied().filter(|d| !c.has(*d)).collect())
                    })
                    .collect::<Result<_>>()?,
            };
            bucket(s, a, Map::new(), &part)
        }
        What::Metric { op, field, missing } => metric(s, docs, *op, field, *missing),
        What::Percentiles {
            field,
            percents,
            keyed,
        } => {
            let mut v = numbers(s, docs, field, None)?;
            v.par_sort_unstable_by(|a, b| cmp_f64(*a, *b));
            let at = |p: f64| -> Value {
                if v.is_empty() {
                    return Value::Null;
                }
                let r = p / 100.0 * (v.len() - 1) as f64;
                let (lo, hi) = (v[r.floor() as usize], v[r.ceil() as usize]);
                json!(lo + (hi - lo) * r.fract())
            };
            Ok(if *keyed {
                json!({"values": percents.iter().map(|p| (java_double(*p), at(*p))).collect::<Map<_, _>>()})
            } else {
                json!({"values": percents.iter().map(|p| json!({"key": p, "value": at(*p)})).collect::<Vec<_>>()})
            })
        }
        What::TopHits {
            fetch,
            sort,
            from,
            size,
        } => {
            let hits = s.top(docs, None, sort, None, from + size)?;
            let total = total(docs);
            let max = hits.max_score;
            let list = hits
                .hits
                .iter()
                .skip(*from)
                .map(|h| s.fetch(h, fetch, !sort.is_empty()))
                .collect::<Result<Vec<_>>>()?;
            Ok(
                json!({"hits": {"total": {"value": total, "relation": "eq"}, "max_score": max, "hits": list}}),
            )
        }
        What::GeoGrid {
            field,
            precision,
            size,
        } => {
            let parts = match geo(s, field)? {
                None => BTreeMap::new(),
                Some(d) => split(s, docs, |i, docs| {
                    let mut m: HashMap<String, Vec<u32>> = HashMap::new();
                    for (doc, lat, lon) in points(s, i, field, &d, docs)? {
                        let v = m.entry(geohash(lat, lon, *precision)).or_default();
                        if v.last() != Some(&doc) {
                            v.push(doc);
                        }
                    }
                    Ok(m.into_iter().collect())
                })?,
            };
            let mut rows: Vec<(String, Docs)> = parts.into_iter().collect();
            rows.sort_by_key(|(_, d)| std::cmp::Reverse(total(d)));
            rows.truncate(*size);
            let list = rows
                .into_iter()
                .map(|(k, d)| {
                    let mut b = Map::new();
                    b.insert("key".into(), json!(k));
                    bucket(s, a, b, &d)
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(json!({ "buckets": list }))
        }
        What::GeoCentroid(field) => {
            let (mut n, mut lat, mut lon) = (0u64, 0.0, 0.0);
            if let Some(d) = geo(s, field)? {
                for (i, docs) in docs.iter().enumerate() {
                    for (_, a, b) in points(s, i, field, &d, docs)? {
                        (n, lat, lon) = (n + 1, lat + a, lon + b);
                    }
                }
            }
            Ok(if n == 0 {
                json!({"count": 0})
            } else {
                json!({"location": {"lat": lat / n as f64, "lon": lon / n as f64}, "count": n})
            })
        }
    }
}

/// The buckets of a `date_histogram` in the order they are shown: those with
/// enough documents, and the empty ones between them if asked for.
#[allow(clippy::too_many_arguments)]
pub(crate) fn date_rows<T>(
    s: &Scope,
    mut parts: BTreeMap<i64, T>,
    total: impl Fn(&T) -> u64,
    empty: impl Fn() -> T,
    spend: impl Fn(usize) -> Result<()>,
    min: u64,
    bounds: Option<&(Value, Value)>,
    step: Step,
    tz: &TimeZone,
    offset: i64,
    fmt: &str,
    desc: Option<&(By, bool)>,
) -> Result<Vec<(i64, T)>> {
    let floor = |ms: i64| round_date(ms - offset, step, tz) + offset;
    parts.retain(|_, d| total(d) >= min);
    if min == 0 {
        let mut lo = parts.keys().next().copied();
        let mut hi = parts.keys().next_back().copied();
        if let Some((a, b)) = bounds {
            let at = |v: &Value| dates::math(&plain(v), fmt, tz, s.now, false);
            lo = Some(lo.unwrap_or(i64::MAX).min(floor(at(a)?)));
            hi = Some(hi.unwrap_or(i64::MIN).max(floor(at(b)?)));
        }
        if let (Some(mut k), Some(hi)) = (lo, hi) {
            while k <= hi {
                if let Entry::Vacant(e) = parts.entry(k) {
                    spend(1)?;
                    e.insert(empty());
                }
                let next = match step {
                    Step::Fixed(i) => k.checked_add(i),
                    Step::Calendar(u) => dates::next(k - offset, u, tz).map(|x| x + offset),
                };
                match next {
                    Some(n) if n > k => k = n,
                    _ => break,
                }
            }
        }
    }
    let mut rows: Vec<(i64, T)> = parts.into_iter().collect();
    match desc {
        Some((By::Key, true)) => rows.reverse(),
        Some((By::Count, desc)) => rows.sort_by(|a, b| {
            let o = total(&a.1).cmp(&total(&b.1));
            if *desc { o.reverse() } else { o }
        }),
        Some((By::Sub(..), _)) => {
            return Err(Error::unsupported(
                "ordering [date_histogram] by a sub-aggregation",
            ));
        }
        _ => {}
    }
    Ok(rows)
}

/// The key of a `terms` bucket as it is shown.
pub(crate) fn term_head(k: &Key, kind: Kind, fmt: &str) -> Map<String, Value> {
    let mut b = Map::new();
    let key = match k {
        Key::I(v) if kind == Kind::Template => json!(templates::show(*v)),
        Key::I(v) => json!(v),
        Key::F(v) => json!(key_f(*v)),
        Key::S(v) => json!(v),
    };
    b.insert("key".into(), key);
    if let Key::I(v) = k {
        let text = match kind {
            Kind::Bool => Some(if *v == 1 {
                "true".into()
            } else {
                "false".into()
            }),
            Kind::Date => Some(dates::format(*v, fmt, &TimeZone::UTC)),
            _ => None,
        };
        b.extend(text.map(|t: String| ("key_as_string".to_string(), json!(t))));
    }
    b
}

fn plain(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), Into::into)
}

/// A double the way Java prints it: `10.0`, `0.5`.
fn java_double(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e7 {
        format!("{v:.1}")
    } else {
        v.to_string()
    }
}

pub(crate) fn keyed_or_list(rows: Vec<(String, Value)>, keyed: bool) -> Value {
    // Moved, not given to `json!`, which would copy every bucket.
    let v = if keyed {
        Value::Object(rows.into_iter().collect())
    } else {
        Value::Array(rows.into_iter().map(|r| r.1).collect())
    };
    Value::Object(Map::from_iter([("buckets".to_string(), v)]))
}

pub(crate) fn round_date(ms: i64, step: Step, tz: &TimeZone) -> i64 {
    match step {
        Step::Calendar(u) => dates::floor(ms, u, tz).unwrap_or(ms),
        Step::Fixed(i) => {
            let off = if *tz == TimeZone::UTC {
                0
            } else {
                jiff::Timestamp::from_millisecond(ms)
                    .map_or(0, |t| i64::from(tz.to_offset(t).seconds()) * 1000)
            };
            (ms + off).div_euclid(i) * i - off
        }
    }
}

fn keep(
    s: &Scope,
    docs: &Docs,
    field: &str,
    d: &FieldDef,
    f: impl Fn(f64) -> bool + Sync,
) -> Result<Docs> {
    docs.par_iter()
        .enumerate()
        .map(|(i, v)| {
            let c = s.col(i, field, d)?;
            Ok(v.iter()
                .copied()
                .filter(|doc| {
                    let mut any = false;
                    c.numbers(*doc, |v| any |= f(v));
                    any
                })
                .collect())
        })
        .collect()
}

fn numbers(s: &Scope, docs: &Docs, field: &str, missing: Option<f64>) -> Result<Vec<f64>> {
    let Some(d) = s.field(field)? else {
        return Ok(missing.map_or(vec![], |m| vec![m; total(docs) as usize]));
    };
    if matches!(
        d.kind,
        Kind::Keyword | Kind::Ip | Kind::GeoPoint | Kind::Template
    ) {
        return Err(Error::illegal(format!(
            "Field [{field}] of type [{}] is not supported for this aggregation",
            d.ty
        )));
    }
    let parts: Vec<Vec<f64>> = docs
        .par_iter()
        .enumerate()
        .map(|(i, v)| {
            let c = s.col(i, field, &d)?;
            let mut out = Vec::with_capacity(v.len());
            for doc in v {
                let n = out.len();
                c.numbers(*doc, |x| out.push(x));
                if out.len() == n {
                    out.extend(missing);
                }
            }
            Ok(out)
        })
        .collect::<Result<_>>()?;
    Ok(parts.concat())
}

fn metric(s: &Scope, docs: &Docs, op: Op, field: &str, missing: Option<f64>) -> Result<Value> {
    let d = s.field(field)?;
    if op == Op::Cardinality {
        let n = d.map_or(Ok(0), |d| {
            Ok::<_, Error>(count_keys(s, docs, field, &d)?.len())
        })?;
        return Ok(json!({ "value": n }));
    }
    if op == Op::Count
        && let Some(d) = d
            .as_ref()
            .filter(|d| matches!(d.kind, Kind::Keyword | Kind::Ip))
    {
        let n = docs
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let Col::Str(c) = s.col(i, field, d)? else {
                    return Ok(0);
                };
                Ok(v.iter()
                    .map(|d| c.term_ords(*d).count() as u64)
                    .sum::<u64>())
            })
            .collect::<Result<Vec<_>>>()?;
        return Ok(json!({"value": n.iter().sum::<u64>()}));
    }
    let v = numbers(s, docs, field, missing)?;
    let n = v.len() as f64;
    let sum: f64 = v.iter().sum();
    let min = v.iter().copied().fold(f64::INFINITY, f64::min);
    let max = v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let some = |x: f64| if v.is_empty() { Value::Null } else { json!(x) };
    let date = d.as_ref().filter(|d| d.kind == Kind::Date && !v.is_empty());
    let show = |x: f64| date.map(|d| dates::format(x as i64, &d.format, &TimeZone::UTC));
    let single = |x: f64, dated: bool| {
        let mut r = json!({"value": some(x)});
        if let (true, Some(t)) = (dated, show(x)) {
            r["value_as_string"] = json!(t);
        }
        r
    };
    Ok(match op {
        Op::Min => single(min, true),
        Op::Max => single(max, true),
        Op::Avg => single(sum / n, true),
        Op::Sum => json!({ "value": sum }),
        Op::Count => json!({"value": v.len()}),
        _ => {
            let mut r = json!({"count": v.len(), "min": some(min), "max": some(max), "avg": some(sum / n), "sum": sum});
            if op == Op::ExtendedStats {
                let sq: f64 = v.iter().map(|x| x * x).sum();
                let var = (sq - sum * sum / n) / n;
                r["sum_of_squares"] = some(sq);
                r["variance"] = some(var);
                r["std_deviation"] = some(var.max(0.0).sqrt());
            }
            r
        }
    })
}

/// How many of the documents hold each value of a field.
fn count_keys(s: &Scope, docs: &Docs, field: &str, d: &FieldDef) -> Result<HashMap<Key, u64>> {
    let parts: Vec<Vec<(Key, u64)>> = docs
        .par_iter()
        .enumerate()
        .filter(|(_, v)| !v.is_empty())
        .map(|(i, v)| match s.col(i, field, d)? {
            Col::None => Ok(vec![]),
            Col::Str(c) => {
                let n = c.dictionary().num_terms();
                let mut counts = vec![0u32; n];
                let single = !matches!(
                    c.ords().get_cardinality(),
                    tantivy::columnar::Cardinality::Multivalued
                );
                let mut seen: Vec<u64> = Vec::new();
                for doc in v {
                    if single {
                        c.term_ords(*doc).for_each(|o| counts[o as usize] += 1);
                    } else {
                        seen.clear();
                        seen.extend(c.term_ords(*doc));
                        seen.sort_unstable();
                        seen.dedup();
                        seen.iter().for_each(|o| counts[*o as usize] += 1);
                    }
                }
                let ords: Vec<u64> = (0..n as u64).filter(|o| counts[*o as usize] > 0).collect();
                Ok(names(&c, &ords)?
                    .into_iter()
                    .zip(&ords)
                    .map(|(t, o)| (Key::S(t), u64::from(counts[*o as usize])))
                    .collect())
            }
            c => {
                let mut m: HashMap<Key, u64> = HashMap::new();
                let mut keys = Vec::new();
                for doc in v {
                    keys.clear();
                    if d.kind == Kind::Float {
                        c.numbers(*doc, |x| keys.push(f_key(x)))
                    } else {
                        c.ints(*doc, |x| keys.push(Key::I(x)))
                    }
                    keys.sort_unstable();
                    keys.dedup();
                    for k in keys.drain(..) {
                        *m.entry(k).or_default() += 1;
                    }
                }
                Ok(m.into_iter().collect())
            }
        })
        .collect::<Result<_>>()?;
    let mut out: HashMap<Key, u64> = HashMap::new();
    for p in parts {
        for (k, n) in p {
            *out.entry(k).or_default() += n;
        }
    }
    Ok(out)
}

/// The strings behind sorted ordinals.
pub fn names(c: &tantivy::columnar::StrColumn, ords: &[u64]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(ords.len());
    let ok = c.dictionary().sorted_ords_to_term_cb(ords, |b| {
        out.push(String::from_utf8_lossy(b).into_owned());
    })?;
    if !ok || out.len() != ords.len() {
        return Err(Error::internal(
            "a column refers to a value it does not have",
        ));
    }
    Ok(out)
}

/// `terms` on `_index`: one bucket per index with a match.
fn index_terms(
    s: &Scope,
    a: &Agg,
    docs: &Docs,
    size: usize,
    order: &[(By, bool)],
) -> Result<Value> {
    let mut rows: Vec<(&str, u64, usize)> = Vec::new();
    for (t, target) in s.targets.iter().enumerate() {
        let n = s.segs.iter().zip(docs).filter(|(g, _)| g.0 == t);
        let n: u64 = n.map(|(_, d)| d.len() as u64).sum();
        if n > 0 {
            rows.push((&target.name, n, t));
        }
    }
    if order.iter().any(|o| matches!(o.0, By::Sub(..))) {
        return Err(Error::unsupported("ordering [_index] by a sub-aggregation"));
    }
    rows.sort_by(|x, y| {
        let cmp = |(by, desc): &(By, bool)| {
            let o = if *by == By::Count {
                x.1.cmp(&y.1)
            } else {
                x.0.cmp(y.0)
            };
            if *desc { o.reverse() } else { o }
        };
        order
            .iter()
            .map(cmp)
            .find(|o| *o != Ordering::Equal)
            .unwrap_or(Ordering::Equal)
    });
    let other: u64 = rows.iter().skip(size).map(|r| r.1).sum();
    rows.truncate(size);
    spend(s, rows.len())?;
    let list = rows
        .iter()
        .map(|(name, _, t)| {
            let part: Docs = s
                .segs
                .iter()
                .zip(docs)
                .map(|(g, d)| if g.0 == *t { d.clone() } else { vec![] })
                .collect();
            bucket(s, a, Map::from_iter([("key".into(), json!(name))]), &part)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(terms_answer(other, list))
}

#[allow(clippy::too_many_arguments)]
fn terms(
    s: &Scope,
    a: &Agg,
    docs: &Docs,
    field: &str,
    size: usize,
    order: &[(By, bool)],
    min: u64,
    missing: Option<&Value>,
    include: Option<&Pick>,
    exclude: Option<&Pick>,
    format: Option<&str>,
) -> Result<Value> {
    let d = s.field(field)?;
    let mut counts = match &d {
        None => HashMap::new(),
        Some(d) => count_keys(s, docs, field, d)?,
    };
    let kind = d.as_ref().map_or(Kind::Keyword, |d| d.kind);
    let fmt = format.map_or_else(
        || d.as_ref().map_or(String::new(), |d| d.format.clone()),
        Into::into,
    );
    let show = |k: &Key| match k {
        Key::S(s) => s.clone(),
        Key::I(i) if kind == Kind::Template => templates::show(*i),
        Key::I(i) => i.to_string(),
        Key::F(b) => java_double(key_f(*b)),
    };
    let missing_key = match missing {
        None => None,
        Some(v) => Some(match kind {
            Kind::Keyword | Kind::Ip => Key::S(plain(v)),
            Kind::Float => f_key(float_of(v).ok_or_else(|| Error::parsing("bad [missing]"))?),
            Kind::Date => Key::I(dates::math(&plain(v), &fmt, &TimeZone::UTC, s.now, false)?),
            Kind::Template => {
                Key::I(templates::read(v).ok_or_else(|| Error::parsing("bad [missing]"))?)
            }
            _ => Key::I(
                int_of(v)
                    .or(bool_of(v).map(i64::from))
                    .ok_or_else(|| Error::parsing("bad [missing]"))?,
            ),
        }),
    };
    let mut without: Docs = Vec::new();
    if let Some(k) = &missing_key {
        without = match &d {
            None => docs.clone(),
            Some(d) => docs
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let c = s.col(i, field, d)?;
                    Ok(v.iter().copied().filter(|x| !c.has(*x)).collect())
                })
                .collect::<Result<_>>()?,
        };
        let n = total(&without);
        if n > 0 {
            *counts.entry(k.clone()).or_default() += n;
        }
    }
    if min == 0 {
        return Err(Error::unsupported("[min_doc_count] of 0 in [terms]"));
    }
    if include.is_some() || exclude.is_some() {
        counts.retain(|k, _| {
            let t = show(k);
            include.is_none_or(|p| p.has(&t)) && !exclude.is_some_and(|p| p.has(&t))
        });
    }
    let sum: u64 = counts.values().sum();
    let mut rows: Vec<(Key, u64)> = counts.into_iter().filter(|(_, n)| *n >= min).collect();

    // Which documents hold each of the given keys.
    let gather = |rows: &[(Key, u64)]| -> Result<Vec<Docs>> {
        let index: HashMap<&Key, usize> =
            rows.iter().enumerate().map(|(i, (k, _))| (k, i)).collect();
        let mut out: Vec<Docs> = vec![vec![vec![]; docs.len()]; rows.len()];
        if let Some(d) = &d {
            let parts: Vec<Vec<Vec<u32>>> = docs
                .par_iter()
                .enumerate()
                .map(|(i, v)| {
                    let mut per = vec![Vec::new(); rows.len()];
                    if v.is_empty() {
                        return Ok(per);
                    }
                    let mut put = |b: usize, doc: u32| {
                        if per[b].last() != Some(&doc) {
                            per[b].push(doc);
                        }
                    };
                    match s.col(i, field, d)? {
                        Col::None => {}
                        Col::Str(c) => {
                            let mut to = vec![usize::MAX; c.dictionary().num_terms()];
                            for (k, b) in &index {
                                if let Key::S(t) = k
                                    && let Some(o) = c.dictionary().term_ord(t.as_bytes())?
                                {
                                    to[o as usize] = *b;
                                }
                            }
                            for doc in v {
                                for o in c.term_ords(*doc) {
                                    if to[o as usize] != usize::MAX {
                                        put(to[o as usize], *doc);
                                    }
                                }
                            }
                        }
                        c => {
                            for doc in v {
                                let mut f = |k: Key| {
                                    if let Some(b) = index.get(&k) {
                                        put(*b, *doc);
                                    }
                                };
                                if kind == Kind::Float {
                                    c.numbers(*doc, |x| f(f_key(x)))
                                } else {
                                    c.ints(*doc, |x| f(Key::I(x)))
                                }
                            }
                        }
                    }
                    Ok(per)
                })
                .collect::<Result<_>>()?;
            for (i, per) in parts.into_iter().enumerate() {
                for (b, v) in per.into_iter().enumerate() {
                    out[b][i] = v;
                }
            }
        }
        if let Some(b) = missing_key.as_ref().and_then(|k| index.get(k)) {
            for (o, w) in out[*b].iter_mut().zip(&without) {
                if !w.is_empty() {
                    o.extend(w);
                    o.sort_unstable();
                }
            }
        }
        Ok(out)
    };

    // Ordering by a sub-aggregation needs its value for every bucket.
    let mut by_sub: Vec<HashMap<Key, f64>> = Vec::new();
    for (by, desc) in order {
        let By::Sub(name, part) = by else {
            by_sub.push(HashMap::new());
            continue;
        };
        let Some((_, sub)) = a.subs.iter().find(|(n, _)| n == name) else {
            return Err(Error::new(
                400,
                "aggregation_execution_exception",
                format!("Invalid aggregation order path [{name}]. Unknown aggregation [{name}]"),
            ));
        };
        // Every distinct value becomes a bucket here, not only the ones shown.
        spend(s, rows.len())?;
        let all = gather(&rows)?;
        let worst = if *desc {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
        let m = rows
            .iter()
            .zip(&all)
            .map(|((k, _), d)| {
                let r = one(s, sub, d)?;
                let x = match r.get(part) {
                    Some(Value::Null) => worst,
                    Some(v) => float_of(v).ok_or_else(|| {
                        Error::illegal(format!("cannot order by [{name}.{part}]"))
                    })?,
                    None => return Err(Error::illegal(format!("cannot order by [{name}.{part}]"))),
                };
                Ok((k.clone(), x))
            })
            .collect::<Result<_>>()?;
        by_sub.push(m);
    }
    rows.sort_by(|x, y| {
        for ((by, desc), m) in order.iter().zip(&by_sub) {
            let o = match by {
                By::Count => x.1.cmp(&y.1),
                By::Key => match (&x.0, &y.0) {
                    (Key::I(a), Key::I(b)) if kind == Kind::Template => {
                        (*a as u64).cmp(&(*b as u64))
                    }
                    (a, b) => a.cmp(b),
                },
                By::Sub(..) => cmp_f64(m[&x.0], m[&y.0]),
            };
            let o = if *desc { o.reverse() } else { o };
            if o != Ordering::Equal {
                return o;
            }
        }
        Ordering::Equal
    });
    rows.truncate(size);
    spend(s, rows.len())?;
    let shown: u64 = rows.iter().map(|r| r.1).sum();
    let parts = if a.subs.is_empty() {
        vec![]
    } else {
        gather(&rows)?
    };
    let list = rows
        .iter()
        .enumerate()
        .map(|(i, (k, n))| {
            let mut b = term_head(k, kind, &fmt);
            b.insert("doc_count".into(), json!(n));
            if let Some(d) = parts.get(i) {
                b.extend(listed(s, &a.subs, d)?);
            }
            Ok(Value::Object(b))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(terms_answer(sum - shown, list))
}

pub(crate) fn terms_answer(other: u64, buckets: Vec<Value>) -> Value {
    let mut v = json!({"doc_count_error_upper_bound": 0, "sum_other_doc_count": other});
    v["buckets"] = Value::Array(buckets);
    v
}

fn geo(s: &Scope, field: &str) -> Result<Option<FieldDef>> {
    let d = s.field_raw(field);
    if let Some(d) = d.as_ref().filter(|d| d.kind != Kind::GeoPoint) {
        return Err(Error::illegal(format!(
            "Field [{field}] of type [{}] is not supported for this aggregation",
            d.ty
        )));
    }
    if let Some(d) = &d {
        usable(field, d)?;
    }
    Ok(d)
}

fn points(
    s: &Scope,
    i: usize,
    field: &str,
    d: &FieldDef,
    docs: &[u32],
) -> Result<Vec<(u32, f64, f64)>> {
    let (a, b) = (
        s.col(i, &format!("{field}@lat"), d)?,
        s.col(i, &format!("{field}@lon"), d)?,
    );
    let mut out = Vec::new();
    for &doc in docs {
        let (mut x, mut y) = (Vec::new(), Vec::new());
        a.numbers(doc, |v| x.push(v));
        b.numbers(doc, |v| y.push(v));
        out.extend(x.into_iter().zip(y).map(|(a, b)| (doc, a, b)));
    }
    Ok(out)
}

fn geohash(lat: f64, lon: f64, n: usize) -> String {
    const ABC: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";
    let (mut la, mut lo) = ((-90.0, 90.0), (-180.0, 180.0));
    let mut out = String::new();
    let mut even = true;
    for _ in 0..n {
        let mut c = 0usize;
        for _ in 0..5 {
            let (r, v) = if even { (&mut lo, lon) } else { (&mut la, lat) };
            let mid = (r.0 + r.1) / 2.0;
            c <<= 1;
            if v >= mid {
                c |= 1;
                r.0 = mid;
            } else {
                r.1 = mid;
            }
            even = !even;
        }
        out.push(ABC[c] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_keys_sort_as_numbers() {
        let mut v = [1.5, -2.0, 0.0, 1e9, -0.5];
        let mut k: Vec<Key> = v.iter().map(|f| f_key(*f)).collect();
        k.sort();
        v.sort_by(f64::total_cmp);
        let back: Vec<f64> = k
            .iter()
            .map(|k| if let Key::F(b) = k { key_f(*b) } else { 0.0 })
            .collect();
        assert_eq!(back, v);
    }

    #[test]
    fn hashes_and_doubles() {
        assert_eq!(geohash(57.64911, 10.40744, 11), "u4pruydqqvj");
        assert_eq!(
            (java_double(10.0), java_double(0.25)),
            ("10.0".into(), "0.25".into())
        );
    }

    #[test]
    fn unknown_things_are_refused() {
        for a in [
            json!({"a": {"significant_terms": {"field": "x"}}}),
            json!({"a": {"terms": {"field": "x", "script": "1"}}}),
            json!({"a": {"avg_bucket": {"buckets_path": "x"}}}),
        ] {
            assert_eq!(
                parse(&a, 0).err().unwrap().kind,
                "unsupported_operation_exception"
            );
        }
        assert!(
            parse(
                &json!({"a": {"max": {"field": "x"}, "min": {"field": "x"}}}),
                0
            )
            .is_err()
        );
        assert!(parse(&json!({"a": {"terms": {}}}), 0).is_err());
        assert!(
            parse(
                &json!({"a": {"max": {"field": "x"}, "aggs": {"b": {"max": {"field": "y"}}}}}),
                0
            )
            .is_err()
        );
    }
}
