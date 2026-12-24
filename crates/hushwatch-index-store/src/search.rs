//! Runs a search over one or more indices.

use crate::aggs::{self, Docs};
use crate::bits::Bits;
use crate::column::{Col, usable};
use crate::dates;
use crate::error::{Error, Result};
use crate::eval::{Ctx, Seg, cmp_f64, marker, scoring_adds_nothing};
use crate::highlight;
use crate::index::{Fields, Idx, id_of, source_of};
use crate::mapping::{FieldDef, Kind, Mapping, Parsed, Val, bool_of, glob, int_of};
use crate::query::{self, Q};
use crate::source;
use crate::templates;
use jiff::tz::TimeZone;
use rayon::prelude::*;
use serde_json::{Map, Value, json};
use std::cell::OnceCell;
use std::cmp::Ordering;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use tantivy::columnar::{Cardinality, Column, ColumnIndex};
use tantivy::{Searcher, TantivyDocument};

/// An index as it was when the search began.
pub struct Target {
    pub name: String,
    pub mapping: Arc<Mapping>,
    pub searcher: Searcher,
    pub fields: Fields,
    pub default_fields: Arc<Vec<String>>,
    /// Added by the alias the index was reached through.
    pub filter: Option<Q>,
}

impl Target {
    pub fn new(idx: &Idx, filter: Option<Q>) -> Target {
        Target {
            name: idx.name(),
            mapping: idx.mapping(),
            searcher: idx.searcher(),
            fields: idx.fields,
            default_fields: idx.default_fields(),
            filter,
        }
    }
}

/// Every segment of every index in one search.
pub struct Scope<'a> {
    pub targets: &'a [Target],
    /// Index and segment number.
    pub segs: Vec<(usize, usize)>,
    pub now: i64,
    /// Buckets made for this response so far.
    pub buckets: AtomicUsize,
}

#[derive(Clone, Debug, PartialEq)]
pub enum SortKey {
    Score,
    Doc,
    Field(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct SortBy {
    key: SortKey,
    desc: bool,
    missing_first: bool,
    /// `mode`: take the largest of several values.
    max: Option<bool>,
    unmapped_ok: bool,
    format: Option<String>,
}

pub fn parse_sort(v: &Value) -> Result<Vec<SortBy>> {
    let list = match v {
        Value::Array(a) => a.iter().collect(),
        v => vec![v],
    };
    let mut out = Vec::new();
    for v in list {
        match v {
            Value::String(s) => {
                let (f, dir) = s.split_once(':').unwrap_or((s, ""));
                out.push(sort_by(
                    f,
                    if dir.is_empty() { None } else { Some(dir) },
                    &Map::new(),
                )?);
            }
            Value::Object(o) => {
                for (f, p) in o {
                    let empty = Map::new();
                    let (dir, p) = match p {
                        Value::String(s) => (Some(s.as_str()), &empty),
                        Value::Object(p) => (p.get("order").and_then(Value::as_str), p),
                        _ => return Err(Error::parsing(format!("bad sort on [{f}]"))),
                    };
                    out.push(sort_by(f, dir, p)?);
                }
            }
            _ => return Err(Error::parsing("malformed sort format")),
        }
    }
    Ok(out)
}

fn sort_by(f: &str, dir: Option<&str>, p: &Map<String, Value>) -> Result<SortBy> {
    let known = [
        "order",
        "missing",
        "unmapped_type",
        "mode",
        "format",
        "ignore_unmapped",
        "numeric_type",
    ];
    if let Some(k) = p.keys().find(|k| !known.contains(&k.as_str())) {
        return Err(Error::unsupported(format!("[{k}] in [sort]")));
    }
    let key = match f {
        "_score" => SortKey::Score,
        "_doc" | "_shard_doc" => SortKey::Doc,
        "_id" | "_index" | "_script" | "_geo_distance" => {
            return Err(Error::unsupported(format!("sorting on [{f}]")));
        }
        f => SortKey::Field(f.into()),
    };
    let desc = match dir {
        None => key == SortKey::Score,
        Some("asc") => false,
        Some("desc") => true,
        Some(d) => return Err(Error::parsing(format!("unknown sort order [{d}]"))),
    };
    Ok(SortBy {
        key,
        desc,
        missing_first: match p.get("missing").map(|m| m.as_str().unwrap_or("?")) {
            None | Some("_last") => false,
            Some("_first") => true,
            Some(_) => return Err(Error::unsupported("[missing] with a value in [sort]")),
        },
        max: match p.get("mode").map(|m| m.as_str().unwrap_or("?")) {
            None => None,
            Some("min") => Some(false),
            Some("max") => Some(true),
            Some(_) => {
                return Err(Error::unsupported(
                    "[mode] other than min and max in [sort]",
                ));
            }
        },
        unmapped_ok: p.contains_key("unmapped_type")
            || p.get("ignore_unmapped") == Some(&json!(true)),
        format: p.get("format").and_then(Value::as_str).map(Into::into),
    })
}

/// A sort value, in the form it is compared across segments.
#[derive(Clone, Debug, PartialEq)]
enum Sv {
    Missing,
    Int(i64),
    Float(f64),
    Str(String),
}

pub struct Hit {
    seg: usize,
    doc: u32,
    score: Option<f32>,
    sort: Vec<Sv>,
    shown: Vec<Value>,
}

pub struct Top {
    pub hits: Vec<Hit>,
    pub max_score: Value,
}

/// What to return of each hit.
pub struct Fetch {
    source: SourceFilter,
    docvalues: Vec<(String, Option<String>)>,
    version: bool,
    seq: bool,
    highlight: Option<highlight::Options>,
    /// The query, for highlighting.
    pub query: Option<Q>,
}

enum SourceFilter {
    Off,
    On(Vec<String>, Vec<String>),
}

fn strings(v: &Value) -> Result<Vec<String>> {
    match v {
        Value::Null => Ok(vec![]),
        Value::String(s) => Ok(s
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()),
        Value::Array(a) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(Into::into)
                    .ok_or_else(|| Error::parsing("expected a list of strings"))
            })
            .collect(),
        _ => Err(Error::parsing("expected a list of strings")),
    }
}

impl Fetch {
    pub fn parse(o: &Map<String, Value>) -> Result<Fetch> {
        let source = match o.get("_source") {
            None => {
                // Asking for stored fields turns `_source` off.
                let stored = o
                    .get("stored_fields")
                    .map_or(Ok(vec!["_source".into()]), strings)?;
                if stored.iter().any(|s| s == "_source") {
                    SourceFilter::On(vec![], vec![])
                } else {
                    SourceFilter::Off
                }
            }
            Some(Value::Bool(false)) => SourceFilter::Off,
            Some(Value::Bool(true)) => SourceFilter::On(vec![], vec![]),
            Some(Value::Object(f)) => {
                let get =
                    |a: &str, b: &str| f.get(a).or_else(|| f.get(b)).map_or(Ok(vec![]), strings);
                SourceFilter::On(get("includes", "include")?, get("excludes", "exclude")?)
            }
            Some(v) => SourceFilter::On(strings(v)?, vec![]),
        };
        if o.get("script_fields")
            .is_some_and(|s| s.as_object().is_none_or(|m| !m.is_empty()))
        {
            return Err(Error::unsupported("[script_fields]"));
        }
        let mut docvalues = Vec::new();
        for k in ["docvalue_fields", "fields"] {
            for v in o.get(k).and_then(Value::as_array).into_iter().flatten() {
                let f = v
                    .as_str()
                    .or_else(|| v["field"].as_str())
                    .ok_or_else(|| Error::parsing(format!("bad [{k}]")))?;
                docvalues.push((f.to_string(), v["format"].as_str().map(Into::into)));
            }
        }
        let on = |k: &str| o.get(k).and_then(bool_of).unwrap_or(false);
        Ok(Fetch {
            source,
            docvalues,
            version: on("version"),
            seq: on("seq_no_primary_term"),
            highlight: o
                .get("highlight")
                .map(highlight::Options::parse)
                .transpose()?,
            query: None,
        })
    }
}

/// Keeps the parts of a document that the lists name.
pub fn filter_source(v: &Value, inc: &[String], exc: &[String]) -> Value {
    fn walk(
        o: &Map<String, Value>,
        at: &str,
        inc: &[String],
        exc: &[String],
    ) -> Map<String, Value> {
        let mut out = Map::new();
        for (k, v) in o {
            let path = if at.is_empty() {
                k.clone()
            } else {
                format!("{at}.{k}")
            };
            // A name also stands for everything below it.
            let hit = |l: &[String]| l.iter().any(|p| source::covers(p, &path));
            if hit(exc) {
                continue;
            }
            let whole = inc.is_empty() || hit(inc);
            let below = |v: &Value| -> Option<Value> {
                match v {
                    Value::Object(o) => {
                        let m = walk(o, &path, if whole { &[] } else { inc }, exc);
                        (whole || !m.is_empty()).then_some(Value::Object(m))
                    }
                    _ => whole.then(|| v.clone()),
                }
            };
            let kept = match v {
                Value::Array(a) if a.iter().any(Value::is_object) => {
                    let l: Vec<Value> = a.iter().filter_map(below).collect();
                    (whole || !l.is_empty()).then_some(Value::Array(l))
                }
                v => below(v),
            };
            if let Some(x) = kept {
                out.insert(k.clone(), x);
            }
        }
        out
    }
    match v {
        Value::Object(o) if !inc.is_empty() || !exc.is_empty() => {
            Value::Object(walk(o, "", inc, exc))
        }
        _ => v.clone(),
    }
}

impl<'a> Scope<'a> {
    pub fn new(targets: &'a [Target], now: i64) -> Scope<'a> {
        let segs = targets
            .iter()
            .enumerate()
            .flat_map(|(t, x)| (0..x.searcher.segment_readers().len()).map(move |s| (t, s)))
            .collect();
        Scope {
            targets,
            segs,
            now,
            buckets: AtomicUsize::new(0),
        }
    }

    pub(crate) fn seg(&self, i: usize) -> Seg<'a> {
        let (t, s) = self.segs[i];
        let t = &self.targets[t];
        Seg {
            ctx: self.ctx(t),
            searcher: &t.searcher,
            reader: t.searcher.segment_reader(s as u32),
        }
    }

    fn ctx(&self, t: &'a Target) -> Ctx<'a> {
        Ctx {
            index: &t.name,
            mapping: &t.mapping,
            fields: t.fields,
            default_fields: &t.default_fields,
            now: self.now,
        }
    }

    /// A query is refused if it makes no sense for an index, even when the
    /// index holds nothing yet.
    pub fn matches(&self, q: &Q) -> Result<Vec<Bits>> {
        (0..self.segs.len())
            .into_par_iter()
            .map(|i| {
                let s = self.seg(i);
                let mut b = s.matches(q)?;
                if let Some(f) = &self.targets[self.segs[i].0].filter {
                    b.and(&s.bits(f)?);
                }
                Ok(b)
            })
            .collect()
    }

    pub fn narrow(&self, q: &Q, docs: &Docs) -> Result<Docs> {
        docs.par_iter()
            .enumerate()
            .map(|(i, d)| {
                if d.is_empty() {
                    return Ok(vec![]);
                }
                let b = self.seg(i).bits(q)?;
                Ok(d.iter().copied().filter(|x| b.get(*x)).collect())
            })
            .collect()
    }

    /// A field's definition in the first index that has it.
    pub fn field_raw(&self, name: &str) -> Option<FieldDef> {
        self.targets
            .iter()
            .filter(|t| t.mapping.nested_root(name).is_none())
            .find_map(|t| t.mapping.field(name))
            .cloned()
    }

    /// The same, refused if it cannot be aggregated or sorted on.
    pub fn field(&self, name: &str) -> Result<Option<FieldDef>> {
        if name.starts_with('_') && self.field_raw(name).is_none() {
            return Err(Error::unsupported(format!(
                "aggregating or sorting on [{name}]"
            )));
        }
        let Some(d) = self.field_raw(name) else {
            return Ok(None);
        };
        for t in self.targets {
            if let Some(d) = t.mapping.field(name) {
                usable(name, d)?;
            }
        }
        Ok(Some(d))
    }

    /// The same for what counts with the values. A template number is not a
    /// quantity.
    pub fn quantity(&self, name: &str) -> Result<Option<FieldDef>> {
        let d = self.field(name)?;
        if d.as_ref().is_some_and(|d| d.kind == Kind::Template) {
            return Err(Error::illegal(format!(
                "[{name}] is a template number: it can be counted, grouped by and filtered by, not calculated with or sorted on"
            )));
        }
        Ok(d)
    }

    pub fn col(&self, i: usize, path: &str, d: &FieldDef) -> Result<Col> {
        let t = &self.targets[self.segs[i].0];
        let name = path
            .split('@')
            .next()
            .filter(|p| !p.is_empty())
            .unwrap_or(path);
        let stringy = |k: Kind| matches!(k, Kind::Keyword | Kind::Ip);
        match t.mapping.field(name) {
            None => Ok(Col::None),
            Some(own)
                if stringy(own.kind) != stringy(d.kind)
                    || (own.kind == Kind::Date) != (d.kind == Kind::Date) =>
            {
                Err(Error::illegal(format!(
                    "[{name}] is of type [{}] in one index and [{}] in another",
                    d.ty, own.ty
                )))
            }
            Some(own) => Col::open(self.seg(i).reader, path, own),
        }
    }

    /// The first `want` documents in sort order.
    pub fn top(
        &self,
        docs: &Docs,
        q: Option<&Q>,
        sort: &[SortBy],
        after: Option<&[Value]>,
        want: usize,
    ) -> Result<Top> {
        let by_score = [SortBy {
            key: SortKey::Score,
            desc: true,
            missing_first: false,
            max: None,
            unmapped_ok: true,
            format: None,
        }];
        let order = if sort.is_empty() { &by_score[..] } else { sort };
        let scoring = order.iter().any(|s| s.key == SortKey::Score);
        let scores = if scoring {
            Some(self.scores(q, docs)?)
        } else {
            None
        };
        let mut defs = Vec::new();
        for s in order {
            defs.push(match &s.key {
                SortKey::Field(f) => {
                    let d = self.quantity(f)?;
                    if d.is_none() && !s.unmapped_ok && !self.targets.is_empty() {
                        return Err(Error::new(
                            400,
                            "query_shard_exception",
                            format!("No mapping found for [{f}] in order to sort on"),
                        ));
                    }
                    d
                }
                _ => None,
            });
        }
        let after = after.map(|a| self.after(a, order, &defs)).transpose()?;
        let max_score = scores.as_ref().map_or(Value::Null, |s| {
            s.iter()
                .flatten()
                .copied()
                .fold(None, |m: Option<f32>, x| Some(m.map_or(x, |m| m.max(x))))
                .map_or(Value::Null, |m| json!(m))
        });
        let parts = self.best_of(
            docs,
            scores.as_deref(),
            order,
            &defs,
            after.as_deref(),
            want,
        )?;
        let mut hits: Vec<Hit> = parts.into_iter().flatten().collect();
        hits.sort_by(|a, b| {
            compare(order, &a.sort, &b.sort).then((a.seg, a.doc).cmp(&(b.seg, b.doc)))
        });
        hits.truncate(want);
        for h in &mut hits {
            h.shown = h
                .sort
                .iter()
                .zip(order)
                .zip(&defs)
                .map(|((v, s), d)| show(v, s, d.as_ref()))
                .collect();
        }
        Ok(Top { hits, max_score })
    }

    fn after(&self, a: &[Value], order: &[SortBy], defs: &[Option<FieldDef>]) -> Result<Vec<Sv>> {
        if a.len() != order.len() {
            return Err(Error::illegal(format!(
                "search_after has {} value(s) but sort has {}.",
                a.len(),
                order.len()
            )));
        }
        a.iter()
            .zip(order)
            .zip(defs)
            .map(|((v, s), d)| {
                let bad = || Error::parsing(format!("bad search_after value [{v}]"));
                Ok(match (&s.key, d.as_ref().map(|d| d.kind)) {
                    _ if v.is_null() => Sv::Missing,
                    (SortKey::Score, _) | (_, Some(Kind::Float)) => {
                        Sv::Float(v.as_f64().ok_or_else(bad)?)
                    }
                    (_, Some(Kind::Keyword | Kind::Ip)) => {
                        Sv::Str(v.as_str().ok_or_else(bad)?.into())
                    }
                    (_, Some(Kind::Date)) if v.is_string() => {
                        let f = s.format.as_deref().unwrap_or(dates::DEFAULT_FORMAT);
                        Sv::Int(dates::parse(
                            v.as_str().unwrap_or(""),
                            f,
                            &TimeZone::UTC,
                            false,
                        )?)
                    }
                    (_, None) if s.key != SortKey::Doc => Sv::Missing,
                    _ => Sv::Int(int_of(v).ok_or_else(bad)?),
                })
            })
            .collect()
    }

    /// The first `want` documents of each segment, less those that are
    /// certain not to be among the first `want` of all.
    fn best_of(
        &self,
        docs: &Docs,
        scores: Option<&[Vec<f32>]>,
        order: &[SortBy],
        defs: &[Option<FieldDef>],
        after: Option<&[Sv]>,
        want: usize,
    ) -> Result<Vec<Vec<Hit>>> {
        if want == 0 {
            return Ok(vec![]);
        }
        let mut parts: Vec<Part> = docs
            .par_iter()
            .enumerate()
            .filter(|(_, d)| !d.is_empty())
            .map(|(i, d)| {
                let cols = order
                    .iter()
                    .zip(defs)
                    .map(|(s, d)| match (&s.key, d) {
                        (SortKey::Field(f), Some(d)) => self.col(i, f, d),
                        _ => Ok(Col::None),
                    })
                    .collect::<Result<Vec<_>>>()?;
                let mut p = Part {
                    seg: i,
                    docs: d,
                    scores: scores.map(|s| &s[i][..]),
                    order,
                    defs,
                    cols,
                    best: (0, 0),
                };
                p.best = p.best_possible();
                Ok(p)
            })
            .collect::<Result<_>>()?;
        // The most promising segment goes first, so that the others know from
        // the start what they have to beat.
        parts.sort_by_key(|p| (p.best, p.seg));
        let limit = Limit::new(whole_numbers(&order[0], defs[0].as_ref()));
        let alone = usize::from(parts.first().is_some_and(|p| p.docs.len() >= want));
        let (first, rest) = parts.split_at(alone);
        let mut found = Vec::with_capacity(parts.len());
        for p in first {
            found.push(p.pick(after, want, &limit)?);
        }
        found.extend(
            rest.par_iter()
                .map(|p| p.pick(after, want, &limit))
                .collect::<Result<Vec<_>>>()?,
        );
        parts
            .par_iter()
            .zip(found)
            .map(|(p, l)| p.hits(l, &limit))
            .collect()
    }

    fn scores(&self, q: Option<&Q>, docs: &Docs) -> Result<Vec<Vec<f32>>> {
        let Some(q) = q else {
            return Ok(docs.iter().map(|d| vec![1.0; d.len()]).collect());
        };
        let parts: Vec<Vec<(Bits, f32, bool)>> = (0..self.segs.len())
            .into_par_iter()
            .map(|i| {
                let s = self.seg(i);
                let mut v = Vec::new();
                s.score_parts(q, &Bits::all(s.reader.max_doc()), 1.0, &mut v)?;
                Ok(v)
            })
            .collect::<Result<_>>()?;
        let total: f64 = self
            .targets
            .iter()
            .map(|t| t.searcher.num_docs() as f64)
            .sum();
        let n = parts.first().map_or(0, Vec::len);
        let idf: Vec<f32> = (0..n)
            .map(|p| {
                let df: u64 = parts
                    .iter()
                    .filter_map(|s| s.get(p))
                    .map(|x| x.0.count())
                    .sum();
                (1.0 + (total - df as f64 + 0.5).max(0.0) / (df as f64 + 0.5)).ln() as f32
            })
            .collect();
        Ok(docs
            .iter()
            .zip(&parts)
            .map(|(d, parts)| {
                d.iter()
                    .map(|doc| {
                        parts
                            .iter()
                            .zip(&idf)
                            .filter(|((b, ..), _)| b.get(*doc))
                            .map(|((_, boost, by_rarity), idf)| {
                                boost * if *by_rarity { *idf } else { 1.0 }
                            })
                            .sum()
                    })
                    .collect()
            })
            .collect())
    }

    /// One hit as it appears in the response.
    pub fn fetch(&self, h: &Hit, f: &Fetch, sorted: bool) -> Result<Value> {
        self.reader(h.seg, f)?.tree(h, sorted)
    }

    /// All of these hits, in the same order.
    fn fetch_all<T: Send>(
        &self,
        hits: &[Hit],
        f: &Fetch,
        make: impl Fn(&HitReader, &Hit) -> Result<T> + Sync,
    ) -> Result<Vec<T>> {
        let mut order: Vec<usize> = (0..hits.len()).collect();
        order.sort_unstable_by_key(|i| (hits[*i].seg, hits[*i].doc));
        // Documents that lie together are in one compressed block, so one
        // thread reads them.
        let mut runs: Vec<&[usize]> = Vec::new();
        let mut start = 0;
        for i in 1..=order.len() {
            let n = i - start;
            let cut = order.get(i).is_none_or(|b| {
                let (a, b) = (&hits[order[i - 1]], &hits[*b]);
                a.seg != b.seg || n >= 32 || n >= 8 && b.doc - a.doc > 32
            });
            if cut {
                runs.push(&order[start..i]);
                start = i;
            }
        }
        let read = |run: &&[usize]| -> Vec<(usize, Result<T>)> {
            match self.reader(hits[run[0]].seg, f) {
                Ok(r) => run.iter().map(|i| (*i, make(&r, &hits[*i]))).collect(),
                Err(e) => vec![(run[0], Err(e))],
            }
        };
        let mut got: Vec<(usize, Result<T>)> = runs.par_iter().flat_map_iter(read).collect();
        got.sort_unstable_by_key(|(i, _)| *i);
        got.into_iter().map(|(_, r)| r).collect()
    }

    fn reader<'b>(&self, seg: usize, f: &'b Fetch) -> Result<HitReader<'a, 'b>> {
        let (t, s) = self.segs[seg];
        let t = &self.targets[t];
        let col = |on: bool, name: &str| -> Result<Option<Column<u64>>> {
            let fast = t.searcher.segment_reader(s as u32).fast_fields();
            Ok(if on { Some(fast.u64(name)?) } else { None })
        };
        let mut own = Vec::new();
        for (name, _) in &f.docvalues {
            if let Some(d) = templates::def(name) {
                let r = t.searcher.segment_reader(s as u32);
                own.push((&name[..], d.kind, Col::open(r, name, d)?));
            }
        }
        Ok(HitReader {
            own,
            target: t,
            seg: s as u32,
            fetch: f,
            version: col(f.version, "ver")?,
            seq: col(f.seq, "seq")?,
            find: match (&f.highlight, &f.query) {
                (Some(o), Some(q)) => Some((marker(&self.ctx(t), q)?, o)),
                _ => None,
            },
            partly: !f.docvalues.is_empty() && f.highlight.is_none() && t.mapping.takes_all(),
        })
    }
}

/// Reads hits of one segment.
struct HitReader<'a, 'b> {
    target: &'a Target,
    seg: u32,
    fetch: &'b Fetch,
    version: Option<Column<u64>>,
    seq: Option<Column<u64>>,
    find: Option<(highlight::Find, &'b highlight::Options)>,
    /// Fields asked for that `_source` does not have ([`templates`]).
    own: Vec<(&'b str, Kind, Col)>,
    /// The values asked for can be had without reading the whole document.
    partly: bool,
}

impl HitReader<'_, '_> {
    fn doc(&self, h: &Hit) -> Result<TantivyDocument> {
        let at = tantivy::DocAddress::new(self.seg, h.doc);
        Ok(self.target.searcher.doc(at)?)
    }

    /// What comes before `_source`.
    fn head(&self, h: &Hit, doc: &TantivyDocument) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("_index".into(), json!(self.target.name));
        out.insert("_id".into(), json!(id_of(doc, self.target.fields)));
        if let Some(c) = &self.version {
            out.insert("_version".into(), json!(c.first(h.doc).unwrap_or(0)));
        }
        if let Some(c) = &self.seq {
            out.insert("_seq_no".into(), json!(c.first(h.doc).unwrap_or(0)));
            out.insert("_primary_term".into(), json!(1));
        }
        out.insert("_score".into(), h.score.map_or(Value::Null, |s| json!(s)));
        out
    }

    /// What comes after `_source`. `src` is the document, or as much of it
    /// as has to do with the values asked for.
    fn tail(&self, h: &Hit, src: &Value, sorted: bool, out: &mut Map<String, Value>) {
        let m = &self.target.mapping;
        if !self.fetch.docvalues.is_empty() || self.find.is_some() {
            let p = m.parse(src).unwrap_or_default();
            let mut fields = doc_values(m, &p, &self.fetch.docvalues);
            for (name, kind, col) in &self.own {
                let v = own_value(*kind, col, h.doc);
                fields.extend(v.map(|v| (name.to_string(), json!([v]))));
            }
            if !fields.is_empty() {
                out.insert("fields".into(), Value::Object(fields));
            }
            if let Some((find, o)) = &self.find {
                let marked = highlight::run(find, &p, o);
                if !marked.is_empty() {
                    out.insert("highlight".into(), Value::Object(marked));
                }
            }
        }
        if sorted {
            out.insert("sort".into(), Value::Array(h.shown.clone()));
        }
    }

    fn tree(&self, h: &Hit, sorted: bool) -> Result<Value> {
        let doc = self.doc(h)?;
        let mut out = self.head(h, &doc);
        let src = tree_of(source_of(&doc, self.target.fields));
        if let SourceFilter::On(inc, exc) = &self.fetch.source {
            out.insert("_source".into(), filter_source(&src, inc, exc));
        }
        self.tail(h, &src, sorted, &mut out);
        Ok(Value::Object(out))
    }

    /// The text of [`HitReader::tree`].
    fn text(&self, h: &Hit, sorted: bool) -> Result<Vec<u8>> {
        let doc = self.doc(h)?;
        let raw = source_of(&doc, self.target.fields);
        let (on, inc, exc): (_, &[String], &[String]) = match &self.fetch.source {
            SourceFilter::On(inc, exc) => (true, inc, exc),
            SourceFilter::Off => (false, &[], &[]),
        };
        let Some(copy) = source::copy(raw, inc, exc) else {
            return Ok(self.tree(h, sorted)?.to_string().into_bytes());
        };
        let src = if self.fetch.docvalues.is_empty() && self.find.is_none() {
            Value::Null
        } else {
            let names: Vec<&str> = self.fetch.docvalues.iter().map(|d| &d.0[..]).collect();
            let part = if self.partly {
                source::members(raw, &names)
            } else {
                None
            };
            part.unwrap_or_else(|| tree_of(raw))
        };
        let mut tail = Map::new();
        self.tail(h, &src, sorted, &mut tail);
        let mut out = Vec::with_capacity(copy.len() + 400);
        put_members(&mut out, &self.head(h, &doc))?;
        if on {
            out.extend_from_slice(b",\"_source\":");
            out.extend_from_slice(&copy);
        }
        put_members(&mut out, &tail)?;
        out.push(b'}');
        Ok(out)
    }
}

/// One damaged document must not hide the others.
fn tree_of(raw: &[u8]) -> Value {
    serde_json::from_slice(raw).unwrap_or_else(|e| {
        json!({"hushwatch_index_error": format!("this document cannot be read: {e}"),
            "raw": String::from_utf8_lossy(raw)})
    })
}

/// Appends the members of `m` to an object that is being written.
fn put_members(out: &mut Vec<u8>, m: &Map<String, Value>) -> Result<()> {
    for (k, v) in m {
        out.push(if out.is_empty() { b'{' } else { b',' });
        put(out, k)?;
        out.push(b':');
        put(out, v)?;
    }
    Ok(())
}

/// Appends `v` as JSON.
fn put(out: &mut Vec<u8>, v: &(impl serde::Serialize + ?Sized)) -> Result<()> {
    serde_json::to_writer(out, v).map_err(|e| Error::internal(e.to_string()))
}

/// A sort value as a number within one segment: strings by their place in the
/// dictionary. Smaller is always earlier. The first part puts documents with
/// no value at one end.
type Rank = (u8, u64);

fn rank(s: &SortBy, v: Option<u64>) -> Rank {
    match v {
        None => (if s.missing_first { 0 } else { 2 }, 0),
        Some(v) => (1, if s.desc { !v } else { v }),
    }
}

fn rank_float(f: f64) -> u64 {
    let b = f.to_bits();
    if b >> 63 == 1 { !b } else { b | 1 << 63 }
}

fn rank_int(v: i64) -> u64 {
    (v as u64) ^ (1 << 63)
}

/// Whether ranks of this key mean the same in every segment and compare
/// exactly as the values do. Not so for strings, nor for 0.0 and -0.0.
fn whole_numbers(s: &SortBy, d: Option<&FieldDef>) -> bool {
    match s.key {
        SortKey::Score => false,
        SortKey::Doc => true,
        SortKey::Field(_) => {
            d.is_none_or(|d| matches!(d.kind, Kind::Int | Kind::Date | Kind::Bool))
        }
    }
}

/// The first sort value a document must not exceed to be among the results,
/// known to all segments: as many as are wanted have been found up to it.
struct Limit {
    shared: bool,
    at: Mutex<Rank>,
}

impl Limit {
    fn new(shared: bool) -> Limit {
        Limit {
            shared,
            at: Mutex::new((u8::MAX, u64::MAX)),
        }
    }

    fn get(&self) -> Rank {
        *self.at.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lower(&self, r: Rank) {
        if self.shared {
            let mut at = self.at.lock().unwrap_or_else(|e| e.into_inner());
            *at = r.min(*at);
        }
    }
}

/// A document that may be among the results: the first sort value, the others,
/// its number, and its position in the list of matches.
type Found<R> = (Rank, R, u32, usize);

/// The smallest `want` of what is offered, by sort values, then document.
struct Best<'a, R> {
    list: Vec<Found<R>>,
    want: usize,
    /// The last one that counts, once there are enough.
    worst: Option<Found<R>>,
    limit: &'a Limit,
}

impl<R: Ord + Clone> Best<'_, R> {
    fn offer(&mut self, f: Found<R>) {
        if self.worst.as_ref().is_some_and(|w| f >= *w) {
            return;
        }
        self.list.push(f);
        // Cut only now and then: the cost for each document stays constant.
        if self.list.len() >= self.want.saturating_mul(2) {
            self.cut();
        }
    }

    fn cut(&mut self) {
        if self.list.len() < self.want {
            return;
        }
        self.list.select_nth_unstable(self.want - 1);
        self.list.truncate(self.want);
        self.worst = self.list.last().cloned();
        if let Some(w) = &self.worst {
            self.limit.lower(w.0);
        }
    }
}

/// How many documents are looked at together. The limit is read again
/// after each such part.
const STRIDE: usize = 512;

/// One segment's part in finding the first documents.
struct Part<'a> {
    seg: usize,
    docs: &'a [u32],
    scores: Option<&'a [f32]>,
    order: &'a [SortBy],
    defs: &'a [Option<FieldDef>],
    cols: Vec<Col>,
    /// No document here has a first sort value before this.
    best: Rank,
}

impl Part<'_> {
    fn best_possible(&self) -> Rank {
        let s = &self.order[0];
        if !self.on_field() || !whole_numbers(s, self.defs[0].as_ref()) {
            return (0, 0);
        }
        match &self.cols[0] {
            Col::None => rank(s, None),
            Col::Int(c) if c.values.num_vals() > 0 => {
                let v = if s.desc { c.max_value() } else { c.min_value() };
                let r = rank(s, Some(rank_int(v)));
                if c.get_cardinality() == Cardinality::Full {
                    r
                } else {
                    r.min(rank(s, None))
                }
            }
            _ => (0, 0),
        }
    }

    /// Sort value `k` of document `doc`, which is match number `n`.
    fn value(&self, k: usize, n: usize, doc: u32) -> Rank {
        let s = &self.order[k];
        let mut best: Option<u64> = None;
        let max = s.max.unwrap_or(s.desc);
        let mut take =
            |v: u64| best = Some(best.map_or(v, |b| if max { b.max(v) } else { b.min(v) }));
        match (&s.key, &self.cols[k]) {
            (SortKey::Score, _) => {
                take(rank_float(f64::from(self.scores.map_or(0.0, |s| s[n]))));
            }
            (SortKey::Doc, _) => take(rank_int(((self.seg as i64) << 32) | i64::from(doc))),
            (_, Col::Str(c)) => c.term_ords(doc).for_each(|o| take(o * 2 + 1)),
            (_, c) if self.is_float(k) => c.numbers(doc, |v| take(rank_float(v))),
            (_, c) => c.ints(doc, |v| take(rank_int(v))),
        }
        rank(s, best)
    }

    fn is_float(&self, k: usize) -> bool {
        self.defs[k].as_ref().is_some_and(|d| d.kind == Kind::Float)
    }

    /// The first sort value of the matches `from..to`.
    fn first_values(&self, from: usize, to: usize, ints: &mut Vec<i64>, out: &mut Vec<Rank>) {
        out.clear();
        let docs = &self.docs[from..to];
        let s = &self.order[0];
        match &self.cols[0] {
            // Every document has exactly one value: read them together.
            Col::Int(c)
                if matches!(c.index, ColumnIndex::Full) && !self.is_float(0) && self.on_field() =>
            {
                ints.resize(docs.len(), 0);
                c.values.get_vals(docs, ints);
                out.extend(ints.iter().map(|v| rank(s, Some(rank_int(*v)))));
            }
            _ => out.extend((from..to).map(|n| self.value(0, n, self.docs[n]))),
        }
    }

    fn on_field(&self) -> bool {
        matches!(self.order[0].key, SortKey::Field(_))
    }

    /// `search_after` as ranks of this segment.
    fn after(&self, a: &[Sv]) -> Result<Vec<Rank>> {
        a.iter()
            .zip(self.order)
            .zip(&self.cols)
            .map(|((v, s), c)| {
                let v = match v {
                    Sv::Missing => None,
                    Sv::Int(v) => Some(rank_int(*v)),
                    Sv::Float(v) => Some(rank_float(*v)),
                    Sv::Str(t) => Some(match c {
                        Col::Str(c) => {
                            let d = c.dictionary();
                            match d.term_ord(t.as_bytes())? {
                                Some(o) => o * 2 + 1,
                                // Between its neighbours.
                                None => {
                                    let mut n = 0;
                                    let mut st = d.stream()?;
                                    while st.advance() && st.key() < t.as_bytes() {
                                        n += 1;
                                    }
                                    n * 2
                                }
                            }
                        }
                        _ => 0,
                    }),
                };
                Ok(rank(s, v))
            })
            .collect()
    }

    fn pick(
        &self,
        after: Option<&[Sv]>,
        want: usize,
        limit: &Limit,
    ) -> Result<Vec<Found<Vec<Rank>>>> {
        if self.best > limit.get() {
            return Ok(vec![]);
        }
        let after = after.map(|a| self.after(a)).transpose()?;
        Ok(if self.order.len() == 1 {
            // The usual case needs no list for each document.
            let after = after.map(|a| (a[0], ()));
            self.walk(|_, _| (), after, want, limit)
                .into_iter()
                .map(|(r, (), d, n)| (r, vec![], d, n))
                .collect()
        } else {
            let after = after.map(|a| (a[0], a[1..].to_vec()));
            let rest = |n, d| (1..self.order.len()).map(|k| self.value(k, n, d)).collect();
            self.walk(rest, after, want, limit)
        })
    }

    /// Goes through the matches, from the end that looks better: alerts are
    /// stored in the order of time, and mostly the newest are wanted.
    fn walk<R: Ord + Clone>(
        &self,
        rest: impl Fn(usize, u32) -> R,
        after: Option<(Rank, R)>,
        want: usize,
        limit: &Limit,
    ) -> Vec<Found<R>> {
        let mut best = Best {
            list: Vec::with_capacity(want.saturating_mul(2).min(self.docs.len())),
            want,
            worst: None,
            limit,
        };
        let last = self.docs.len() - 1;
        let back = self.value(0, last, self.docs[last]) < self.value(0, 0, self.docs[0]);
        let (mut ints, mut firsts) = (Vec::new(), Vec::new());
        for i in (0..=last).step_by(STRIDE) {
            let len = STRIDE.min(last + 1 - i);
            let from = if back { last + 1 - i - len } else { i };
            self.first_values(from, from + len, &mut ints, &mut firsts);
            let most = limit.get();
            for j in 0..len {
                let j = if back { len - 1 - j } else { j };
                let (n, r) = (from + j, firsts[j]);
                if r > most || best.worst.as_ref().is_some_and(|w| r > w.0) {
                    continue;
                }
                let doc = self.docs[n];
                let more = rest(n, doc);
                if let Some((a, b)) = &after
                    && (r, &more) <= (*a, b)
                {
                    continue;
                }
                best.offer((r, more, doc, n));
            }
        }
        best.cut();
        best.list
    }

    /// What was found, with values that can be compared across segments.
    fn hits(&self, mut found: Vec<Found<Vec<Rank>>>, limit: &Limit) -> Result<Vec<Hit>> {
        let most = limit.get();
        found.retain(|f| f.0 <= most);
        found
            .into_iter()
            .map(|(first, rest, doc, n)| {
                let sort = std::iter::once(first)
                    .chain(rest)
                    .enumerate()
                    .map(|(k, r)| self.shown(k, r, n))
                    .collect::<Result<_>>()?;
                Ok(Hit {
                    seg: self.seg,
                    doc,
                    score: self.scores.map(|s| s[n]),
                    sort,
                    shown: vec![],
                })
            })
            .collect()
    }

    fn shown(&self, k: usize, (class, v): Rank, n: usize) -> Result<Sv> {
        if class != 1 {
            return Ok(Sv::Missing);
        }
        let s = &self.order[k];
        let v = if s.desc { !v } else { v };
        let int = (v ^ (1 << 63)) as i64;
        Ok(match (&s.key, &self.cols[k]) {
            (SortKey::Score, _) => Sv::Float(f64::from(self.scores.map_or(0.0, |s| s[n]))),
            (SortKey::Doc, _) => Sv::Int(int),
            (_, Col::Str(c)) => {
                let mut t = String::new();
                c.ord_to_str(v / 2, &mut t)?;
                Sv::Str(t)
            }
            _ if self.is_float(k) => Sv::Float(f64::from_bits(if v >> 63 == 1 {
                v & !(1 << 63)
            } else {
                !v
            })),
            _ => Sv::Int(int),
        })
    }
}

/// The value of a field of [`templates`]; a document has one at most.
fn own_value(kind: Kind, col: &Col, doc: u32) -> Option<Value> {
    if let Col::Str(c) = col {
        let mut s = String::new();
        let ord = c.term_ords(doc).next()?;
        return (c.ord_to_str(ord, &mut s).ok()?).then(|| json!(s));
    }
    let mut v = None;
    col.ints(doc, |n| v = Some(n));
    v.map(|n| match kind {
        Kind::Template => json!(templates::show(n)),
        _ => json!(n),
    })
}

fn doc_values(m: &Mapping, p: &Parsed, want: &[(String, Option<String>)]) -> Map<String, Value> {
    let mut out: Map<String, Value> = Map::new();
    for (pattern, format) in want {
        for (path, v) in &p.vals {
            if !glob(pattern, path) {
                continue;
            }
            let Some(d) = m.field(path).filter(|d| d.aggregatable) else {
                continue;
            };
            let v = match (v, d.kind) {
                (Val::Int(ms), Kind::Date) => json!(dates::format(
                    *ms,
                    format.as_deref().unwrap_or(&d.format),
                    &TimeZone::UTC
                )),
                (Val::Int(b), Kind::Bool) => json!(*b == 1),
                (Val::Int(i), _) => json!(i),
                (Val::Float(f), _) => json!(f),
                (Val::Kw(s), _) => json!(s),
                (Val::Text(_), _) => continue,
            };
            let e = out.entry(path.clone()).or_insert_with(|| json!([]));
            if let Some(a) = e.as_array_mut() {
                a.push(v);
            }
        }
    }
    // Columns give values in order, strings without repeats.
    for v in out.values_mut().filter_map(Value::as_array_mut) {
        v.sort_by(|a, b| match (a.as_f64(), b.as_f64()) {
            (Some(a), Some(b)) => cmp_f64(a, b),
            _ => a.as_str().cmp(&b.as_str()),
        });
        if v.first().is_some_and(Value::is_string) {
            v.dedup();
        }
    }
    out
}

fn show(v: &Sv, s: &SortBy, d: Option<&FieldDef>) -> Value {
    match v {
        Sv::Missing if matches!(d.map(|d| d.kind), Some(Kind::Int | Kind::Date | Kind::Bool)) => {
            // OpenSearch shows the extreme it sorted a missing number as.
            json!(if s.desc == s.missing_first {
                i64::MAX
            } else {
                i64::MIN
            })
        }
        Sv::Missing => Value::Null,
        Sv::Int(i) => match (&s.format, d) {
            (Some(f), Some(d)) if d.kind == Kind::Date => {
                json!(dates::format(*i, f, &TimeZone::UTC))
            }
            _ => json!(i),
        },
        Sv::Float(f) => json!(f),
        Sv::Str(s) => json!(s),
    }
}

fn compare(order: &[SortBy], a: &[Sv], b: &[Sv]) -> Ordering {
    for ((s, a), b) in order.iter().zip(a).zip(b) {
        let o = match (a, b) {
            (Sv::Missing, Sv::Missing) => Ordering::Equal,
            (Sv::Missing, _) => {
                return if s.missing_first {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            (_, Sv::Missing) => {
                return if s.missing_first {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (Sv::Int(a), Sv::Int(b)) => a.cmp(b),
            (Sv::Float(a), Sv::Float(b)) => cmp_f64(*a, *b),
            (Sv::Str(a), Sv::Str(b)) => a.cmp(b),
            _ => Ordering::Equal,
        };
        let o = if s.desc { o.reverse() } else { o };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// Keys of a search body that are used.
const USED: [&str; 17] = [
    "query",
    "from",
    "size",
    "sort",
    "search_after",
    "track_total_hits",
    "aggs",
    "aggregations",
    "_source",
    "stored_fields",
    "docvalue_fields",
    "fields",
    "script_fields",
    "highlight",
    "version",
    "seq_no_primary_term",
    "post_filter",
];
/// Keys that only affect speed or logging.
const HARMLESS: [&str; 5] = [
    "timeout",
    "terminate_after",
    "stats",
    "preference",
    "batched_reduce_size",
];

/// Largest `from + size` (OpenSearch's `index.max_result_window`).
pub const MAX_WINDOW: usize = 10_000;

/// The answer to a search, with the hits as JSON text. A tree of them would
/// only be made to be written out and dropped.
#[derive(Debug)]
pub struct Answer {
    /// Everything but the hits, whose list is empty here.
    pub rest: Value,
    hits: Vec<Vec<u8>>,
}

impl Answer {
    /// Appends the whole answer.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<()> {
        let Value::Object(rest) = &self.rest else {
            return put(out, &self.rest);
        };
        let hits: usize = self.hits.iter().map(|h| h.len() + 1).sum();
        out.reserve(hits + 1000);
        out.push(b'{');
        for (i, (k, v)) in rest.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            put(out, k)?;
            out.push(b':');
            match v {
                Value::Object(h) if k == "hits" => self.write_hits(h, out)?,
                v => put(out, v)?,
            }
        }
        out.push(b'}');
        Ok(())
    }

    fn write_hits(&self, h: &Map<String, Value>, out: &mut Vec<u8>) -> Result<()> {
        out.push(b'{');
        for (i, (k, v)) in h.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            put(out, k)?;
            out.push(b':');
            if k != "hits" {
                put(out, v)?;
                continue;
            }
            out.push(b'[');
            for (i, h) in self.hits.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(h);
            }
            out.push(b']');
        }
        out.push(b'}');
        Ok(())
    }
}

/// Runs a search body. The caller has moved URL parameters into it.
pub fn search(targets: &[Target], body: &Value, now: i64) -> Result<Value> {
    run(targets, body, now, |scope, hits, fetch, sorted| {
        let hits = scope.fetch_all(hits, fetch, |r, h| r.tree(h, sorted))?;
        Ok((Value::Array(hits), ()))
    })
    .map(|(v, ())| v)
}

/// The same with the hits as text.
pub fn search_text(targets: &[Target], body: &Value, now: i64) -> Result<Answer> {
    let (rest, hits) = run(targets, body, now, |scope, hits, fetch, sorted| {
        let hits = scope.fetch_all(hits, fetch, |r, h| r.text(h, sorted))?;
        Ok((json!([]), hits))
    })?;
    Ok(Answer { rest, hits })
}

/// `get` reads the hits: what goes into the answer, and what it returns
/// besides.
fn run<T>(
    targets: &[Target],
    body: &Value,
    now: i64,
    get: impl FnOnce(&Scope, &[Hit], &Fetch, bool) -> Result<(Value, T)>,
) -> Result<(Value, T)> {
    let start = std::time::Instant::now();
    let empty = Map::new();
    let o = match body {
        Value::Null => &empty,
        Value::Object(o) => o,
        _ => return Err(Error::parsing("the search body must be an object")),
    };
    for (k, v) in o {
        let inert = v.is_null()
            || v.as_object().is_some_and(Map::is_empty)
            || v.as_array().is_some_and(Vec::is_empty)
            || *v == json!(false);
        if !USED.contains(&k.as_str()) && !HARMLESS.contains(&k.as_str()) && !inert {
            return Err(Error::unsupported(format!("[{k}] in a search")));
        }
    }
    let q = o
        .get("query")
        .filter(|q| !q.is_null())
        .map_or(Ok(Q::All), query::parse)?;
    let post = o.get("post_filter").map(query::parse).transpose()?;
    let aggs = o
        .get("aggs")
        .or_else(|| o.get("aggregations"))
        .map_or(Ok(vec![]), |a| aggs::parse(a, 0))?;
    let sort = o.get("sort").map_or(Ok(vec![]), parse_sort)?;
    let num = |k: &str, d: usize| -> Result<usize> {
        o.get(k).map_or(Ok(d), |v| {
            int_of(v)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| Error::illegal(format!("[{k}] parameter cannot be negative")))
        })
    };
    let (from, size) = (num("from", 0)?, num("size", 10)?);
    if from + size > MAX_WINDOW {
        return Err(Error::illegal(format!(
            "Result window is too large, from + size must be less than or equal to: [{MAX_WINDOW}] but was [{}]. See the scroll api for a more efficient way to request large data sets.",
            from + size
        )));
    }
    let mut fetch = Fetch::parse(o)?;
    if fetch.highlight.is_some() {
        fetch.query = Some(q.clone());
    }
    let after = o
        .get("search_after")
        .map(|v| {
            v.as_array()
                .map(Vec::as_slice)
                .ok_or_else(|| Error::parsing("search_after must be a list"))
        })
        .transpose()?;
    if after.is_some() && sort.is_empty() {
        return Err(Error::illegal(
            "Sort must contain at least one field when using search_after",
        ));
    }

    let scope = Scope::new(targets, now);
    let sets = scope.matches(&q)?;
    let lists = OnceCell::new();
    let lists = || lists.get_or_init(|| sets.par_iter().map(Bits::to_vec).collect::<Docs>());
    let agg = if aggs.is_empty() || targets.is_empty() {
        None
    } else {
        Some(aggs::run(&scope, &aggs, &sets, lists)?)
    };
    let none: Docs;
    let left: Docs;
    let docs = match &post {
        Some(p) => {
            left = scope.narrow(p, lists())?;
            &left
        }
        None if size == 0 => {
            none = vec![vec![]; sets.len()];
            &none
        }
        None => lists(),
    };
    let total: u64 = match &post {
        Some(_) => docs.iter().map(|d| d.len() as u64).sum(),
        None => sets.iter().map(Bits::count).sum(),
    };
    let top = if size == 0 && sort.is_empty() && scoring_adds_nothing(&q) {
        // Nothing would be shown of the scores.
        Top {
            hits: vec![],
            max_score: Value::Null,
        }
    } else {
        let want = if size == 0 { 0 } else { from + size };
        scope.top(docs, Some(&q), &sort, after, want)?
    };
    let wanted = top.hits.get(from..).unwrap_or(&[]);
    let (hits, more) = get(&scope, wanted, &fetch, !sort.is_empty())?;
    let cap = match o.get("track_total_hits") {
        None => Some(10_000),
        Some(Value::Bool(true)) => Some(u64::MAX),
        Some(Value::Bool(false)) => None,
        Some(v) => Some(int_of(v).map_or(u64::MAX, |n| if n < 0 { u64::MAX } else { n as u64 })),
    };
    let mut h = Map::new();
    if let Some(cap) = cap {
        h.insert(
            "total".into(),
            if total > cap {
                json!({"value": cap, "relation": "gte"})
            } else {
                json!({"value": total, "relation": "eq"})
            },
        );
    }
    h.insert(
        "max_score".into(),
        if size == 0 {
            Value::Null
        } else {
            top.max_score
        },
    );
    h.insert("hits".into(), hits);
    let n = targets.len();
    let mut out = json!({
        "took": start.elapsed().as_millis() as u64,
        "timed_out": false,
        "_shards": {"total": n, "successful": n, "skipped": 0, "failed": 0},
        "hits": null,
    });
    // Moved in: `json!` would copy every hit.
    out["hits"] = Value::Object(h);
    if let Some(a) = agg {
        out["aggregations"] = Value::Object(a);
    }
    Ok((out, more))
}

/// A search whose hits are handed out in parts (`scroll`). It keeps the
/// state of the indices at the time it was opened.
pub struct Cursor {
    targets: Vec<Target>,
    hits: Vec<Hit>,
    fetch: Fetch,
    sorted: bool,
    at: usize,
    size: usize,
    now: i64,
    /// Everything but the hits.
    head: Value,
}

/// Most documents one cursor may cover.
const MAX_CURSOR_HITS: u64 = 2_000_000;

impl Cursor {
    pub fn open(targets: Vec<Target>, body: &Value, now: i64) -> Result<Cursor> {
        let size = body
            .get("size")
            .map_or(Some(10), int_of)
            .filter(|n| (1..=MAX_WINDOW as i64).contains(n));
        let size = size.ok_or_else(|| {
            Error::illegal(format!(
                "[size] of a scroll must be between 1 and {MAX_WINDOW}"
            ))
        })? as usize;
        if body.get("from").is_some_and(|f| *f != 0) || body.get("search_after").is_some() {
            return Err(Error::illegal(
                "[from] and [search_after] cannot be used with a scroll",
            ));
        }
        let mut first = body.clone();
        if first.is_null() {
            first = json!({});
        }
        first["size"] = json!(0);
        first["track_total_hits"] = json!(true);
        let head = search(&targets, &first, now)?;
        let total = head["hits"]["total"]["value"].as_u64().unwrap_or(0);
        if total > MAX_CURSOR_HITS {
            return Err(Error::illegal(format!(
                "a scroll can cover at most {MAX_CURSOR_HITS} documents; this search matches {total}"
            )));
        }
        let o = body.as_object().cloned().unwrap_or_default();
        let q = o.get("query").map_or(Ok(Q::All), query::parse)?;
        let sort = o.get("sort").map_or(Ok(vec![]), parse_sort)?;
        let post = o.get("post_filter").map(query::parse).transpose()?;
        let mut fetch = Fetch::parse(&o)?;
        if fetch.highlight.is_some() {
            fetch.query = Some(q.clone());
        }
        let hits = {
            let scope = Scope::new(&targets, now);
            let mut docs: Docs = scope.matches(&q)?.par_iter().map(Bits::to_vec).collect();
            if let Some(p) = &post {
                docs = scope.narrow(p, &docs)?;
            }
            scope
                .top(&docs, Some(&q), &sort, None, total as usize)?
                .hits
        };
        Ok(Cursor {
            targets,
            hits,
            fetch,
            sorted: !sort.is_empty(),
            at: 0,
            size,
            now,
            head,
        })
    }

    /// The next part; no hits when all were given.
    pub fn next_part(&mut self) -> Result<Value> {
        let hits = self.next_of(|r, h, sorted| r.tree(h, sorted))?;
        let mut r = self.head.clone();
        r["hits"]["hits"] = Value::Array(hits);
        Ok(r)
    }

    /// The same with the hits as text.
    pub fn next_text(&mut self) -> Result<Answer> {
        let hits = self.next_of(|r, h, sorted| r.text(h, sorted))?;
        Ok(Answer {
            rest: self.head.clone(),
            hits,
        })
    }

    fn next_of<T: Send>(
        &mut self,
        make: impl Fn(&HitReader, &Hit, bool) -> Result<T> + Sync,
    ) -> Result<Vec<T>> {
        let scope = Scope::new(&self.targets, self.now);
        let end = (self.at + self.size).min(self.hits.len());
        let hits = scope.fetch_all(&self.hits[self.at..end], &self.fetch, |r, h| {
            make(r, h, self.sorted)
        })?;
        self.at = end;
        Ok(hits)
    }
}

/// How many documents match.
pub fn count(targets: &[Target], q: &Q, now: i64) -> Result<u64> {
    Ok(Scope::new(targets, now)
        .matches(q)?
        .iter()
        .map(Bits::count)
        .sum())
}

/// The ids of every matching document, by index position in `targets`.
pub fn ids(targets: &[Target], q: &Q, now: i64) -> Result<Vec<(usize, String)>> {
    let scope = Scope::new(targets, now);
    let mut out = Vec::new();
    for (i, b) in scope.matches(q)?.iter().enumerate() {
        let (t, s) = scope.segs[i];
        for d in b.iter() {
            let doc: TantivyDocument = targets[t]
                .searcher
                .doc(tantivy::DocAddress::new(s as u32, d))?;
            out.push((t, id_of(&doc, targets[t].fields).to_string()));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_filters() {
        let v = json!({"a": {"b": 1, "c": 2}, "d": [{"e": 1, "f": 2}], "g": 3});
        let s = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            filter_source(&v, &s(&["a"]), &[]),
            json!({"a": {"b": 1, "c": 2}})
        );
        assert_eq!(
            filter_source(&v, &s(&["a.b", "d.e"]), &[]),
            json!({"a": {"b": 1}, "d": [{"e": 1}]})
        );
        assert_eq!(
            filter_source(&v, &[], &s(&["a", "d.f"])),
            json!({"d": [{"e": 1}], "g": 3})
        );
        assert_eq!(filter_source(&v, &s(&["*.b"]), &[]), json!({"a": {"b": 1}}));
    }

    #[test]
    fn sort_forms() {
        let a = parse_sort(
            &json!(["x", {"y": "desc"}, {"z": {"order": "desc", "unmapped_type": "long"}}]),
        )
        .unwrap();
        assert_eq!(
            a.iter().map(|s| s.desc).collect::<Vec<_>>(),
            [false, true, true]
        );
        assert!(a[2].unmapped_ok && !a[1].unmapped_ok);
        assert!(parse_sort(&json!([{"_script": {}}])).is_err());
    }
}
