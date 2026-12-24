//! Answers a query for one segment: which documents match, as a [`Bits`].
//!
//! Each clause is worked out for the whole segment and clauses are combined
//! with bit operations. Words and keywords come from the inverted index,
//! numbers and dates from the columns.

use crate::bits::Bits;
use crate::dates;
use crate::error::{Error, Result};
use crate::index::{Fields, source_of};
use crate::mapping::{
    FieldDef, Kind, Mapping, NESTED_PREFIX, Parsed, Val, bool_of, canonical_ip, float_of, glob,
    int_of,
};
use crate::query::{ALL, Bool, Leaf, Q, Range};
use crate::templates;
use crate::text::{words, words_at};
use crate::zones;
use jiff::tz::TimeZone;
use serde_json::Value;
use std::cmp::Ordering;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use tantivy::columnar::{Column, ColumnIndex, DynamicColumn};
use tantivy::postings::Postings;
use tantivy::query::{EnableScoring, PhrasePrefixQuery, PhraseQuery, Query};
use tantivy::schema::{Field, IndexRecordOption};
use tantivy::{Searcher, SegmentReader, TERMINATED, TantivyDocument, Term};

type StrTest = Box<dyn Fn(&str) -> bool + Send + Sync>;

/// A leaf clause resolved against a field's type.
enum M {
    Nothing,
    Strs(Vec<String>),
    /// Every indexed string that starts with the prefix and passes the test.
    Scan(String, StrTest),
    Ints(Vec<RangeInclusive<i64>>),
    Floats(Vec<RangeInclusive<f64>>),
    Words {
        words: Vec<String>,
        need: usize,
    },
    Phrase {
        words: Vec<String>,
        slop: u32,
        prefix: bool,
    },
    Exists,
}

/// What a query is evaluated against besides the segment.
#[derive(Clone, Copy)]
pub struct Ctx<'a> {
    pub index: &'a str,
    pub mapping: &'a Mapping,
    pub fields: Fields,
    /// The index's `index.query.default_field`.
    pub default_fields: &'a [String],
    pub now: i64,
}

pub struct Seg<'a> {
    pub ctx: Ctx<'a>,
    pub searcher: &'a Searcher,
    pub reader: &'a SegmentReader,
}

/// How many clauses must match: `2`, `-1`, `75%`, `-25%`.
fn min_match(spec: &str, n: usize) -> Result<usize> {
    let bad = || Error::unsupported(format!("[minimum_should_match] of [{spec}]"));
    let n = n as i64;
    let v = match spec.trim().strip_suffix('%') {
        Some(p) => {
            let p: i64 = p.parse().map_err(|_| bad())?;
            let part = n * p.abs() / 100;
            if p < 0 { n - part } else { part }
        }
        None => {
            let v: i64 = spec.trim().parse().map_err(|_| bad())?;
            if v < 0 { n + v } else { v }
        }
    };
    Ok(v.max(0) as usize)
}

fn shard(field: &str, why: impl std::fmt::Display) -> Error {
    Error::new(
        400,
        "query_shard_exception",
        format!("failed to create query for [{field}]: {why}"),
    )
}

fn plain(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}

fn fold(ci: bool, s: &str) -> String {
    if ci { s.to_lowercase() } else { s.to_string() }
}

/// `*` and `?`, with `\` to escape, matched over all of `s`.
fn wildcard(pattern: &str) -> impl Fn(&str) -> bool + Send + Sync + 'static {
    #[derive(PartialEq)]
    enum T {
        One,
        Many,
        C(char),
    }
    let mut p = Vec::new();
    let mut it = pattern.chars();
    while let Some(c) = it.next() {
        match c {
            '*' if p.last() == Some(&T::Many) => {}
            '*' => p.push(T::Many),
            '?' => p.push(T::One),
            '\\' => p.push(T::C(it.next().unwrap_or('\\'))),
            c => p.push(T::C(c)),
        }
    }
    move |s| {
        let s: Vec<char> = s.chars().collect();
        let (mut i, mut j, mut star) = (0, 0, None);
        while i < s.len() {
            match p.get(j) {
                Some(T::Many) => {
                    star = Some((j, i));
                    j += 1;
                }
                Some(T::One) => (i, j) = (i + 1, j + 1),
                Some(T::C(c)) if *c == s[i] => (i, j) = (i + 1, j + 1),
                _ => match star {
                    Some((sj, si)) => {
                        star = Some((sj, si + 1));
                        (i, j) = (si + 1, sj + 1);
                    }
                    None => return false,
                },
            }
        }
        p[j..].iter().all(|t| *t == T::Many)
    }
}

/// The literal start of a wildcard pattern.
fn literal_prefix(pattern: &str) -> String {
    let mut out = String::new();
    let mut it = pattern.chars();
    while let Some(c) = it.next() {
        match c {
            '*' | '?' => break,
            '\\' => out.extend(it.next()),
            c => out.push(c),
        }
    }
    out
}

fn regexp(field: &str, re: &str, ci: bool) -> Result<StrTest> {
    // Lucene gives these a meaning that the regex crate does not have.
    let mut esc = false;
    let mut class = false;
    for c in re.chars() {
        if !esc && !class && "~&<>@#\"".contains(c) {
            return Err(Error::unsupported(format!(
                "the operator `{c}` in a regular expression (escape it to match the character)"
            )));
        }
        match c {
            '[' if !esc => class = true,
            ']' if !esc => class = false,
            _ => {}
        }
        esc = c == '\\' && !esc;
    }
    let r = regex::RegexBuilder::new(&format!("^(?:{re})$"))
        .case_insensitive(ci)
        .dot_matches_new_line(true)
        .size_limit(4 << 20)
        .build()
        .map_err(|e| shard(field, e))?;
    Ok(Box::new(move |s| r.is_match(s)))
}

fn cidr(field: &str, s: &str) -> Result<(IpAddr, u8)> {
    let bad = || shard(field, format!("'{s}' is not an IP string literal."));
    let (a, n) = s.split_once('/').ok_or_else(bad)?;
    let a: IpAddr = a.parse().map_err(|_| bad())?;
    let n: u8 = n.parse().map_err(|_| bad())?;
    if n > if a.is_ipv4() { 32 } else { 128 } {
        return Err(bad());
    }
    Ok((a, n))
}

fn in_net(a: IpAddr, net: IpAddr, n: u8) -> bool {
    match (a, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            n == 0 || (u32::from(a) ^ u32::from(b)) >> (32 - u32::from(n)) == 0
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            n == 0 || (u128::from(a) ^ u128::from(b)) >> (128 - u32::from(n)) == 0
        }
        _ => false,
    }
}

/// The order OpenSearch gives addresses: IPv4 as IPv4-mapped IPv6.
fn ip_key(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => u128::from(a.to_ipv6_mapped()),
        IpAddr::V6(a) => u128::from(a),
    }
}

impl M {
    fn term(d: &FieldDef, field: &str, v: &Value, ci: bool, now: i64) -> Result<M> {
        let number = || {
            Error::new(
                400,
                "query_shard_exception",
                format!("failed to create query: For input string: \"{}\"", plain(v)),
            )
        };
        Ok(match d.kind {
            Kind::Keyword | Kind::Text if ci => {
                let want = plain(v).to_lowercase();
                M::Scan(String::new(), Box::new(move |s| s.to_lowercase() == want))
            }
            Kind::Keyword | Kind::Text => M::Strs(vec![plain(v)]),
            Kind::Ip => {
                let s = plain(v);
                match canonical_ip(&s) {
                    Some(a) => M::Strs(vec![a]),
                    None => {
                        let (net, n) = cidr(field, &s)?;
                        M::Scan(
                            String::new(),
                            Box::new(move |s| s.parse().is_ok_and(|a| in_net(a, net, n))),
                        )
                    }
                }
            }
            Kind::Int => {
                let f = float_of(v).ok_or_else(number)?;
                match int_of(v) {
                    Some(i) if f.fract() == 0.0 => M::Ints(vec![i..=i]),
                    _ => M::Nothing,
                }
            }
            Kind::Float => {
                let f = float_of(v).ok_or_else(number)?;
                // `float` keeps 32 bits in OpenSearch; the stored value has 64.
                M::Floats(vec![f..=f])
            }
            Kind::Bool => {
                let b = bool_of(v).ok_or_else(|| {
                    shard(
                        field,
                        format!(
                            "Can't parse boolean value [{}], expected [true] or [false]",
                            plain(v)
                        ),
                    )
                })?;
                M::Ints(vec![b as i64..=b as i64])
            }
            Kind::Date => {
                let at = |up| dates::math(&plain(v), &d.format, &TimeZone::UTC, now, up);
                M::Ints(vec![at(false)?..=at(true)?])
            }
            Kind::Template => {
                let n = templates::read(v).ok_or_else(|| {
                    shard(
                        field,
                        format!("a template number has 16 hex digits, not [{}]", plain(v)),
                    )
                })?;
                M::Ints(vec![n..=n])
            }
            Kind::GeoPoint | Kind::Stored => {
                return Err(shard(
                    field,
                    format!("Cannot search on field [{field}] since it is not indexed."),
                ));
            }
        })
    }

    fn range(d: &FieldDef, field: &str, r: &Range, now: i64) -> Result<M> {
        Ok(match d.kind {
            Kind::Date => {
                let tz = r.tz.as_deref().map_or(Ok(TimeZone::UTC), dates::zone)?;
                let fmt = r.format.as_deref().unwrap_or(&d.format);
                let at = |v: &Value, up| dates::math(&plain(v), fmt, &tz, now, up);
                let mut lo = i64::MIN;
                let mut hi = i64::MAX;
                if let Some(v) = &r.gte {
                    lo = lo.max(at(v, false)?);
                }
                if let Some(v) = &r.gt {
                    lo = lo.max(at(v, true)?.saturating_add(1));
                }
                if let Some(v) = &r.lte {
                    hi = hi.min(at(v, true)?);
                }
                if let Some(v) = &r.lt {
                    hi = hi.min(at(v, false)?.saturating_sub(1));
                }
                if lo > hi {
                    M::Nothing
                } else {
                    M::Ints(vec![lo..=hi])
                }
            }
            Kind::Int | Kind::Float | Kind::Bool => {
                let num = |v: &Value| {
                    float_of(v)
                        .or_else(|| bool_of(v).map(|b| f64::from(u8::from(b))))
                        .ok_or_else(|| shard(field, format!("For input string: \"{}\"", plain(v))))
                };
                if d.kind == Kind::Float {
                    let (mut lo, mut hi) = (f64::MIN, f64::MAX);
                    if let Some(v) = &r.gte {
                        lo = lo.max(num(v)?);
                    }
                    if let Some(v) = &r.gt {
                        lo = lo.max(num(v)?.next_up());
                    }
                    if let Some(v) = &r.lte {
                        hi = hi.min(num(v)?);
                    }
                    if let Some(v) = &r.lt {
                        hi = hi.min(num(v)?.next_down());
                    }
                    return Ok(if lo > hi {
                        M::Nothing
                    } else {
                        M::Floats(vec![lo..=hi])
                    });
                }
                // Whole numbers keep all 64 bits; a fraction rounds inward.
                let whole = |v: &Value, up: bool| -> Result<(i64, bool)> {
                    let f = num(v)?;
                    if f.fract() == 0.0 {
                        return Ok((int_of(v).unwrap_or(f as i64), true));
                    }
                    Ok((if up { f.ceil() } else { f.floor() } as i64, false))
                };
                let (mut lo, mut hi) = (i64::MIN, i64::MAX);
                if let Some(v) = &r.gte {
                    lo = lo.max(whole(v, true)?.0);
                }
                if let Some(v) = &r.gt {
                    let (n, exact) = whole(v, true)?;
                    lo = lo.max(n.saturating_add(exact as i64));
                }
                if let Some(v) = &r.lte {
                    hi = hi.min(whole(v, false)?.0);
                }
                if let Some(v) = &r.lt {
                    let (n, exact) = whole(v, false)?;
                    hi = hi.min(n.saturating_sub(exact as i64));
                }
                if lo > hi {
                    M::Nothing
                } else {
                    M::Ints(vec![lo..=hi])
                }
            }
            Kind::Keyword | Kind::Text => {
                let s = |v: &Option<Value>| v.as_ref().map(plain);
                let (gt, gte, lt, lte) = (s(&r.gt), s(&r.gte), s(&r.lt), s(&r.lte));
                M::Scan(
                    String::new(),
                    Box::new(move |s| {
                        gt.as_deref().is_none_or(|x| s > x)
                            && gte.as_deref().is_none_or(|x| s >= x)
                            && lt.as_deref().is_none_or(|x| s < x)
                            && lte.as_deref().is_none_or(|x| s <= x)
                    }),
                )
            }
            Kind::Ip => {
                let a = |v: &Option<Value>| -> Result<Option<u128>> {
                    let Some(v) = v else { return Ok(None) };
                    let s = plain(v);
                    let a = s
                        .parse()
                        .map_err(|_| shard(field, format!("'{s}' is not an IP string literal.")))?;
                    Ok(Some(ip_key(a)))
                };
                let (gt, gte, lt, lte) = (a(&r.gt)?, a(&r.gte)?, a(&r.lt)?, a(&r.lte)?);
                M::Scan(
                    String::new(),
                    Box::new(move |s| {
                        let Ok(a) = s.parse().map(ip_key) else {
                            return false;
                        };
                        gt.is_none_or(|x| a > x)
                            && gte.is_none_or(|x| a >= x)
                            && lt.is_none_or(|x| a < x)
                            && lte.is_none_or(|x| a <= x)
                    }),
                )
            }
            Kind::Template | Kind::GeoPoint | Kind::Stored => {
                return Err(shard(
                    field,
                    format!(
                        "Field [{field}] of type [{}] does not support range queries",
                        d.ty
                    ),
                ));
            }
        })
    }

    fn leaf(d: &FieldDef, field: &str, l: &Leaf, now: i64) -> Result<M> {
        let stringy = matches!(d.kind, Kind::Keyword | Kind::Text | Kind::Ip);
        if !d.searchable && !matches!(l, Leaf::Exists) {
            return Err(shard(
                field,
                format!("Cannot search on field [{field}] since it is not indexed."),
            ));
        }
        let lenient = matches!(
            l,
            Leaf::Match { lenient: true, .. } | Leaf::Phrase { lenient: true, .. }
        );
        let soften = |m: Result<M>| {
            if lenient {
                Ok(m.unwrap_or(M::Nothing))
            } else {
                m
            }
        };
        Ok(match l {
            Leaf::Exists => M::Exists,
            Leaf::Term { value, ci } => M::term(d, field, value, *ci, now)?,
            Leaf::Terms(v) => {
                let mut strs = Vec::new();
                let mut ints = Vec::new();
                let mut floats = Vec::new();
                let mut tests: Vec<StrTest> = Vec::new();
                for x in v {
                    match M::term(d, field, x, false, now)? {
                        M::Strs(s) => strs.extend(s),
                        M::Ints(r) => ints.extend(r),
                        M::Floats(r) => floats.extend(r),
                        M::Scan(_, t) => tests.push(t),
                        _ => {}
                    }
                }
                if !tests.is_empty() {
                    M::Scan(
                        String::new(),
                        Box::new(move |s| {
                            strs.iter().any(|x| x == s) || tests.iter().any(|t| t(s))
                        }),
                    )
                } else if !ints.is_empty() {
                    M::Ints(ints)
                } else if !floats.is_empty() {
                    M::Floats(floats)
                } else {
                    M::Strs(strs)
                }
            }
            Leaf::Range(r) => M::range(d, field, r, now)?,
            Leaf::Match { text, and, msm, .. } if d.kind == Kind::Text => {
                let w = words(&plain(text));
                let need = match msm {
                    _ if *and => w.len(),
                    Some(m) => min_match(m, w.len())?.max(1),
                    None => 1,
                };
                M::Words { words: w, need }
            }
            Leaf::Match { text, .. } => soften(M::term(d, field, text, false, now))?,
            Leaf::Phrase {
                text, slop, prefix, ..
            } if d.kind == Kind::Text => M::Phrase {
                words: words(text),
                slop: *slop,
                prefix: *prefix,
            },
            Leaf::Phrase {
                text,
                prefix: false,
                ..
            } => soften(M::term(d, field, &Value::String(text.clone()), false, now))?,
            Leaf::Phrase { text, .. } if d.kind == Kind::Keyword => {
                let t = text.clone();
                M::Scan(text.clone(), Box::new(move |s| s.starts_with(&t)))
            }
            Leaf::Phrase { .. } if lenient => M::Nothing,
            Leaf::Prefix { value, ci } if stringy => {
                let (v, ci) = (fold(*ci, value), *ci);
                let start = if ci { String::new() } else { v.clone() };
                M::Scan(start, Box::new(move |s| fold(ci, s).starts_with(&v)))
            }
            Leaf::Wildcard { value, ci } if stringy => {
                // Words of a text field are in lower case, and OpenSearch
                // brings the pattern to the same form.
                let ci = *ci;
                let v = fold(ci || d.kind == Kind::Text, value);
                let t = wildcard(&v);
                let start = if ci {
                    String::new()
                } else {
                    literal_prefix(&v)
                };
                M::Scan(
                    start,
                    Box::new(move |s| if ci { t(&s.to_lowercase()) } else { t(s) }),
                )
            }
            Leaf::Regexp { value, ci } if stringy => {
                M::Scan(String::new(), regexp(field, value, *ci)?)
            }
            _ => {
                return Err(shard(
                    field,
                    format!(
                        "this query can only be used on keyword and text fields, not on [{field}] of type [{}]",
                        d.ty
                    ),
                ));
            }
        })
    }
}

/// The fields a pattern names, or all that hold searchable values.
fn expand<'a>(ctx: &Ctx<'a>, patterns: &[String]) -> Vec<(&'a str, &'a FieldDef)> {
    let any = ["*".to_string()];
    let patterns = match patterns {
        [] if ctx.default_fields.is_empty() => &any[..],
        [] => ctx.default_fields,
        p => p,
    };
    let mut out: Vec<(&str, &FieldDef)> = Vec::new();
    for p in patterns {
        if p.contains('*') {
            out.extend(
                ctx.mapping
                    .fields
                    .iter()
                    .filter(|(k, d)| d.searchable && glob(p, k))
                    .map(|(k, d)| (k.as_str(), d)),
            );
        } else {
            out.extend(
                ctx.mapping
                    .fields
                    .get_key_value(p.as_str())
                    .filter(|(_, d)| d.searchable)
                    .map(|(k, d)| (k.as_str(), d)),
            );
        }
    }
    out.sort_unstable_by_key(|(k, _)| *k);
    out.dedup_by_key(|(k, _)| *k);
    out
}

/// A leaf on several fields never fails for a field of the wrong type when
/// the fields were not named one by one.
fn multi_leaf(fields: &[String], l: &Leaf) -> Leaf {
    let mut l = l.clone();
    if fields.is_empty() || fields.iter().any(|f| f.contains('*')) {
        match &mut l {
            Leaf::Match { lenient, .. } | Leaf::Phrase { lenient, .. } => *lenient = true,
            _ => {}
        }
    }
    l
}

impl<'a> Seg<'a> {
    fn max_doc(&self) -> u32 {
        self.reader.max_doc()
    }

    fn none(&self) -> Bits {
        Bits::none(self.max_doc())
    }

    /// Matching documents that are not deleted.
    pub fn matches(&self, q: &Q) -> Result<Bits> {
        let mut b = self.bits(q)?;
        if let Some(alive) = self.reader.alive_bitset() {
            let mut a = self.none();
            alive.iter_alive().for_each(|d| a.set(d));
            b.and(&a);
        }
        Ok(b)
    }

    pub fn bits(&self, q: &Q) -> Result<Bits> {
        Ok(match q {
            Q::All => Bits::all(self.max_doc()),
            Q::None => self.none(),
            Q::Const(q, _) | Q::Boost(q, _) => self.bits(q)?,
            Q::Ids(ids) => {
                let mut b = self.none();
                for id in ids {
                    self.postings(&Term::from_field_text(self.ctx.fields.id, id), &mut b)?;
                }
                b
            }
            Q::Bool(b) => self.boolean(b)?,
            Q::Leaf(f, l) => self.leaf(f, l)?,
            Q::Multi { fields, leaf } => {
                if fields.len() == 1 && fields[0] == ALL {
                    return self.leaf(ALL, leaf);
                }
                let l = multi_leaf(fields, leaf);
                let mut out = self.none();
                for (name, d) in expand(&self.ctx, fields) {
                    match M::leaf(d, name, &l, self.ctx.now) {
                        Ok(m) => out.or(&self.apply(d, name, &m)?),
                        // Wildcards and ranges skip fields of other types.
                        Err(_)
                            if !matches!(
                                l,
                                Leaf::Match { .. } | Leaf::Phrase { .. } | Leaf::Regexp { .. }
                            ) => {}
                        Err(e) => return Err(e),
                    }
                }
                out
            }
            Q::Nested {
                path,
                q,
                ignore_unmapped,
            } => {
                if !self.ctx.mapping.objects.get(path).is_some_and(|o| o.nested) {
                    if *ignore_unmapped {
                        return Ok(self.none());
                    }
                    return Err(shard(
                        path,
                        format!("[nested] failed to find nested object under path [{path}]"),
                    ));
                }
                let mut may = self.none();
                self.present(&format!("{NESTED_PREFIX}{path}"), &mut may)?;
                let mut out = self.none();
                for d in may.iter() {
                    let doc: TantivyDocument = self.reader.get_store_reader(4)?.get(d)?;
                    let v: Value = serde_json::from_slice(source_of(&doc, self.ctx.fields))
                        .map_err(|e| Error::internal(e.to_string()))?;
                    let mut objs = Vec::new();
                    objects_at(&v, path, &mut objs);
                    for o in objs {
                        let p = self.ctx.mapping.parse_nested(path, o);
                        if eval_values(&self.ctx, q, &p)? {
                            out.set(d);
                            break;
                        }
                    }
                }
                out
            }
        })
    }

    fn boolean(&self, b: &Bool) -> Result<Bits> {
        let mut out = Bits::all(self.max_doc());
        for q in b.must.iter().chain(&b.filter) {
            if out.is_empty() {
                break;
            }
            out.and(&self.bits(q)?);
        }
        if !b.should.is_empty() {
            let need = match &b.msm {
                Some(m) => min_match(m, b.should.len())?,
                None => usize::from(b.must.is_empty() && b.filter.is_empty()),
            };
            if need == 1 {
                let mut any = self.none();
                for q in &b.should {
                    any.or(&self.bits(q)?);
                }
                out.and(&any);
            } else if need > 1 {
                let mut n = vec![0u16; self.max_doc() as usize];
                for q in &b.should {
                    self.bits(q)?.iter().for_each(|d| n[d as usize] += 1);
                }
                let mut any = self.none();
                n.iter()
                    .enumerate()
                    .filter(|(_, c)| usize::from(**c) >= need)
                    .for_each(|(d, _)| any.set(d as u32));
                out.and(&any);
            }
        }
        for q in &b.must_not {
            if out.is_empty() {
                break;
            }
            out.and_not(&self.bits(q)?);
        }
        Ok(out)
    }

    fn leaf(&self, field: &str, l: &Leaf) -> Result<Bits> {
        match field {
            "_id" => {
                return match l {
                    Leaf::Term { value, .. } | Leaf::Match { text: value, .. } => {
                        self.bits(&Q::Ids(vec![plain(value)]))
                    }
                    Leaf::Phrase {
                        text,
                        prefix: false,
                        ..
                    } => self.bits(&Q::Ids(vec![text.clone()])),
                    Leaf::Terms(v) => self.bits(&Q::Ids(v.iter().map(plain).collect())),
                    Leaf::Exists => Ok(Bits::all(self.max_doc())),
                    _ => Err(Error::unsupported("this query on [_id]")),
                };
            }
            "_index" => {
                let is = |v: &str| glob(v, self.ctx.index);
                let yes = match l {
                    Leaf::Term { value, .. } | Leaf::Match { text: value, .. } => is(&plain(value)),
                    Leaf::Phrase { text, .. } => is(text),
                    Leaf::Terms(v) => v.iter().any(|v| is(&plain(v))),
                    Leaf::Wildcard { value, .. } => wildcard(value)(self.ctx.index),
                    Leaf::Prefix { value, .. } => self.ctx.index.starts_with(value.as_str()),
                    Leaf::Exists => true,
                    _ => return Err(Error::unsupported("this query on [_index]")),
                };
                return Ok(if yes {
                    Bits::all(self.max_doc())
                } else {
                    self.none()
                });
            }
            ALL => {
                let d = all_def();
                return self.apply(&d, ALL, &M::leaf(&d, ALL, l, self.ctx.now)?);
            }
            _ => {}
        }
        if let (Leaf::Exists, true) = (l, field.contains('*')) {
            let mut out = self.none();
            for (k, d) in self
                .ctx
                .mapping
                .fields
                .iter()
                .filter(|(k, _)| glob(field, k))
            {
                out.or(&self.apply(d, k, &M::Exists)?);
            }
            return Ok(out);
        }
        let Some(d) = self.ctx.mapping.field(field) else {
            if let Leaf::GeoBox {
                ignore_unmapped: false,
                ..
            } = l
            {
                return Err(shard(
                    field,
                    format!("failed to find geo_point field [{field}]"),
                ));
            }
            let mut b = self.none();
            if matches!(l, Leaf::Exists) && self.ctx.mapping.objects.contains_key(field) {
                self.present(field, &mut b)?;
            }
            return Ok(b);
        };
        if self.ctx.mapping.nested_root(field).is_some() {
            // Visible only inside a `nested` clause.
            return Ok(self.none());
        }
        if let Leaf::GeoBox {
            top,
            left,
            bottom,
            right,
            ..
        } = l
        {
            if d.kind != Kind::GeoPoint {
                return Err(shard(
                    field,
                    format!("field [{field}] is not a geo_point field"),
                ));
            }
            let mut b = self.floats(&format!("{field}@lat"), &[*bottom..=*top])?;
            let lon = if left <= right {
                vec![*left..=*right]
            } else {
                vec![*left..=180.0, -180.0..=*right]
            };
            b.and(&self.floats(&format!("{field}@lon"), &lon)?);
            return Ok(b);
        }
        self.apply(d, field, &M::leaf(d, field, l, self.ctx.now)?)
    }

    fn present(&self, path: &str, b: &mut Bits) -> Result<()> {
        self.postings(&Term::from_field_text(self.ctx.fields.present, path), b)
    }

    fn postings(&self, t: &Term, b: &mut Bits) -> Result<()> {
        let inv = self.reader.inverted_index(t.field())?;
        if let Some(p) = inv.read_postings(t, IndexRecordOption::Basic)? {
            fill(p, b);
        }
        Ok(())
    }

    fn string_term(&self, d: &FieldDef, path: &str, s: &str) -> Term {
        let f = self.ctx.fields;
        if path == ALL {
            return Term::from_field_text(f.all, s);
        }
        let field = if d.kind == Kind::Text { f.txt } else { f.kw };
        let mut t = Term::from_field_json_path(field, path, true);
        t.append_type_and_str(s);
        t
    }

    fn apply(&self, d: &FieldDef, path: &str, m: &M) -> Result<Bits> {
        let mut b = self.none();
        match m {
            M::Nothing => {}
            M::Strs(v) => {
                for s in v {
                    self.postings(&self.string_term(d, path, s), &mut b)?;
                }
            }
            M::Scan(start, test) => self.scan(d, path, start, test, &mut b)?,
            M::Ints(r) => b = self.ints(path, r)?,
            M::Floats(r) => b = self.floats(path, r)?,
            M::Words { words, need } => {
                if words.is_empty() {
                    return Ok(b);
                }
                if *need >= words.len() {
                    b = Bits::all(self.max_doc());
                    for w in words {
                        let mut x = self.none();
                        self.postings(&self.string_term(d, path, w), &mut x)?;
                        b.and(&x);
                    }
                } else if *need <= 1 {
                    for w in words {
                        self.postings(&self.string_term(d, path, w), &mut b)?;
                    }
                } else {
                    let mut n = vec![0u16; self.max_doc() as usize];
                    for w in words {
                        let mut x = self.none();
                        self.postings(&self.string_term(d, path, w), &mut x)?;
                        x.iter().for_each(|d| n[d as usize] += 1);
                    }
                    n.iter()
                        .enumerate()
                        .filter(|(_, c)| usize::from(**c) >= *need)
                        .for_each(|(d, _)| b.set(d as u32));
                }
            }
            M::Phrase {
                words,
                slop,
                prefix,
            } => {
                let terms: Vec<Term> = words.iter().map(|w| self.string_term(d, path, w)).collect();
                let q: Box<dyn Query> = match (&terms[..], prefix) {
                    ([], _) => return Ok(b),
                    ([_], false) => return self.apply(d, path, &M::Strs(words.clone())),
                    ([_], true) => {
                        let w = words[0].clone();
                        return self.apply(
                            d,
                            path,
                            &M::Scan(w.clone(), Box::new(move |s| s.starts_with(&w))),
                        );
                    }
                    (_, false) => {
                        let mut q = PhraseQuery::new(terms);
                        q.set_slop(*slop);
                        Box::new(q)
                    }
                    (_, true) if *slop == 0 => {
                        let mut q = PhrasePrefixQuery::new(terms);
                        q.set_max_expansions(u32::MAX);
                        Box::new(q)
                    }
                    _ => return Err(Error::unsupported("[slop] in [match_phrase_prefix]")),
                };
                let w = q.weight(EnableScoring::disabled_from_searcher(self.searcher))?;
                w.for_each_no_score(self.reader, &mut |docs| docs.iter().for_each(|d| b.set(*d)))?;
            }
            M::Exists => match d.kind {
                Kind::Stored => {}
                Kind::Text | Kind::GeoPoint => self.present(path, &mut b)?,
                k => {
                    let table = if matches!(k, Kind::Keyword | Kind::Ip) {
                        "kw"
                    } else {
                        "num"
                    };
                    for h in self
                        .reader
                        .fast_fields()
                        .dynamic_column_handles(&format!("{table}.{path}"))?
                    {
                        match h.open()?.column_index() {
                            ColumnIndex::Empty { .. } => {}
                            ColumnIndex::Full => b = Bits::all(self.max_doc()),
                            ColumnIndex::Optional(o) => {
                                o.iter_non_null_docs().for_each(|d| b.set(d))
                            }
                            i => (0..self.max_doc())
                                .filter(|d| i.has_value(*d))
                                .for_each(|d| b.set(d)),
                        }
                    }
                }
            },
        }
        Ok(b)
    }

    /// Tests every distinct value of a field that starts with `start`.
    fn scan(
        &self,
        d: &FieldDef,
        path: &str,
        start: &str,
        test: &StrTest,
        b: &mut Bits,
    ) -> Result<()> {
        let t = self.string_term(d, path, start);
        let field: Field = t.field();
        let from = t.serialized_value_bytes().to_vec();
        let head = self.string_term(d, path, "").serialized_value_bytes().len();
        let inv = self.reader.inverted_index(field)?;
        let mut s = inv.terms().range().ge(&from).into_stream()?;
        while s.advance() {
            if !s.key().starts_with(&from) {
                break;
            }
            if std::str::from_utf8(&s.key()[head..]).is_ok_and(test) {
                fill(
                    inv.read_postings_from_terminfo(s.value(), IndexRecordOption::Basic)?,
                    b,
                );
            }
        }
        Ok(())
    }

    fn ints(&self, path: &str, ranges: &[RangeInclusive<i64>]) -> Result<Bits> {
        let mut b = self.none();
        for h in self
            .reader
            .fast_fields()
            .dynamic_column_handles(&format!("num.{path}"))?
        {
            match h.open()? {
                DynamicColumn::I64(c) => {
                    for r in ranges {
                        self.whole_in_range(path, &c, r, &mut b);
                    }
                }
                DynamicColumn::U64(c) => {
                    for r in ranges.iter().filter(|r| *r.end() >= 0) {
                        in_range(&c, (*r.start()).max(0) as u64..=*r.end() as u64, &mut b);
                    }
                }
                DynamicColumn::F64(c) => ranges
                    .iter()
                    .for_each(|r| in_range(&c, *r.start() as f64..=*r.end() as f64, &mut b)),
                _ => {}
            }
        }
        Ok(b)
    }

    /// As `in_range`, but reads only the blocks that hold an end of the range.
    fn whole_in_range(&self, path: &str, c: &Column<i64>, r: &RangeInclusive<i64>, b: &mut Bits) {
        let (min, max) = (c.min_value(), c.max_value());
        if r.start() > &max || r.end() < &min || r.start() > r.end() {
            return;
        }
        if !matches!(c.index, ColumnIndex::Full) {
            return in_range(c, r.clone(), b);
        }
        if r.start() <= &min && r.end() >= &max {
            *b = Bits::all(c.num_docs());
            return;
        }
        let z = zones::of(self.reader.segment_id(), path, c);
        zones::in_range(c, z.as_deref(), r, b);
    }

    fn floats(&self, path: &str, ranges: &[RangeInclusive<f64>]) -> Result<Bits> {
        let mut b = self.none();
        for h in self
            .reader
            .fast_fields()
            .dynamic_column_handles(&format!("num.{path}"))?
        {
            match h.open()? {
                DynamicColumn::F64(c) => {
                    ranges.iter().for_each(|r| in_range(&c, r.clone(), &mut b))
                }
                // A column whose values are all whole is kept as integers.
                DynamicColumn::I64(c) => ranges.iter().for_each(|r| {
                    in_range(&c, r.start().ceil() as i64..=r.end().floor() as i64, &mut b)
                }),
                DynamicColumn::U64(c) => ranges.iter().filter(|r| *r.end() >= 0.0).for_each(|r| {
                    in_range(
                        &c,
                        r.start().max(0.0).ceil() as u64..=r.end().floor() as u64,
                        &mut b,
                    )
                }),
                _ => {}
            }
        }
        Ok(b)
    }

    /// The parts of a query that add to the score, in a fixed order, each
    /// with the documents it adds to. A word or keyword counts more the
    /// rarer it is; everything else counts 1.
    pub fn score_parts(
        &self,
        q: &Q,
        mask: &Bits,
        boost: f32,
        out: &mut Vec<(Bits, f32, bool)>,
    ) -> Result<()> {
        match q {
            Q::Boost(q, b) => self.score_parts(q, mask, boost * b, out)?,
            Q::Bool(b) => {
                let mut m = self.bits(q)?;
                m.and(mask);
                for q in b.must.iter().chain(&b.should) {
                    self.score_parts(q, &m, boost, out)?;
                }
            }
            Q::Const(_, b) => out.push((self.masked(q, mask)?, boost * b, false)),
            Q::Leaf(f, Leaf::Match { text, .. })
                if self
                    .ctx
                    .mapping
                    .field(f)
                    .is_some_and(|d| d.kind == Kind::Text)
                    || f == ALL =>
            {
                let all = self.masked(q, mask)?;
                for w in words(&plain(text)) {
                    let l = Leaf::Match {
                        text: Value::String(w),
                        and: true,
                        msm: None,
                        lenient: true,
                    };
                    let mut b = self.leaf(f, &l)?;
                    b.and(&all);
                    out.push((b, boost, true));
                }
            }
            Q::Leaf(_, Leaf::Term { .. } | Leaf::Match { .. } | Leaf::Phrase { .. })
            | Q::Multi {
                leaf: Leaf::Match { .. } | Leaf::Phrase { .. },
                ..
            } => {
                out.push((self.masked(q, mask)?, boost, true));
            }
            _ => out.push((self.masked(q, mask)?, boost, false)),
        }
        Ok(())
    }

    fn masked(&self, q: &Q, mask: &Bits) -> Result<Bits> {
        let mut b = self.bits(q)?;
        b.and(mask);
        Ok(b)
    }
}

/// Whether scoring evaluates only what finding the matches has evaluated
/// already. If so, a search that shows no hits can leave the scores out and
/// still refuse exactly the same queries. Of several `must` clauses the later
/// ones may have been skipped, once nothing was left to match.
pub fn scoring_adds_nothing(q: &Q) -> bool {
    match q {
        Q::Boost(q, _) => scoring_adds_nothing(q),
        Q::Bool(b) => {
            b.must.iter().filter(|q| !matches!(q, Q::All)).count() <= 1
                && b.must.iter().chain(&b.should).all(scoring_adds_nothing)
        }
        _ => true,
    }
}

fn in_range<T: PartialOrd + Copy + std::fmt::Debug + Send + Sync + 'static>(
    c: &tantivy::columnar::Column<T>,
    r: RangeInclusive<T>,
    b: &mut Bits,
) {
    let (min, max) = (c.min_value(), c.max_value());
    if r.start() > &max || r.end() < &min || r.start() > r.end() {
        return;
    }
    if r.start() <= &min && r.end() >= &max && matches!(c.index, ColumnIndex::Full) {
        *b = Bits::all(c.num_docs());
        return;
    }
    let mut docs = Vec::new();
    // In pieces, so that a wide range does not need one long list.
    for from in (0..c.num_docs()).step_by(1 << 16) {
        docs.clear();
        c.get_docids_for_value_range(
            r.clone(),
            from..(from + (1 << 16)).min(c.num_docs()),
            &mut docs,
        );
        docs.iter().for_each(|d| b.set(*d));
    }
}

fn fill(mut p: impl Postings, b: &mut Bits) {
    let mut d = p.doc();
    while d != TERMINATED {
        b.set(d);
        d = p.advance();
    }
}

fn all_def() -> FieldDef {
    FieldDef {
        ty: "text".into(),
        kind: Kind::Text,
        ignore_above: usize::MAX,
        format: String::new(),
        null_value: None,
        subs: vec![],
        searchable: true,
        aggregatable: false,
    }
}

/// Every object at a dotted path, through lists.
fn objects_at<'v>(v: &'v Value, path: &str, out: &mut Vec<&'v serde_json::Map<String, Value>>) {
    match v {
        Value::Array(a) => a.iter().for_each(|x| objects_at(x, path, out)),
        Value::Object(o) if path.is_empty() => out.push(o),
        Value::Object(o) => {
            for (k, x) in o {
                if k == path {
                    objects_at(x, "", out);
                } else if let Some(rest) = path
                    .strip_prefix(k.as_str())
                    .and_then(|r| r.strip_prefix('.'))
                {
                    objects_at(x, rest, out);
                }
            }
        }
        _ => {}
    }
}

/// The same query on values in memory, for one nested object.
fn eval_values(ctx: &Ctx, q: &Q, p: &Parsed) -> Result<bool> {
    let all = |v: &[Q]| -> Result<bool> {
        for q in v {
            if !eval_values(ctx, q, p)? {
                return Ok(false);
            }
        }
        Ok(true)
    };
    Ok(match q {
        Q::All => true,
        Q::None => false,
        Q::Const(q, _) | Q::Boost(q, _) => eval_values(ctx, q, p)?,
        Q::Bool(b) => {
            let mut n = 0;
            for q in &b.should {
                n += usize::from(eval_values(ctx, q, p)?);
            }
            let need = match &b.msm {
                _ if b.should.is_empty() => 0,
                Some(m) => min_match(m, b.should.len())?,
                None => usize::from(b.must.is_empty() && b.filter.is_empty()),
            };
            let mut not = false;
            for q in &b.must_not {
                not |= eval_values(ctx, q, p)?;
            }
            n >= need && !not && all(&b.must)? && all(&b.filter)?
        }
        Q::Leaf(f, l) => {
            let path = format!("{NESTED_PREFIX}{f}");
            let Some(d) = ctx.mapping.field(f) else {
                return Ok(matches!(l, Leaf::Exists) && p.present.contains(&path));
            };
            let m = M::leaf(d, f, l, ctx.now)?;
            let mut vals = p.vals.iter().filter(|(k, _)| *k == path).map(|(_, v)| v);
            match m {
                M::Nothing => false,
                M::Exists => p.present.contains(&path),
                M::Strs(want) => vals.any(|v| match v {
                    Val::Kw(s) => want.contains(s),
                    Val::Text(s) => words(s).iter().any(|w| want.contains(w)),
                    _ => false,
                }),
                M::Scan(_, t) => vals.any(|v| match v {
                    Val::Kw(s) => t(s),
                    Val::Text(s) => words(s).iter().any(|w| t(w)),
                    _ => false,
                }),
                M::Ints(r) => {
                    vals.any(|v| matches!(v, Val::Int(i) if r.iter().any(|r| r.contains(i))))
                }
                M::Floats(r) => {
                    vals.any(|v| matches!(v, Val::Float(x) if r.iter().any(|r| r.contains(x))))
                }
                M::Words { words: want, need } => {
                    let have: Vec<String> = vals
                        .flat_map(|v| {
                            if let Val::Text(s) = v {
                                words(s)
                            } else {
                                vec![]
                            }
                        })
                        .collect();
                    !want.is_empty() && want.iter().filter(|w| have.contains(w)).count() >= need
                }
                M::Phrase { .. } => return Err(Error::unsupported("a phrase inside [nested]")),
            }
        }
        _ => return Err(Error::unsupported("this query inside [nested]")),
    })
}

type Marker = Box<dyn Fn(&str, &str, bool) -> Vec<(usize, usize)>>;

/// Finds, in a value of a field, the byte ranges that made it match. The
/// last argument says whether the value was split into words.
pub fn marker(ctx: &Ctx, q: &Q) -> Result<Marker> {
    fn collect(ctx: &Ctx, q: &Q, out: &mut Vec<(String, M)>) -> Result<()> {
        match q {
            Q::Bool(b) => {
                for q in b.must.iter().chain(&b.should).chain(&b.filter) {
                    collect(ctx, q, out)?;
                }
            }
            Q::Const(q, _) | Q::Boost(q, _) => collect(ctx, q, out)?,
            Q::Leaf(f, l) if f == ALL => {
                out.push((ALL.into(), M::leaf(&all_def(), ALL, l, ctx.now)?))
            }
            Q::Leaf(f, l) => {
                if let Some(d) = ctx.mapping.field(f) {
                    out.push((f.clone(), M::leaf(d, f, l, ctx.now)?));
                }
            }
            Q::Multi { fields, leaf } => {
                let l = multi_leaf(fields, leaf);
                for (f, d) in expand(ctx, fields) {
                    out.extend(M::leaf(d, f, &l, ctx.now).ok().map(|m| (f.to_string(), m)));
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut list = Vec::new();
    collect(ctx, q, &mut list)?;
    Ok(Box::new(move |path, s, is_text| {
        let mut out = Vec::new();
        for (f, m) in &list {
            if f != path && f != ALL {
                continue;
            }
            let split = is_text || f == ALL;
            let hit = |w: &str| match m {
                M::Strs(v) => v.iter().any(|x| x == w),
                M::Words { words, .. } => words.iter().any(|x| x == w),
                M::Phrase { words, prefix, .. } => {
                    words.iter().any(|x| x == w)
                        || *prefix && words.last().is_some_and(|x| w.starts_with(x.as_str()))
                }
                M::Scan(start, t) => w.starts_with(start.as_str()) && t(w),
                _ => false,
            };
            if split {
                out.extend(
                    words_at(s)
                        .into_iter()
                        .filter(|(_, _, w)| hit(w))
                        .map(|(a, b, _)| (a, b)),
                );
            } else if hit(s) {
                out.push((0, s.len()));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }))
}

/// Orders two keys of a bucket or sort the way their type does.
pub fn cmp_f64(a: f64, b: f64) -> Ordering {
    a.partial_cmp(&b).unwrap_or(Ordering::Equal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_and_min_match() {
        for (p, s, want) in [
            ("a*c", "abc", true),
            ("a*c", "abd", false),
            ("*", "", true),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("a\\*c", "a*c", true),
            ("a\\*c", "abc", false),
            ("*b*b*", "abab", true),
            ("*x", "axax", true),
        ] {
            assert_eq!(wildcard(p)(s), want, "{p} {s}");
        }
        assert_eq!(literal_prefix("ab\\*c*d"), "ab*c");
        assert_eq!(min_match("75%", 4).unwrap(), 3);
        assert_eq!(min_match("-1", 4).unwrap(), 3);
        assert!(min_match("2<75%", 4).is_err());
    }

    #[test]
    fn regexes_are_anchored_and_lucene_only_operators_refused() {
        assert!(regexp("f", "a.*", false).unwrap()("abc"));
        assert!(!regexp("f", "b", false).unwrap()("abc"));
        assert!(regexp("f", "a@b", false).is_err());
        assert!(regexp("f", "a\\@b", false).unwrap()("a@b"));
        assert!(regexp("f", "(", false).is_err());
    }

    #[test]
    fn nets() {
        let (a, n) = cidr("f", "10.0.0.0/8").unwrap();
        assert!(in_net("10.9.9.9".parse().unwrap(), a, n));
        assert!(!in_net("11.0.0.1".parse().unwrap(), a, n));
        assert!(!in_net("::1".parse().unwrap(), a, n));
        assert!(cidr("f", "10.0.0.0/33").is_err() && cidr("f", "x").is_err());
    }
}
