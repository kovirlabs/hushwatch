//! Queries: the parsed form, and the JSON query language. A clause or
//! parameter that is not known is an error, so that a client never gets an
//! answer to a different question than it asked.

use crate::error::{Error, Result};
use crate::qs;
use serde_json::{Map, Value};

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Bool {
    pub must: Vec<Q>,
    pub filter: Vec<Q>,
    pub should: Vec<Q>,
    pub must_not: Vec<Q>,
    pub msm: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Range {
    pub gt: Option<Value>,
    pub gte: Option<Value>,
    pub lt: Option<Value>,
    pub lte: Option<Value>,
    pub format: Option<String>,
    pub tz: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Leaf {
    Term {
        value: Value,
        ci: bool,
    },
    Terms(Vec<Value>),
    Range(Box<Range>),
    Exists,
    Match {
        text: Value,
        and: bool,
        msm: Option<String>,
        lenient: bool,
    },
    Phrase {
        text: String,
        slop: u32,
        prefix: bool,
        lenient: bool,
    },
    Prefix {
        value: String,
        ci: bool,
    },
    Wildcard {
        value: String,
        ci: bool,
    },
    Regexp {
        value: String,
        ci: bool,
    },
    GeoBox {
        top: f64,
        left: f64,
        bottom: f64,
        right: f64,
        ignore_unmapped: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Q {
    All,
    None,
    Bool(Box<Bool>),
    Leaf(String, Leaf),
    /// The same leaf on several fields; empty means the index's default
    /// fields. `most` adds scores instead of taking the best.
    Multi {
        fields: Vec<String>,
        leaf: Leaf,
    },
    Ids(Vec<String>),
    Nested {
        path: String,
        q: Box<Q>,
        ignore_unmapped: bool,
    },
    Const(Box<Q>, f32),
    Boost(Box<Q>, f32),
}

/// The pseudo-field that holds the words of every value.
pub const ALL: &str = "_all";

/// Deepest nesting of clauses.
const MAX_DEPTH: usize = 30;
/// Most clauses in one query (OpenSearch's default too).
const MAX_CLAUSES: usize = 1024;

/// Counts one more clause of a query, however it was written.
pub fn count_clause(n: &mut usize) -> Result<()> {
    *n += 1;
    if *n > MAX_CLAUSES {
        return Err(Error::new(
            400,
            "too_many_clauses",
            format!("a query can have at most {MAX_CLAUSES} clauses"),
        ));
    }
    Ok(())
}

pub fn parse(v: &Value) -> Result<Q> {
    let mut n = 0;
    parse_at(v, 0, &mut n)
}

fn one<'a>(o: &'a Map<String, Value>, what: &str) -> Result<(&'a String, &'a Value)> {
    let mut it = o.iter();
    match (it.next(), it.next()) {
        (Some(x), None) => Ok(x),
        (None, _) => Err(Error::parsing(format!("[{what}] is empty"))),
        _ => Err(Error::parsing(format!(
            "[{what}] malformed query, expected one field or clause but found several"
        ))),
    }
}

/// Fails on a key that is not in `known`.
fn only(o: &Map<String, Value>, what: &str, known: &[&str]) -> Result<()> {
    match o.keys().find(|k| !known.contains(&k.as_str())) {
        Some(k) => Err(Error::unsupported(format!("[{k}] in [{what}]"))),
        None => Ok(()),
    }
}

fn obj<'a>(v: &'a Value, what: &str) -> Result<&'a Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| Error::parsing(format!("[{what}] must be an object")))
}

fn flag(o: &Map<String, Value>, k: &str) -> Result<bool> {
    match o.get(k) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::String(s)) if s == "true" || s == "false" => Ok(s == "true"),
        Some(v) => Err(Error::parsing(format!(
            "[{k}] must be a boolean, found {v}"
        ))),
    }
}

fn text(v: &Value) -> Result<String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Number(_) | Value::Bool(_) => Ok(v.to_string()),
        _ => Err(Error::parsing(format!("expected a value, found {v}"))),
    }
}

fn msm(o: &Map<String, Value>) -> Result<Option<String>> {
    o.get("minimum_should_match").map(text).transpose()
}

fn boosted(q: Q, o: &Map<String, Value>) -> Result<Q> {
    Ok(match o.get("boost") {
        None => q,
        Some(b) => {
            let b = crate::mapping::float_of(b)
                .filter(|b| *b >= 0.0)
                .ok_or_else(|| Error::parsing("bad [boost]"))? as f32;
            if b == 1.0 {
                q
            } else {
                Q::Boost(Box::new(q), b)
            }
        }
    })
}

fn operator(o: &Map<String, Value>, key: &str) -> Result<bool> {
    match o
        .get(key)
        .map(text)
        .transpose()?
        .map(|s| s.to_lowercase())
        .as_deref()
    {
        None | Some("or") => Ok(false),
        Some("and") => Ok(true),
        Some(x) => Err(Error::parsing(format!("[{key}] unknown operator [{x}]"))),
    }
}

/// `fuzziness` and friends change which documents match.
fn no_fuzzy(o: &Map<String, Value>) -> Result<()> {
    match o.get("fuzziness") {
        None | Some(Value::Null) => Ok(()),
        Some(v) if *v == 0 || *v == "0" => Ok(()),
        Some(_) => Err(Error::unsupported("[fuzziness]")),
    }
}

fn no_analyzer(o: &Map<String, Value>) -> Result<()> {
    match o.get("analyzer").and_then(Value::as_str) {
        None | Some("standard") => Ok(()),
        Some(a) => Err(Error::unsupported(format!("analyzer [{a}]"))),
    }
}

fn number(o: &Map<String, Value>, k: &str) -> Result<u32> {
    o.get(k).map_or(Ok(0), |v| {
        crate::mapping::int_of(v)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| Error::parsing(format!("[{k}] must be a positive integer")))
    })
}

fn list(v: &Value, depth: usize, n: &mut usize) -> Result<Vec<Q>> {
    match v {
        Value::Array(a) => a.iter().map(|x| parse_at(x, depth, n)).collect(),
        _ => Ok(vec![parse_at(v, depth, n)?]),
    }
}

/// `{"field": value}` or `{"field": {"<key>": value, ...}}`.
fn field_form(
    o: &Map<String, Value>,
    what: &str,
    key: &str,
    known: &[&str],
) -> Result<(String, Value, Map<String, Value>)> {
    let (field, v) = one(o, what)?;
    match v {
        Value::Object(p) => {
            only(p, what, known)?;
            let v = p
                .get(key)
                .or_else(|| p.get("value"))
                .ok_or_else(|| Error::parsing(format!("[{what}] needs [{key}]")))?;
            Ok((field.clone(), v.clone(), p.clone()))
        }
        _ => Ok((field.clone(), v.clone(), Map::new())),
    }
}

const COMMON: [&str; 2] = ["boost", "_name"];

fn with(extra: &[&'static str]) -> Vec<&'static str> {
    COMMON
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect()
}

fn parse_at(v: &Value, depth: usize, n: &mut usize) -> Result<Q> {
    count_clause(n)?;
    if depth > MAX_DEPTH {
        return Err(Error::new(
            400,
            "too_many_clauses",
            format!("clauses nest deeper than {MAX_DEPTH}"),
        ));
    }
    let o = obj(v, "query")?;
    let (kind, body) = one(o, "query")?;
    let b = obj(body, kind)?;
    // Clauses that hold clauses are apart from the rest so that nesting
    // needs little stack.
    match kind.as_str() {
        "bool" | "nested" | "constant_score" | "dis_max" => compound(kind, b, depth + 1, n),
        _ => simple(kind, b, n),
    }
}

fn compound(kind: &str, b: &Map<String, Value>, depth: usize, n: &mut usize) -> Result<Q> {
    Ok(match kind {
        "bool" => {
            only(
                b,
                kind,
                &with(&[
                    "must",
                    "filter",
                    "should",
                    "must_not",
                    "minimum_should_match",
                    "adjust_pure_negative",
                ]),
            )?;
            let mut part = |k: &str| b.get(k).map_or(Ok(vec![]), |v| list(v, depth, n));
            let q = Bool {
                must: part("must")?,
                filter: part("filter")?,
                should: part("should")?,
                must_not: part("must_not")?,
                msm: msm(b)?,
            };
            boosted(Q::Bool(Box::new(q)), b)?
        }
        "nested" => {
            only(
                b,
                kind,
                &with(&["path", "query", "score_mode", "ignore_unmapped"]),
            )?;
            let path = b.get("path").and_then(Value::as_str);
            let q = b
                .get("query")
                .ok_or_else(|| Error::parsing("[nested] needs [query]"))?;
            Q::Nested {
                path: path
                    .ok_or_else(|| Error::parsing("[nested] needs [path]"))?
                    .into(),
                q: Box::new(parse_at(q, depth, n)?),
                ignore_unmapped: flag(b, "ignore_unmapped")?,
            }
        }
        "constant_score" => {
            only(b, kind, &with(&["filter"]))?;
            let q = b
                .get("filter")
                .ok_or_else(|| Error::parsing("[constant_score] needs [filter]"))?;
            let boost = b.get("boost").and_then(Value::as_f64).unwrap_or(1.0) as f32;
            Q::Const(Box::new(parse_at(q, depth, n)?), boost)
        }
        "dis_max" => {
            only(b, kind, &with(&["queries", "tie_breaker"]))?;
            let q = b
                .get("queries")
                .ok_or_else(|| Error::parsing("[dis_max] needs [queries]"))?;
            let q = Bool {
                should: list(q, depth, n)?,
                ..Bool::default()
            };
            boosted(Q::Bool(Box::new(q)), b)?
        }
        _ => return Err(Error::unsupported(format!("query [{kind}]"))),
    })
}

fn simple(kind: &str, b: &Map<String, Value>, n: &mut usize) -> Result<Q> {
    Ok(match kind {
        "match_all" => {
            only(b, kind, &COMMON)?;
            boosted(Q::All, b)?
        }
        "match_none" => Q::None,
        "term" => {
            let (f, v, p) = field_form(b, kind, "value", &with(&["value", "case_insensitive"]))?;
            let leaf = Leaf::Term {
                value: v,
                ci: flag(&p, "case_insensitive")?,
            };
            boosted(Q::Leaf(f, leaf), &p)?
        }
        "terms" => {
            let mut rest = b.clone();
            rest.shift_remove("boost");
            rest.shift_remove("_name");
            let (f, v) = one(&rest, kind)?;
            let a = v
                .as_array()
                .ok_or_else(|| Error::unsupported("[terms] with a lookup instead of a list"))?;
            boosted(Q::Leaf(f.clone(), Leaf::Terms(a.clone())), b)?
        }
        "range" => {
            let (f, v) = one(b, kind)?;
            let p = obj(v, kind)?;
            only(
                p,
                kind,
                &with(&["gt", "gte", "lt", "lte", "format", "time_zone", "relation"]),
            )?;
            let get = |k: &str| p.get(k).filter(|v| !v.is_null()).cloned();
            let s = |k: &str| get(k).as_ref().map(text).transpose();
            let r = Range {
                gt: get("gt"),
                gte: get("gte"),
                lt: get("lt"),
                lte: get("lte"),
                format: s("format")?,
                tz: s("time_zone")?,
            };
            boosted(Q::Leaf(f.clone(), Leaf::Range(Box::new(r))), p)?
        }
        "exists" => {
            only(b, kind, &with(&["field"]))?;
            let f = b.get("field").and_then(Value::as_str);
            let f = f.ok_or_else(|| Error::parsing("[exists] needs [field]"))?;
            boosted(Q::Leaf(f.into(), Leaf::Exists), b)?
        }
        "match" => {
            let known = with(&[
                "query",
                "operator",
                "minimum_should_match",
                "lenient",
                "fuzziness",
                "analyzer",
                "zero_terms_query",
                "auto_generate_synonyms_phrase_query",
                "max_expansions",
                "prefix_length",
            ]);
            let (f, v, p) = field_form(b, kind, "query", &known)?;
            no_fuzzy(&p)?;
            no_analyzer(&p)?;
            if p.get("zero_terms_query").is_some_and(|z| z != "none") {
                return Err(Error::unsupported("[zero_terms_query]"));
            }
            text(&v)?;
            let leaf = Leaf::Match {
                text: v,
                and: operator(&p, "operator")?,
                msm: msm(&p)?,
                lenient: flag(&p, "lenient")?,
            };
            boosted(Q::Leaf(f, leaf), &p)?
        }
        "match_phrase" | "match_phrase_prefix" => {
            let (f, v, p) = field_form(
                b,
                kind,
                "query",
                &with(&[
                    "query",
                    "slop",
                    "analyzer",
                    "zero_terms_query",
                    "max_expansions",
                ]),
            )?;
            no_analyzer(&p)?;
            let leaf = Leaf::Phrase {
                text: text(&v)?,
                slop: number(&p, "slop")?,
                prefix: kind == "match_phrase_prefix",
                lenient: false,
            };
            boosted(Q::Leaf(f, leaf), &p)?
        }
        "multi_match" => {
            only(
                b,
                kind,
                &with(&[
                    "query",
                    "fields",
                    "type",
                    "operator",
                    "minimum_should_match",
                    "lenient",
                    "tie_breaker",
                    "slop",
                    "fuzziness",
                    "analyzer",
                ]),
            )?;
            no_fuzzy(b)?;
            no_analyzer(b)?;
            let q = b
                .get("query")
                .ok_or_else(|| Error::parsing("[multi_match] needs [query]"))?;
            let ty = b
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("best_fields");
            let and = operator(b, "operator")?;
            let lenient = flag(b, "lenient")?;
            let leaf = match ty {
                "best_fields" | "most_fields" => Leaf::Match {
                    text: q.clone(),
                    and,
                    msm: msm(b)?,
                    lenient,
                },
                "phrase" | "phrase_prefix" => Leaf::Phrase {
                    text: text(q)?,
                    slop: number(b, "slop")?,
                    prefix: ty == "phrase_prefix",
                    lenient,
                },
                t => return Err(Error::unsupported(format!("[multi_match] of type [{t}]"))),
            };
            text(q)?;
            boosted(
                Q::Multi {
                    fields: fields(b)?,
                    leaf,
                },
                b,
            )?
        }
        "prefix" | "wildcard" | "regexp" => {
            let (f, v, p) = field_form(
                b,
                kind,
                kind,
                &with(&[
                    "value",
                    "prefix",
                    "wildcard",
                    "regexp",
                    "case_insensitive",
                    "rewrite",
                    "flags",
                    "max_determinized_states",
                ]),
            )?;
            let (value, ci) = (text(&v)?, flag(&p, "case_insensitive")?);
            let leaf = match kind {
                "prefix" => Leaf::Prefix { value, ci },
                "wildcard" => Leaf::Wildcard { value, ci },
                _ => Leaf::Regexp { value, ci },
            };
            boosted(Q::Leaf(f, leaf), &p)?
        }
        "ids" => {
            only(b, kind, &with(&["values", "type"]))?;
            let a = b.get("values").and_then(Value::as_array);
            let a = a.ok_or_else(|| Error::parsing("[ids] needs [values]"))?;
            Q::Ids(a.iter().map(text).collect::<Result<_>>()?)
        }
        "query_string" => {
            only(
                b,
                kind,
                &with(&[
                    "query",
                    "default_field",
                    "fields",
                    "default_operator",
                    "lenient",
                    "analyze_wildcard",
                    "time_zone",
                    "allow_leading_wildcard",
                    "auto_generate_synonyms_phrase_query",
                    "escape",
                    "type",
                    "analyzer",
                ]),
            )?;
            no_analyzer(b)?;
            if b.get("type").is_some_and(|t| t != "best_fields") || flag(b, "escape")? {
                return Err(Error::unsupported("[type] or [escape] in [query_string]"));
            }
            let q = text(
                b.get("query")
                    .ok_or_else(|| Error::parsing("[query_string] needs [query]"))?,
            )?;
            let mut fs = fields(b)?;
            if let Some(d) = b.get("default_field") {
                fs = vec![text(d)?];
            }
            let opt = qs::Options {
                fields: fs,
                and: operator(b, "default_operator")?,
                lenient: flag(b, "lenient")?,
                tz: b.get("time_zone").map(text).transpose()?,
            };
            boosted(qs::query_string(&q, &opt, n)?, b)?
        }
        "simple_query_string" => {
            only(
                b,
                kind,
                &with(&[
                    "query",
                    "fields",
                    "default_operator",
                    "lenient",
                    "analyze_wildcard",
                    "flags",
                    "minimum_should_match",
                    "auto_generate_synonyms_phrase_query",
                ]),
            )?;
            if b.get("flags").is_some_and(|f| f != "ALL") || b.contains_key("minimum_should_match")
            {
                return Err(Error::unsupported(
                    "[flags] or [minimum_should_match] in [simple_query_string]",
                ));
            }
            let q = text(
                b.get("query")
                    .ok_or_else(|| Error::parsing("[simple_query_string] needs [query]"))?,
            )?;
            let opt = qs::Options {
                fields: fields(b)?,
                and: operator(b, "default_operator")?,
                lenient: flag(b, "lenient")?,
                tz: None,
            };
            boosted(qs::simple(&q, &opt, n)?, b)?
        }
        "geo_bounding_box" => geo_box(b)?,
        k => return Err(Error::unsupported(format!("query [{k}]"))),
    })
}

fn fields(o: &Map<String, Value>) -> Result<Vec<String>> {
    match o.get("fields") {
        None => Ok(vec![]),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(a)) => a.iter().map(text).collect(),
        Some(_) => Err(Error::parsing("[fields] must be a list")),
    }
    // A boost on a field changes only the order of results by score.
    .map(|v| {
        v.into_iter()
            .map(|f| f.split_once('^').map_or(f.clone(), |(a, _)| a.to_string()))
            .collect()
    })
}

fn geo_box(b: &Map<String, Value>) -> Result<Q> {
    let ignore_unmapped = flag(b, "ignore_unmapped")?;
    let skip = [
        "ignore_unmapped",
        "boost",
        "_name",
        "validation_method",
        "type",
    ];
    let mut it = b.iter().filter(|(k, _)| !skip.contains(&k.as_str()));
    let (Some((f, v)), None) = (it.next(), it.next()) else {
        return Err(Error::parsing("[geo_bounding_box] needs one field"));
    };
    let point = |k: &str| -> Result<Option<(f64, f64)>> {
        let Some(p) = v.get(k) else { return Ok(None) };
        let c = |k: &str| p.get(k).and_then(crate::mapping::float_of);
        match (c("lat"), c("lon")) {
            (Some(a), Some(b)) => Ok(Some((a, b))),
            _ => Err(Error::unsupported(
                "this form of point in [geo_bounding_box]",
            )),
        }
    };
    let (tl, br) = (point("top_left")?, point("bottom_right")?);
    let (tr, bl) = (point("top_right")?, point("bottom_left")?);
    let (top, left, bottom, right) = match (tl, br, tr, bl) {
        (Some(a), Some(b), _, _) => (a.0, a.1, b.0, b.1),
        (_, _, Some(a), Some(b)) => (a.0, b.1, b.0, a.1),
        _ => return Err(Error::unsupported("this form of [geo_bounding_box]")),
    };
    Ok(Q::Leaf(
        f.clone(),
        Leaf::GeoBox {
            top,
            left,
            bottom,
            right,
            ignore_unmapped,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn short_and_long_forms_agree() {
        for (a, b) in [
            (
                json!({"term": {"a": 1}}),
                json!({"term": {"a": {"value": 1}}}),
            ),
            (
                json!({"match": {"a": "x"}}),
                json!({"match": {"a": {"query": "x", "operator": "OR"}}}),
            ),
            (
                json!({"bool": {"must": {"match_all": {}}}}),
                json!({"bool": {"must": [{"match_all": {}}]}}),
            ),
        ] {
            assert_eq!(parse(&a).unwrap(), parse(&b).unwrap());
        }
    }

    #[test]
    fn what_is_not_known_is_refused() {
        for q in [
            json!({"fuzzy": {"a": "x"}}),
            json!({"match": {"a": {"query": "x", "fuzziness": "AUTO"}}}),
            json!({"term": {"a": {"value": 1, "wat": 2}}}),
            json!({"script_score": {}}),
            json!({"multi_match": {"query": "x", "type": "cross_fields"}}),
            json!({"bool": {"musst": []}}),
        ] {
            let e = parse(&q).unwrap_err();
            assert_eq!(
                (e.status, e.kind.as_str()),
                (400, "unsupported_operation_exception"),
                "{q}"
            );
        }
        assert!(parse(&json!({"term": {"a": 1, "b": 2}})).is_err());
        assert!(parse(&json!({})).is_err());
    }

    #[test]
    fn very_deep_queries_are_refused() {
        let mut q = json!({"match_all": {}});
        for _ in 0..40 {
            q = json!({"bool": {"must": [q]}});
        }
        assert!(parse(&q).is_err());
    }
}
