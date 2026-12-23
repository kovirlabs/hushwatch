//! Ingest pipelines: the steps a document goes through before it is stored.
//!
//! A pipeline with a processor that is not known is refused when it is
//! created. `geoip` is accepted and does nothing: there is no GeoIP database
//! here, so `GeoLocation` is not added.

use crate::dates::{self, Unit};
use crate::error::{Error, Result};
use jiff::tz::TimeZone;
use serde_json::{Map, Value};

/// A document on its way in.
#[derive(Clone, Debug, PartialEq)]
pub struct Doc {
    pub index: String,
    pub id: Option<String>,
    pub source: Value,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Keep,
    Drop,
}

#[derive(Debug)]
pub struct Pipeline {
    steps: Vec<Step>,
    on_failure: Vec<Step>,
}

#[derive(Debug)]
struct Step {
    kind: Kind,
    ignore_failure: bool,
    on_failure: Vec<Step>,
}

#[derive(Debug)]
enum Kind {
    Json {
        field: String,
        target: Option<String>,
        root: bool,
    },
    Set {
        field: String,
        value: Value,
        overwrite: bool,
        skip_empty: bool,
    },
    Remove {
        fields: Vec<String>,
        ignore_missing: bool,
    },
    Rename {
        field: String,
        target: String,
        ignore_missing: bool,
    },
    Case {
        field: String,
        upper: bool,
        ignore_missing: bool,
    },
    Append {
        field: String,
        value: Value,
    },
    Date {
        field: String,
        target: String,
        formats: String,
        tz: TimeZone,
    },
    DateIndex {
        field: String,
        prefix: String,
        unit: Unit,
        format: String,
        formats: String,
        tz: TimeZone,
    },
    Fail(String),
    Drop,
    Nothing,
}

pub fn parse(v: &Value) -> Result<Pipeline> {
    let o = v
        .as_object()
        .ok_or_else(|| Error::parsing("a pipeline must be an object"))?;
    if let Some(k) = o.keys().find(|k| {
        ![
            "description",
            "processors",
            "on_failure",
            "version",
            "_meta",
        ]
        .contains(&k.as_str())
    }) {
        return Err(Error::parsing(format!(
            "pipeline doesn't support one or more provided configuration parameters [{k}]"
        )));
    }
    if !o.contains_key("processors") {
        return Err(Error::parsing("[processors] required property is missing"));
    }
    Ok(Pipeline {
        steps: steps(o.get("processors"))?,
        on_failure: steps(o.get("on_failure"))?,
    })
}

fn steps(v: Option<&Value>) -> Result<Vec<Step>> {
    let Some(v) = v else { return Ok(vec![]) };
    let a = v
        .as_array()
        .ok_or_else(|| Error::parsing("processors must be a list"))?;
    a.iter().map(step).collect()
}

fn step(v: &Value) -> Result<Step> {
    let one = v
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.iter().next());
    let (name, body) =
        one.ok_or_else(|| Error::parsing("a processor must be an object with one key"))?;
    let o = body
        .as_object()
        .ok_or_else(|| Error::parsing(format!("[{name}] must be an object")))?;
    let opt = |k: &str| o.get(k).and_then(Value::as_str).map(str::to_string);
    let need = |k: &str| {
        opt(k).ok_or_else(|| {
            Error::parsing(format!("[{k}] required property is missing in [{name}]"))
        })
    };
    let flag = |k: &str, d: bool| o.get(k).map_or(d, |v| *v == true || v == "true");
    if o.contains_key("if") {
        return Err(Error::unsupported(
            "[if] on an ingest processor (it needs a script)",
        ));
    }
    let common = ["tag", "description", "ignore_failure", "on_failure"];
    let only = |known: &[&str]| match o
        .keys()
        .find(|k| !known.contains(&k.as_str()) && !common.contains(&k.as_str()))
    {
        Some(k) => Err(Error::unsupported(format!(
            "[{k}] in ingest processor [{name}]"
        ))),
        None => Ok(()),
    };
    let zone = || opt("timezone").map_or(Ok(TimeZone::UTC), |z| dates::zone(&z));
    let list = |k: &str| match o.get(k) {
        Some(Value::String(s)) => Some(vec![s.clone()]),
        Some(Value::Array(a)) => a.iter().map(|v| v.as_str().map(str::to_string)).collect(),
        _ => None,
    };
    let kind = match name.as_str() {
        "json" => {
            only(&["field", "target_field", "add_to_root"])?;
            Kind::Json {
                field: need("field")?,
                target: opt("target_field"),
                root: flag("add_to_root", false),
            }
        }
        "set" => {
            only(&["field", "value", "override", "ignore_empty_value"])?;
            let value = o
                .get("value")
                .cloned()
                .ok_or_else(|| Error::parsing("[value] required property is missing in [set]"))?;
            Kind::Set {
                field: need("field")?,
                value,
                overwrite: flag("override", true),
                skip_empty: flag("ignore_empty_value", false),
            }
        }
        "remove" => {
            only(&["field", "ignore_missing"])?;
            let fields = list("field").ok_or_else(|| {
                Error::parsing("[field] required property is missing in [remove]")
            })?;
            Kind::Remove {
                fields,
                ignore_missing: flag("ignore_missing", false),
            }
        }
        "rename" => {
            only(&["field", "target_field", "ignore_missing"])?;
            Kind::Rename {
                field: need("field")?,
                target: need("target_field")?,
                ignore_missing: flag("ignore_missing", false),
            }
        }
        "lowercase" | "uppercase" => {
            only(&["field", "ignore_missing"])?;
            Kind::Case {
                field: need("field")?,
                upper: name == "uppercase",
                ignore_missing: flag("ignore_missing", false),
            }
        }
        "append" => {
            only(&["field", "value"])?;
            let value = o.get("value").cloned().ok_or_else(|| {
                Error::parsing("[value] required property is missing in [append]")
            })?;
            Kind::Append {
                field: need("field")?,
                value,
            }
        }
        "date" => {
            only(&["field", "target_field", "formats", "timezone", "locale"])?;
            let formats = list("formats").ok_or_else(|| {
                Error::parsing("[formats] required property is missing in [date]")
            })?;
            Kind::Date {
                field: need("field")?,
                target: opt("target_field").unwrap_or("@timestamp".into()),
                formats: ingest_formats(&formats),
                tz: zone()?,
            }
        }
        "date_index_name" => {
            only(&[
                "field",
                "index_name_prefix",
                "date_rounding",
                "index_name_format",
                "date_formats",
                "timezone",
                "locale",
            ])?;
            let unit = match need("date_rounding")?.as_str() {
                "y" => Unit::Year,
                "M" => Unit::Month,
                "w" => Unit::Week,
                "d" => Unit::Day,
                "h" => Unit::Hour,
                "m" => Unit::Minute,
                "s" => Unit::Second,
                r => return Err(Error::parsing(format!("bad [date_rounding] [{r}]"))),
            };
            Kind::DateIndex {
                field: need("field")?,
                prefix: opt("index_name_prefix").unwrap_or_default(),
                unit,
                format: opt("index_name_format").unwrap_or("yyyy-MM-dd".into()),
                formats: ingest_formats(&list("date_formats").unwrap_or(vec!["ISO8601".into()])),
                tz: zone()?,
            }
        }
        "fail" => {
            only(&["message"])?;
            Kind::Fail(need("message")?)
        }
        "drop" => {
            only(&[])?;
            Kind::Drop
        }
        "geoip" => Kind::Nothing,
        n => return Err(Error::unsupported(format!("ingest processor [{n}]"))),
    };
    Ok(Step {
        kind,
        ignore_failure: flag("ignore_failure", false),
        on_failure: steps(o.get("on_failure"))?,
    })
}

fn ingest_formats(f: &[String]) -> String {
    f.iter()
        .map(|f| match f.as_str() {
            "ISO8601" => "date_optional_time",
            "UNIX" => "epoch_second",
            "UNIX_MS" => "epoch_millis",
            f => f,
        })
        .collect::<Vec<_>>()
        .join("||")
}

/// `a.b` in a document, where a key may itself hold dots.
fn get<'a>(d: &'a Doc, path: &str) -> Option<std::borrow::Cow<'a, Value>> {
    use std::borrow::Cow;
    match path {
        "_index" => return Some(Cow::Owned(Value::String(d.index.clone()))),
        "_id" => return d.id.clone().map(|i| Cow::Owned(Value::String(i))),
        _ => {}
    }
    let mut cur = &d.source;
    for p in path.strip_prefix("_source.").unwrap_or(path).split('.') {
        cur = match cur {
            Value::Array(a) => a.get(p.parse::<usize>().ok()?)?,
            v => v.get(p)?,
        };
    }
    Some(Cow::Borrowed(cur))
}

fn put(d: &mut Doc, path: &str, v: Value) -> Result<()> {
    let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), Into::into);
    match path {
        "_index" => {
            d.index = text(&v);
            return Ok(());
        }
        "_id" => {
            d.id = Some(text(&v));
            return Ok(());
        }
        _ => {}
    }
    let mut cur = &mut d.source;
    let mut parts = path
        .strip_prefix("_source.")
        .unwrap_or(path)
        .split('.')
        .peekable();
    while let Some(p) = parts.next() {
        let Some(o) = cur.as_object_mut() else {
            return Err(Error::illegal(format!(
                "cannot set [{p}] with parent object of another type as part of path [{path}]"
            )));
        };
        if parts.peek().is_none() {
            o.insert(p.into(), v);
            return Ok(());
        }
        cur = o.entry(p).or_insert_with(|| Value::Object(Map::new()));
    }
    Ok(())
}

fn take(d: &mut Doc, path: &str) -> Option<Value> {
    let (parent, name) = path.rsplit_once('.').unwrap_or(("", path));
    let mut cur = &mut d.source;
    for p in parent.split('.').filter(|p| !p.is_empty()) {
        cur = cur.get_mut(p)?;
    }
    cur.as_object_mut()?.shift_remove(name)
}

/// Replaces `{{path}}` and `{{{path}}}`; a missing value is empty text.
fn template(d: &Doc, s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i]);
        let (open, close) = if rest[i..].starts_with("{{{") {
            (3, "}}}")
        } else {
            (2, "}}")
        };
        let after = &rest[i + open..];
        let Some(j) = after.find(close) else { break };
        match get(d, after[..j].trim()).as_deref() {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => out.push_str(s),
            Some(v) => out.push_str(&v.to_string()),
        }
        rest = &after[j + close.len()..];
    }
    out + rest
}

fn missing(f: &str) -> Error {
    Error::illegal(format!("field [{f}] not present as part of path [{f}]"))
}

fn text_of(d: &Doc, f: &str) -> Result<String> {
    match get(d, f).as_deref() {
        None | Some(Value::Null) => Err(missing(f)),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(v @ Value::Number(_)) => Ok(v.to_string()),
        Some(_) => Err(Error::illegal(format!(
            "field [{f}] cannot be cast to a string"
        ))),
    }
}

impl Kind {
    fn run(&self, d: &mut Doc) -> Result<Outcome> {
        match self {
            Kind::Json {
                field,
                target,
                root,
            } => {
                let s = text_of(d, field)?;
                let v: Value = serde_json::from_str(&s)
                    .map_err(|e| Error::illegal(format!("cannot parse [{field}] as JSON: {e}")))?;
                if *root {
                    let (Value::Object(m), Some(o)) = (v, d.source.as_object_mut()) else {
                        return Err(Error::illegal(
                            "cannot add non-map fields to root of document",
                        ));
                    };
                    o.extend(m);
                } else {
                    put(d, target.as_ref().unwrap_or(field), v)?;
                }
            }
            Kind::Set {
                field,
                value,
                overwrite,
                skip_empty,
            } => {
                if !overwrite && get(d, field).is_some_and(|v| !v.is_null()) {
                    return Ok(Outcome::Keep);
                }
                let v = match value {
                    Value::String(s) => Value::String(template(d, s)),
                    v => v.clone(),
                };
                if *skip_empty && (v.is_null() || v == "") {
                    return Ok(Outcome::Keep);
                }
                put(d, field, v)?;
            }
            Kind::Remove {
                fields,
                ignore_missing,
            } => {
                for f in fields {
                    if take(d, f).is_none() && !ignore_missing {
                        return Err(missing(f));
                    }
                }
            }
            Kind::Rename {
                field,
                target,
                ignore_missing,
            } => {
                if get(d, target).is_some() {
                    return Err(Error::illegal(format!("field [{target}] already exists")));
                }
                match take(d, field) {
                    Some(v) => put(d, target, v)?,
                    None if *ignore_missing => {}
                    None => return Err(missing(field)),
                }
            }
            Kind::Case {
                field,
                upper,
                ignore_missing,
            } => {
                if get(d, field).is_none() && *ignore_missing {
                    return Ok(Outcome::Keep);
                }
                let s = text_of(d, field)?;
                put(
                    d,
                    field,
                    Value::String(if *upper {
                        s.to_uppercase()
                    } else {
                        s.to_lowercase()
                    }),
                )?;
            }
            Kind::Append { field, value } => {
                let more = match value {
                    Value::Array(a) => a.clone(),
                    v => vec![v.clone()],
                };
                let more = more.into_iter().map(|v| match v {
                    Value::String(s) => Value::String(template(d, &s)),
                    v => v,
                });
                let mut list = match get(d, field).map(|c| c.into_owned()) {
                    None => vec![],
                    Some(Value::Array(a)) => a,
                    Some(v) => vec![v],
                };
                list.extend(more);
                put(d, field, Value::Array(list))?;
            }
            Kind::Date {
                field,
                target,
                formats,
                tz,
            } => {
                let ms = parse_date(&text_of(d, field)?, formats, tz)?;
                put(
                    d,
                    target,
                    Value::String(dates::format(ms, "strict_date_optional_time", tz)),
                )?;
            }
            Kind::DateIndex {
                field,
                prefix,
                unit,
                format,
                formats,
                tz,
            } => {
                let ms = parse_date(&text_of(d, field)?, formats, tz)?;
                let day = dates::floor(ms, *unit, tz)
                    .ok_or_else(|| Error::illegal("date out of range"))?;
                d.index = template(d, prefix) + &dates::format(day, format, tz);
            }
            Kind::Fail(m) => {
                return Err(Error::new(500, "fail_processor_exception", template(d, m)));
            }
            Kind::Drop => return Ok(Outcome::Drop),
            Kind::Nothing => {}
        }
        Ok(Outcome::Keep)
    }
}

fn parse_date(s: &str, formats: &str, tz: &TimeZone) -> Result<i64> {
    dates::parse(s, formats, tz, false)
        .map_err(|_| Error::illegal(format!("unable to parse date [{s}]")))
}

fn run(steps: &[Step], d: &mut Doc) -> Result<Outcome> {
    for s in steps {
        let r = s.kind.run(d);
        let r = match r {
            Err(_) if s.ignore_failure => Ok(Outcome::Keep),
            Err(_) if !s.on_failure.is_empty() => run(&s.on_failure, d),
            r => r,
        };
        if r? == Outcome::Drop {
            return Ok(Outcome::Drop);
        }
    }
    Ok(Outcome::Keep)
}

impl Pipeline {
    /// Runs the steps. When one fails, the pipeline's `on_failure` steps
    /// decide; without them the document is refused.
    pub fn run(&self, d: &mut Doc) -> Result<Outcome> {
        match run(&self.steps, d) {
            Err(_) if !self.on_failure.is_empty() => run(&self.on_failure, d),
            r => r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn go(p: Value, src: Value) -> Result<(Outcome, Doc)> {
        let mut d = Doc {
            index: "in".into(),
            id: None,
            source: src,
        };
        let o = parse(&p)?.run(&mut d)?;
        Ok((o, d))
    }

    #[test]
    fn the_steps_filebeat_relies_on() {
        let p = json!({"description": "x", "processors": [
            {"json": {"field": "message", "add_to_root": true}},
            {"set": {"field": "data.r", "value": "{{data.x.y}}", "override": false, "ignore_failure": true, "ignore_empty_value": true}},
            {"set": {"field": "data.q", "value": "{{data.none}}", "ignore_empty_value": true}},
            {"geoip": {"field": "data.srcip", "target_field": "GeoLocation"}},
            {"date": {"field": "timestamp", "target_field": "@timestamp", "formats": ["ISO8601"]}},
            {"date_index_name": {"field": "timestamp", "date_rounding": "d", "index_name_prefix": "{{fields.p}}", "index_name_format": "yyyy.MM.dd"}},
            {"remove": {"field": "message", "ignore_missing": true}},
            {"remove": {"field": "fields", "ignore_missing": true}}],
            "on_failure": [{"drop": {}}]});
        let msg = json!({"timestamp": "2026-12-01T23:30:00.123-0200", "data": {"x": {"y": "v"}}})
            .to_string();
        let (o, d) = go(
            p.clone(),
            json!({"message": msg, "fields": {"p": "alerts-"}}),
        )
        .unwrap();
        assert_eq!(o, Outcome::Keep);
        // The index is the day in UTC.
        assert_eq!(d.index, "alerts-2026.12.02");
        assert_eq!(
            d.source,
            json!({"timestamp": "2026-12-01T23:30:00.123-0200", "data": {"x": {"y": "v"}, "r": "v"},
            "@timestamp": "2026-12-02T01:30:00.123Z"})
        );
        // Not JSON: the failure steps drop it.
        assert_eq!(go(p, json!({"message": "{"})).unwrap().0, Outcome::Drop);
    }

    #[test]
    fn failures_without_a_handler_refuse_the_document() {
        assert!(go(json!({"processors": [{"json": {"field": "m"}}]}), json!({})).is_err());
        assert!(
            go(
                json!({"processors": [{"remove": {"field": "m"}}]}),
                json!({})
            )
            .is_err()
        );
        assert!(
            go(
                json!({"processors": [{"fail": {"message": "no {{a}}"}}]}),
                json!({"a": 1})
            )
            .unwrap_err()
            .reason
                == "no 1"
        );
    }

    #[test]
    fn unknown_processors_are_refused_at_once() {
        for p in [
            json!({"processors": [{"grok": {}}]}),
            json!({"processors": [{"set": {"field": "a", "value": 1, "if": "ctx.x"}}]}),
            json!({}),
        ] {
            assert!(parse(&p).is_err());
        }
    }

    #[test]
    fn small_steps() {
        let (_, d) = go(json!({"processors": [{"rename": {"field": "a.b", "target_field": "c"}}, {"uppercase": {"field": "c"}},
            {"append": {"field": "l", "value": ["{{c}}", 2]}}, {"set": {"field": "_id", "value": "{{c}}"}}]}), json!({"a": {"b": "x"}, "l": 1})).unwrap();
        assert_eq!(d.source, json!({"a": {}, "l": [1, "X", 2], "c": "X"}));
        assert_eq!(d.id.as_deref(), Some("X"));
    }
}
