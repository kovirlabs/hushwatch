//! Mappings: which type each field has, how a document's JSON becomes
//! typed values, and dynamic mapping of fields not seen before.
//!
//! The mapping is kept as the JSON tree OpenSearch clients send and read
//! (`properties` nested under `properties`), plus a flat table by full path
//! compiled from it.

use crate::dates;
use crate::error::{Error, Result};
use crate::templates;
use jiff::tz::TimeZone;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::net::IpAddr;

/// How a field's values are stored and searched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Keyword,
    Text,
    /// `long`, `integer`, `short`, `byte`, `unsigned_long`.
    Int,
    /// `double`, `float`, `half_float`, `scaled_float`.
    Float,
    Bool,
    Date,
    Ip,
    GeoPoint,
    /// The number of a message template ([`crate::templates`]): 64 bits that
    /// are not a quantity. Never in a mapping.
    Template,
    /// `index: false` with nothing to search, or a type that is stored in
    /// `_source` only.
    Stored,
}

#[derive(Clone, Debug)]
pub struct FieldDef {
    pub ty: String,
    pub kind: Kind,
    pub ignore_above: usize,
    pub format: String,
    pub null_value: Option<Value>,
    /// `fields`: the same value indexed another way under `<path>.<name>`.
    pub subs: Vec<(String, FieldDef)>,
    pub searchable: bool,
    pub aggregatable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dynamic {
    True,
    False,
    Strict,
}

#[derive(Clone, Debug)]
pub struct ObjDef {
    pub dynamic: Dynamic,
    pub enabled: bool,
    pub nested: bool,
}

#[derive(Clone, Debug)]
pub struct Mapping {
    /// The root mapping object as clients see it.
    pub json: Value,
    pub fields: HashMap<String, FieldDef>,
    pub objects: HashMap<String, ObjDef>,
    pub field_limit: usize,
}

/// Prefix of the stored path of a field inside a `nested` object, so that a
/// query outside a `nested` clause does not see it (as in OpenSearch).
pub const NESTED_PREFIX: &str = "@nested:";

/// Longest keyword that is indexed, in bytes (Lucene's limit too).
pub const MAX_TERM: usize = 32_766;

/// One typed value.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Kw(String),
    Text(String),
    Int(i64),
    Float(f64),
}

/// A document as typed values by stored path.
#[derive(Clone, Debug, Default)]
pub struct Parsed {
    /// `dynamic: strict` does not refuse.
    lenient: bool,
    pub vals: Vec<(String, Val)>,
    /// Every path that has a value, objects included (`exists`).
    pub present: Vec<String>,
    /// Fields whose value did not fit the mapping. The document is kept and
    /// returned whole; these fields cannot be searched (`ignore_malformed`).
    pub ignored: Vec<String>,
    /// Text of every value, for the `_all` field.
    pub all: Vec<String>,
    /// Fields added by dynamic mapping: full path and definition.
    pub added: Vec<(String, Value)>,
    /// The template, if it has been worked out. Not set by the mapping.
    pub template: Option<templates::Tag>,
}

fn kind_of(ty: &str) -> Option<Kind> {
    Some(match ty {
        "keyword" | "constant_keyword" | "wildcard" | "version" => Kind::Keyword,
        "text" | "match_only_text" | "search_as_you_type" => Kind::Text,
        "long" | "integer" | "short" | "byte" | "unsigned_long" => Kind::Int,
        "double" | "float" | "half_float" | "scaled_float" => Kind::Float,
        "boolean" => Kind::Bool,
        "date" | "date_nanos" => Kind::Date,
        "ip" => Kind::Ip,
        "geo_point" => Kind::GeoPoint,
        "binary" | "flat_object" | "flattened" | "geo_shape" | "completion" | "alias"
        | "percolator" | "rank_feature" | "rank_features" | "token_count" | "knn_vector"
        | "integer_range" | "long_range" | "float_range" | "double_range" | "date_range"
        | "ip_range" | "join" => Kind::Stored,
        _ => return None,
    })
}

fn flag(o: &Map<String, Value>, k: &str, default: bool) -> bool {
    match o.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s != "false",
        _ => default,
    }
}

fn def_from(path: &str, o: &Map<String, Value>) -> Result<FieldDef> {
    let ty = o
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("object")
        .to_string();
    let kind = kind_of(&ty).ok_or_else(|| {
        Error::new(
            400,
            "mapper_parsing_exception",
            format!("No handler for type [{ty}] declared on field [{path}]"),
        )
    })?;
    let index = flag(o, "index", true);
    let doc_values = flag(o, "doc_values", true);
    let stored = kind == Kind::Stored || (!index && (!doc_values || kind == Kind::Text));
    let mut subs = Vec::new();
    if let Some(f) = o.get("fields").and_then(Value::as_object) {
        for (k, v) in f {
            let so = v.as_object().ok_or_else(|| Error::illegal("bad fields"))?;
            subs.push((k.clone(), def_from(&format!("{path}.{k}"), so)?));
        }
    }
    Ok(FieldDef {
        searchable: index && !stored,
        aggregatable: doc_values && kind != Kind::Text && !stored,
        kind: if stored { Kind::Stored } else { kind },
        ignore_above: o
            .get("ignore_above")
            .and_then(|v| v.as_u64().or(v.as_str().and_then(|s| s.parse().ok())))
            .map_or(usize::MAX, |n| n as usize),
        format: o
            .get("format")
            .and_then(Value::as_str)
            .unwrap_or(dates::DEFAULT_FORMAT)
            .to_string(),
        null_value: o.get("null_value").cloned(),
        subs,
        ty,
    })
}

fn dynamic_of(o: &Map<String, Value>, inherited: Dynamic) -> Dynamic {
    match o.get("dynamic") {
        Some(Value::Bool(true)) => Dynamic::True,
        Some(Value::Bool(false)) => Dynamic::False,
        Some(Value::String(s)) => match s.as_str() {
            "false" => Dynamic::False,
            "strict" => Dynamic::Strict,
            _ => Dynamic::True,
        },
        _ => inherited,
    }
}

fn is_object_def(o: &Map<String, Value>) -> bool {
    match o.get("type").and_then(Value::as_str) {
        Some("object" | "nested") => true,
        Some(_) => false,
        None => true,
    }
}

fn join(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}.{name}")
    }
}

/// Field names Tantivy's JSON paths cannot hold, or that would clash with
/// the nested marker.
fn bad_name(n: &str) -> bool {
    n.is_empty() || n.starts_with('@') && n.contains(':') || n.chars().any(|c| c < ' ' || c == '\\')
}

impl Mapping {
    pub fn new(root: Value, field_limit: usize) -> Result<Mapping> {
        let mut json = match root {
            Value::Null => json!({}),
            Value::Object(_) => root,
            _ => return Err(Error::parsing("a mapping must be an object")),
        };
        expand_dotted(&mut json, 1)?;
        let mut m = Mapping {
            json,
            fields: HashMap::new(),
            objects: HashMap::new(),
            field_limit,
        };
        m.compile()?;
        Ok(m)
    }

    fn compile(&mut self) -> Result<()> {
        self.fields.clear();
        self.objects.clear();
        let json = std::mem::take(&mut self.json);
        let r = self.compile_object("", &json, Dynamic::True, false);
        self.json = json;
        r
    }

    fn compile_object(
        &mut self,
        path: &str,
        v: &Value,
        inherited: Dynamic,
        nested: bool,
    ) -> Result<()> {
        let o = v
            .as_object()
            .ok_or_else(|| Error::parsing(format!("mapping of [{path}] must be an object")))?;
        let dynamic = dynamic_of(o, inherited);
        let nested = nested || o.get("type").and_then(Value::as_str) == Some("nested");
        self.objects.insert(
            path.to_string(),
            ObjDef {
                dynamic,
                enabled: flag(o, "enabled", true),
                nested,
            },
        );
        if let Some(p) = o.get("properties").and_then(Value::as_object) {
            for (k, v) in p {
                let full = join(path, k);
                if full.split('.').count() > MAX_FIELD_DEPTH {
                    return Err(too_deep());
                }
                let fo = v.as_object().ok_or_else(|| {
                    Error::parsing(format!("mapping of [{full}] must be an object"))
                })?;
                if is_object_def(fo) {
                    self.compile_object(&full, v, dynamic, nested)?;
                } else {
                    let d = def_from(&full, fo)?;
                    self.insert_def(full, d);
                }
            }
        }
        Ok(())
    }

    fn insert_def(&mut self, path: String, d: FieldDef) {
        for (k, s) in &d.subs {
            self.fields.insert(format!("{path}.{k}"), s.clone());
        }
        self.fields.insert(path, d);
    }

    /// A field by full path. The fields of [`crate::templates`] are found here
    /// and nowhere else.
    pub fn field(&self, path: &str) -> Option<&FieldDef> {
        templates::def(path).or_else(|| self.fields.get(path))
    }

    /// Whether [`Mapping::parse`] takes every object, whatever is in it. If
    /// so, a part of a document can be read without the rest.
    pub fn takes_all(&self) -> bool {
        let templates = self.json.get("dynamic_templates").and_then(Value::as_array);
        // The definition a template makes could be one that is refused.
        let simple = |t: &Value| {
            t.as_object()
                .and_then(|o| o.values().next())
                .and_then(|t| t.get("mapping"))
                .is_none_or(|m| m.as_object().is_some_and(|m| !m.contains_key("fields")))
        };
        self.objects.values().all(|o| o.dynamic != Dynamic::Strict)
            && templates.into_iter().flatten().all(simple)
    }

    /// Whether `path` lies inside a `nested` object, and which.
    pub fn nested_root(&self, path: &str) -> Option<&str> {
        let mut found = None;
        for (i, _) in path.match_indices('.').chain([(path.len(), "")]) {
            if let Some((k, d)) = self.objects.get_key_value(&path[..i])
                && d.nested
            {
                found = Some(k.as_str());
                break;
            }
        }
        found
    }

    /// Adds another mapping's fields. A field may gain sub-fields and
    /// parameters but not change type.
    pub fn merge(&mut self, other: &Value) -> Result<()> {
        let mut o = other.clone();
        expand_dotted(&mut o, 1)?;
        let mut json = self.json.clone();
        merge_object("", &mut json, &o)?;
        let new = Mapping::new(json, self.field_limit)?;
        if new.fields.len() > self.field_limit {
            return Err(Error::illegal(format!(
                "Limit of total fields [{}] has been exceeded",
                self.field_limit
            )));
        }
        *self = new;
        Ok(())
    }

    /// Records fields that [`Mapping::parse`] added.
    pub fn apply_added(&mut self, added: &[(String, Value)]) -> Result<()> {
        for (path, def) in added {
            if self.fields.contains_key(path) || self.objects.contains_key(path) {
                continue;
            }
            // Walk down, creating objects on the way.
            let mut cur = &mut self.json;
            let mut at = String::new();
            let parts: Vec<&str> = path.split('.').collect();
            for p in &parts[..parts.len() - 1] {
                at = join(&at, p);
                let props = &mut cur["properties"];
                if !props.is_object() {
                    *props = json!({});
                }
                cur = &mut props[*p];
                if !cur.is_object() {
                    *cur = json!({"properties": {}});
                }
                if !self.objects.contains_key(&at) {
                    let parent = at.rsplit_once('.').map_or("", |(a, _)| a);
                    let pd = self.objects.get(parent).cloned().unwrap_or(ObjDef {
                        dynamic: Dynamic::True,
                        enabled: true,
                        nested: false,
                    });
                    self.objects.insert(at.clone(), pd);
                }
            }
            let props = &mut cur["properties"];
            if !props.is_object() {
                *props = json!({});
            }
            props[parts[parts.len() - 1]] = def.clone();
            let o = def.as_object().ok_or_else(|| Error::internal("bad def"))?;
            let d = def_from(path, o)?;
            self.insert_def(path.clone(), d);
        }
        Ok(())
    }

    /// Turns a document into typed values. Never fails for a value that
    /// does not fit (it is listed in [`Parsed::ignored`]); fails only where
    /// the mapping says `dynamic: strict`.
    pub fn parse(&self, doc: &Value) -> Result<Parsed> {
        self.parse_as(doc, false)
    }

    /// The same for a document that was accepted earlier: the mapping may
    /// have become `strict` since, and that must not lose it.
    pub fn parse_accepted(&self, doc: &Value) -> Result<Parsed> {
        self.parse_as(doc, true)
    }

    fn parse_as(&self, doc: &Value, lenient: bool) -> Result<Parsed> {
        let mut p = Parsed {
            lenient,
            ..Parsed::default()
        };
        let o = doc.as_object().ok_or_else(|| {
            Error::new(
                400,
                "mapper_parsing_exception",
                "failed to parse: the document is not an object",
            )
        })?;
        let mut added = HashMap::new();
        self.walk(o, "", "", Dynamic::True, &mut p, &mut added)?;
        p.present.sort_unstable();
        p.present.dedup();
        p.ignored.sort_unstable();
        p.ignored.dedup();
        Ok(p)
    }

    /// The typed values of one object of a `nested` field. Paths carry the
    /// nested mark.
    pub fn parse_nested(&self, path: &str, o: &Map<String, Value>) -> Parsed {
        let mut p = Parsed::default();
        // The document was accepted, so nothing here can be refused.
        let _ = self.walk(o, path, "", Dynamic::False, &mut p, &mut HashMap::new());
        p
    }

    fn walk(
        &self,
        o: &Map<String, Value>,
        path: &str,
        mark: &str,
        inherited: Dynamic,
        p: &mut Parsed,
        added: &mut HashMap<String, FieldDef>,
    ) -> Result<bool> {
        let def = self.objects.get(path);
        let dynamic = def.map_or(inherited, |d| d.dynamic);
        if def.is_some_and(|d| !d.enabled) {
            return Ok(false);
        }
        let mark = if def.is_some_and(|d| d.nested) {
            NESTED_PREFIX
        } else {
            mark
        };
        let mut any = false;
        for (k, v) in o {
            let full = join(path, k);
            if k.split('.').any(bad_name) {
                p.ignored.push(full.chars().filter(|c| *c >= ' ').collect());
                continue;
            }
            any |= self.value(v, &full, mark, dynamic, p, added)?;
        }
        if any && !path.is_empty() {
            p.present.push(format!("{mark}{path}"));
        }
        Ok(any)
    }

    fn value(
        &self,
        v: &Value,
        path: &str,
        mark: &str,
        dynamic: Dynamic,
        p: &mut Parsed,
        added: &mut HashMap<String, FieldDef>,
    ) -> Result<bool> {
        if let Some(d) = self.fields.get(path) {
            return Ok(leaf(v, path, mark, d, p));
        }
        if let Some(d) = added.get(path) {
            return Ok(leaf(v, path, mark, d, p));
        }
        match v {
            Value::Null => return Ok(false),
            Value::Object(o) => {
                if !self.objects.contains_key(path) {
                    match dynamic {
                        Dynamic::Strict if !p.lenient => return Err(strict(path)),
                        Dynamic::Strict | Dynamic::False => {
                            all_text(v, p);
                            return Ok(false);
                        }
                        Dynamic::True => {}
                    }
                }
                return self.walk(o, path, mark, dynamic, p, added);
            }
            Value::Array(a) => {
                let mut any = false;
                for x in a {
                    any |= self.value(x, path, mark, dynamic, p, added)?;
                }
                return Ok(any);
            }
            _ => {}
        }
        if self.objects.contains_key(path) {
            // A plain value where the mapping has an object.
            p.ignored.push(path.to_string());
            all_text(v, p);
            return Ok(false);
        }
        match dynamic {
            Dynamic::Strict if !p.lenient => Err(strict(path)),
            Dynamic::Strict | Dynamic::False => {
                all_text(v, p);
                Ok(false)
            }
            Dynamic::True => {
                if self.fields.len() + added.len() >= self.field_limit
                    || path.split('.').count() > MAX_FIELD_DEPTH
                {
                    p.ignored.push(path.to_string());
                    all_text(v, p);
                    return Ok(false);
                }
                let def = self.dynamic_def(path, v);
                let o = def.as_object().ok_or_else(|| Error::internal("bad def"))?;
                let d = def_from(path, o)?;
                let r = leaf(v, path, mark, &d, p);
                p.added.push((path.to_string(), def));
                added.insert(path.to_string(), d);
                Ok(r)
            }
        }
    }

    /// The definition a new field gets: the first dynamic template that
    /// matches, else OpenSearch's defaults.
    fn dynamic_def(&self, path: &str, v: &Value) -> Value {
        let detect = !matches!(self.json.get("date_detection"), Some(Value::Bool(false)))
            && self.json.get("date_detection") != Some(&json!("false"));
        let ty = match v {
            Value::String(s) if detect && looks_like_date(s) => "date",
            Value::String(_) => "string",
            Value::Bool(_) => "boolean",
            Value::Number(n) if n.is_f64() => "double",
            _ => "long",
        };
        let name = path.rsplit('.').next().unwrap_or(path);
        let templates = self.json.get("dynamic_templates").and_then(Value::as_array);
        for t in templates.into_iter().flatten() {
            let Some((_, t)) = t.as_object().and_then(|o| o.iter().next()) else {
                continue;
            };
            let glob_ok = |key: &str, subject: &str, default: bool| match t.get(key) {
                Some(Value::String(g)) => glob(g, subject),
                Some(Value::Array(a)) => {
                    a.iter().filter_map(Value::as_str).any(|g| glob(g, subject))
                }
                _ => default,
            };
            let mt = t.get("match_mapping_type").and_then(Value::as_str);
            if mt.is_some_and(|m| m != "*" && m != ty)
                || !glob_ok("match", name, true)
                || glob_ok("unmatch", name, false)
                || !glob_ok("path_match", path, true)
                || glob_ok("path_unmatch", path, false)
            {
                continue;
            }
            let dynamic_type = if ty == "string" { "text" } else { ty };
            let text = t
                .get("mapping")
                .cloned()
                .unwrap_or(json!({}))
                .to_string()
                .replace("{dynamic_type}", dynamic_type)
                .replace("{name}", &name.replace(['"', '\\'], ""));
            let mut m: Value = serde_json::from_str(&text).unwrap_or(json!({}));
            if m.get("type").is_none() {
                m["type"] = json!(dynamic_type);
            }
            let known = m["type"].as_str().and_then(kind_of).is_some();
            if known {
                return m;
            }
        }
        match ty {
            "string" => json!({"type": "text",
                "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}),
            "double" => json!({"type": "float"}),
            t => json!({"type": t}),
        }
    }
}

fn strict(path: &str) -> Error {
    let (parent, name) = path.rsplit_once('.').unwrap_or(("_doc", path));
    Error::new(
        400,
        "strict_dynamic_mapping_exception",
        format!(
            "mapping set to strict, dynamic introduction of [{name}] within [{parent}] is not allowed"
        ),
    )
}

fn looks_like_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10
        && b[0].is_ascii_digit()
        && (dates::parse(s, "strict_date_optional_time", &TimeZone::UTC, false).is_ok()
            || dates::parse(
                s,
                "yyyy/MM/dd HH:mm:ss Z||yyyy/MM/dd Z||yyyy/MM/dd HH:mm:ss||yyyy/MM/dd",
                &TimeZone::UTC,
                false,
            )
            .is_ok())
}

/// `*` wildcards only.
pub fn glob(pattern: &str, s: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = s.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    if parts.is_empty() {
        return rest.is_empty();
    }
    let (last, mid) = parts.split_last().unwrap_or((&"", &[]));
    for m in mid {
        match rest.find(m) {
            Some(i) => rest = &rest[i + m.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn all_text(v: &Value, p: &mut Parsed) {
    match v {
        Value::Array(a) => a.iter().for_each(|x| all_text(x, p)),
        Value::Object(o) => o.values().for_each(|x| all_text(x, p)),
        _ => p.all.extend(text_of(v)),
    }
}

/// An address in its canonical text form; IPv4-mapped IPv6 as IPv4.
pub fn canonical_ip(s: &str) -> Option<String> {
    let a: IpAddr = s.trim().parse().ok()?;
    Some(a.to_canonical().to_string())
}

/// An integer from JSON: a number, a decimal string, or a decimal with a
/// fraction (cut off, as OpenSearch's `coerce` does).
pub fn int_of(v: &Value) -> Option<i64> {
    let from_f = |f: f64| (f.is_finite() && f.abs() < 9.3e18).then_some(f as i64);
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().and_then(from_f)),
        Value::String(s) => {
            let s = s.trim();
            s.parse::<i64>()
                .ok()
                .or_else(|| s.parse::<f64>().ok().and_then(from_f))
        }
        _ => None,
    }
}

pub fn float_of(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok().filter(|f: &f64| f.is_finite()),
        _ => None,
    }
}

pub fn bool_of(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s == "true" => Some(true),
        Value::String(s) if s == "false" || s.is_empty() => Some(false),
        _ => None,
    }
}

fn geo_of(v: &Value) -> Option<(f64, f64)> {
    let (lat, lon) = match v {
        Value::Object(o) => (float_of(o.get("lat")?)?, float_of(o.get("lon")?)?),
        Value::Array(a) if a.len() >= 2 => (float_of(&a[1])?, float_of(&a[0])?),
        Value::String(s) => {
            let (a, b) = s.split_once(',')?;
            (a.trim().parse().ok()?, b.trim().parse().ok()?)
        }
        _ => return None,
    };
    ((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon)).then_some((lat, lon))
}

/// Stores one value of a mapped field; `false` if there was nothing to
/// store.
fn leaf(v: &Value, path: &str, mark: &str, d: &FieldDef, p: &mut Parsed) -> bool {
    if d.kind == Kind::GeoPoint {
        let many = matches!(v, Value::Array(a) if a.iter().any(|x| !x.is_number()));
        if let (true, Value::Array(a)) = (many, v) {
            let mut any = false;
            for x in a {
                any |= leaf(x, path, mark, d, p);
            }
            return any;
        }
    } else if let Value::Array(a) = v {
        let mut any = false;
        for x in a {
            any |= leaf(x, path, mark, d, p);
        }
        return any;
    }
    let v = match (v, &d.null_value) {
        (Value::Null, Some(n)) => n,
        (Value::Null, None) => return false,
        _ => v,
    };
    all_text(v, p);
    let ok = typed(v, path, mark, d, p);
    if !ok {
        p.ignored.push(path.to_string());
    }
    for (k, s) in &d.subs {
        let sub = format!("{path}.{k}");
        if !typed(v, &sub, mark, s, p) {
            p.ignored.push(sub);
        }
    }
    ok
}

fn typed(v: &Value, path: &str, mark: &str, d: &FieldDef, p: &mut Parsed) -> bool {
    let stored_path = || format!("{mark}{path}");
    let val = match d.kind {
        Kind::Stored | Kind::Template => return true,
        Kind::Keyword => text_of(v).map(|s| {
            // A longer value is kept in `_source` but not indexed.
            let fits = s.len() <= MAX_TERM
                && (s.len() <= d.ignore_above || s.chars().count() <= d.ignore_above);
            fits.then_some(Val::Kw(s))
        }),
        Kind::Text => text_of(v).map(|s| Some(Val::Text(s))),
        Kind::Int => int_of(v).map(|i| Some(Val::Int(i))),
        Kind::Float => float_of(v).map(|f| Some(Val::Float(f))),
        Kind::Bool => bool_of(v).map(|b| Some(Val::Int(b as i64))),
        Kind::Date => text_of(v)
            .and_then(|s| dates::parse(&s, &d.format, &TimeZone::UTC, false).ok())
            .map(|ms| Some(Val::Int(ms))),
        Kind::Ip => v.as_str().and_then(canonical_ip).map(|s| Some(Val::Kw(s))),
        Kind::GeoPoint => match geo_of(v) {
            Some((lat, lon)) => {
                p.vals.push((format!("{mark}{path}@lat"), Val::Float(lat)));
                p.vals.push((format!("{mark}{path}@lon"), Val::Float(lon)));
                p.present.push(stored_path());
                return true;
            }
            None => None,
        },
    };
    match val {
        None => false,
        Some(None) => {
            p.ignored.push(path.to_string());
            true
        }
        Some(Some(x)) => {
            p.vals.push((stored_path(), x));
            p.present.push(stored_path());
            true
        }
    }
}

/// Most parts in a field's path (OpenSearch's default too).
pub const MAX_FIELD_DEPTH: usize = 20;

fn too_deep() -> Error {
    Error::illegal(format!(
        "Limit of mapping depth [{MAX_FIELD_DEPTH}] has been exceeded"
    ))
}

/// How many objects and lists deep a value goes. Only for values that came
/// through a parser, which bounds the recursion.
pub fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// `{"a.b": def}` under `properties` becomes nested objects. `level` is the
/// path length of the fields directly in `v`.
fn expand_dotted(v: &mut Value, level: usize) -> Result<()> {
    let Some(o) = v.as_object_mut() else {
        return Ok(());
    };
    if let Some(Value::Object(props)) = o.get_mut("properties") {
        let old = std::mem::take(props);
        for (k, mut child) in old {
            // Before going down: the name alone says how far that would be.
            let parts = k.split('.').count();
            if level + parts - 1 > MAX_FIELD_DEPTH {
                return Err(too_deep());
            }
            expand_dotted(&mut child, level + parts)?;
            match k.split_once('.') {
                None => match props.get_mut(&k) {
                    Some(have) => deep_merge(have, child),
                    None => {
                        props.insert(k, child);
                    }
                },
                Some((head, tail)) => {
                    let mut inner = json!({"properties": {tail: child}});
                    expand_dotted(&mut inner, level + 1)?;
                    match props.get_mut(head) {
                        Some(have) => deep_merge(have, inner),
                        None => {
                            props.insert(head.to_string(), inner);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Merges `b` into `a`, objects key by key, anything else replaced.
pub fn deep_merge(a: &mut Value, b: Value) {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                match a.get_mut(&k) {
                    Some(x) => deep_merge(x, v),
                    None => {
                        a.insert(k, v);
                    }
                }
            }
        }
        (a, b) => *a = b,
    }
}

fn merge_object(path: &str, a: &mut Value, b: &Value) -> Result<()> {
    let Some(bo) = b.as_object() else {
        return Err(Error::parsing("a mapping must be an object"));
    };
    for (k, v) in bo {
        if k != "properties" {
            a[k.as_str()] = v.clone();
            continue;
        }
        if !a["properties"].is_object() {
            a["properties"] = json!({});
        }
        let props = v
            .as_object()
            .ok_or_else(|| Error::parsing("properties must be an object"))?;
        for (name, def) in props {
            let full = join(path, name);
            let have = &mut a["properties"][name.as_str()];
            let (Some(ho), Some(d)) = (have.as_object(), def.as_object()) else {
                *have = def.clone();
                continue;
            };
            let (hobj, dobj) = (is_object_def(ho), is_object_def(d));
            let ty = |o: &Map<String, Value>| {
                o.get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("object")
                    .to_string()
            };
            if hobj && dobj {
                merge_object(&full, have, def)?;
            } else if ty(ho) != ty(d) {
                return Err(Error::illegal(format!(
                    "mapper [{full}] cannot be changed from type [{}] to [{}]",
                    ty(ho),
                    ty(d)
                )));
            } else {
                deep_merge(have, def.clone());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(v: Value) -> Mapping {
        Mapping::new(v, 1000).unwrap()
    }

    #[test]
    fn typed_values_and_multi_fields() {
        let m = m(json!({"properties": {
            "a": {"properties": {"n": {"type": "long"}, "ip": {"type": "ip"}}},
            "t": {"type": "text", "fields": {"raw": {"type": "keyword", "ignore_above": 3}}},
            "d": {"type": "date"}}}));
        let p = m
            .parse(
                &json!({"a": {"n": "7", "ip": "::ffff:192.0.2.1"}, "t": ["ab", "abcd"],
                "d": "2026-12-01T10:00:00Z"}),
            )
            .unwrap();
        assert!(p.vals.contains(&("a.n".into(), Val::Int(7))));
        assert!(
            p.vals
                .contains(&("a.ip".into(), Val::Kw("192.0.2.1".into())))
        );
        assert!(p.vals.contains(&("t".into(), Val::Text("abcd".into()))));
        assert!(p.vals.contains(&("t.raw".into(), Val::Kw("ab".into()))));
        assert!(!p.vals.contains(&("t.raw".into(), Val::Kw("abcd".into()))));
        assert!(p.vals.contains(&("d".into(), Val::Int(1_796_119_200_000))));
        assert_eq!(p.present, ["a", "a.ip", "a.n", "d", "t", "t.raw"]);
        assert_eq!(p.ignored, ["t.raw"]);
    }

    #[test]
    fn a_value_that_does_not_fit_is_listed_not_lost() {
        let m = m(json!({"properties": {"ip": {"type": "ip"}, "n": {"type": "long"}}}));
        let p = m.parse(&json!({"ip": "any", "n": {"x": 1}})).unwrap();
        assert_eq!(p.ignored, ["ip", "n"]);
        assert!(p.all.contains(&"any".to_string()));
    }

    #[test]
    fn dynamic_templates_and_defaults() {
        let mut a = m(json!({"date_detection": false, "dynamic_templates": [
            {"s": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}}]}));
        let p = a
            .parse(&json!({"data": {"x.y": "2026-12-01", "n": 1, "f": 1.5}}))
            .unwrap();
        a.apply_added(&p.added).unwrap();
        assert_eq!(a.field("data.x.y").unwrap().kind, Kind::Keyword);
        assert_eq!(a.field("data.n").unwrap().ty, "long");
        assert_eq!(a.field("data.f").unwrap().ty, "float");
        assert_eq!(
            a.json["properties"]["data"]["properties"]["x"]["properties"]["y"]["type"],
            "keyword"
        );
        // Compiling the JSON again gives the same fields.
        assert_eq!(m(a.json.clone()).fields.len(), a.fields.len());

        let b = m(json!({}));
        let p = b.parse(&json!({"s": "hello", "d": "2026-12-01"})).unwrap();
        assert_eq!(p.added[0].1["fields"]["keyword"]["ignore_above"], 256);
        assert_eq!(p.added[1].1["type"], "date");
    }

    #[test]
    fn dynamic_false_strict_disabled_and_limit() {
        let a = m(json!({"dynamic": "strict", "properties": {
            "c": {"dynamic": false, "properties": {"k": {"type": "keyword"}}},
            "off": {"type": "object", "enabled": false}}}));
        let p = a
            .parse(&json!({"c": {"k": "v", "z": 1}, "off": {"q": 1}}))
            .unwrap();
        assert_eq!(p.vals.len(), 1);
        assert!(p.added.is_empty());
        let e = a.parse(&json!({"nope": 1})).unwrap_err();
        assert_eq!(e.kind, "strict_dynamic_mapping_exception");

        let small = Mapping::new(json!({}), 2).unwrap();
        let p = small.parse(&json!({"a": 1, "b": 2, "c": 3})).unwrap();
        assert_eq!((p.added.len(), p.ignored.len()), (2, 1));
    }

    #[test]
    fn nested_fields_are_marked() {
        let a = m(json!({"properties": {"r": {"type": "nested",
            "properties": {"id": {"type": "keyword"}}}}}));
        let p = a.parse(&json!({"r": [{"id": "x"}]})).unwrap();
        assert_eq!(p.vals[0].0, "@nested:r.id");
        assert_eq!(a.nested_root("r.id"), Some("r"));
        assert_eq!(a.nested_root("rr.id"), None);
    }

    #[test]
    fn merge_refuses_a_type_change() {
        let mut a = m(json!({"properties": {"x": {"type": "long"}}}));
        a.merge(&json!({"properties": {"y.z": {"type": "ip"}}}))
            .unwrap();
        assert_eq!(a.field("y.z").unwrap().kind, Kind::Ip);
        let e = a
            .merge(&json!({"properties": {"x": {"type": "keyword"}}}))
            .unwrap_err();
        assert!(e.reason.contains("cannot be changed from type [long]"));
    }

    #[test]
    fn globs() {
        assert!(glob("a*c", "abbc") && glob("*", "") && glob("a", "a"));
        assert!(!glob("a", "ab") && !glob("a*b*c", "acb"));
        assert!(glob("wazuh-alerts-*", "wazuh-alerts-4.x-2026.12.01"));
    }
}
