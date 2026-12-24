//! Marks the parts of a document that a query matched.

use crate::error::{Error, Result};
use crate::mapping::{NESTED_PREFIX, Parsed, Val, glob};
use serde_json::{Map, Value, json};

pub struct Options {
    pre: String,
    post: String,
    fields: Vec<String>,
}

impl Options {
    pub fn parse(v: &Value) -> Result<Options> {
        let known = [
            "pre_tags",
            "post_tags",
            "fields",
            "fragment_size",
            "number_of_fragments",
            "require_field_match",
            "order",
            "type",
            "encoder",
        ];
        let o = v
            .as_object()
            .ok_or_else(|| Error::parsing("[highlight] must be an object"))?;
        if let Some(k) = o.keys().find(|k| !known.contains(&k.as_str())) {
            return Err(Error::unsupported(format!("[{k}] in [highlight]")));
        }
        if o.get("encoder").is_some_and(|e| e != "default") {
            return Err(Error::unsupported("[encoder] in [highlight]"));
        }
        let tag = |k: &str, d: &str| {
            o.get(k)
                .and_then(|t| t.as_array().map_or(t.as_str(), |a| a.first()?.as_str()))
                .unwrap_or(d)
                .to_string()
        };
        let fields = match o.get("fields") {
            Some(Value::Object(m)) => m.keys().cloned().collect(),
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|x| Some(x.as_object()?.keys().next()?.clone()))
                .collect(),
            _ => return Err(Error::parsing("[highlight] needs [fields]")),
        };
        Ok(Options {
            pre: tag("pre_tags", "<em>"),
            post: tag("post_tags", "</em>"),
            fields,
        })
    }
}

/// Finds what matched in a value; see [`crate::eval::marker`].
pub type Find = Box<dyn Fn(&str, &str, bool) -> Vec<(usize, usize)>>;

/// Whole values are returned, never cut into fragments.
pub fn run(find: &Find, p: &Parsed, o: &Options) -> Map<String, Value> {
    let mut out: Map<String, Value> = Map::new();
    for (path, v) in &p.vals {
        let (Val::Kw(s) | Val::Text(s)) = v else {
            continue;
        };
        if path.starts_with(NESTED_PREFIX) || !o.fields.iter().any(|f| glob(f, path)) {
            continue;
        }
        let spans = find(path, s, matches!(v, Val::Text(_)));
        if spans.is_empty() {
            continue;
        }
        let mut t = String::new();
        let mut at = 0;
        for (a, b) in spans {
            t.push_str(&s[at..a]);
            t.push_str(&o.pre);
            t.push_str(&s[a..b]);
            t.push_str(&o.post);
            at = b;
        }
        t.push_str(&s[at..]);
        if let Some(l) = out
            .entry(path.clone())
            .or_insert_with(|| json!([]))
            .as_array_mut()
        {
            l.push(json!(t));
        }
    }
    out
}
