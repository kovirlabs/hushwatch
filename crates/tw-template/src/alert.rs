//! The template of a Wazuh alert, and the source it comes from.
//!
//! The index stores it with every alert and the engine learns from it. Both
//! take it from here, so that a number means the same in both.

use crate::{Field, MAX_NAME_BYTES, MIN_NAME_BYTES, TemplateId, template};
use serde_json::Value;
use std::rc::Rc;

/// Longest text that is kept, in bytes, without the mark for "cut".
pub const MAX_TEXT: usize = 1024;
const CUT: &str = "<cut>";

/// Longest path of a field, in bytes. No name that means something to the
/// masks is near it.
const MAX_PATH: usize = 256;

/// Longest agent id or location that is kept as it is, in bytes.
const MAX_NAME: usize = 256;

/// Where an alert comes from. Text somebody else chose; missing parts are
/// empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Source {
    pub agent: String,
    pub location: String,
}

impl Source {
    pub fn of(alert: &Value) -> Source {
        let text = |v: Option<&Value>| name(v.and_then(Value::as_str).unwrap_or(""));
        Source {
            agent: text(alert.get("agent").and_then(|a| a.get("id"))),
            location: text(alert.get("location")),
        }
    }
}

/// A long name is cut, with a hash of the whole so that two stay two.
fn name(s: &str) -> String {
    if s.len() <= MAX_NAME {
        return s.into();
    }
    let mut end = MAX_NAME;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...{}", &s[..end], TemplateId::of(s))
}

/// What was found for one alert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub id: TemplateId,
    /// Text somebody else chose: escape it. The number is that of the whole.
    pub text: String,
    /// The text was too long to keep whole.
    pub cut: bool,
    pub source: Source,
}

/// The template of an alert: of `full_log`, or of the rule's description if
/// there is no log text (as for alerts Wazuh makes itself). `None` if there is
/// neither.
pub fn read(alert: &Value) -> Option<Found> {
    let text = |v: Option<&Value>| -> Option<String> {
        let s = v?.as_str()?;
        (!s.trim().is_empty()).then(|| s.to_string())
    };
    let message = text(alert.get("full_log"))
        .or_else(|| text(alert.get("rule").and_then(|r| r.get("description"))))?;
    let mut fields = Vec::new();
    for part in ["data", "predecoder", "agent", "manager"] {
        if let Some(v) = alert.get(part) {
            leaves(v, part.into(), &mut fields);
        }
    }
    let fields: Vec<Field> = fields.iter().map(|(n, v)| Field::new(n, v)).collect();
    let t = template(&message, &fields);
    let (text, cut) = shorten(t.text);
    Some(Found {
        id: t.id,
        text,
        cut,
        source: Source::of(alert),
    })
}

/// Every text in `v` that can be a name, with its path. The depth of a
/// document is limited, and so is the length of a path: the values share it,
/// so that a long key above many of them costs little.
fn leaves<'a>(v: &'a Value, path: Rc<str>, out: &mut Vec<(Rc<str>, &'a str)>) {
    match v {
        // Shorter or longer ones are never taken for names.
        Value::String(s) if (MIN_NAME_BYTES..=MAX_NAME_BYTES).contains(&s.trim_ascii().len()) => {
            out.push((path, s));
        }
        Value::Array(a) => a.iter().for_each(|v| leaves(v, path.clone(), out)),
        Value::Object(o) => o.iter().for_each(|(k, v)| leaves(v, below(&path, k), out)),
        _ => {}
    }
}

/// The path of `key` below `path`. The masks look at the whole and at the
/// last part, and a long whole means nothing to them.
fn below(path: &str, key: &str) -> Rc<str> {
    if path.len() + 1 + key.len() <= MAX_PATH {
        return format!("{path}.{key}").into();
    }
    let last = key.rsplit('.').next().unwrap_or(key);
    if last.len() <= MAX_PATH { last } else { "" }.into()
}

/// Cuts between two characters and never inside a mask or a doubled `<`, so
/// that what is left can be read like any other template.
fn shorten(mut t: String) -> (String, bool) {
    if t.len() <= MAX_TEXT {
        return (t, false);
    }
    let mut end = 0;
    while let Some(c) = t[end..].chars().next() {
        let rest = &t[end..];
        let n = match c {
            '<' if rest.starts_with("<<") => 2,
            '<' => rest.find('>').map_or(rest.len(), |n| n + 1),
            c => c.len_utf8(),
        };
        if end + n > MAX_TEXT {
            break;
        }
        end += n;
    }
    t.truncate(end);
    t.push_str(CUT);
    (t, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn long_keys_are_not_copied_for_every_value() {
        let long = "k".repeat(30_000);
        let many = vec!["name-1"; 5_000];
        let object: serde_json::Map<_, _> = (0..5_000)
            .map(|i| (format!("k{i}"), json!("name-1")))
            .collect();
        for v in [
            json!({&long: many}),
            json!({&long: object}),
            json!({"a": {long: many}}),
        ] {
            let mut out = Vec::new();
            leaves(&v, "data".into(), &mut out);
            assert_eq!(out.len(), 5_000);
            let bytes: usize = out.iter().map(|(n, _)| n.len()).sum();
            assert!(bytes <= 5_000 * MAX_PATH, "{bytes}");
        }
    }

    #[test]
    fn a_name_is_found_below_a_long_path() {
        let of = |path: &[&str], name: &str| {
            let v = path.iter().rev().fold(json!(name), |v, k| json!({*k: v}));
            read(&json!({"full_log": format!("hello {name} there"), "data": v}))
        };
        let long = "x".repeat(MAX_PATH);
        let short = of(&["srcuser"], "zebra-lamp");
        for path in [&[&long[..], "srcuser"][..], &["a", &long, "b", "srcuser"]] {
            assert_eq!(of(path, "zebra-lamp"), short);
            assert_eq!(of(path, "other-thing"), short);
        }
        assert_eq!(of(&[&format!("{long}.srcuser")], "zebra-lamp"), short);
        assert_ne!(of(&["x"], "zebra-lamp"), short);
    }

    #[test]
    fn a_cut_leaves_no_half_mask() {
        for lead in 0..10 {
            for unit in ["<<", "<user> ", "é", "\u{1f600}<n>"] {
                let t = format!("{}{}", "a".repeat(lead), unit.repeat(2000));
                let (s, cut) = shorten(t.clone());
                let s = s.strip_suffix(CUT).unwrap();
                assert!(cut && t.starts_with(s) && s.len() <= MAX_TEXT && s.len() > MAX_TEXT - 12);
                let singles = s.replace("<<", "");
                assert_eq!(singles.matches('<').count(), singles.matches('>').count());
            }
        }
        assert_eq!(shorten("<n>".into()), ("<n>".into(), false));
    }
}
