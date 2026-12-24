//! The template of a Wazuh alert, and the source it comes from.
//!
//! The index stores it with every alert and the engine learns from it. Both
//! take it from here, so that a number means the same in both.

use crate::{Field, TemplateId, template};
use serde_json::Value;

/// Longest text that is kept, in bytes, without the mark for "cut".
pub const MAX_TEXT: usize = 1024;
const CUT: &str = "<cut>";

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
            leaves(v, part.to_string(), &mut fields);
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

/// Every text in `v` with its path. The depth of a document is limited.
fn leaves<'a>(v: &'a Value, path: String, out: &mut Vec<(String, &'a str)>) {
    match v {
        Value::String(s) => out.push((path, s)),
        Value::Array(a) => a.iter().for_each(|v| leaves(v, path.clone(), out)),
        Value::Object(o) => o
            .iter()
            .for_each(|(k, v)| leaves(v, format!("{path}.{k}"), out)),
        _ => {}
    }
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
