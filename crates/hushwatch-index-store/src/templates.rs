//! The template of an alert's message (`tw_template`), stored next to the
//! alert so that a search can group by it.
//!
//! The three fields are columns like any other field's, under names a
//! document cannot use: [`crate::mapping`] refuses names that start with `@`
//! and contain `:`. They are not in the mapping, so field lists, mappings
//! and `*` do not show them; a query or aggregation that names one of them
//! finds it. `_source` does not have them.
//!
//! The text is stored with every alert, as a keyword. In a segment that
//! means once per distinct text plus a small number per alert, and it needs
//! no bookkeeping when alerts are deleted, segments are merged or an index
//! is restored. It also stays right when the masks change, which it would
//! not if it were worked out again from the message.

use crate::mapping::{FieldDef, Kind};
use crate::shares::Source;
use serde_json::Value;
use std::sync::LazyLock;
pub use tw_template::MASK_VERSION;

/// The number: 64 bits, written as 16 hex digits.
pub const FIELD: &str = "@hushwatch:template";
/// The version of the masks the number was made with. Every alert that was
/// given a template has it, also one whose number was dropped because its
/// source had used up its share ([`crate::shares`]). Numbers of different versions are never the same.
pub const VERSION: &str = "@hushwatch:template_version";
/// The template itself. It is text somebody else chose: escape it.
pub const TEXT: &str = "@hushwatch:template_text";

/// Longest text that is kept, in bytes, without the mark for "cut".
pub const MAX_TEXT: usize = 1024;
const CUT: &str = "<cut>";

/// The indices whose documents are Wazuh alerts.
const ALERTS: &str = "wazuh-alerts-";

/// What was found for one alert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tag {
    /// The alert has no message.
    NoMessage,
    Of {
        /// Of the masks `id` was made with.
        version: u32,
        id: u64,
        text: String,
        /// The text was too long to keep whole.
        cut: bool,
        /// Whose share it counts towards.
        source: Source,
    },
}

/// Counted for one index since the program was started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Alerts without a message, so without a template.
    pub no_message: u64,
    /// Alerts whose template was dropped because there was no room for it.
    pub over_limit: u64,
    /// Alerts whose template was too long to be kept whole.
    pub text_cut: u64,
    /// Different templates in the index, once something was written to it.
    pub distinct: Option<usize>,
}

static DEFS: LazyLock<[(&str, FieldDef); 3]> = LazyLock::new(|| {
    let def = |ty: &str, kind| FieldDef {
        ty: ty.into(),
        kind,
        ignore_above: usize::MAX,
        format: String::new(),
        null_value: None,
        subs: vec![],
        searchable: true,
        aggregatable: true,
    };
    [
        (FIELD, def("template number", Kind::Template)),
        (VERSION, def("long", Kind::Int)),
        (TEXT, def("keyword", Kind::Keyword)),
    ]
});

/// The definition of one of the fields above.
pub fn def(name: &str) -> Option<&'static FieldDef> {
    if !name.starts_with('@') {
        return None;
    }
    DEFS.iter().find(|(n, _)| *n == name).map(|(_, d)| d)
}

/// Whether documents of this index get a template.
pub fn wanted(index: &str) -> bool {
    index.starts_with(ALERTS)
}

/// The template of an alert: of `full_log`, or of the rule's description if
/// there is no log text (as for alerts Wazuh makes itself).
pub fn tag(alert: &Value) -> Tag {
    let text = |v: Option<&Value>| -> Option<String> {
        let s = v?.as_str()?;
        (!s.trim().is_empty()).then(|| s.to_string())
    };
    let Some(message) = text(alert.get("full_log"))
        .or_else(|| text(alert.get("rule").and_then(|r| r.get("description"))))
    else {
        return Tag::NoMessage;
    };
    let mut fields = Vec::new();
    for part in ["data", "predecoder", "agent", "manager"] {
        if let Some(v) = alert.get(part) {
            leaves(v, part.to_string(), &mut fields);
        }
    }
    let fields: Vec<tw_template::Field> = fields
        .iter()
        .map(|(n, v)| tw_template::Field::new(n, v))
        .collect();
    let t = tw_template::template(&message, &fields);
    let (text, cut) = shorten(t.text);
    Tag::Of {
        version: MASK_VERSION,
        id: t.id.0,
        text,
        cut,
        source: Source::of(alert),
    }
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

/// A number as it is shown.
pub fn show(id: i64) -> String {
    format!("{:016x}", id as u64)
}

/// A number as it is stored: the same 64 bits. `None` unless `v` is a text
/// of 16 hex digits.
pub fn read(v: &Value) -> Option<i64> {
    let s = v.as_str()?;
    if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(s, 16).ok().map(|n| n as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn numbers_keep_all_their_bits() {
        for n in [0, 1, u64::MAX, 1 << 63, 0x0b9c_5639_6e46_cdfd] {
            assert_eq!(read(&json!(show(n as i64))), Some(n as i64));
        }
        for bad in [
            json!("1"),
            json!(1),
            json!("+000000000000001"),
            json!("é00000000000000"),
        ] {
            assert_eq!(read(&bad), None, "{bad}");
        }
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
