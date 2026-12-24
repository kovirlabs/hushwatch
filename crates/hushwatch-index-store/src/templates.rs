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
pub use tw_template::alert::MAX_TEXT;

/// The number: 64 bits, written as 16 hex digits.
pub const FIELD: &str = "@hushwatch:template";
/// The version of the masks the number was made with. Every alert that was
/// given a template has it, also one whose number was dropped because its
/// source had used up its share ([`crate::shares`]). Numbers of different versions are never the same.
pub const VERSION: &str = "@hushwatch:template_version";
/// The template itself. It is text somebody else chose: escape it.
pub const TEXT: &str = "@hushwatch:template_text";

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

/// The template of an alert, as [`tw_template::alert::read`] finds it. The
/// engine uses the same, so that both speak of the same numbers.
pub fn tag(alert: &Value) -> Tag {
    match tw_template::alert::read(alert) {
        None => Tag::NoMessage,
        Some(f) => Tag::Of {
            version: MASK_VERSION,
            id: f.id.0,
            text: f.text,
            cut: f.cut,
            source: f.source,
        },
    }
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
}
