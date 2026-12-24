//! Copies a stored document into a response without building a tree of it.
//!
//! The result is, byte for byte, what reading the document into a
//! [`serde_json::Value`], filtering that and writing it out gives. Where
//! that cannot be promised, nothing is returned and the caller goes the long
//! way: a document that is not valid JSON, one with a name twice in an
//! object, and one with a very wide object.

use crate::mapping::glob;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// Most names in one object. Every name is compared with those before it.
const MAX_NAMES: usize = 512;

/// Whether a name in an include or exclude list stands for `path`: it matches
/// it, or names something above it.
pub fn covers(p: &str, path: &str) -> bool {
    glob(p, path)
        || path
            .strip_prefix(p)
            .is_some_and(|rest| rest.starts_with('.'))
}

/// Whether a name in a list may stand for something below `path`, which it
/// does not stand for itself.
fn reaches_below(p: &str, path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    let (fixed, open) = p.split_once('*').map_or((p, false), |(a, _)| (a, true));
    match fixed.strip_prefix(path) {
        Some(rest) => rest.starts_with('.') || open && rest.is_empty(),
        None => open && path.starts_with(fixed),
    }
}

struct Copier<'a> {
    out: Vec<u8>,
    /// Hashes of the names so far, of every object that is open.
    names: Vec<u64>,
    path: String,
    inc: &'a [String],
    exc: &'a [String],
}

#[derive(Clone, Copy)]
enum How {
    /// All of it.
    Whole,
    /// By the lists. `named`: an include list, if any, covers this place.
    Listed { named: bool },
    /// The same for the root or for an item of a list, where only objects
    /// are looked into.
    Item { named: bool },
}

/// The document `raw` with what the lists leave of it.
pub fn copy(raw: &[u8], inc: &[String], exc: &[String]) -> Option<Vec<u8>> {
    let mut c = Copier {
        out: Vec::with_capacity(raw.len() + 16),
        names: Vec::new(),
        path: String::new(),
        inc,
        exc,
    };
    let how = if inc.is_empty() && exc.is_empty() {
        How::Whole
    } else {
        How::Item {
            named: inc.is_empty(),
        }
    };
    let mut d = serde_json::Deserializer::from_slice(raw);
    Node { c: &mut c, how }.deserialize(&mut d).ok()?;
    d.end().ok()?;
    Some(c.out)
}

/// Writes one value; says whether it is to be kept.
struct Node<'c, 'a> {
    c: &'c mut Copier<'a>,
    how: How,
}

impl Node<'_, '_> {
    fn plain<E: serde::de::Error>(self, v: &impl serde::Serialize) -> Result<bool, E> {
        serde_json::to_writer(&mut self.c.out, v).map_err(E::custom)?;
        Ok(match self.how {
            How::Whole => true,
            How::Listed { named } | How::Item { named } => named,
        })
    }
}

impl<'de> DeserializeSeed<'de> for Node<'_, '_> {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_, '_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<bool, E> {
        self.plain(&())
    }
    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<bool, E> {
        self.plain(&v)
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<bool, E> {
        self.plain(&v)
    }
    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<bool, E> {
        self.plain(&v)
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<bool, E> {
        self.plain(&v)
    }
    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<bool, E> {
        self.plain(&v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<bool, A::Error> {
        let c = self.c;
        let (how, looks_in, named) = match self.how {
            How::Listed { named } => (How::Item { named }, true, named),
            // A list in a list is taken as it is, or not at all.
            How::Item { named } => (How::Whole, false, named),
            How::Whole => (How::Whole, false, true),
        };
        c.out.push(b'[');
        let mut any = false;
        loop {
            let start = c.out.len();
            if any {
                c.out.push(b',');
            }
            match a.next_element_seed(Node { c: &mut *c, how })? {
                Some(true) => any = true,
                Some(false) => c.out.truncate(start),
                None => {
                    c.out.truncate(start);
                    break;
                }
            }
        }
        c.out.push(b']');
        Ok(named || looks_in && any)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<bool, A::Error> {
        let c = self.c;
        let named = match self.how {
            How::Whole => None,
            How::Listed { named } | How::Item { named } => Some(named),
        };
        let (names, path) = (c.names.len(), c.path.len());
        c.out.push(b'{');
        let mut any = false;
        loop {
            let start = c.out.len();
            if any {
                c.out.push(b',');
            }
            let name = Name {
                c: &mut *c,
                names,
                named,
            };
            let Some(how) = a.next_key_seed(name)? else {
                c.out.truncate(start);
                break;
            };
            // What is left out is read all the same: a document that is
            // damaged there is still a damaged one.
            let kept = a.next_value_seed(Node {
                c: &mut *c,
                how: how.unwrap_or(How::Whole),
            })?;
            if kept && how.is_some() {
                any = true;
            } else {
                c.out.truncate(start);
            }
            c.path.truncate(path);
        }
        c.names.truncate(names);
        c.out.push(b'}');
        Ok(named.unwrap_or(true) || any)
    }
}

/// Writes the name of a member; says how to go on with its value, or
/// nothing if it is left out.
struct Name<'c, 'a> {
    c: &'c mut Copier<'a>,
    /// Where the names of this object begin.
    names: usize,
    /// As in [`How`]; nothing if all is taken.
    named: Option<bool>,
}

impl<'de> DeserializeSeed<'de> for Name<'_, '_> {
    type Value = Option<How>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_str(self)
    }
}

impl Visitor<'_> for Name<'_, '_> {
    type Value = Option<How>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a name")
    }

    fn visit_str<E: serde::de::Error>(self, k: &str) -> Result<Self::Value, E> {
        let c = self.c;
        // Of two members with one name the last counts, at the place of the
        // first. That is left to the long way; so is a chance match.
        let h = k.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        });
        let before = &c.names[self.names..];
        if before.len() >= MAX_NAMES || before.contains(&h) {
            return Err(E::custom("not simple"));
        }
        c.names.push(h);
        serde_json::to_writer(&mut c.out, k).map_err(E::custom)?;
        c.out.push(b':');
        let Some(named) = self.named else {
            return Ok(Some(How::Whole));
        };
        if !c.path.is_empty() {
            c.path.push('.');
        }
        c.path.push_str(k);
        if c.exc.iter().any(|p| covers(p, &c.path)) {
            return Ok(None);
        }
        let named = named || c.inc.iter().any(|p| covers(p, &c.path));
        Ok(Some(
            if named && !c.exc.iter().any(|p| reaches_below(p, &c.path)) {
                How::Whole
            } else {
                How::Listed { named }
            },
        ))
    }
}

/// The members of the document that may hold a field that one of `patterns`
/// matches. The document must be one that [`copy`] accepted.
pub fn members(raw: &[u8], patterns: &[&str]) -> Option<Value> {
    struct Pick<'a>(&'a [&'a str]);
    impl<'de> Visitor<'de> for Pick<'_> {
        type Value = Map<String, Value>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
            let mut out = Map::new();
            while let Some(k) = a.next_key::<String>()? {
                let wanted = self.0.iter().any(|p| {
                    let fixed = p.split('*').next().unwrap_or("");
                    // `@`: see NESTED_PREFIX.
                    p.starts_with('@') || fixed.starts_with(&k) || k.starts_with(fixed)
                });
                if wanted {
                    out.insert(k, a.next_value()?);
                } else {
                    a.next_value::<IgnoredAny>()?;
                }
            }
            Ok(out)
        }
    }
    let mut d = serde_json::Deserializer::from_slice(raw);
    d.deserialize_map(Pick(patterns)).ok().map(Value::Object)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::filter_source;
    use serde_json::json;

    /// A small generator, so that a failure can be repeated.
    pub struct Rng(pub u64);
    impl Rng {
        pub fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) % n
        }
        fn of<'a>(&mut self, l: &[&'a str]) -> &'a str {
            l[self.below(l.len() as u64) as usize]
        }
    }

    const NAMES: [&str; 9] = ["a", "b", "ab", "a.b", "c", "", "@t", "é\"", "b.c"];

    /// JSON text as another program may write it: spaces, escapes, unusual
    /// numbers.
    fn text(r: &mut Rng, depth: u32) -> String {
        let sp = r.of(&["", "", "", " ", "\n\t"]);
        match r.below(if depth == 0 { 5 } else { 9 }) {
            0 => r
                .of(&["null", "true", "false", "\"\"", "[]", "{}"])
                .to_string(),
            1 | 2 => r
                .of(&[
                    "0",
                    "-0",
                    "1",
                    "-7",
                    "1.0",
                    "1e3",
                    "1.10",
                    "-0.0",
                    "123456789012345678901234",
                    "18446744073709551615",
                    "-9223372036854775808",
                    "0.1234567890123456789",
                    "1E-7",
                    "2.2250738585072011e-308",
                    "3.3333333333333333e22",
                ])
                .to_string(),
            3 | 4 => r
                .of(&[
                    r#""x""#,
                    r#""a\/b""#,
                    r#""\u00e9\n""#,
                    r#""\ud83d\ude00""#,
                    r#""\u0001\u007f""#,
                    "\"é\"",
                    r#""q\"\\""#,
                ])
                .to_string(),
            5 | 6 => {
                let l: Vec<String> = (0..r.below(4)).map(|_| text(r, depth - 1)).collect();
                format!("[{sp}{}{sp}]", l.join(&format!("{sp},{sp}")))
            }
            _ => object(r, depth),
        }
    }

    fn object(r: &mut Rng, depth: u32) -> String {
        let sp = r.of(&["", "", " "]);
        let l: Vec<String> = (0..r.below(5))
            .map(|_| {
                let k = Value::from(r.of(&NAMES)).to_string();
                format!("{k}{sp}:{sp}{}", text(r, depth.saturating_sub(1)))
            })
            .collect();
        format!("{sp}{{{sp}{}}}", l.join(","))
    }

    #[test]
    fn a_copy_is_what_the_tree_gives() {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        let pats = [
            "a", "a.b", "*", "a.*", "*b", "a*", "c", "a.b.c", "", "b*c", "*.b", "@t", ".a", "a.",
            "ab", "b.",
        ];
        let (mut short, mut cut) = (0, 0);
        for i in 0..60_000 {
            let mut t = if i % 20 == 0 {
                text(&mut r, 4)
            } else {
                object(&mut r, 4)
            };
            if i % 10 == 0 {
                // Damage it somewhere.
                let mut at = r.below(t.len() as u64) as usize;
                while !t.is_char_boundary(at) {
                    at -= 1;
                }
                t.insert_str(at, r.of(&["\\", "\"", "}", ",", "\u{1}", "x"]));
            }
            let mut list = |max: u64| -> Vec<String> {
                (0..r.below(max)).map(|_| r.of(&pats).into()).collect()
            };
            let (inc, exc) = (list(3), list(3));
            let tree = serde_json::from_slice::<Value>(t.as_bytes());
            let got = copy(t.as_bytes(), &inc, &exc);
            match (tree, got) {
                (Err(_), g) => assert!(g.is_none(), "{t}"),
                (Ok(_), None) => short += 1,
                (Ok(v), Some(g)) => {
                    let want = filter_source(&v, &inc, &exc).to_string();
                    assert_eq!(String::from_utf8(g).unwrap(), want, "{t} {inc:?} {exc:?}");
                    let whole = v.to_string();
                    cut += u32::from(want != whole);
                }
            }
        }
        // Names are few here, so many objects have one twice.
        assert!(short > 1000 && cut > 10_000, "{short} {cut}");
    }

    #[test]
    fn what_is_left_to_the_long_way() {
        let c = |t: &str| copy(t.as_bytes(), &[], &["x".into()]);
        assert_eq!(c(r#"{"a": 1, "x": [ 2 ]}"#).unwrap(), br#"{"a":1}"#);
        assert!(c(r#"{"a":1,"a":2}"#).is_none());
        assert!(c(r#"{"a":1} 2"#).is_none());
        // Damage in a part that is left out counts too.
        assert!(c(r#"{"a":1,"x":"\ud800"}"#).is_none());
        assert!(copy(b"{\"a\":1,\"x\":\"\xff\"}", &[], &["x".into()]).is_none());
        let wide: Map<String, Value> = (0..600).map(|i| (i.to_string(), json!(i))).collect();
        assert!(c(&Value::Object(wide).to_string()).is_none());
        let deep = |n: usize| "[".repeat(n) + &"]".repeat(n);
        assert!(c(&deep(120)).is_some() && c(&deep(200)).is_none());
    }

    #[test]
    fn members_that_may_hold_a_field() {
        let raw = br#"{"a":{"b":1},"a.c":2,"b":3,"abc":4}"#;
        let m = |p: &[&str]| members(raw, p).unwrap();
        assert_eq!(m(&["b"]), json!({"b": 3}));
        assert_eq!(m(&["a.c"]), json!({"a": {"b": 1}, "a.c": 2}));
        assert_eq!(m(&["ab*"]), json!({"a": {"b": 1}, "abc": 4}));
        assert_eq!(m(&["*"]).to_string().as_bytes(), raw);
        assert!(members(b"[1]", &["*"]).is_none());
    }
}
