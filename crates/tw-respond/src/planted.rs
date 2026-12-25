//! Account names that were left where only an intruder finds them. A sign-in
//! with one at a canary is the one thing that leads to a block by itself, so
//! these are kept to the settings: no log, answer or message holds them.

use tw_event::clean;

/// Longest name. The engine passes on more than this, so a name that was cut
/// off is never taken for one.
const LONGEST: usize = 64;

/// Without any, nothing is proven.
#[derive(Clone, Default)]
pub struct Planted(Vec<String>);

/// So that they do not get out by accident.
impl std::fmt::Debug for Planted {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} planted names", self.0.len())
    }
}

impl Planted {
    pub fn new<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Planted, String> {
        let mut all = vec![];
        for (i, n) in names.into_iter().enumerate() {
            let fits = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
            let bad = |why| Err(format!("planted_names: number {} {why}", i + 1));
            if !(3..=LONGEST).contains(&n.len()) || !n.chars().all(fits) {
                return bad("is not 3 to 64 letters, digits, - _ or . (without a domain)");
            }
            let n = n.to_ascii_lowercase();
            // As in the examples, which everybody can read.
            if n.contains("example") {
                return bad("is one of the examples");
            }
            all.push(n);
        }
        Ok(Planted(all))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Large and small letters are the same, and so are `DOMAIN\\name`,
    /// `name@domain` and `name`.
    pub fn has(&self, said: &str) -> bool {
        let name = said.rsplit_once('\\').map_or(said, |x| x.1);
        let name = name.split_once('@').map_or(name, |x| x.0);
        self.0.iter().any(|n| n.eq_ignore_ascii_case(name))
    }

    /// The text without the names, for a log.
    pub fn hide(&self, text: &str) -> String {
        let mut out = clean(text, crate::request::MOST);
        for n in &self.0 {
            // ASCII letters alone change, so places stay the same. No name has
            // a star in it.
            while let Some(i) = out.to_ascii_lowercase().find(n) {
                out.replace_range(i..i + n.len(), "***");
            }
        }
        out
    }
}

impl<'de> serde::Deserialize<'de> for Planted {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Planted, D::Error> {
        use serde::de::Error;
        // Mistakes are told without saying what was there.
        let wrong = || D::Error::custom("planted_names is not a list of names in quotes");
        let v = toml::Value::deserialize(d).map_err(|_| wrong())?;
        let all = v.as_array().ok_or_else(wrong)?.iter().map(|n| n.as_str());
        let all: Vec<&str> = all.collect::<Option<_>>().ok_or_else(wrong)?;
        Planted::new(all).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_are_the_same() {
        let p = Planted::new(["svc-tape", "Old.Admin_7"]).unwrap();
        for n in [
            "svc-tape",
            "SVC-TAPE",
            "A\\svc-tape",
            "svc-tape@a.b",
            "a.b\\svc-tape@c",
            "old.admin_7",
        ] {
            assert!(p.has(n), "{n}");
        }
        for n in [
            "",
            "svc",
            "svc-tape ",
            "svc-tape/x",
            "svc-tape\\",
            "@svc-tape",
            "svc-tapé",
        ] {
            assert!(!p.has(n), "{n}");
        }
        assert!(!Planted::default().has(""));
    }

    #[test]
    fn names_that_cannot_be() {
        for n in [
            "",
            "ab",
            "a b c",
            "A\\bcd",
            "bcd@a",
            "example-user-1",
            "naïve",
            &"a".repeat(65),
        ] {
            let e = Planted::new(["fine", n]).unwrap_err();
            assert!(
                e.contains("number 2") && (n.is_empty() || !e.contains(n)),
                "{e}"
            );
        }
    }

    #[test]
    fn they_are_not_shown() {
        let p = Planted::new(["svc-tape"]).unwrap();
        assert!(!format!("{p:?}").contains("svc"));
        assert_eq!(p.hide("é SVC-tape, svc-tape"), "é ***, ***");
    }
}
