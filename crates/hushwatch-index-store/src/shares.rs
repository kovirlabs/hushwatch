//! Who may bring how many templates into an index.
//!
//! The room for different templates is fixed, and whoever can send messages
//! can make up templates. So the room is divided: a fixed number of places
//! for sources, each with a share of its own, and one common part for all
//! sources without a place. A source is the agent's id and the `location`,
//! both as Wazuh writes them into the alert.
//!
//! Sources can be made up too: for syslog over UDP the location is a sender
//! address that anybody can forge. Three rules keep that in bounds. The
//! sources of the index before have their places first. One agent gets at
//! most half of the places (all syslog senders are one agent, the manager,
//! and another agent cannot be forged without its key). And a source never
//! loses its place in an index again.
//!
//! A template belongs to the source that brought it first; it costs the
//! others nothing. The alert that brings one is marked, as is the first
//! alert of each source with a place, and from these marks the shares are
//! counted again after a restart. Like the template itself, a mark is
//! written with its alert, so a crash cannot part them.

use crate::column::Col;
use crate::error::Result;
use crate::templates;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use tantivy::Searcher;

/// The column of the marks. A search does not find it: it is not among
/// [`templates::def`].
pub(crate) const MARK: &str = "@hushwatch:template_source";

/// Longest agent id or location that is kept as it is, in bytes.
const MAX_NAME: usize = 256;
/// Sources named in the statistics of one index.
const LISTED: usize = 20;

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
    format!("{}...{}", &s[..end], tw_template::TemplateId::of(s))
}

/// How the room of one index is divided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Different templates in the index, whoever brought them.
    pub total: usize,
    /// Sources with a share of their own.
    pub places: usize,
    pub share: usize,
    /// For all other sources together.
    pub rest: usize,
}

impl Limits {
    /// Four fifths of the room are for the places and one fifth is common.
    /// If there is not one template for each place, all of it is common.
    pub fn new(total: usize, places: usize) -> Limits {
        let share = (total / 5 * 4 + total % 5 * 4 / 5)
            .checked_div(places)
            .unwrap_or(0);
        let places = if share == 0 { 0 } else { places };
        Limits {
            total,
            places,
            share,
            rest: total - places * share,
        }
    }
}

/// What one source, or all those without a place, have used.
#[derive(Clone, Copy, Debug, Default)]
struct Used {
    templates: usize,
    over_limit: u64,
    /// It has sent something in this index, and that is marked.
    seen: bool,
}

/// A source whose share was used up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spent {
    pub source: Source,
    pub templates: usize,
    /// Its alerts without a number, since the program was started.
    pub over_limit: u64,
}

/// The common part.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rest {
    pub templates: usize,
    pub over_limit: u64,
}

/// For the statistics.
#[derive(Clone, Debug)]
pub struct Shares {
    pub limits: Limits,
    /// Places that are taken, by sources seen in this index or the one before.
    pub sources: usize,
    /// Sources whose alerts lost their number, those with the most first.
    pub ran_out: Vec<Spent>,
    /// How many more there are.
    pub ran_out_more: usize,
    pub rest: Rest,
}

/// What is to be stored with an alert.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Verdict {
    /// The number and the text; if not, there was no room.
    pub keep: bool,
    pub mark: Option<String>,
}

/// The shares of one index. Its size is bounded by the limits.
#[derive(Debug)]
pub(crate) struct Ledger {
    limits: Limits,
    known: HashSet<i64>,
    own: HashMap<Source, Used>,
    rest: Used,
}

/// `+` a template was charged to this source, `.` it was only seen.
fn mark(sign: char, s: &Source) -> Option<String> {
    let v = serde_json::to_string(&[&s.agent, &s.location]).ok()?;
    Some(format!("{sign}{v}"))
}

/// A template was charged to the common part.
const COMMON: &str = "*";

/// The marks in an index: templates charged to each source, and to the
/// common part.
fn marks(s: &Searcher) -> Result<(HashMap<Source, usize>, usize)> {
    let (mut own, mut rest) = (HashMap::new(), 0);
    let Some(d) = templates::def(templates::TEXT) else {
        return Ok((own, rest));
    };
    for r in s.segment_readers() {
        let Col::Str(c) = Col::open(r, MARK, d)? else {
            continue;
        };
        let mut counts = vec![0usize; c.num_terms()];
        for doc in r.doc_ids_alive() {
            c.term_ords(doc).for_each(|o| counts[o as usize] += 1);
        }
        let mut t = String::new();
        for (o, n) in counts.into_iter().enumerate().filter(|(_, n)| *n > 0) {
            t.clear();
            if !c.ord_to_str(o as u64, &mut t)? {
                continue;
            }
            if t == COMMON {
                rest += n;
                continue;
            }
            let charged = t.starts_with('+');
            if let Some((agent, location)) = t.get(1..).and_then(|t| serde_json::from_str(t).ok()) {
                *own.entry(Source { agent, location }).or_default() += if charged { n } else { 0 };
            }
        }
    }
    Ok((own, rest))
}

/// The sources with a place that sent something, from the index itself.
pub(crate) fn seen_in(s: &Searcher) -> Result<Vec<Source>> {
    Ok(marks(s)?.0.into_keys().collect())
}

impl Ledger {
    /// Reads what the index holds. `before` are the sources of the index
    /// before this one.
    pub fn read(s: &Searcher, limits: Limits, mut before: Vec<Source>) -> Result<Ledger> {
        let mut l = Ledger {
            limits,
            known: HashSet::new(),
            own: HashMap::new(),
            rest: Used::default(),
        };
        if let Some(d) = templates::def(templates::FIELD) {
            for r in s.segment_readers() {
                let c = Col::open(r, templates::FIELD, d)?;
                for doc in r.doc_ids_alive() {
                    c.ints(doc, |n| {
                        l.known.insert(n);
                    });
                }
            }
        }
        let (own, _) = marks(s)?;
        let mut own: Vec<(Source, usize)> = own.into_iter().collect();
        // Always the same ones, should the settings leave fewer places now.
        own.sort();
        let mut charged = 0;
        for (s, n) in own {
            if let Some(u) = l.place(&s) {
                u.seen = true;
                u.templates = n;
                charged += n;
            }
        }
        // Charged to the common part, or to nobody: templates of an index
        // from before there were shares, or whose first alert was changed.
        l.rest.templates = l.known.len().saturating_sub(charged);
        before.sort();
        for s in before {
            l.place(&s);
        }
        Ok(l)
    }

    /// The source's place, a new one if there is one for it.
    fn place(&mut self, s: &Source) -> Option<&mut Used> {
        if !self.own.contains_key(s) {
            let same = self.own.keys().filter(|o| o.agent == s.agent).count();
            if self.own.len() >= self.limits.places || same >= self.limits.places.div_ceil(2) {
                return None;
            }
            self.own.insert(s.clone(), Used::default());
        }
        self.own.get_mut(s)
    }

    pub fn add(&mut self, id: i64, s: &Source) -> Verdict {
        let known = self.known.contains(&id);
        let full = self.known.len() >= self.limits.total;
        let limits = self.limits;
        let mut v = Verdict {
            keep: true,
            mark: None,
        };
        let (used, most, charge) = match self.place(s) {
            Some(u) => {
                if !std::mem::replace(&mut u.seen, true) {
                    v.mark = mark('.', s);
                }
                (u, limits.share, mark('+', s))
            }
            None => (&mut self.rest, limits.rest, Some(COMMON.into())),
        };
        if known {
            return v;
        }
        if full || used.templates >= most {
            used.over_limit += 1;
            v.keep = false;
            return v;
        }
        used.templates += 1;
        v.mark = charge;
        self.known.insert(id);
        v
    }

    pub fn distinct(&self) -> usize {
        self.known.len()
    }

    /// Sources with a place that sent something.
    pub fn seen(&self) -> Vec<Source> {
        let seen = self.own.iter().filter(|(_, u)| u.seen);
        seen.map(|(s, _)| s.clone()).collect()
    }

    pub fn shares(&self) -> Shares {
        let mut out: Vec<(&Source, &Used)> =
            self.own.iter().filter(|(_, u)| u.over_limit > 0).collect();
        out.sort_by(|a, b| b.1.over_limit.cmp(&a.1.over_limit).then(a.0.cmp(b.0)));
        Shares {
            limits: self.limits,
            sources: self.own.len(),
            ran_out_more: out.len().saturating_sub(LISTED),
            ran_out: out
                .into_iter()
                .take(LISTED)
                .map(|(s, u)| Spent {
                    source: s.clone(),
                    templates: u.templates,
                    over_limit: u.over_limit,
                })
                .collect(),
            rest: Rest {
                templates: self.rest.templates,
                over_limit: self.rest.over_limit,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parts_add_up() {
        let l = Limits::new(20_000, 64);
        assert_eq!((l.share, l.rest), (250, 4000));
        for total in [0, 1, 4, 5, 63, 64, 80, 81, 999, 1_000_000] {
            for places in [0, 1, 2, 7, 64, 1000] {
                let l = Limits::new(total, places);
                assert_eq!(l.places * l.share + l.rest, total);
                assert!(l.rest >= total / 5, "{l:?}");
            }
        }
    }
}
