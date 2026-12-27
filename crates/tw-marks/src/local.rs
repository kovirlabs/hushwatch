//! The owner's own list: marks from attacks that he has confirmed.

use crate::config::{Origin, Settings};
use crate::mark::Mark;
use crate::matcher::Loaded;
use crate::never::Never;
use crate::parse::Report;
use crate::set::{Facts, NEVER, Set, Space, address};
use serde::{Deserialize, Serialize};
use std::time::Instant;
use tw_event::clean;

/// The name of the list, which no list from outside may have.
pub const NAME: &str = "local";
/// Longest `by` and `why`, in bytes.
const TEXT: usize = 300;
const DAY: i64 = 86_400;

/// One entry. Times are seconds since 1970.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// As [`Mark`] writes it.
    pub mark: String,
    /// For a name: all names under it are meant, too.
    #[serde(default)]
    pub under: bool,
    pub by: String,
    pub at: i64,
    pub why: String,
    /// The first second in which it does not count any more.
    pub until: Option<i64>,
}

/// What the owner wants to add.
#[derive(Clone, Copy, Debug, Default)]
pub struct Wanted<'a> {
    /// As [`Mark`] writes it; also written so that nobody clicks on it.
    pub mark: &'a str,
    /// For a name: all names under it, too.
    pub under: bool,
    pub by: &'a str,
    pub why: &'a str,
    /// Seconds since 1970. An address without one gets one from the settings.
    pub until: Option<i64>,
}

impl Entry {
    /// Checks what the owner wrote and puts it in order. `Err` says what is wrong,
    /// for him to read.
    pub fn new(w: Wanted, now: i64, set: &Settings, never: &Never) -> Result<Entry, String> {
        let Wanted {
            mark: written,
            under,
            by,
            why,
            until,
        } = w;
        let shown = clean(written, 100);
        if written.contains('*') {
            return Err(format!(
                "{shown}: no wildcards; for all names under one, say so instead"
            ));
        }
        if written.len() > set.max_line {
            return Err(format!("{shown}: too long"));
        }
        let back = crate::name::refang(written.trim());
        let mark = Mark::parse(&back).ok_or_else(|| format!("{shown}: not a mark"))?;
        let refuse = |w: &str| Err(format!("{mark}: never a hit ({})", w.replace('_', " ")));
        let host = match &mark {
            Mark::Url(l) if l.tls => {
                return Err(format!(
                    "{mark}: a link over TLS cannot be seen on the network; add the name instead"
                ));
            }
            Mark::Url(l) => match &l.host {
                crate::mark::Host::Name(n) => Mark::Domain(n.clone()),
                crate::mark::Host::Address(a) => Mark::Address(*a),
            },
            m => m.clone(),
        };
        match &host {
            Mark::Address(a) | Mark::AddressPort(a, _) => {
                if let Some(w) = never.address(*a) {
                    return refuse(w);
                }
            }
            Mark::Domain(n) => {
                if let Some(w) = never.name(n) {
                    return refuse(w);
                }
                if under && never.above_popular(n) {
                    return Err(format!("{mark}: popular names lie under it"));
                }
            }
            _ => {}
        }
        if under && !matches!(mark, Mark::Domain(_)) {
            return Err(format!("{mark}: only a name can have names under it"));
        }
        if by.trim().is_empty() || why.trim().is_empty() {
            return Err("an entry needs who and why".into());
        }
        let ends = matches!(mark, Mark::Address(_) | Mark::AddressPort(..));
        let until = match until {
            Some(t) if t <= now => return Err(format!("{mark}: the end lies in the past")),
            None if ends => Some(now.saturating_add(i64::from(set.local_address_days) * DAY)),
            t => t,
        };
        Ok(Entry {
            mark: mark.to_string(),
            under,
            by: clean(by.trim(), TEXT),
            at: now,
            why: clean(why.trim(), TEXT),
            until,
        })
    }
}

/// The entries as a list to be asked. What could not be added today, because the
/// settings have changed or the file was written by hand, is counted and left out.
pub(crate) fn load(
    all: Vec<Entry>,
    version: u64,
    as_of: i64,
    set: &Settings,
    never: &Never,
) -> Loaded {
    let mut out = Set::default();
    let mut report = Report::default();
    let mut add = |space, key: &[u8], f| {
        if !out.add(space, key, f) {
            report.repeated += 1;
        }
    };
    let (mut entries, mut used, mut bad) = (0, 0, 0);
    for (i, e) in all.iter().enumerate() {
        entries += 1;
        let now = e.until.map_or(e.at, |u| e.at.min(u.saturating_sub(1)));
        let wanted = Wanted {
            mark: &e.mark,
            under: e.under,
            by: &e.by,
            why: &e.why,
            until: e.until,
        };
        let again = Entry::new(wanted, now, set, never);
        let good = again
            .ok()
            .and_then(|x| Some((Mark::parse(&x.mark)?, x.until)));
        let Some((mark, until)) = good else {
            bad += 1;
            continue;
        };
        used += 1;
        let f = Facts {
            until: until.map_or(NEVER, |u| u32::try_from(u).unwrap_or(NEVER - 1)),
            since: u32::try_from(e.at).unwrap_or(0),
            what: i as u32,
            compromised: false,
            under: e.under,
        };
        match &mark {
            Mark::Address(a) => {
                let (k, n) = address(*a, None);
                add(Space::Address, &k[..n], f);
            }
            Mark::AddressPort(a, p) => {
                let (k, n) = address(*a, Some(*p));
                add(Space::AddressPort, &k[..n], f);
                let (k, n) = address(*a, None);
                add(Space::PortOfAddress, &k[..n], f);
            }
            Mark::Domain(n) => add(Space::Domain, n.as_bytes(), f),
            Mark::Url(l) => add(Space::Url, l.key().as_bytes(), f),
            Mark::Certificate(h) => add(Space::Certificate, h, f),
            Mark::Ja3(h) => add(Space::Ja3, h, f),
            Mark::Ja4(h) => add(Space::Ja4, h.as_bytes(), f),
            Mark::File(h) => add(Space::File, h, f),
        }
    }
    report.entries = entries;
    report.used = used;
    if bad > 0 {
        report.not_used.insert("no_longer_allowed", bad);
    }
    report.marks = out.len();
    Loaded {
        name: NAME.into(),
        origin: Origin::Local,
        format: None,
        version,
        as_of,
        clock_wrong: false,
        read_at: Instant::now(),
        bytes: 0,
        set: out,
        names: vec![],
        local: all,
        report,
    }
}
