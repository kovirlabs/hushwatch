//! The series as text, for somebody to look at.

use crate::book::{date, read};
use crate::{Baseline, Settings, Site};
use std::fmt::Write;
use std::path::Path;
use std::time::Instant;

/// One line for each entity whose name contains `only`. If it is exactly the
/// name, all of its hours, with `?` for what is not known. Reads the files, so it
/// can be a few minutes behind.
pub fn list(state: &Path, set: &Settings, site: &Site, only: &str) -> Result<String, String> {
    let zone = set.zone()?;
    let mut s = read(state, set.clone(), site.clone())?;
    s.clock(jiff::Timestamp::now().as_microsecond(), Instant::now());
    let mut out = String::new();
    for k in s.keys() {
        let name = k.to_string();
        if !name.contains(only) {
            continue;
        }
        let features = k.kind().features();
        let all: Vec<_> = features.iter().filter_map(|f| s.hours(&k, *f)).collect();
        let Some(first) = all.first() else { continue };
        let known = first.values.iter().flatten().count();
        let settled = Baseline::of(first, &zone, set.burn_in_days).is_some_and(|b| b.settled);
        let _ = writeln!(
            out,
            "{name}: since {}, {known} of {} hours known, {}",
            date(first.start),
            first.values.len(),
            if settled { "settled" } else { "burning in" },
        );
        if name != only {
            continue;
        }
        for (i, (t, _)) in first.iter().enumerate() {
            let _ = write!(out, "  {}", date(t));
            for (f, x) in features.iter().zip(&all) {
                let n = x.values.get(i).copied().flatten();
                let n = n.map_or("?".into(), |n| n.to_string());
                let _ = write!(out, " {f:?}={n}");
            }
            out.push('\n');
        }
        let gaps = s.gaps(&k);
        if !gaps.is_empty() {
            let _ = writeln!(out, "  seconds between contacts:");
            for (t, g) in gaps {
                let _ = writeln!(out, "  {} {g:.3}", date(t));
            }
        }
    }
    Ok(out)
}
