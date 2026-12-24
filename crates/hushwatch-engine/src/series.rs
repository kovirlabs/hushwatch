//! What the series (`tw-signal`) need to know of the configuration.

use crate::config::Config;
use std::time::Instant;
use tw_ingest::{Capture, Format, capture_time};
use tw_signal::{Book, Site, Witness};

/// A source that is nowhere said to be silent at times is taken to have stopped
/// after this long. Too short only makes quiet times unknown.
const SILENT: u64 = 900;

/// What a capture tool says of itself.
pub struct Said {
    pub at: i64,
    /// Packets since it said so before. Suricata only counts from its start.
    pub packets: Option<u64>,
}

impl Said {
    /// `line` is the one from which `c` was read.
    pub fn new(c: Capture, line: &str) -> Option<Said> {
        let packets = match c {
            Capture::SinceLast { packets, .. } => Some(packets),
            // None since the start is none since the last time.
            Capture::SinceStart { packets, .. } => (packets == 0).then_some(0),
            // This says nothing of whether packets came.
            Capture::Missed { .. } => return None,
        };
        let at = capture_time(line)?;
        Some(Said { at, packets })
    }
}

pub fn site(cfg: &Config) -> Site {
    let mut witnesses: Vec<Witness> = vec![];
    for i in &cfg.inputs {
        let Some(tool) = Format::from_name(&i.format).map(Format::source) else {
            continue;
        };
        let name = i.source_name();
        let secs = i.silent_after().map(|d| d.as_secs());
        let w = match witnesses.iter_mut().find(|w| w.name == name) {
            Some(w) => w,
            None => {
                witnesses.push(Witness {
                    name,
                    tools: vec![],
                    silent_secs: u64::MAX,
                });
                let last = witnesses.len() - 1;
                &mut witnesses[last]
            }
        };
        if !w.tools.contains(&tool) {
            w.tools.push(tool);
        }
        w.silent_secs = w.silent_secs.min(secs.unwrap_or(u64::MAX));
    }
    for w in &mut witnesses {
        if w.silent_secs == u64::MAX {
            w.silent_secs = SILENT;
        }
    }
    Site {
        internal: cfg.rules.internal.clone(),
        failed_sign_in_groups: cfg.rules.failed_sign_in_groups.clone(),
        witnesses,
    }
}

/// The series on disk, unless they are switched off.
pub fn open(cfg: &Config) -> Result<Option<Book>, String> {
    let set = &cfg.series;
    let open = || Book::open(&cfg.state, set.clone(), site(cfg), Instant::now());
    set.enabled.then(open).transpose()
}
