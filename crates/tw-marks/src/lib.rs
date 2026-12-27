//! Lists of known bad marks, and which of them an event hits.
//!
//! A mark is an address with or without a port, a name, a link, a certificate, a
//! fingerprint of a TLS client or a file. Lists come from abuse.ch ([`Format`]) and
//! from the owner ([`Entry`]). [`Store`] keeps them on the disk, [`Matcher`] in
//! memory. A [`Hit`] says what was found, whether the two ends really talked
//! ([`Exchange`]), and whether that is worth a look or a vote ([`Worth`]).
//!
//! Nothing here fetches anything from the network, and nothing acts.

#![forbid(unsafe_code)]

mod config;
mod local;
mod mark;
mod matcher;
mod name;
mod never;
mod parse;
mod platform;
mod seen;
mod set;
mod store;

pub use config::{List, OPEN_LISTS, Origin, Settings, Worth, worth};
pub use local::{Entry, NAME as LOCAL, Wanted};
pub use mark::{Host, Kind, Link, Mark};
pub use matcher::{Counts, Hit, ListStatus, Lists, Matcher, Side, Status};
pub use never::Never;
pub use parse::{Format, Report};
pub use seen::{Exchange, Way};
pub use store::{AHEAD, Fetch, NEVER_FETCHED, Note, Offer, Refusal, Store, TOO_LARGE, Verdict};

/// What is in a list, in numbers, without keeping it. The first list of the settings
/// says which format it has. `now` is in microseconds since 1970.
pub fn check(set: &Settings, from: impl std::io::Read, now: i64) -> Result<Report, String> {
    use std::io::Read;
    set.check()?;
    let l = set.lists.first().ok_or("no list in the settings")?;
    let never = Never::new(set)?;
    let mut b = vec![];
    let n = from.take(set.max_bytes as u64 + 1).read_to_end(&mut b);
    if n.map_err(|e| e.to_string())? > set.max_bytes {
        return Err("too large".into());
    }
    let as_of = u32::try_from(now / 1_000_000).unwrap_or(0);
    let p = parse::parse(&b, l.format, as_of, set, &never);
    p.map(|p| p.report).map_err(|u| match u {
        parse::Useless::Format => "not a list of this format".into(),
        parse::Useless::TooManyMarks => "too many marks".into(),
    })
}
