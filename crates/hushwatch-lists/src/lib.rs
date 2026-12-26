//! Fetches lists of known bad marks and puts them into a folder with `tw-marks`, which
//! decides whether a new one takes the place of the last good one. `hushwatch-engine` only
//! reads that folder.
//!
//! The program has no other business: it holds no password, reads nothing of the home, and
//! tells the source no more than its own name and version. What it fetches goes nowhere else.
//!
//! **Only over HTTPS**, with the certificate checked, and never on to another host. An answer
//! has a limit for its time and its size, and is not unpacked. One that ends too early is no
//! list.
//!
//! **Seldom.** A list is asked for once an hour or so, never twice within five minutes, not
//! even after a crash, and more and more seldom if that fails. The source is told which
//! version is here already.
//!
//! **No address in a message.** Some sources want a key in it, so none is ever printed,
//! also not as part of an error of a library.

#![forbid(unsafe_code)]

mod get;

pub use get::{Client, Got, Problem};

use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tw_marks::{Fetch, Format, List, OPEN_LISTS, Store, Verdict};

const SECOND: i64 = 1_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
/// No list is asked for more often. The sources make a new one every five minutes and
/// ask that nobody comes more often than that.
pub const LEAST: Duration = Duration::from_secs(300);
/// The longest pause after failures, and the longest that a source can ask for.
const MOST: i64 = 24 * HOUR;
const MOST_ASKED: i64 = 7 * 24 * HOUR;
/// Longest name of a version that is remembered.
const LONGEST: usize = 512;

/// Where a list comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    pub format: Format,
    pub address: String,
}

/// The lists that need no key.
pub fn known() -> Vec<Source> {
    let ja3 = [("sslbl-ja3", Format::SslblJa3Csv)];
    let one = |(name, format): (&str, Format)| Source {
        name: name.into(),
        format,
        address: match name {
            "feodo" => "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
            "sslbl-certificates" => "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
            "sslbl-addresses" => "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
            _ => "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
        }
        .into(),
    };
    OPEN_LISTS.into_iter().chain(ja3).map(one).collect()
}

#[derive(Clone, Debug)]
pub struct Settings {
    /// Where the lists go.
    pub dir: PathBuf,
    pub sources: Vec<Source>,
    /// Between two times that a list is asked for.
    pub every: Duration,
    /// Largest answer in bytes.
    pub max_bytes: usize,
    /// Longest time for an answer, from the first question to its last byte.
    pub patience: Duration,
    /// Certificates of the authorities that are believed.
    pub ca_file: PathBuf,
    /// Such as `http://192.0.2.1:3128`. What the environment says of proxies does not count.
    pub proxy: Option<String>,
    /// How to read a list, to see whether it is one.
    pub marks: tw_marks::Settings,
}

impl Default for Settings {
    fn default() -> Self {
        let mut sources = known();
        sources.truncate(OPEN_LISTS.len());
        Settings {
            dir: "/lists".into(),
            sources,
            every: Duration::from_secs(3600),
            max_bytes: 32 << 20,
            patience: Duration::from_secs(120),
            ca_file: "/etc/ssl/certs/ca-certificates.crt".into(),
            proxy: None,
            marks: tw_marks::Settings::default(),
        }
    }
}

/// What became of one question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It was asked for not long ago; wait for so many seconds.
    TooEarly(u64),
    Taken,
    /// The source has nothing newer.
    Unchanged,
    /// In words, and without the address.
    Failed(String),
}

pub struct Fetcher {
    set: Settings,
    store: Store,
    client: Client,
    /// By this machine's other clock, which nobody can put back.
    asked: BTreeMap<String, Instant>,
}

fn micros(d: Duration) -> i64 {
    i64::try_from(d.as_micros()).unwrap_or(i64::MAX)
}

/// Up to a quarter of `t` more, so that not all who fetch come at the same moment.
fn about(t: i64) -> i64 {
    let r = RandomState::new().hash_one(t) % 1024;
    t + t / 4096 * i64::try_from(r).unwrap_or(0)
}

/// What the source called its version, if it can be sent back as it is.
fn sent_back(s: Option<String>) -> Option<String> {
    s.filter(|s| s.len() <= LONGEST && s.bytes().all(|b| (0x20..0x7f).contains(&b)))
}

impl Fetcher {
    pub fn new(set: Settings) -> Result<Fetcher, String> {
        if set.every < LEAST {
            return Err("a list may not be asked for more often than every 5 minutes".into());
        }
        if set.sources.is_empty() {
            return Err("no list is named".into());
        }
        let one = |s: &Source| List {
            name: s.name.clone(),
            format: s.format,
        };
        let marks = tw_marks::Settings {
            lists: set.sources.iter().map(one).collect(),
            max_bytes: set.max_bytes,
            ..set.marks.clone()
        };
        let client = Client::new(&set)?;
        let store = Store::open(&set.dir, marks)?;
        Ok(Fetcher {
            set,
            store,
            client,
            asked: BTreeMap::new(),
        })
    }

    pub fn names(&self) -> Vec<String> {
        self.set.sources.iter().map(|s| s.name.clone()).collect()
    }

    pub fn dir(&self) -> &Path {
        &self.set.dir
    }

    /// Seconds until a list may be asked for at all, whoever wants it.
    fn too_early(&self, name: &str, f: &Fetch, wall: i64) -> Option<u64> {
        let least = micros(LEAST);
        // A time in the future is from a clock that was put back.
        let ago = Some(wall.saturating_sub(f.tried_at)).filter(|t| (0..least).contains(t));
        let here = self.asked.get(name).map(|t| micros(t.elapsed()));
        let ago = ago.into_iter().chain(here).min()?;
        let left = least.saturating_sub(ago);
        (left > 0).then(|| u64::try_from(left).unwrap_or(0).div_ceil(1_000_000))
    }

    /// Whether it is time to ask for a list. `wall` is this machine's clock, in
    /// microseconds since 1970.
    pub fn due(&self, name: &str, wall: i64) -> bool {
        let f = self.store.fetch(name).unwrap_or_default();
        // One that is further away than any pause is from a clock that was put back.
        let wait = wall < f.next_at && f.next_at - wall <= 2 * MOST_ASKED;
        !wait && self.too_early(name, &f, wall).is_none()
    }

    /// Asks for a list now, if it was not asked for just before. With `anyway` the owner
    /// says that it may be empty, much smaller or larger, or partly unreadable. `Err` is for
    /// the disk; without it nothing is asked, for nobody would know when that was.
    pub fn fetch(&mut self, name: &str, wall: i64, anyway: bool) -> Result<Outcome, String> {
        let source = self.set.sources.iter().find(|s| s.name == name);
        let source = source.ok_or_else(|| format!("{name:?} is not one of the lists"))?;
        let before = self.store.fetch(name).unwrap_or_default();
        if let Some(n) = self.too_early(name, &before, wall) {
            return Ok(Outcome::TooEarly(n));
        }
        // On the disk first: a program that dies over an answer and is started again must
        // not ask again at once.
        let mut f = Fetch {
            tried_at: wall,
            next_at: wall.saturating_add(about(micros(LEAST))),
            ..before.clone()
        };
        self.store.write_fetch(name, &f)?;
        self.asked.insert(name.into(), Instant::now());
        // What was remembered counts only if the list it is about is here and whole.
        let same = before.of.is_some() && before.of == self.store.version(name);
        let (etag, last) = match same && !anyway {
            true => (before.etag.as_deref(), before.last_modified.as_deref()),
            false => (None, None),
        };
        let got = self.client.get(&source.address, etag, last);
        let every = about(micros(self.set.every));
        let outcome = match got {
            Ok(Got::NotModified) => {
                self.store.unchanged(name, wall)?;
                (f.status, f.next_at) = (Some(304), wall.saturating_add(every));
                (f.failed, f.problem, f.refused, f.good_at) = (0, None, false, Some(wall));
                Outcome::Unchanged
            }
            Ok(Got::List {
                body,
                etag,
                last_modified,
            }) => {
                (f.status, f.refused, f.next_at) = (Some(200), false, wall.saturating_add(every));
                let o = self.store.offer(name, &body[..], wall, anyway)?;
                match o.verdict {
                    Verdict::Taken | Verdict::Unchanged => {
                        f.etag = sent_back(etag);
                        f.last_modified = sent_back(last_modified);
                        f.of = self.store.version(name);
                        (f.failed, f.problem, f.good_at) = (0, None, Some(wall));
                        match o.verdict {
                            Verdict::Taken => Outcome::Taken,
                            _ => Outcome::Unchanged,
                        }
                    }
                    // The source is well, so it is asked as before. What it calls the last
                    // good one is kept: maybe it goes back to that.
                    Verdict::Refused(r) => {
                        let forced = match r.can_be_forced() {
                            true => "; `fetch NAME anyway` takes it nevertheless",
                            false => "",
                        };
                        let text = format!("the new list was not taken: {}{forced}", words(r));
                        f.failed = f.failed.saturating_add(1);
                        f.problem = Some(text.clone());
                        Outcome::Failed(text)
                    }
                }
            }
            Err(p) => {
                f.failed = f.failed.saturating_add(1);
                (f.status, f.refused) = (p.status, p.refused);
                f.problem = Some(p.text.clone());
                let twice = micros(self.set.every).saturating_mul(1 << (f.failed.clamp(1, 10) - 1));
                let mut pause = twice.min(MOST.max(micros(self.set.every)));
                if p.refused {
                    pause = pause.max(p.least_pause());
                }
                let wanted = p.wait.map_or(0, micros).min(MOST_ASKED);
                f.next_at = wall.saturating_add(about(pause).max(wanted));
                Outcome::Failed(p.text)
            }
        };
        self.store.write_fetch(name, &f)?;
        Ok(outcome)
    }
}

fn words(r: tw_marks::Refusal) -> &'static str {
    use tw_marks::Refusal::*;
    match r {
        TooLarge => "it is too large",
        Format => "it is not in the format of this list",
        TooManyMarks => "it has too many entries",
        Unreadable => "too much of it cannot be read",
        Empty => "nothing in it can be used",
        MuchSmaller => "it is much smaller than the last one",
        MuchLarger => "it is much larger than the last one",
    }
}
