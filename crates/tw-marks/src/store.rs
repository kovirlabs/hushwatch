//! The lists on the disk.
//!
//! Each list is one file: a line that says what it is, with its length and
//! checksum, and then the list as it was fetched. It is replaced in one step, so
//! whoever reads finds the old one or the new one. A new list takes the place of
//! the last good one only if it is of the right format and does not look as if
//! something has gone wrong with it.

use crate::config::{List, Origin, Settings};
use crate::local::{self, Entry, Wanted};
use crate::matcher::{Loaded, Matcher};
use crate::never::Never;
use crate::parse::{Format, Report, Useless, parse};
use crate::platform::{open_lock, open_plain, sync_dir};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tw_event::clean;

const SECOND: i64 = 1_000_000;
/// A stored time that lies further ahead than this, in microseconds, is not believed: the
/// clock was wrong when it was written, or is now. Clocks that are set right all the time
/// differ by less.
pub const AHEAD: i64 = 300 * SECOND;
/// How long to wait for somebody else who is writing. A busy disk may need a second
/// for each of them.
const WAIT: Duration = Duration::from_secs(60);
/// Longest first line of a list's file.
const HEAD: u64 = 4 << 10;
/// Largest local list, in bytes. There is room for 10,000 names with
/// long texts.
const LOCAL: u64 = 8 << 20;

/// The first line of a list's file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Head {
    hushwatch_marks: u32,
    format: Format,
    /// Microseconds since 1970.
    taken_at: i64,
    marks: usize,
    bytes: usize,
    crc32: u32,
}

impl Head {
    fn version(&self) -> String {
        format!("{}-{}-{:08x}", self.taken_at, self.bytes, self.crc32)
    }

    /// When the source last gave or confirmed this list. `None` if that is not to be believed.
    fn as_of(&self, n: &Note, now: i64) -> Option<i64> {
        // The note is written after the list, so what it says of this one is newer, even if
        // its time is not: then the clock was ahead when the list was taken.
        let t = match n.of.as_ref() == Some(&self.version()) {
            true => n.unchanged_at.unwrap_or(self.taken_at),
            false => self.taken_at,
        };
        (t <= now.saturating_add(AHEAD)).then_some(t)
    }
}

/// What is remembered of a list beside its content.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Note {
    /// When the source last said that nothing has changed. Microseconds.
    pub unchanged_at: Option<i64>,
    /// The new lists refused since the last good one.
    pub refused: u64,
    pub refused_at: Option<i64>,
    pub why: Option<Refusal>,
    /// The list on the disk that this is about, see [`Store::version`].
    pub of: Option<String>,
}

/// What the program that fetches remembers of a list, and says to whoever shows it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fetch {
    /// When the source was last asked, last had a good answer, and will be asked again.
    /// Microseconds.
    pub tried_at: i64,
    pub good_at: Option<i64>,
    pub next_at: i64,
    /// When somebody first saw that `tried_at` lies ahead of the clock. The pause between
    /// the other two counts from here as long as it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seen_at: Option<i64>,
    /// Failures in a row.
    pub failed: u32,
    /// The number the server answered with, if it did.
    pub status: Option<u16>,
    /// What went wrong, without the address that was asked.
    pub problem: Option<String>,
    /// Somebody has to do something: the source does not want to be asked like this.
    pub refused: bool,
    /// What the source calls the version it gave.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// The list on the disk that these two are about, see [`Store::version`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub of: Option<String>,
}

/// The reason in [`crate::Status::missing`] of a list that was never there.
pub const NEVER_FETCHED: &str = "not fetched yet";

/// How the reason in [`crate::Status::missing`] begins of a list that takes too much memory.
pub const TOO_LARGE: &str = "too large";

/// Why a new list does not take the place of the last good one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    TooLarge,
    Format,
    TooManyMarks,
    /// Too many entries that cannot be read.
    Unreadable,
    /// Nothing in it that could be used, and before there was.
    Empty,
    MuchSmaller,
    MuchLarger,
}

impl Refusal {
    /// The owner can take it nevertheless.
    pub fn can_be_forced(self) -> bool {
        use Refusal::*;
        matches!(self, Unreadable | Empty | MuchSmaller | MuchLarger)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Taken,
    /// The same as before, byte by byte. It counts as confirmed now.
    Unchanged,
    /// The last good one stays.
    Refused(Refusal),
}

/// What became of a list that was offered.
#[derive(Clone, Debug, Serialize)]
pub struct Offer {
    pub verdict: Verdict,
    /// Marks of the last good one, if there is one.
    pub before: Option<usize>,
    /// `None` if it was not read to the end.
    pub report: Option<Report>,
}

pub struct Store {
    dir: PathBuf,
    /// Where the owner's own list is.
    own: PathBuf,
    set: Arc<Settings>,
    never: Arc<Never>,
}

fn says(p: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", p.display())
}

/// Writes a file in one step. Whoever calls has the lock.
fn write_whole(dir: &Path, name: &str, parts: &[&[u8]]) -> Result<(), String> {
    let (new, to) = (dir.join(format!("{name}.new")), dir.join(name));
    let write = || -> io::Result<()> {
        // What was left there, or put there: a link would be followed, a pipe would wait.
        match std::fs::remove_file(&new) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut f = File::create_new(&new)?;
        for p in parts {
            f.write_all(p)?;
        }
        f.sync_all()?;
        std::fs::rename(&new, &to)?;
        sync_dir(dir)
    };
    write().map_err(|e| says(&to, e))
}

/// `None` if there is no such file. Links, pipes and folders are an error.
fn open(p: &Path) -> Result<Option<File>, String> {
    match open_plain(p) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(says(p, e)),
    }
}

/// Reads no more than `max` bytes; `None` if there are more.
fn read(from: impl Read, max: usize) -> io::Result<Option<Vec<u8>>> {
    read_into(vec![], from, max)
}

fn read_into(mut b: Vec<u8>, from: impl Read, max: usize) -> io::Result<Option<Vec<u8>>> {
    from.take((max as u64).saturating_add(1))
        .read_to_end(&mut b)?;
    Ok((b.len() <= max).then_some(b))
}

fn version(of: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    of.hash(&mut h);
    h.finish()
}

impl Store {
    /// Makes the folder if it is not there.
    pub fn open(dir: &Path, set: Settings) -> Result<Store, String> {
        let s = Store::reading(dir, dir, set)?;
        std::fs::create_dir_all(dir).map_err(|e| says(dir, e))?;
        Ok(s)
    }

    /// For who only reads the lists that others fetch into `dir`. The owner's own list is
    /// in `own`. Neither folder has to be there; [`Store::add`] makes the second.
    pub fn reading(dir: &Path, own: &Path, set: Settings) -> Result<Store, String> {
        let m = Matcher::new(set)?;
        Ok(Store {
            dir: dir.into(),
            own: own.into(),
            set: m.set,
            never: m.never,
        })
    }

    pub fn settings(&self) -> &Settings {
        &self.set
    }

    /// Only one program at a time writes. Readers need no lock.
    fn lock(dir: &Path) -> Result<File, String> {
        let p = dir.join("lock");
        let f = open_lock(&p);
        let f = f.map_err(|e| says(&p, e))?;
        let start = Instant::now();
        loop {
            match fs4::FileExt::try_lock(&f) {
                Ok(()) => return Ok(f),
                Err(fs4::TryLockError::WouldBlock) if start.elapsed() < WAIT => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(fs4::TryLockError::WouldBlock) => {
                    return Err(says(&p, "somebody else is writing"));
                }
                Err(fs4::TryLockError::Error(e)) => return Err(says(&p, e)),
            }
        }
    }

    fn list(&self, name: &str) -> Result<&List, String> {
        let l = self.set.lists.iter().find(|l| l.name == name);
        l.ok_or_else(|| format!("{name:?} is not one of the lists in the settings"))
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.list"))
    }

    fn head(&self, f: &mut impl BufRead, l: &List) -> Result<(Head, String), String> {
        let mut line = String::new();
        let n = f.take(HEAD).read_line(&mut line);
        n.map_err(|e| format!("cannot be read: {e}"))?;
        let h: Head = serde_json::from_str(&line).map_err(|_| "its first line is broken")?;
        if h.hushwatch_marks != 1 {
            return Err("it is from another version of hushwatch".into());
        }
        if h.format != l.format {
            return Err("it was fetched for another format".into());
        }
        // Whoever can write the file says how long it is, and the reader would believe it.
        if h.bytes > self.set.max_bytes {
            return Err(format!(
                "{TOO_LARGE}: it has {} bytes, and max_bytes is {}",
                h.bytes, self.set.max_bytes
            ));
        }
        Ok((h, line))
    }

    /// The last good list, checked. `None` if there is none.
    fn body(&self, l: &List) -> Result<Option<(Head, String, Vec<u8>)>, String> {
        let Some(f) = open(&self.file(&l.name))? else {
            return Ok(None);
        };
        let mut f = BufReader::new(f);
        let (h, line) = self.head(&mut f, l)?;
        // Room for all of it at once: growing would leave holes in the memory. One byte more
        // shows that there is no more.
        let room = Vec::with_capacity(h.bytes.saturating_add(1));
        let b = read_into(room, f, h.bytes).map_err(|e| format!("cannot be read: {e}"))?;
        let b = b.filter(|b| b.len() == h.bytes && crc32fast::hash(b) == h.crc32);
        Ok(Some((h, line, b.ok_or("its content is damaged")?)))
    }

    /// Names the last good list by its first line alone.
    fn there(&self, l: &List) -> Option<String> {
        let f = open(&self.file(&l.name)).ok()??;
        let (h, _) = self.head(&mut BufReader::new(f), l).ok()?;
        Some(h.version())
    }

    /// Names the last good list, checked to its end. `None` if there is none.
    pub fn version(&self, name: &str) -> Option<String> {
        let (h, ..) = self.body(self.list(name).ok()?).ok()??;
        Some(h.version())
    }

    /// What was remembered of the fetching. A file that is broken is as good as none.
    pub fn fetch(&self, name: &str) -> Option<Fetch> {
        let f = open(&self.dir.join(format!("{name}.fetch"))).ok()??;
        serde_json::from_slice(&read(f, HEAD as usize).ok()??).ok()
    }

    /// Changes it in one step: nobody else does between the reading and the writing. Returns
    /// what `change` does.
    pub fn change_fetch<T>(
        &self,
        name: &str,
        change: impl FnOnce(&mut Fetch) -> T,
    ) -> Result<T, String> {
        self.list(name)?;
        let _lock = Self::lock(&self.dir)?;
        let old = self.fetch(name).unwrap_or_default();
        let mut new = old.clone();
        let r = change(&mut new);
        if new != old {
            let b = serde_json::to_vec(&new).map_err(|e| e.to_string())?;
            write_whole(&self.dir, &format!("{name}.fetch"), &[&b])?;
        }
        Ok(r)
    }

    pub fn write_fetch(&self, name: &str, f: &Fetch) -> Result<(), String> {
        self.list(name)?;
        let b = serde_json::to_vec(f).map_err(|e| e.to_string())?;
        let _lock = Self::lock(&self.dir)?;
        write_whole(&self.dir, &format!("{name}.fetch"), &[&b])
    }

    /// What is remembered of a list. A note that is broken is as good as none.
    pub fn note(&self, name: &str) -> Note {
        let f = open(&self.dir.join(format!("{name}.note")));
        let b = f.ok().flatten().and_then(|f| read(f, HEAD as usize).ok()?);
        b.and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn write_note(&self, name: &str, n: &Note) -> Result<(), String> {
        let b = serde_json::to_vec(n).map_err(|e| e.to_string())?;
        write_whole(&self.dir, &format!("{name}.note"), &[&b])
    }

    /// A list as it was fetched at `now` (microseconds). It takes the place of the
    /// last good one, or is refused and noted. With `anyway` the owner says that a
    /// list may be empty, much smaller, much larger or partly unreadable.
    ///
    /// `Err` is for the disk, and for a list that is not in the settings.
    pub fn offer(
        &self,
        name: &str,
        from: impl Read,
        now: i64,
        anyway: bool,
    ) -> Result<Offer, String> {
        let l = self.list(name)?;
        let new = read(from, self.set.max_bytes).map_err(|e| format!("{name}: {e}"))?;
        let _lock = Self::lock(&self.dir)?;
        // A damaged one is no measure for the new one.
        let old = self.body(l).ok().flatten();
        let before = old.as_ref().map(|o| o.0.marks);
        let refuse = |r, report| {
            let mut n = self.note(name);
            let of = old.as_ref().map(|o| o.0.version());
            // What is there tells of the list before, if somebody was ended in between.
            if of.is_some() && n.of != of {
                n = Note {
                    of,
                    ..Note::default()
                };
            }
            n.refused += 1;
            n.refused_at = Some(now);
            n.why = Some(r);
            self.write_note(name, &n)?;
            Ok(Offer {
                verdict: Verdict::Refused(r),
                before,
                report,
            })
        };
        let Some(new) = new else {
            return refuse(Refusal::TooLarge, None);
        };
        let as_of = u32::try_from(now / SECOND).unwrap_or(0);
        let p = match parse(&new, l.format, as_of, &self.set, &self.never) {
            Ok(p) => p,
            Err(Useless::Format) => return refuse(Refusal::Format, None),
            Err(Useless::TooManyMarks) => return refuse(Refusal::TooManyMarks, None),
        };
        let r = p.report;
        // Not one entry can be read: that is the page of an error, not a list.
        if r.bad() > 0 && r.bad() == r.entries {
            return refuse(Refusal::Format, Some(r));
        }
        let confirmed = |h: &Head| Note {
            unchanged_at: Some(now),
            of: Some(h.version()),
            ..Note::default()
        };
        if let Some((h, ..)) = old.as_ref().filter(|o| o.2 == new) {
            self.write_note(name, &confirmed(h))?;
            return Ok(Offer {
                verdict: Verdict::Unchanged,
                before,
                report: Some(r),
            });
        }
        let doubt = self.doubt(&r, before, l.format);
        if let Some(d) = doubt.filter(|_| !anyway) {
            return refuse(d, Some(r));
        }
        let head = Head {
            hushwatch_marks: 1,
            format: l.format,
            taken_at: now,
            marks: r.marks,
            bytes: new.len(),
            crc32: crc32fast::hash(&new),
        };
        let mut line = serde_json::to_vec(&head).map_err(|e| e.to_string())?;
        line.push(b'\n');
        write_whole(&self.dir, &format!("{name}.list"), &[&line, &new])?;
        self.write_note(name, &confirmed(&head))?;
        Ok(Offer {
            verdict: Verdict::Taken,
            before,
            report: Some(r),
        })
    }

    fn doubt(&self, r: &Report, before: Option<usize>, f: Format) -> Option<Refusal> {
        let s = &self.set;
        // One bad line is allowed in the smallest list.
        if r.bad() > 1 && r.bad() as f64 > s.max_unreadable * r.entries as f64 {
            return Some(Refusal::Unreadable);
        }
        // Without a last good one an empty list is taken if it is really empty:
        // that is how a source without any news begins.
        if r.marks == 0 {
            // It names the servers of a few kinds of malware, and there may be none.
            if f == Format::FeodoCsv && r.entries == 0 {
                return None;
            }
            return (before.is_some_and(|b| b > 0) || r.entries > 0).then_some(Refusal::Empty);
        }
        let b = before.filter(|b| *b > 0 && (*b).max(r.marks) > s.small)?;
        let (new, old) = (r.marks as f64, b as f64);
        if new < old * s.least_share {
            Some(Refusal::MuchSmaller)
        } else if new > old * s.most_share && r.marks > s.small {
            Some(Refusal::MuchLarger)
        } else {
            None
        }
    }

    /// The source says that nothing has changed since the last good list. With that, a
    /// newer one that was refused is over.
    pub fn unchanged(&self, name: &str, now: i64) -> Result<(), String> {
        let l = self.list(name)?;
        let _lock = Self::lock(&self.dir)?;
        let n = Note {
            unchanged_at: Some(now),
            of: self.there(l),
            ..Note::default()
        };
        self.write_note(name, &n)
    }

    fn local_file(&self) -> PathBuf {
        self.own.join(format!("{}.json", local::NAME))
    }

    fn local_bytes(&self) -> Result<Vec<u8>, String> {
        let p = self.local_file();
        let Some(f) = open(&p)? else {
            return Ok(b"[]".into());
        };
        let b = read(f, LOCAL as usize).map_err(|e| says(&p, e))?;
        b.ok_or_else(|| says(&p, "too large"))
    }

    /// The owner's own entries, also those that are over.
    pub fn entries(&self) -> Result<Vec<Entry>, String> {
        serde_json::from_slice(&self.local_bytes()?).map_err(|e| says(&self.local_file(), e))
    }

    fn write_entries(&self, all: &[Entry]) -> Result<(), String> {
        let b = serde_json::to_vec_pretty(all).map_err(|e| e.to_string())?;
        // Longer than this nobody could read it again.
        if b.len() as u64 > LOCAL {
            return Err(format!("the local list is full ({LOCAL} bytes)"));
        }
        write_whole(&self.own, &format!("{}.json", local::NAME), &[&b])
    }

    /// Adds an entry at `now` (microseconds), or changes the one for the same mark.
    /// Returns what was written, and what it replaced. On the disk when it returns.
    pub fn add(&self, w: Wanted, now: i64) -> Result<(Entry, Option<Entry>), String> {
        let new = Entry::new(w, now / SECOND, &self.set, &self.never)?;
        std::fs::create_dir_all(&self.own).map_err(|e| says(&self.own, e))?;
        let _lock = Self::lock(&self.own)?;
        let mut all = self.entries()?;
        let old = match all.iter().position(|e| e.mark == new.mark) {
            Some(i) => Some(std::mem::replace(&mut all[i], new.clone())),
            None if all.len() >= self.set.max_local => {
                return Err(format!("the local list is full ({} entries)", all.len()));
            }
            None => {
                all.push(new.clone());
                None
            }
        };
        self.write_entries(&all)?;
        Ok((new, old))
    }

    /// Takes an entry off the local list. `None` if it was not there.
    pub fn remove(&self, mark: &str) -> Result<Option<Entry>, String> {
        let back = crate::name::refang(mark.trim());
        // An entry written by hand may not be in the usual form.
        let usual = crate::Mark::parse(&back).map(|m| m.to_string());
        if !self.own.is_dir() {
            return Ok(None);
        }
        let _lock = Self::lock(&self.own)?;
        let mut all = self.entries()?;
        let is = |e: &Entry| Some(&e.mark) == usual.as_ref() || e.mark == mark;
        let Some(i) = all.iter().position(is) else {
            return Ok(None);
        };
        let gone = all.remove(i);
        self.write_entries(&all)?;
        Ok(Some(gone))
    }

    /// All lists as they are at `now` (microseconds). What is missing or damaged is in the
    /// status.
    pub fn load(&self, now: i64) -> Matcher {
        let mut m = Matcher {
            set: self.set.clone(),
            never: self.never.clone(),
            lists: Default::default(),
            counts: Default::default(),
        };
        self.refresh(&mut m, now);
        m
    }

    /// Reads again what has changed on the disk, and returns the names of those
    /// lists. A list that cannot be read stays in memory as it was, and is named
    /// in the status. `m` has to come from [`Store::load`] of a store with the same
    /// settings. `now` is this machine's clock, in microseconds: a list whose date lies ahead
    /// of it is used as if it were from now, and the status says so.
    pub fn refresh(&self, m: &mut Matcher, now: i64) -> Vec<String> {
        let mut new = vec![];
        m.lists.refused.clear();
        m.lists.fetched.clear();
        for l in &self.set.lists {
            let n = self.note(&l.name);
            // A good list came after it, and whoever wrote that was ended before the note.
            let over = self.there(l).is_some_and(|v| n.of != Some(v));
            if n.refused > 0 && !over {
                m.lists.refused.insert(l.name.clone(), n);
            }
            if let Some(f) = self.fetch(&l.name) {
                let f = Fetch {
                    problem: f.problem.map(|p| clean(&p, 300)),
                    etag: None,
                    last_modified: None,
                    of: None,
                    ..f
                };
                m.lists.fetched.insert(l.name.clone(), f);
            }
            let x = self.newer(l, m, now);
            new.extend(m.lists.now(&l.name, x));
        }
        // One that did not fit was held against the others as they were before their turn.
        for _ in &self.set.lists {
            let had = new.len();
            for l in self.set.lists.iter().filter(|_| had > 0) {
                let why = m.lists.missing.get(&l.name);
                if why.is_some_and(|w| w.starts_with(TOO_LARGE)) {
                    let x = self.newer(l, m, now);
                    new.extend(m.lists.now(&l.name, x));
                }
            }
            if new.len() == had {
                break;
            }
        }
        let x = self.newer_local(m);
        new.extend(m.lists.now(local::NAME, x));
        new
    }

    fn newer(&self, l: &List, m: &Matcher, now: i64) -> Result<Option<Loaded>, String> {
        let there = m.lists.all.iter().find(|x| x.name == l.name);
        let note = self.note(&l.name);
        let Some(f) = open(&self.file(&l.name))? else {
            return Err(NEVER_FETCHED.into());
        };
        let long = f
            .metadata()
            .map_err(|e| format!("cannot be read: {e}"))?
            .len();
        let (h, line) = self.head(&mut BufReader::new(f), l)?;
        // Cheap enough to do often. The checksum is for when it is read.
        if line.len().checked_add(h.bytes).map(|n| n as u64) != Some(long) {
            return Err("its content is damaged".into());
        }
        let v = version((&line, h.as_of(&note, now)));
        if there.is_some_and(|x| x.version == v && !x.wrongly_dated(now)) {
            return Ok(None);
        }
        // Before anything of it is read.
        let feeds = (m.lists.all.iter()).filter(|x| x.origin == Origin::Feed && x.name != l.name);
        let (bytes, marks) = feeds.fold((0, 0), |(b, n), x| (b + x.bytes, n + x.set.len()));
        let (most_bytes, most_marks) = (self.set.max_all_bytes, self.set.max_all_marks);
        let room = most_marks.saturating_sub(marks);
        let beside = |what: &str, most: usize| {
            format!("{TOO_LARGE}: with the other lists it is more than {what}, which is {most}")
        };
        if h.bytes > most_bytes.saturating_sub(bytes) {
            return Err(beside("max_all_bytes", most_bytes));
        }
        if h.marks > room {
            return Err(beside("max_all_marks", most_marks));
        }
        // Maybe another one than a moment ago.
        let Some((h, line, b)) = self.body(l)? else {
            return Err(NEVER_FETCHED.into());
        };
        let known = h.as_of(&note, now);
        let as_of = known.unwrap_or(now);
        let t = u32::try_from(as_of / SECOND).unwrap_or(0);
        // Its first line may say less than there is.
        let set = Settings {
            max_marks: self.set.max_marks.min(room),
            ..(*self.set).clone()
        };
        let p = parse(&b, l.format, t, &set, &self.never).map_err(|e| match e {
            Useless::TooManyMarks if room < self.set.max_marks => {
                beside("max_all_marks", most_marks)
            }
            Useless::TooManyMarks => format!(
                "{TOO_LARGE}: it has more marks than max_marks, which is {}",
                self.set.max_marks
            ),
            Useless::Format => "it cannot be used with these settings".into(),
        })?;
        Ok(Some(Loaded {
            name: l.name.clone(),
            origin: Origin::Feed,
            format: Some(l.format),
            version: version((&line, known)),
            as_of,
            clock_wrong: known.is_none(),
            read_at: Instant::now(),
            bytes: b.len(),
            set: p.set,
            names: p.names,
            local: vec![],
            report: p.report,
        }))
    }

    fn newer_local(&self, m: &Matcher) -> Result<Option<Loaded>, String> {
        let there = m.lists.all.iter().find(|x| x.name == local::NAME);
        let b = self.local_bytes()?;
        let v = version(&b);
        if there.is_some_and(|x| x.version == v) {
            return Ok(None);
        }
        let all: Vec<Entry> =
            serde_json::from_slice(&b).map_err(|e| format!("its file is broken: {e}"))?;
        let last = all.iter().map(|e| e.at).max().unwrap_or(0);
        Ok(Some(m.local(all, v, last.saturating_mul(SECOND))))
    }
}
