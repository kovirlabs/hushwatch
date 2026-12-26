//! The series on disk, a file for each day.

use crate::day::Day;
use crate::store::{Slot, Store};
use crate::{DAY, Settings, Site};
use serde_json::Value;
use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tw_event::Event;

/// A day that has changed is saved after this long.
const SAVE: Duration = Duration::from_secs(300);
/// Files written in one go, to keep the pauses short.
const AT_ONCE: usize = 4;
/// Pause between two days that are copied. It is not in the lock.
const BETWEEN: Duration = Duration::from_micros(100);
/// Larger files are not ours.
const MAX_FILE: u64 = 256 << 20;

pub struct Book {
    dir: PathBuf,
    store: Mutex<Store>,
}

fn says(p: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", p.display())
}

/// The day of a file with this name. The day is written as a number, days since
/// 1970: no text from outside gets into a path.
fn day_in(name: &str) -> Option<i64> {
    let d = name.strip_suffix(".json")?;
    d.parse().ok().filter(|n: &i64| n.to_string() == d)
}

/// What to do with a file that cannot be understood.
#[derive(Clone, Copy, PartialEq)]
enum Bad {
    Leave,
    PutAside,
    /// Nobody can tell whether a guest is in it.
    Remove,
}

/// Reads all days. One that cannot be understood is unknown from then on.
fn read_all(dir: &Path, what: Bad) -> Result<(Vec<Day>, u64), String> {
    let (mut all, mut bad) = (vec![], 0);
    for f in std::fs::read_dir(dir).map_err(|e| says(dir, e))? {
        let p = f.map_err(|e| says(dir, e))?.path();
        let name = p.file_name().and_then(|n| n.to_str());
        let Some(day) = name.and_then(day_in) else {
            continue;
        };
        // Not being allowed to read is no reason to forget everything. A file can
        // go while the engine runs.
        let b = match std::fs::metadata(&p) {
            Ok(m) if m.len() > MAX_FILE => Ok(vec![]),
            Ok(_) => std::fs::read(&p),
            Err(e) => Err(e),
        };
        let b = match b {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            b => b.map_err(|e| says(&p, e))?,
        };
        let read = serde_json::from_slice::<Day>(&b).ok();
        match read.and_then(|mut d| (d.day == day && d.sound()).then_some(d)) {
            Some(d) => all.push(d),
            None => {
                bad += 1;
                if what == Bad::Remove {
                    eprintln!(
                        "hushwatch-engine: cannot understand {}, removing it, as it may name guests; that day is unknown now",
                        p.display()
                    );
                    std::fs::remove_file(&p).map_err(|e| says(&p, e))?;
                }
                if what == Bad::PutAside {
                    eprintln!(
                        "hushwatch-engine: cannot understand {}, putting it aside; that day is unknown now",
                        p.display()
                    );
                    std::fs::rename(&p, p.with_extension("bad")).map_err(|e| says(&p, e))?;
                }
            }
        }
    }
    Ok((all, bad))
}

/// Removes files that were being written when the engine ended, and with `bad`
/// those put aside.
fn clear(dir: &Path, bad: bool) -> io::Result<()> {
    for f in std::fs::read_dir(dir)? {
        let p = f?.path();
        let is = |x: &str| p.extension().is_some_and(|e| e == x);
        if is("new") || bad && is("bad") {
            std::fs::remove_file(&p)?;
        }
    }
    Ok(())
}

/// Reads the files without changing them, also while an engine runs. They can be
/// some minutes behind.
pub(crate) fn read(state: &Path, set: Settings, site: Site) -> Result<Store, String> {
    let (days, bad) = read_all(&state.join("series"), Bad::Leave)?;
    let mut s = Store::new(set, site);
    s.unreadable_files = bad;
    s.load(days, Instant::now());
    Ok(s)
}

impl Book {
    /// Opens the folder `series` in `state`.
    pub fn open(state: &Path, set: Settings, site: Site, now: Instant) -> Result<Book, String> {
        let dir = state.join("series");
        std::fs::create_dir_all(&dir).map_err(|e| says(&dir, e))?;
        let mut s = Store::new(set, site);
        let strict = s.follow.any();
        clear(&dir, strict).map_err(|e| says(&dir, e))?;
        let what = if strict { Bad::Remove } else { Bad::PutAside };
        let (days, bad) = read_all(&dir, what)?;
        s.unreadable_files = bad;
        s.load(days, now);
        Ok(Book {
            dir,
            store: Mutex::new(s),
        })
    }

    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What there is of devices and accounts, to be read at leisure. It is taken a day at
    /// a time, so no event waits longer than for one of them.
    pub(crate) fn copy(&self) -> Store {
        let (frame, days) = {
            let s = self.store();
            (s.frame(), s.days.keys().copied().collect::<Vec<i64>>())
        };
        let one = |d: i64| {
            let day = self.store().days.get(&d).map(|s| s.day.copy());
            // Whoever waits for the lock is not told in time that it is free if it is
            // taken again at once, and would wait for all days.
            std::thread::sleep(BETWEEN);
            day
        };
        frame.fill(days.into_iter().filter_map(one))
    }

    /// See [`Store::clock`].
    pub fn clock(&self, wall: i64, now: Instant) {
        self.store().clock(wall, now);
    }

    /// See [`Store::see`].
    pub fn see(&self, line: (&str, u64), source: &str, e: &Event, wall: i64, now: Instant) -> bool {
        self.store().see(line, source, e, wall, now)
    }

    /// See [`Store::said`].
    pub fn said(
        &self,
        line: (&str, u64),
        source: &str,
        what: (i64, Option<u64>),
        wall: i64,
        now: Instant,
    ) -> bool {
        self.store().said(line, source, what, wall, now)
    }

    pub fn last_line(&self, input: &str) -> u64 {
        self.store().last_line(input)
    }

    pub fn status(&self) -> Value {
        self.store().status()
    }

    /// Saves what is due; `all` is for the end.
    pub fn work(&self, now: Instant, all: bool) {
        let (files, remove) = collect(&mut self.store(), now, all);
        // Without the lock: the disk may be slow.
        for d in remove {
            let p = self.dir.join(format!("{d}.json"));
            // One that stays is removed at the next start.
            let _ = std::fs::remove_file(p);
        }
        if files.is_empty() {
            return;
        }
        let mut failed = Vec::new();
        for (d, bytes) in files {
            if let Err(e) = self.write(d, &bytes) {
                eprintln!("hushwatch-engine: cannot save the series of day {d}: {e}");
                failed.push(d);
            }
        }
        // So that the names last too. Not every system can do it.
        if let Ok(d) = File::open(&self.dir) {
            let _ = d.sync_all();
        }
        let mut s = self.store();
        s.save_errors += failed.len() as u64;
        for (d, slot) in &mut s.days {
            let since = slot.writing.take();
            if since.is_some() && failed.contains(d) {
                // The older of the two is the one that was being written.
                slot.unsaved = since;
            }
        }
    }

    /// Writes a file in one step.
    fn write(&self, day: i64, bytes: &[u8]) -> io::Result<()> {
        let new = self.dir.join(format!("{day}.new"));
        let mut f = File::create(&new)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(new, self.dir.join(format!("{day}.json")))
    }

    /// Whether everything that was taken in up to `t` is in the files. If not,
    /// it will be written next.
    pub fn saved_up_to(&self, t: Instant) -> bool {
        let mut s = self.store();
        let open = s.days.values().any(|d| d.unsaved_since(t));
        if open {
            s.hurry = s.hurry.max(Some(t));
        }
        !open
    }
}

type Files = Vec<(i64, Vec<u8>)>;

fn collect(s: &mut Store, now: Instant, all: bool) -> (Files, Vec<i64>) {
    let hurry = s.hurry;
    let (mut files, mut left) = (vec![], false);
    // The latest first: the older ones seldom change.
    for (d, slot) in s.days.iter_mut().rev() {
        let Slot {
            day,
            unsaved,
            writing,
        } = slot;
        let Some(t) = *unsaved else { continue };
        let pressed = hurry.is_some_and(|h| t <= h);
        if !(all || pressed || now.saturating_duration_since(t) >= SAVE) {
            continue;
        }
        if files.len() >= AT_ONCE && !all {
            left |= pressed;
            continue;
        }
        // Nothing in it can fail to be written as JSON.
        if let Ok(b) = serde_json::to_vec(day) {
            *writing = unsaved.take();
            files.push((*d, b));
        }
    }
    if !left {
        s.hurry = None;
    }
    (files, std::mem::take(&mut s.remove))
}

/// The date of a day, for people.
pub(crate) fn date(micros: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(micros).unwrap_or_default();
    let how = if micros % DAY == 0 {
        "%Y-%m-%d"
    } else {
        "%Y-%m-%dT%H:%MZ"
    };
    t.strftime(how).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::Counts;
    use tw_event::Source;

    #[test]
    fn what_is_being_written_is_not_saved_yet() {
        let d = tempfile::tempdir().unwrap();
        let now = Instant::now();
        let b = Book::open(d.path(), Settings::default(), Site::default(), now).unwrap();
        let mut e = Event::new(Source::Zeek, "x", Value::Null);
        e.ts_micros = Some(DAY);
        b.see(("a", 1), "zeek", &e, DAY, now);
        assert!(!b.saved_up_to(now));
        let (files, _) = collect(&mut b.store(), now, false);
        assert_eq!(files.len(), 1, "asked for, so it does not wait");
        // The engine may be killed here.
        assert!(!b.saved_up_to(now));
        // The disk is full. It is tried again.
        std::fs::create_dir(b.dir.join("1.new")).unwrap();
        b.store().days.get_mut(&1).unwrap().unsaved = Some(now);
        b.work(now, true);
        assert!(!b.saved_up_to(now));
        assert_eq!(b.status()["save_errors"], 1);
        std::fs::remove_dir(b.dir.join("1.new")).unwrap();
        b.work(now, false);
        assert!(b.saved_up_to(now));
    }

    /// What decides about a day is all in the copy, also who was turned away. What comes
    /// later is not.
    #[test]
    fn a_copy_says_the_same_and_stays_as_it_is() {
        let d = tempfile::tempdir().unwrap();
        let now = Instant::now();
        let set = Settings {
            hosts: 2,
            ..Settings::default()
        };
        let site = Site {
            internal: vec!["10.0.0.0/8".parse().unwrap()],
            ..Site::default()
        };
        let b = Book::open(d.path(), set, site, now).unwrap();
        let see = |line: u64, day: i64, host: u8| {
            let v = serde_json::json!({"ts": 1, "uid": "C", "id.orig_p": 5000,
                "id.orig_h": format!("10.0.0.{host}"), "id.resp_h": "198.51.100.1",
                "id.resp_p": 443, "proto": "tcp", "history": "ShADadFf"});
            let e = tw_ingest::read_line(tw_ingest::Format::ZeekConn, &v.to_string());
            let mut e = e.unwrap();
            e.ts_micros = Some(day * DAY + 1);
            e.end_micros = e.ts_micros;
            b.see(("a", line), "zeek", &e, 3 * DAY, now);
        };
        let days: Vec<(i64, u8)> = (1..3).flat_map(|d| (1..6).map(move |h| (d, h))).collect();
        for (n, (day, host)) in days.into_iter().enumerate() {
            see(n as u64 + 1, day, host);
        }
        let of = |s: &Store| {
            let one = |(d, s): (&i64, &crate::store::Slot)| {
                let (d, day) = (*d, s.day.copy());
                assert!(!day.lost.is_empty() && !day.records.is_empty());
                (d, day)
            };
            s.days.iter().map(one).collect::<Vec<_>>()
        };
        let copy = b.copy();
        let before = of(&copy);
        assert_eq!(before, of(&b.store()));
        assert_eq!(copy.span(), b.store().span());
        for n in 0..50 {
            see(100 + n, 2, 1 + (n % 9) as u8);
        }
        assert_eq!(before, of(&copy));
        assert_ne!(before, of(&b.store()));
    }
}
