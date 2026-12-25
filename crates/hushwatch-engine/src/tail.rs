//! Follows a file another program appends to, through rotation. If there is one
//! for each day (`days.rs`), those that were missed are read in their order.

use crate::days::{self, Day, Key, Source, before_first, head_of};
use crate::platform::{file_id, free_before};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// Longest line that is read, unless the configuration sets another limit. A
/// longer one is passed on cut short, so it is counted as malformed.
pub const MAX_LINE: usize = 1 << 20;
/// What is left of one.
const CUT: usize = 64;

/// A place in a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    pub file: u64,
    pub offset: u64,
    /// Number of the line that ends here: counted over all files of the input,
    /// or, for a file of a day, made of the day and where the line begins.
    /// A line that is read again has the same number or a higher one. 0 if it
    /// is not known: the place was recorded before lines were counted.
    ///
    /// At offset 0 no line ends: reading began there. Then this is the number
    /// before the first line, never 0, or 0 in a file of a day whose lines have
    /// their numbers by their place. Versions that do not know of this go on
    /// with the first and take the second for not known, which is safe.
    #[serde(default)]
    pub line: u64,
    /// Tells the file from another one in its place: a hash of its beginning.
    /// The numbers of deleted files are used again. 0 if not known.
    #[serde(default)]
    pub head: u32,
    /// Which file it is, if there is one for each day. 0 if not, or not known.
    #[serde(default, skip_serializing_if = "none")]
    pub day: Key,
}

fn none(k: &Key) -> bool {
    *k == 0
}

/// Files that were missed are read if they are no older than this many days,
/// unless the configuration says otherwise.
pub const CATCH_UP: u32 = 31;

impl Place {
    /// Whether this place in the same input comes later than the other one.
    pub fn is_after(&self, p: &Place) -> bool {
        if self.day != 0 && p.day != 0 {
            return (self.day, self.offset) > (p.day, p.offset);
        }
        self.file == p.file && self.offset > p.offset
    }

    /// The time to take for "now" with a line from here: not later than its file
    /// was done with. What is read days later did not happen today.
    pub fn now(&self, wall: i64) -> i64 {
        days::over(self.day).map_or(wall, |t| t.min(wall))
    }
}

pub struct Tail {
    path: PathBuf,
    file: Option<(Source, u64)>,
    /// Offset of the start of `buf`.
    offset: u64,
    buf: Vec<u8>,
    max_line: usize,
    /// The number of the last line handed over.
    lines: u64,
    /// The highest number that anybody remembers from before.
    known: u64,
    head: u32,
    /// Inside a line that was too long: drop up to its end.
    skipping: bool,
    /// The place where reading begins is still to be told.
    telling: bool,
    /// It has just been told, and `buf` has lines nobody was given.
    held: bool,
    /// It has been rotated; one more look, in case a line came just before.
    over: bool,
    /// Whether the input has a file for each day, and how old one may be.
    days: Option<u32>,
    /// The file being read, if it is one of those.
    day: Key,
    /// The last one that was begun.
    last: Key,
    /// If the numbers of lines come from their place, that before the first.
    base: Option<u64>,
    /// Bytes in the files after this one, when it was begun.
    ahead: u64,
    busy: bool,
    /// Why no more of this file can be read.
    broken: Option<io::Error>,
    /// Times the file shrank, so what was between is unknown.
    pub truncated: u64,
    /// Set when the file of the recorded place could not be found again.
    pub lost_place: bool,
    /// Where reading began, if there was no place to go on from; see
    /// [`Tail::tell_start`].
    pub start: Option<Place>,
    /// Files that were not read, or not to their end, and what to say of them.
    pub not_read: u64,
    pub notes: Vec<String>,
}

fn find(dir: &Path, id: u64, depth: u32) -> Option<File> {
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let Ok(m) = e.metadata() else { continue };
        if m.is_file() && file_id(&m) == id {
            return File::open(e.path()).ok();
        }
        if m.is_dir()
            && depth > 0
            && let Some(f) = find(&e.path(), id, depth - 1)
        {
            return Some(f);
        }
    }
    None
}

/// Which of the files `alerts.json` stands for: another name of it, or the same
/// compressed. 0 if none.
fn day_of(f: &mut File, all: &[Day]) -> Key {
    let id = f.metadata().map_or(0, |m| file_id(&m));
    let same =
        |d: &&Day| id != 0 && std::fs::symlink_metadata(&d.path).is_ok_and(|m| file_id(&m) == id);
    if let Some(d) = all.iter().rev().filter(|d| !d.packed).find(same) {
        return d.key;
    }
    let head = head_of(f).unwrap_or(0);
    packed_with(head, all).map_or(0, |d| d.key)
}

/// The latest compressed file that begins like this.
fn packed_with(head: u32, all: &[Day]) -> Option<&Day> {
    let same = |d: &&Day| d.open().is_ok_and(|o| o.2 == head);
    let mut packed = all.iter().rev().filter(|d| d.packed && head != 0);
    packed.find(same)
}

impl Tail {
    /// Starts at `from`, or at the beginning of the file. When the file has
    /// been rotated since, the old one is looked for in the folders below.
    pub fn new(path: PathBuf, from: Option<Place>) -> Tail {
        Tail::with_days(path, from, None)
    }

    /// The same, and with `days` for `alerts.json` of Wazuh: missed files are
    /// read if they are at most so many days older than the current one.
    pub fn with_days(path: PathBuf, from: Option<Place>, days: Option<u32>) -> Tail {
        let mut t = Tail {
            path,
            file: None,
            offset: 0,
            buf: Vec::new(),
            max_line: MAX_LINE,
            lines: 0,
            known: 0,
            head: 0,
            skipping: false,
            telling: false,
            held: false,
            over: false,
            days,
            day: 0,
            last: 0,
            base: None,
            ahead: 0,
            busy: false,
            broken: None,
            truncated: 0,
            lost_place: false,
            start: None,
            not_read: 0,
            notes: vec![],
        };
        if let Some(p) = from {
            t.go_on_from(p);
        }
        t
    }

    fn go_on_from(&mut self, p: Place) {
        // With both unknown there is no proof, but no doubt either.
        let same = |head| head == p.head || head == 0 || p.head == 0;
        let all = self.list();
        let now = std::fs::metadata(&self.path).ok();
        let f = if now.as_ref().is_some_and(|m| file_id(m) == p.file) {
            File::open(&self.path).ok()
        } else if self.days.is_some() && p.day != 0 {
            None
        } else {
            self.path.parent().and_then(|d| find(d, p.file, 3))
        };
        let there = |f: &File| f.metadata().is_ok_and(|m| m.len() >= p.offset);
        let mut found = None;
        if let Some(mut f) = f.filter(there) {
            let head = head_of(&mut f).unwrap_or(0);
            // The number of a deleted file is soon used for another one.
            if same(head) {
                let day = if p.day == 0 {
                    day_of(&mut f, &all)
                } else {
                    p.day
                };
                found = Some((Source::Plain(f), p.file, head, day));
            }
        }
        // It has been compressed, or `alerts.json` is another one by now.
        let of_day = all.iter().find(|d| d.key == p.day && p.day != 0);
        if found.is_none()
            && let Some(d) = of_day.or_else(|| packed_with(p.head, &all))
            && let Ok((f, id, head)) = d.open()
            && same(head)
            && (f.packed() || f.bytes() >= p.offset)
        {
            found = Some((f, id, head, d.key));
        }
        let Some((f, id, head, day)) = found else {
            self.lost_place = true;
            // What came after it is still wanted, and if there is another file
            // for the same day, that too.
            self.last = p.day.saturating_sub(u32::from(of_day.is_some()));
            self.lines = if p.day == 0 { 0 } else { p.line };
            return;
        };
        self.file = Some((f, id));
        (self.offset, self.head) = (p.offset, head);
        (self.day, self.last) = (day, day);
        self.ahead = self.after(&all);
        // Without proof that it is the same file, no number.
        if head == p.head && head != 0 {
            self.lines = p.line;
            let base = before_first(day);
            let own = day != 0 && p.line > base && p.line - base <= p.offset;
            let start = p.day != 0 && p.offset == 0 && p.line == 0;
            self.base = (own || start).then_some(base);
        }
    }

    fn list(&self) -> Vec<Day> {
        match self.path.parent() {
            Some(d) if self.days.is_some() => days::list(d),
            _ => vec![],
        }
    }

    /// Bytes in the files after the current one.
    fn after(&self, all: &[Day]) -> u64 {
        let later = all.iter().filter(|d| self.day != 0 && d.key > self.day);
        later.map(Day::bytes).sum()
    }

    pub fn max_line(mut self, bytes: usize) -> Tail {
        self.max_line = bytes.max(CUT);
        self
    }

    /// Sets the highest number that anybody remembers. Only in the file of the
    /// recorded place, and in files of a day, do lines have the numbers they had
    /// before. From where that is not sure they go on after this one: then no
    /// new line is taken for an old one, but old ones may be taken for new.
    pub fn number_after(mut self, known: u64) -> Tail {
        self.known = known;
        if self.lines == 0 {
            // Not 0, which stands for "not known" in a place.
            self.lines = known.max(1);
        }
        self
    }

    /// If there is no place to go on from, puts the one where reading begins in
    /// `start` before any line is handed over: that [`Tail::read`] returns none,
    /// so that the place can be recorded first. Call it last.
    pub fn tell_start(mut self) -> Tail {
        self.telling = self.file.is_none();
        self
    }

    fn begin(&mut self, f: Source, id: u64, head: u32, day: Key) {
        self.file = Some((f, id));
        self.offset = 0;
        self.buf.clear();
        (self.skipping, self.over, self.broken) = (false, false, None);
        (self.head, self.day) = (head, day);
        let base = before_first(day);
        if day != 0 && base > self.lines {
            self.base = Some(base);
        } else {
            // Files may have come and gone in between, or the clock of the
            // manager was put back.
            self.base = None;
            self.lines = self.lines.max(self.known);
        }
    }

    fn give_up(&mut self, name: &str, why: impl std::fmt::Display) {
        self.not_read += 1;
        self.notes
            .push(format!("{name} is not read, or not to its end: {why}"));
    }

    /// Opens the next file: `path`, unless there are others before it that have
    /// not been read.
    fn open(&mut self) -> io::Result<bool> {
        let mut now = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        // After opening it, so that the list has all that came before it.
        let all = self.list();
        let day = day_of(&mut now, &all);
        if self.last != 0 && day == 0 && head_of(&mut now)? == 0 {
            // It has no line yet, and may be known when it has.
            return Ok(false);
        }
        if self.last != 0 && self.next_day(&all, day) {
            return Ok(true);
        }
        let m = now.metadata()?;
        // The file that was just finished, under another name.
        let again = day != 0
            && day == self.last
            && self.head != 0
            && self.head == head_of(&mut now)?
            && m.len() >= self.offset;
        let before = (self.offset, self.base, self.lines);
        self.begin(Source::Plain(now), file_id(&m), 0, day);
        if again {
            (self.offset, self.base, self.lines) = before;
        }
        self.ahead = 0;
        if day != 0 {
            self.last = day;
        }
        Ok(true)
    }

    /// Opens the first file after the last one and before that of `now`.
    fn next_day(&mut self, all: &[Day], now: Key) -> bool {
        let most = i64::from(self.days.unwrap_or(0));
        let mut old = 0;
        let mut opened = false;
        let last = self.last;
        for d in all.iter().filter(|d| d.key > last) {
            if now == 0 {
                // It cannot be told whether `path` is one of these.
                self.last = d.key;
                self.give_up(&d.name(), "it is not known what came after it");
                continue;
            }
            if d.key >= now {
                break;
            }
            self.last = d.key;
            if days::between(d.key, now) > most {
                old += 1;
                continue;
            }
            // It may be compressed just now.
            let f = d.open().or_else(|e| match e.kind() {
                io::ErrorKind::NotFound => {
                    let all = self.list();
                    all.iter().find(|x| x.key == d.key).ok_or(e)?.open()
                }
                _ => Err(e),
            });
            match f {
                Ok((f, id, head)) => {
                    self.begin(f, id, head, d.key);
                    self.ahead = self.after(all);
                    opened = true;
                    break;
                }
                Err(e) => self.give_up(&d.name(), e),
            }
        }
        if old > 0 {
            self.not_read += old;
            self.notes.push(format!(
                "{old} files are not read: they are more than {most} days old (catch_up_days)"
            ));
        }
        opened
    }

    /// The place at `offset`, the end of a line that began at `start`.
    fn place(&mut self, id: u64, start: u64, offset: u64) -> Place {
        // Every line has at least its end, so no two begin at the same place.
        self.lines = match self.base {
            Some(b) => b.saturating_add(start + 1),
            None => self.lines.saturating_add(1),
        };
        Place {
            file: id,
            offset,
            line: self.lines,
            head: self.head,
            day: self.day,
        }
    }

    /// Reads what is there, up to some amount, and hands over every whole
    /// line with the place after it. Returns the number of lines.
    pub fn read(&mut self, mut line: impl FnMut(Vec<u8>, Place)) -> io::Result<usize> {
        self.busy = false;
        if self.file.is_none() && !self.open()? {
            return Ok(0);
        }
        let Some((f, id)) = self.file.as_mut() else {
            return Ok(0);
        };
        let id = *id;
        let at = self.offset + self.buf.len() as u64;
        let rotated = || std::fs::metadata(&self.path).is_ok_and(|m| file_id(&m) != id);
        // What is held counts as new.
        let had = if self.held { 0 } else { self.buf.len() };
        if self.broken.is_none() {
            match f.read(at, 256 << 10, &mut self.buf) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    self.busy = true;
                    return Ok(0);
                }
                // Nobody will mend it: take what there is, and go on.
                Err(e) if f.packed() || rotated() => self.broken = Some(e),
                Err(e) => return Err(e),
            }
        }
        self.held = false;
        let got = self.buf.len() - had;
        if let Source::Plain(f) = f
            && self.head == 0
            && got > 0
        {
            self.head = head_of(f)?;
        }
        // Without a head there is no whole line yet, and nothing to know it by.
        if self.telling && got > 0 && self.offset == 0 && self.head != 0 {
            self.start = Some(Place {
                file: id,
                offset: 0,
                line: self.base.map_or(self.lines, |_| 0),
                head: self.head,
                day: self.day,
            });
            (self.telling, self.held, self.busy) = (false, true, true);
            return Ok(0);
        }
        if got == 0 {
            let f = &*f;
            if !f.packed() && f.bytes() < at {
                self.truncated += 1;
                self.head = 0;
                self.base = None;
                self.lines = self.lines.max(self.known);
                self.offset = 0;
                self.buf.clear();
                return Ok(0);
            }
            // Rotated: the name now means another file, and this one is read
            // to its end. A last line without its newline is handed over too.
            if rotated() {
                if self.broken.is_none() && !std::mem::replace(&mut self.over, true) {
                    return self.read(line);
                }
                if let Some(e) = self.broken.take() {
                    let name = match self.day {
                        0 => "the file before the current one".into(),
                        d => days::name(d),
                    };
                    self.give_up(&name, e);
                }
                let rest = std::mem::take(&mut self.buf);
                let n = usize::from(!rest.is_empty() && !self.skipping);
                if n == 1 {
                    let place = self.place(id, self.offset, at);
                    line(rest, place);
                }
                self.offset = at;
                self.file = None;
                self.busy = true;
                return Ok(n);
            }
            return Ok(0);
        }
        let mut n = 0;
        let mut from = 0;
        while let Some(i) = self.buf[from..].iter().position(|b| *b == b'\n') {
            let end = from + i;
            let start = self.offset + from as u64;
            if !std::mem::take(&mut self.skipping) {
                let keep = if i > self.max_line { from + CUT } else { end };
                let place = self.place(id, start, self.offset + end as u64 + 1);
                line(self.buf[from..keep].to_vec(), place);
                n += 1;
            }
            from = end + 1;
        }
        self.buf.drain(..from);
        self.offset += from as u64;
        if self.buf.len() > self.max_line {
            let start = self.offset;
            self.offset += self.buf.len() as u64;
            let mut cut = std::mem::take(&mut self.buf);
            if !std::mem::replace(&mut self.skipping, true) {
                cut.truncate(CUT);
                let place = self.place(id, start, self.offset);
                line(cut, place);
                n += 1;
            }
        }
        Ok(n)
    }

    /// Whether there is more to do although the last [`Tail::read`] may have
    /// found no line.
    pub fn busy(&self) -> bool {
        self.busy
    }

    /// Bytes that have not been read. Compressed files count as they are.
    pub fn behind(&self) -> u64 {
        let had = if self.held { 0 } else { self.buf.len() };
        let at = self.offset + had as u64;
        let len = match &self.file {
            Some((f, _)) if f.packed() => return f.bytes() + self.ahead,
            Some((f, _)) => f.bytes(),
            None => std::fs::metadata(&self.path).map_or(0, |m| m.len()),
        };
        len.saturating_sub(at) + self.ahead
    }
}

/// Gives back the disk space before a place, if the file is still there.
pub fn free(path: &Path, p: Place) -> io::Result<()> {
    let f = File::options().write(true).open(path)?;
    if file_id(&f.metadata()?) == p.file {
        free_before(&f, p.offset)?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;

    fn all(t: &mut Tail) -> Vec<String> {
        let mut v = vec![];
        for _ in 0..50 {
            t.read(|l, _| v.push(String::from_utf8(l).unwrap()))
                .unwrap();
        }
        v
    }

    fn append(p: &Path, s: &str) {
        let mut f = File::options().append(true).create(true).open(p).unwrap();
        f.write_all(s.as_bytes()).unwrap();
    }

    #[test]
    fn follows_through_rotation() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.json");
        let mut t = Tail::new(p.clone(), None);
        assert_eq!(all(&mut t), Vec::<String>::new());
        append(&p, "1\n2\n3");
        assert_eq!(all(&mut t), ["1", "2"]);
        append(&p, "3\n4\n");
        std::fs::rename(&p, d.path().join("old")).unwrap();
        append(&p, "5\n");
        assert_eq!(all(&mut t), ["33", "4", "5"]);
    }

    #[test]
    fn goes_on_from_a_place_even_in_a_rotated_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.json");
        append(&p, "1\n2\n3\n");
        let mut places = vec![];
        Tail::new(p.clone(), None)
            .read(|_, x| places.push(x))
            .unwrap();
        assert_eq!(all(&mut Tail::new(p.clone(), Some(places[0]))), ["2", "3"]);
        std::fs::create_dir_all(d.path().join("2026/Dec")).unwrap();
        std::fs::rename(&p, d.path().join("2026/Dec/x")).unwrap();
        append(&p, "4\n");
        let mut t = Tail::new(p.clone(), Some(places[1]));
        assert_eq!(all(&mut t), ["3", "4"]);
        assert!(!t.lost_place);
        std::fs::remove_dir_all(d.path().join("2026")).unwrap();
        let mut t = Tail::new(p, Some(places[1]));
        assert!(t.lost_place);
        assert_eq!(all(&mut t), ["4"]);
    }

    #[test]
    fn a_line_has_the_same_number_when_it_is_read_again() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.json");
        let numbered = |t: &mut Tail| {
            let mut v = vec![];
            for _ in 0..5 {
                let add = |l: Vec<u8>, x: Place| v.push((x.line, String::from_utf8(l).unwrap(), x));
                t.read(add).unwrap();
            }
            v
        };
        append(&p, "a\nb\nc");
        let mut t = Tail::new(p.clone(), None);
        let mut first = numbered(&mut t);
        std::fs::rename(&p, d.path().join("old")).unwrap();
        append(&p, "d\ne\n");
        first.extend(numbered(&mut t));
        let numbers: Vec<_> = first.iter().map(|x| (x.0, x.1.as_str())).collect();
        assert_eq!(numbers, [(1, "a"), (2, "b"), (3, "c"), (4, "d"), (5, "e")]);
        // In the file it was in, a line keeps its number.
        for i in [3, 4] {
            let mut t = Tail::new(p.clone(), Some(first[i].2)).number_after(99);
            assert_eq!(numbered(&mut t), first[i + 1..]);
        }
        // Whether nothing was missed between two files cannot be known, so in the
        // next one no line may look as if it had been seen.
        let mut t = Tail::new(p.clone(), Some(first[0].2)).number_after(99);
        let v = numbered(&mut t);
        let numbers: Vec<_> = v.iter().map(|x| (x.0, x.1.as_str())).collect();
        assert_eq!(numbers, [(2, "b"), (3, "c"), (100, "d"), (101, "e")]);
        // Recorded by a version that did not count, or lost: nothing may look
        // as if it had been seen.
        let old: Place =
            serde_json::from_str(&format!(r#"{{"file":{},"offset":2}}"#, first[3].2.file)).unwrap();
        let mut t = Tail::new(p.clone(), Some(old)).number_after(99);
        assert_eq!(numbered(&mut t)[0].0, 100);
        let gone = Place { file: 1, ..old };
        let mut t = Tail::new(p, Some(Place { line: 7, ..gone })).number_after(99);
        assert!(t.lost_place);
        assert_eq!(numbered(&mut t)[0].0, 100);
    }

    #[test]
    fn another_file_in_the_same_place_is_not_taken_for_the_old_one() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.json");
        append(&p, "first\n2\n3\n");
        let mut places = vec![];
        Tail::new(p.clone(), None)
            .read(|_, x| places.push(x))
            .unwrap();
        // Emptied and written again, longer than before, with the same number on
        // disk. So it is with a new file that gets the number of a deleted one.
        std::fs::write(&p, "other\nb\nc\nd\n").unwrap();
        let mut t = Tail::new(p, Some(places[1])).number_after(50);
        assert!(t.lost_place);
        let mut v = vec![];
        t.read(|l, x| v.push((String::from_utf8(l).unwrap(), x.line)))
            .unwrap();
        assert_eq!(v[0], ("other".into(), 51));
        assert_eq!(v.len(), 4);
    }

    /// Reads to the end, and returns where it began and the numbered lines.
    fn told(t: Tail) -> (Option<Place>, Vec<(u64, String, Place)>) {
        let mut t = t.tell_start();
        let mut v = vec![];
        for _ in 0..60 {
            let before = t.start;
            let add = |l: Vec<u8>, x: Place| v.push((x.line, String::from_utf8(l).unwrap(), x));
            let n = t.read(add).unwrap();
            if t.start != before {
                assert!(n == 0 && v.is_empty(), "a line came before the start");
                assert!(t.busy() && t.behind() > 0);
            }
        }
        (t.start, v)
    }

    #[test]
    fn from_where_it_began_lines_have_the_same_numbers() {
        for known in [0, 1, 70] {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("a.json");
            let tail = |from, known| Tail::new(p.clone(), from).number_after(known);
            // Nothing to tell of a file that is not there, is empty, or has half
            // a line.
            assert_eq!(told(tail(None, known)), (None, vec![]));
            append(&p, "");
            assert_eq!(told(tail(None, known)), (None, vec![]));
            append(&p, "a");
            assert_eq!(told(tail(None, known)), (None, vec![]));
            append(&p, "\nb\nc");
            let (start, first) = told(tail(None, known));
            let start = start.unwrap();
            assert!(start.offset == 0 && start.line > 0 && start.head != 0);
            assert_eq!(texts(&first), ["a", "b"]);
            assert!(first[0].0 > known);
            assert!(first[0].2.is_after(&start));
            append(&p, "c\nd\n");
            // Whatever was saved in between, and also when it was renamed.
            for remembered in [known, first[0].0, first[1].0] {
                let (again, v) = told(tail(Some(start), remembered));
                assert_eq!(again, None, "it has one");
                assert_eq!(v[..2], first);
                assert_eq!((v[2].0, v.len()), (first[1].0 + 1, 4));
            }
            std::fs::rename(&p, d.path().join("old")).unwrap();
            append(&p, "e\n");
            let (_, v) = told(tail(Some(start), first[1].0));
            assert_eq!(v[..2], first);
            assert_eq!(texts(&v), ["a", "b", "cc", "d", "e"]);
            // Another one in its place: a new start, above all that is known.
            std::fs::remove_file(d.path().join("old")).unwrap();
            let t = tail(Some(start), 90);
            assert!(t.lost_place);
            let (start, v) = told(t);
            assert_eq!((start.unwrap().line, v[0].0), (90, 91));
        }
    }

    #[test]
    fn a_line_without_end_does_not_fill_memory() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.json");
        append(&p, &"x".repeat(MAX_LINE * 2 + 10));
        append(&p, "\nok\n");
        let v = all(&mut Tail::new(p, None));
        assert_eq!((v.len(), v[0].len(), v[1].as_str()), (2, 64, "ok"));
    }

    #[test]
    fn the_limit_holds_for_whole_lines_too() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.json");
        for n in [100, 101, 300_000, 5] {
            append(&p, &format!("{}\n", "x".repeat(n)));
        }
        let v = all(&mut Tail::new(p, None).max_line(100));
        let n: Vec<usize> = v.iter().map(String::len).collect();
        assert_eq!(n, [100, 64, 64, 5]);
    }

    #[test]
    fn freed_space_does_not_move_places() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.json");
        append(&p, &"abc\n".repeat(100_000));
        let mut t = Tail::new(p.clone(), None);
        let mut last = Place::default();
        while t.read(|_, x| last = x).unwrap() > 0 {}
        match free(&p, last) {
            // Not every system can do it.
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return,
            r => r.unwrap(),
        }
        append(&p, "new\n");
        assert_eq!(all(&mut t), ["new"]);
        // The start is kept, so the file is known and lines keep their numbers.
        let mut t = Tail::new(p, Some(last)).number_after(200_000);
        let mut v = vec![];
        t.read(|_, x| v.push(x.line)).unwrap();
        assert_eq!(v, [100_001]);
    }

    // ---- Files of a day ----

    /// The number of each line, and its text.
    fn numbered(t: &mut Tail) -> Vec<(u64, String, Place)> {
        let mut v = vec![];
        for _ in 0..60 {
            let add = |l: Vec<u8>, x: Place| {
                let l = String::from_utf8_lossy(&l).into_owned();
                v.push((x.line, l.chars().take(20).collect(), x))
            };
            t.read(add).unwrap();
        }
        v
    }

    fn texts(v: &[(u64, String, Place)]) -> Vec<&str> {
        v.iter().map(|x| x.1.as_str()).collect()
    }

    struct Alerts(tempfile::TempDir);

    impl Alerts {
        fn new() -> Alerts {
            Alerts(tempfile::tempdir().unwrap())
        }
        fn live(&self) -> PathBuf {
            self.0.path().join("alerts.json")
        }
        /// The file of a day in December, such as `24` or `24-001`.
        fn day(&self, day: &str) -> PathBuf {
            let d = self.0.path().join("2026/Dec");
            std::fs::create_dir_all(&d).unwrap();
            d.join(format!("ossec-alerts-{day}.json"))
        }
        fn rotate(&self, day: &str, text: &str) {
            append(&self.day(day), text);
            let _ = std::fs::remove_file(self.live());
            std::fs::hard_link(self.day(day), self.live()).unwrap();
        }
        fn packed(&self, day: &str, text: &[u8]) -> PathBuf {
            let to = PathBuf::from(format!("{}.gz", self.day(day).display()));
            let f = File::create(&to).unwrap();
            let mut z = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            z.write_all(text).unwrap();
            z.finish().unwrap();
            to
        }
        fn compress(&self, day: &str) -> PathBuf {
            let p = self.day(day);
            let to = self.packed(day, &std::fs::read(&p).unwrap());
            std::fs::remove_file(p).unwrap();
            to
        }
        fn tail(&self, from: Option<Place>) -> Tail {
            Tail::with_days(self.live(), from, Some(31))
        }
    }

    #[test]
    fn a_line_of_a_day_has_one_number_whatever_was_read_before_it() {
        let a = Alerts::new();
        a.rotate("24", "a\nb\n");
        let mut t = a.tail(None);
        let mut first = numbered(&mut t);
        a.rotate("24-001", "c\n");
        first.extend(numbered(&mut t));
        a.rotate("25", "d\ne");
        a.compress("24");
        // The engine is behind: two files at once.
        a.rotate("27", "f\ng\n");
        first.extend(numbered(&mut t));
        assert_eq!(texts(&first), ["a", "b", "c", "d", "e", "f", "g"]);
        assert!(first.is_sorted_by(|a, b| a.0 < b.0));
        a.compress("25");
        // From any place, and whatever number somebody remembers.
        for (i, from) in first.iter().enumerate() {
            for known in [0, 7, from.0, first[6].0] {
                let mut t = a.tail(Some(from.2)).number_after(known);
                let again = numbered(&mut t);
                let short = |v: &[(u64, String, Place)]| -> Vec<(u64, String)> {
                    v.iter().map(|x| (x.0, x.1.clone())).collect()
                };
                assert_eq!(short(&again), short(&first[i + 1..]), "{i} {known}");
                assert!(!t.lost_place && t.not_read == 0);
                assert!(again.iter().all(|x| x.2.is_after(&from.2)));
            }
        }
    }

    #[test]
    fn from_where_it_began_lines_of_a_day_have_the_same_numbers() {
        let a = Alerts::new();
        a.rotate("24", "a\nb\n");
        let base = before_first(day_of(
            &mut File::open(a.live()).unwrap(),
            &a.tail(None).list(),
        ));
        // Also if somebody remembers more than there can be: the clock was put
        // back, or the places were deleted.
        for known in [0, 7, base + 1, base + 1000] {
            let (start, first) = told(a.tail(None).number_after(known));
            let start = start.unwrap();
            assert_eq!((start.offset, start.line == 0), (0, known < base));
            assert_eq!(first[0].0, known.max(base) + 1);
            let last = first[1].0;
            let again = |from, remembered| told(a.tail(Some(from)).number_after(remembered));
            for remembered in [known, first[0].0, last] {
                assert_eq!(again(start, remembered), (None, first.clone()));
            }
        }
        let (start, first) = told(a.tail(None).number_after(0));
        append(&a.day("24"), "c\n");
        a.compress("24");
        a.rotate("25", "d\n");
        // Later ones may have been read, too.
        for remembered in [0, first[1].0, before_first(first[0].2.day + (1 << 10)) + 1] {
            let (_, v) = told(a.tail(start).number_after(remembered));
            assert_eq!(texts(&v), ["a", "b", "c", "d"]);
            assert_eq!((v[0].0, v[1].0), (first[0].0, first[1].0));
            assert_eq!(v[3].0, before_first(v[3].2.day) + 1);
        }
        // Gone: the next file has a start of its own, though it is compressed.
        std::fs::remove_file(a.0.path().join("2026/Dec/ossec-alerts-24.json.gz")).unwrap();
        a.compress("25");
        a.rotate("26", "e\n");
        let t = a.tail(start).number_after(first[1].0);
        assert!(t.lost_place);
        let (start, v) = told(t);
        assert_eq!(texts(&v), ["d", "e"]);
        assert_eq!(start.unwrap().day, v[0].2.day);
        assert_eq!(told(a.tail(start).number_after(v[1].0)).1, v);
    }

    #[test]
    fn a_place_from_before_days_were_known_is_found_too() {
        let a = Alerts::new();
        a.rotate("24", "first line\nb\nc\n");
        let v = numbered(&mut a.tail(None));
        // Its lines were counted.
        let old = Place {
            line: 1000,
            day: 0,
            ..v[0].2
        };
        a.compress("24");
        // Nothing new yet: `alerts.json` still is the file that was deleted.
        let mut t = a.tail(Some(old)).number_after(1002);
        let same = numbered(&mut t);
        assert_eq!((same[0].0, same[1].0, same.len()), (1001, 1002, 2));
        a.rotate("25", "d\n");
        a.compress("25");
        a.rotate("26", "e\n");
        for t in [&mut t, &mut a.tail(Some(old)).number_after(1002)] {
            let v = numbered(t);
            assert_eq!(texts(&v[v.len() - 2..]), ["d", "e"]);
            assert_eq!(
                v.last().unwrap().0,
                before_first(v.last().unwrap().2.day) + 1
            );
        }
        // Without a head there is nothing to know it by.
        let blind = Place { head: 0, ..old };
        let mut t = a.tail(Some(blind)).number_after(1002);
        assert!(t.lost_place);
        assert_eq!(texts(&numbered(&mut t)), ["e"]);
    }

    #[test]
    fn what_cannot_be_read_is_counted_and_the_rest_is_read() {
        let a = Alerts::new();
        a.rotate("10", "a\n");
        let from = numbered(&mut a.tail(None))[0].2;
        // Not compressed at all, cut off, spoiled in the middle, a link, a folder.
        std::fs::write(a.packed("11", b""), "no such thing\n").unwrap();
        let mut n = 0u64;
        let many: String = std::iter::repeat_with(|| {
            n = n
                .wrapping_mul(0x5851_f42d_4c95_7f2d)
                .wrapping_add(0x1405_7b7e_f767_814f);
            format!("{n:x}\n")
        })
        .take(50_000)
        .collect();
        let p = a.packed("12", many.as_bytes());
        let b = std::fs::read(&p).unwrap();
        std::fs::write(&p, &b[..b.len() / 2]).unwrap();
        let p = a.packed("13", many.as_bytes());
        let mut b = std::fs::read(&p).unwrap();
        let half = b.len() / 2;
        b[half..half + 50].fill(0xff);
        std::fs::write(&p, b).unwrap();
        append(&a.0.path().join("secret"), "stolen\n");
        std::os::unix::fs::symlink(a.0.path().join("secret"), a.day("14")).unwrap();
        std::fs::create_dir(a.day("15")).unwrap();
        a.packed("16", b"b\nlast");
        a.packed("17", b"");
        a.rotate("18", "c\n");
        let mut t = a.tail(Some(from));
        let v = numbered(&mut t);
        assert_eq!(t.not_read, 5, "{:?}", t.notes);
        assert_eq!(t.notes.len(), 5);
        assert!(t.notes[3].starts_with("2026/Dec/ossec-alerts-14.json is not read"));
        assert_eq!(texts(&v[v.len() - 3..]), ["b", "last", "c"]);
        // Of the damaged ones what comes before the damage.
        for day in [12, 13] {
            let n = v
                .iter()
                .filter(|x| days::name(x.2.day).contains(&format!("-{day}.")))
                .count();
            assert!((10_000..50_000).contains(&n), "{day}: {n}");
        }
        assert!(!v.iter().any(|x| x.1 == "stolen"));
        assert!(v.is_sorted_by(|a, b| a.0 < b.0));
    }

    #[test]
    fn files_that_are_too_old_are_only_counted() {
        let a = Alerts::new();
        a.rotate("01", "a\n");
        let from = numbered(&mut a.tail(None))[0].2;
        for d in ["02", "03", "20", "21"] {
            a.packed(d, format!("{d}\n").as_bytes());
        }
        a.rotate("22", "b\n");
        for (most, n, want) in [(2, 2, vec!["20", "21", "b"]), (0, 4, vec!["b"])] {
            let mut t = Tail::with_days(a.live(), Some(from), Some(most));
            assert_eq!(texts(&numbered(&mut t)), want);
            assert_eq!((t.not_read, t.notes.len()), (n, 1), "{:?}", t.notes);
        }
    }

    #[test]
    fn a_file_that_is_gone_or_another_one_does_not_hide_the_next() {
        let a = Alerts::new();
        a.rotate("10", "a\nb\n");
        let from = numbered(&mut a.tail(None))[0].2;
        a.rotate("11", "c\n");
        a.rotate("12", "d\n");
        // Written anew under the same name.
        std::fs::remove_file(a.day("10")).unwrap();
        a.packed("10", b"other\n");
        let mut t = a.tail(Some(from)).number_after(from.line + 1);
        assert!(t.lost_place);
        let v = numbered(&mut t);
        assert_eq!(texts(&v), ["other", "c", "d"]);
        assert!(v[0].0 > from.line + 1);
        std::fs::remove_file(a.0.path().join("2026/Dec/ossec-alerts-10.json.gz")).unwrap();
        let mut t = a.tail(Some(from));
        assert!(t.lost_place);
        assert_eq!(texts(&numbered(&mut t)), ["c", "d"]);
        // A state file nobody would write.
        for p in [
            Place {
                day: u32::MAX,
                ..from
            },
            Place {
                day: 1,
                line: u64::MAX,
                ..from
            },
            Place {
                offset: u64::MAX,
                line: u64::MAX,
                ..from
            },
            Place {
                file: v[2].2.file,
                day: 0,
                head: 0,
                line: u64::MAX,
                offset: 0,
            },
        ] {
            let mut t = a.tail(Some(p)).number_after(u64::MAX);
            assert!(texts(&numbered(&mut t)).ends_with(&["d"]), "{p:?}");
        }
    }

    #[test]
    fn a_clock_that_is_put_back_hides_nothing() {
        let a = Alerts::new();
        a.rotate("30", "a\n");
        let mut t = a.tail(None);
        let first = numbered(&mut t);
        a.rotate("24", "b\nc\n");
        let v = numbered(&mut t);
        assert_eq!(texts(&v), ["b", "c"]);
        assert!(v[0].0 > first[0].0 && v[1].0 > v[0].0);
        // And again after a restart.
        let mut t = a.tail(Some(v[0].2)).number_after(v[1].0);
        assert_eq!(numbered(&mut t)[0].0, v[1].0);
        a.rotate("25", "d\n");
        assert_eq!(texts(&numbered(&mut t)), ["d"]);
    }

    #[test]
    fn a_long_way_into_a_compressed_file_is_gone_in_pieces() {
        let a = Alerts::new();
        a.rotate("10", &"0123456789abcde\n".repeat(1 << 20));
        let mut t = a.tail(None);
        let mut last = Place::default();
        while t.read(|_, x| last = x).unwrap() > 0 {}
        append(&a.day("10"), "new\n");
        a.compress("10");
        a.rotate("11", "b\n");
        let mut t = a.tail(Some(last));
        let (mut idle, mut got) = (0, vec![]);
        while got.len() < 2 {
            let n = t.read(|l, _| got.push(l)).unwrap();
            assert!(n > 0 || t.busy());
            idle += usize::from(n == 0);
            assert!(t.behind() > 0 || got.len() == 2);
        }
        assert_eq!(got, [b"new".to_vec(), b"b".to_vec()]);
        assert!((4..10).contains(&idle), "{idle}");
    }

    #[test]
    fn what_happened_in_an_old_file_did_not_happen_now() {
        let a = Alerts::new();
        a.rotate("10", "a\n");
        let p = numbered(&mut a.tail(None))[0].2;
        let at = |s: &str| s.parse::<jiff::Timestamp>().unwrap().as_microsecond();
        assert_eq!(
            p.now(at("2026-12-10T12:00:00Z")),
            at("2026-12-10T12:00:00Z")
        );
        assert_eq!(
            p.now(at("2026-12-24T12:00:00Z")),
            at("2026-12-12T00:00:00Z")
        );
        assert_eq!(Place { day: 0, ..p }.now(5), 5);
    }

    #[test]
    fn a_day_that_was_finished_is_not_read_again_under_another_name() {
        let a = Alerts::new();
        a.rotate("24", "a\nb\n");
        let v = numbered(&mut a.tail(None));
        // Restored from a copy: `alerts.json` is no link any more, and the file
        // of the day is compressed.
        a.compress("24");
        std::fs::remove_file(a.live()).unwrap();
        append(&a.live(), "a\nb\n");
        let mut t = a
            .tail(Some(Place { file: 1, ..v[0].2 }))
            .number_after(v[1].0);
        assert_eq!(texts(&numbered(&mut t)), ["b"]);
        append(&a.live(), "c\n");
        let more = numbered(&mut t);
        assert_eq!((texts(&more), more[0].0), (vec!["c"], v[1].0 + 2));
        a.rotate("25", "d\n");
        assert_eq!(texts(&numbered(&mut t)), ["d"]);
        assert_eq!(t.not_read, 0);
    }
}
