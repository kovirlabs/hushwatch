//! Follows a file another program appends to, through rotation.

use crate::platform::{file_id, free_before};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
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
}

pub struct Tail {
    path: PathBuf,
    file: Option<(File, u64)>,
    /// Offset of the start of `buf`.
    offset: u64,
    buf: Vec<u8>,
    max_line: usize,
    /// Inside a line that was too long: drop up to its end.
    skipping: bool,
    /// Times the file shrank, so what was between is unknown.
    pub truncated: u64,
    /// Set when the file of the recorded place could not be found again.
    pub lost_place: bool,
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

impl Tail {
    /// Starts at `from`, or at the beginning of the file. When the file has
    /// been rotated since, the old one is looked for in the folders below.
    pub fn new(path: PathBuf, from: Option<Place>) -> Tail {
        let mut t = Tail {
            path,
            file: None,
            offset: 0,
            buf: Vec::new(),
            max_line: MAX_LINE,
            skipping: false,
            truncated: 0,
            lost_place: false,
        };
        if let Some(p) = from {
            let now = std::fs::metadata(&t.path).ok();
            let f = if now.as_ref().is_some_and(|m| file_id(m) == p.file) {
                File::open(&t.path).ok()
            } else {
                t.path.parent().and_then(|d| find(d, p.file, 3))
            };
            match f {
                Some(f) if f.metadata().is_ok_and(|m| m.len() >= p.offset) => {
                    t.file = Some((f, p.file));
                    t.offset = p.offset;
                }
                _ => t.lost_place = true,
            }
        }
        t
    }

    pub fn max_line(mut self, bytes: usize) -> Tail {
        self.max_line = bytes.max(CUT);
        self
    }

    fn open(&mut self) -> io::Result<bool> {
        match File::open(&self.path) {
            Ok(f) => {
                let id = file_id(&f.metadata()?);
                self.file = Some((f, id));
                self.offset = 0;
                self.buf.clear();
                self.skipping = false;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Reads what is there, up to some amount, and hands over every whole
    /// line with the place after it. Returns the number of lines.
    pub fn read(&mut self, mut line: impl FnMut(Vec<u8>, Place)) -> io::Result<usize> {
        if self.file.is_none() && !self.open()? {
            return Ok(0);
        }
        let Some((f, id)) = self.file.as_mut() else {
            return Ok(0);
        };
        let id = *id;
        let at = self.offset + self.buf.len() as u64;
        f.seek(SeekFrom::Start(at))?;
        let got = f.take(256 << 10).read_to_end(&mut self.buf)?;
        if got == 0 {
            let len = f.metadata()?.len();
            if len < at {
                self.truncated += 1;
                self.offset = 0;
                self.buf.clear();
                return Ok(0);
            }
            // Rotated: the name now means another file, and this one is read
            // to its end. A last line without its newline is handed over too.
            if std::fs::metadata(&self.path).is_ok_and(|m| file_id(&m) != id) {
                let rest = std::mem::take(&mut self.buf);
                let n = usize::from(!rest.is_empty() && !self.skipping);
                if n == 1 {
                    line(
                        rest,
                        Place {
                            file: id,
                            offset: at,
                        },
                    );
                }
                self.file = None;
                return Ok(n);
            }
            return Ok(0);
        }
        let mut n = 0;
        let mut from = 0;
        while let Some(i) = self.buf[from..].iter().position(|b| *b == b'\n') {
            let end = from + i;
            let offset = self.offset + end as u64 + 1;
            if !std::mem::take(&mut self.skipping) {
                let keep = if i > self.max_line { from + CUT } else { end };
                line(self.buf[from..keep].to_vec(), Place { file: id, offset });
                n += 1;
            }
            from = end + 1;
        }
        self.buf.drain(..from);
        self.offset += from as u64;
        if self.buf.len() > self.max_line {
            let offset = self.offset + self.buf.len() as u64;
            let mut cut = std::mem::take(&mut self.buf);
            if !std::mem::replace(&mut self.skipping, true) {
                cut.truncate(CUT);
                line(cut, Place { file: id, offset });
                n += 1;
            }
            self.offset = offset;
        }
        Ok(n)
    }

    /// Bytes in the file that have not been read.
    pub fn behind(&self) -> u64 {
        let at = self.offset + self.buf.len() as u64;
        let len = match &self.file {
            Some((f, _)) => f.metadata().map_or(0, |m| m.len()),
            None => std::fs::metadata(&self.path).map_or(0, |m| m.len()),
        };
        len.saturating_sub(at)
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
        assert_eq!(all(&mut Tail::new(p, Some(last))), ["new"]);
    }
}
