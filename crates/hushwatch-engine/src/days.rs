//! The files a Wazuh manager keeps its alerts in, seen with 4.14.10:
//!
//! - `alerts.json` is a hard link to the file being written, such as
//!   `2026/Dec/ossec-alerts-24.json`. If it grows too large the next one is
//!   `-24-001.json`, then `-24-002.json`. A day without alerts has no file.
//! - A few seconds after midnight the file of the day before is compressed to
//!   `.json.gz` and deleted. `alerts.json` stays a link to the deleted one until
//!   there is a new alert, which can take hours.
//! - A new file often gets the number of the file just deleted.
//!
//! Only names of exactly this form are looked at, and no link is followed.

use crate::platform::{file_id, open_plain};
use flate2::read::MultiGzDecoder;
use sha1::{Digest, Sha1};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
/// Most that is unpacked of one file.
const MAX_UNPACKED: u64 = 64 << 30;
/// Bits of a line's number for its place in the file, and of a [`Key`] for the
/// files of one day.
const OFFSET: u32 = 38;
const PART: u32 = 10;

/// Day and part of a file in one number, which grows with time. 0 is none.
pub type Key = u32;

/// A file of alerts.
#[derive(Debug, PartialEq)]
pub struct Day {
    pub key: Key,
    pub path: PathBuf,
    pub packed: bool,
}

fn digits(s: &str, n: usize) -> Option<u32> {
    let all = s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    all.then(|| s.parse().ok())?
}

fn key(year: &str, month: &str, name: &str) -> Option<(Key, bool)> {
    let year = digits(year, 4).filter(|y| (2000..2100).contains(y))?;
    let month = MONTHS.iter().position(|m| *m == month)? as u32;
    let name = name.strip_prefix("ossec-alerts-")?;
    let (name, packed) = match name.strip_suffix(".gz") {
        Some(n) => (n, true),
        None => (name, false),
    };
    let name = name.strip_suffix(".json")?;
    let (day, part) = match name.split_once('-') {
        Some((d, p)) => (d, digits(p, 3).filter(|p| *p > 0)?),
        None => (name, 0),
    };
    let day = digits(day, 2).filter(|d| (1..=31).contains(d))?;
    let days = (year - 1970) * 372 + month * 31 + day - 1;
    Some((days << PART | part, packed))
}

/// Year, month and day, each from its first.
fn date(k: Key) -> (u32, u32, u32) {
    let days = k >> PART;
    (days / 372 + 1970, days % 372 / 31 + 1, days % 31 + 1)
}

/// Midnight, UTC, `more` days after the day of a file, in microseconds.
fn midnight(k: Key, more: i64) -> Option<i64> {
    let (y, m, d) = date(k);
    let first = jiff::civil::Date::new(y.try_into().ok()?, m.try_into().ok()?, 1).ok()?;
    let t = jiff::tz::TimeZone::UTC.to_timestamp(first.into()).ok()?;
    let days = i64::from(d - 1) + more;
    Some(t.as_microsecond() + days * 86_400_000_000)
}

/// A time by which the file was done with, wherever on earth it was written.
pub fn over(k: Key) -> Option<i64> {
    midnight(k, 2).filter(|_| k != 0)
}

/// Days from one file to a later one.
pub fn between(a: Key, b: Key) -> i64 {
    let day = |k| midnight(k, 0).unwrap_or(0) / 86_400_000_000;
    day(b) - day(a)
}

/// What to call a file, such as `2026/Dec/ossec-alerts-24.json`.
pub fn name(k: Key) -> String {
    let (y, m, d) = date(k);
    let part = match k & ((1 << PART) - 1) {
        0 => String::new(),
        p => format!("-{p:03}"),
    };
    let month = MONTHS[(m - 1) as usize];
    format!("{y}/{month}/ossec-alerts-{d:02}{part}.json")
}

/// The number before that of the first line of a file. Together with the place
/// of a line in its file it gives every line the same number however often, and
/// after whichever other file, it is read.
pub fn before_first(k: Key) -> u64 {
    u64::from(k) << OFFSET
}

/// All files below the folder, oldest first. Of one that is there twice,
/// because it is just being compressed, the original.
pub fn list(root: &Path) -> Vec<Day> {
    let mut all = Vec::new();
    // `file_type` does not follow links.
    let folders = |p: &Path| {
        let all = std::fs::read_dir(p).into_iter().flatten().flatten();
        all.filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
    };
    for year in folders(root) {
        for month in folders(&year.path()) {
            let files = std::fs::read_dir(month.path()).into_iter().flatten();
            for f in files.flatten() {
                let names = [year.file_name(), month.file_name(), f.file_name()];
                let [y, m, n] = names.each_ref().map(|n| n.to_str().unwrap_or(""));
                if let Some((key, packed)) = key(y, m, n) {
                    let path = f.path();
                    all.push(Day { key, path, packed });
                }
            }
        }
    }
    all.sort_unstable_by_key(|d| (d.key, d.packed));
    all.dedup_by_key(|d| d.key);
    all
}

/// Hash of the first line, or of its first 256 bytes. 0 if there is none yet,
/// or if its space was given back.
fn hash(mut b: Vec<u8>) -> u32 {
    match b.iter().position(|b| *b == b'\n') {
        Some(end) => b.truncate(end + 1),
        None if b.len() < 256 => return 0,
        None => (),
    }
    if b[0] == 0 {
        return 0;
    }
    let h = Sha1::digest(&b);
    u32::from_be_bytes([h[0], h[1], h[2], h[3]]).max(1)
}

/// What tells a file from another one in its place; see [`hash`].
pub fn head_of(f: &mut File) -> io::Result<u32> {
    f.seek(SeekFrom::Start(0))?;
    let mut b = Vec::new();
    f.take(256).read_to_end(&mut b)?;
    Ok(hash(b))
}

/// A file being unpacked.
pub struct Unpack {
    from: MultiGzDecoder<File>,
    /// Bytes unpacked so far.
    at: u64,
}

pub enum Source {
    Plain(File),
    Packed(Box<Unpack>),
}

impl Day {
    /// Opens it, and also returns its number and head.
    pub fn open(&self) -> io::Result<(Source, u64, u32)> {
        let mut f = open_plain(&self.path)?;
        let id = file_id(&f.metadata()?);
        if !self.packed {
            let head = head_of(&mut f)?;
            return Ok((Source::Plain(f), id, head));
        }
        let mut b = Vec::new();
        let mut z = MultiGzDecoder::new(f);
        // Damage shows again when it is read.
        let _ = z.by_ref().take(256).read_to_end(&mut b);
        let mut f = z.into_inner();
        f.seek(SeekFrom::Start(0))?;
        let from = MultiGzDecoder::new(f);
        Ok((
            Source::Packed(Box::new(Unpack { from, at: 0 })),
            id,
            hash(b),
        ))
    }

    pub fn name(&self) -> String {
        name(self.key)
    }

    pub fn bytes(&self) -> u64 {
        std::fs::symlink_metadata(&self.path).map_or(0, |m| m.len())
    }
}

impl Source {
    /// Appends up to `most` bytes from `at` on. `None` if the place has not been
    /// reached yet: a compressed file can only be read from its start, and that
    /// is done in pieces, so that others are not kept waiting.
    pub fn read(&mut self, at: u64, most: u64, to: &mut Vec<u8>) -> io::Result<Option<usize>> {
        let z = match self {
            Source::Plain(f) => {
                f.seek(SeekFrom::Start(at))?;
                return f.take(most).read_to_end(to).map(Some);
            }
            Source::Packed(z) => z,
        };
        if z.at < at {
            let n = (at - z.at).min(4 << 20);
            let got = io::copy(&mut z.from.by_ref().take(n), &mut io::sink())?;
            z.at += got;
            if got < n {
                return Err(io::Error::other("it is shorter than it was"));
            }
            return Ok(None);
        }
        let before = to.len();
        let r = z.from.by_ref().take(most).read_to_end(to);
        z.at += (to.len() - before) as u64;
        if z.at > MAX_UNPACKED {
            return Err(io::Error::other("it is too large"));
        }
        r.map(Some)
    }

    /// Bytes on disk; of a compressed file more than are left to read.
    pub fn bytes(&self) -> u64 {
        let f = match self {
            Source::Plain(f) => f,
            Source::Packed(z) => z.from.get_ref(),
        };
        f.metadata().map_or(0, |m| m.len())
    }

    pub fn packed(&self) -> bool {
        matches!(self, Source::Packed(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_names_of_the_manager_count_and_they_sort_by_time() {
        let k = |y, m, n: &str| key(y, m, &format!("ossec-alerts-{n}")).map(|k| k.0);
        let sorted = [
            k("2025", "Dec", "31.json"),
            k("2026", "Jan", "01.json.gz"),
            k("2026", "Jan", "31-999.json"),
            k("2026", "Feb", "01.json"),
            k("2026", "Dec", "24.json"),
            k("2026", "Dec", "24-001.json.gz"),
            k("2026", "Dec", "24-002.json"),
            k("2026", "Dec", "25.json"),
            k("2099", "Dec", "31-999.json"),
        ];
        assert!(sorted.iter().all(Option::is_some));
        assert!(sorted.is_sorted_by(|a, b| a < b));
        for (y, m, n) in [
            ("2026", "Dec", "24.log"),
            ("2026", "Dec", "24.json.sum"),
            ("2026", "Dec", "24.json.gz.gz"),
            ("2026", "Dec", "4.json"),
            ("2026", "Dec", "00.json"),
            ("2026", "Dec", "32.json"),
            ("2026", "Dec", "+4.json"),
            ("2026", "Dec", "24-000.json"),
            ("2026", "Dec", "24-1.json"),
            ("2026", "Dec", "24-0001.json"),
            ("2026", "dec", "24.json"),
            ("26", "Dec", "24.json"),
            ("9999", "Dec", "24.json"),
        ] {
            assert_eq!(k(y, m, n), None, "{y}/{m}/{n}");
        }
    }

    #[test]
    fn a_key_knows_its_day() {
        let k = |y, m, n| key(y, m, n).unwrap().0;
        let a = k("2026", "Dec", "ossec-alerts-31-007.json");
        assert_eq!(date(a), (2026, 12, 31));
        let two = over(a).unwrap();
        let two = jiff::Timestamp::from_microsecond(two).unwrap();
        assert_eq!(two.to_string(), "2027-01-02T00:00:00Z");
        let b = k("2027", "Mar", "ossec-alerts-01.json.gz");
        assert_eq!((between(a, b), between(b, a), between(a, a)), (60, -60, 0));
        assert_eq!(over(0), None);
        // A day that does not exist, and numbers from a damaged file.
        for k in [k("2026", "Feb", "ossec-alerts-31.json"), 1, u32::MAX] {
            let _ = (over(k), between(a, k), before_first(k));
        }
        let last = k("2099", "Dec", "ossec-alerts-31-999.json");
        assert!(before_first(last).checked_add(1 << OFFSET).is_some());
    }
}
