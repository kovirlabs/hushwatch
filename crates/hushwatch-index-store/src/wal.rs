//! The write-ahead log: every accepted write is on disk here, synced,
//! before the client is told so. One log serves all indices and one thread
//! writes and syncs it, so writers that arrive together share a sync.
//!
//! A record is `length u32 | crc32 u32 | payload`. A record cut short at the
//! end of the newest file is a write that was never acknowledged and is
//! cut off; damage anywhere else is an error.

use crate::error::{Error, Result};
use crate::platform::sync_dir;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// One logged write.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub lsn: u64,
    /// The index's uuid.
    pub index: String,
    pub id: String,
    pub seq: u64,
    pub version: u64,
    /// `None` for a delete.
    pub source: Option<Vec<u8>>,
}

/// Largest payload. Checked when writing and when reading, so that nothing
/// is acknowledged that a restart would not take back.
const MAX_RECORD: usize = 256 << 20;

/// Bytes of a payload besides the texts: three numbers, a flag, two lengths.
const FIXED: usize = 33;

fn encode(r: &Record, out: &mut Vec<u8>) {
    let at = out.len();
    out.extend([0; 8]);
    out.extend(r.lsn.to_le_bytes());
    out.extend(r.seq.to_le_bytes());
    out.extend(r.version.to_le_bytes());
    out.push(u8::from(r.source.is_some()));
    for s in [r.index.as_bytes(), r.id.as_bytes()] {
        out.extend((s.len() as u32).to_le_bytes());
        out.extend(s);
    }
    out.extend(r.source.as_deref().unwrap_or_default());
    let len = (out.len() - at - 8) as u32;
    let crc = crc32fast::hash(&out[at + 8..]);
    out[at..at + 4].copy_from_slice(&len.to_le_bytes());
    out[at + 4..at + 8].copy_from_slice(&crc.to_le_bytes());
}

fn decode(p: &[u8]) -> Option<Record> {
    let u64_at = |i: usize| Some(u64::from_le_bytes(p.get(i..i + 8)?.try_into().ok()?));
    let (lsn, seq, version) = (u64_at(0)?, u64_at(8)?, u64_at(16)?);
    let has = *p.get(24)? == 1;
    let mut at = 25;
    let mut text = || {
        let n = u32::from_le_bytes(p.get(at..at + 4)?.try_into().ok()?) as usize;
        let s = String::from_utf8(p.get(at + 4..at + 4 + n)?.to_vec()).ok()?;
        at += 4 + n;
        Some(s)
    };
    let (index, id) = (text()?, text()?);
    Some(Record {
        lsn,
        index,
        id,
        seq,
        version,
        source: has.then(|| p[at..].to_vec()),
    })
}

#[derive(Default)]
struct State {
    buf: Vec<u8>,
    next_lsn: u64,
    durable: u64,
    failed: Option<String>,
    stop: bool,
    /// Closed files: last lsn in each, and size.
    closed: BTreeMap<PathBuf, (u64, u64)>,
    current: PathBuf,
    current_bytes: u64,
    syncs: u64,
}

pub struct Wal {
    state: Mutex<State>,
    wake: Condvar,
    done: Condvar,
    dir: PathBuf,
    file_bytes: u64,
}

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Replaces a file so that a crash leaves either the old or the new one.
pub fn write_durable(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    sync_dir(path.parent().unwrap_or(Path::new(".")))
}

impl Wal {
    /// Reads what the log holds, handing each record to `f`, then opens a
    /// new file for writing. New records are numbered above `floor` and
    /// above anything the log ever held.
    ///
    /// A tail that is cut off was either never acknowledged or is damaged,
    /// and nothing here can tell which, so it is handed to `cut` first.
    pub fn open(
        dir: &Path,
        file_bytes: u64,
        floor: u64,
        mut f: impl FnMut(Record) -> Result<()>,
        cut: impl Fn(&str, &[u8]) -> Result<()>,
    ) -> Result<Arc<Wal>> {
        fs::create_dir_all(dir)?;
        let mut files: Vec<PathBuf> = fs::read_dir(dir)?
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "wal"))
            .collect();
        files.sort();
        let mut st = State {
            next_lsn: floor + 1,
            ..State::default()
        };
        for (i, path) in files.iter().enumerate() {
            let last_file = i + 1 == files.len();
            // A file is named after the first number it was to hold.
            let first = path.file_stem().and_then(|s| s.to_str()?.parse().ok());
            st.next_lsn = st.next_lsn.max(first.unwrap_or(0));
            let end = read_file(path, last_file, &mut |r| {
                st.next_lsn = st.next_lsn.max(r.lsn + 1);
                f(r)
            })?;
            let size = fs::metadata(path)?.len();
            if end < size {
                let mut tail = Vec::new();
                let mut file = File::open(path)?;
                file.seek(SeekFrom::Start(end))?;
                file.read_to_end(&mut tail)?;
                let name = path.file_stem().unwrap_or_default().to_string_lossy();
                cut(&format!("{name}-{end}"), &tail)?;
            }
            if end == 0 {
                fs::remove_file(path)?;
                continue;
            }
            if last_file {
                // Cut off a torn tail so that the file is whole from now on.
                let file = OpenOptions::new().write(true).open(path)?;
                file.set_len(end)?;
                file.sync_all()?;
            }
            st.closed.insert(path.clone(), (st.next_lsn - 1, end));
        }
        st.durable = st.next_lsn - 1;
        let wal = Arc::new(Wal {
            state: Mutex::new(st),
            wake: Condvar::new(),
            done: Condvar::new(),
            dir: dir.to_path_buf(),
            file_bytes,
        });
        let file = wal.new_file(&mut lock(&wal.state))?;
        let w = wal.clone();
        std::thread::Builder::new()
            .name("wal".into())
            .spawn(move || w.run(file))?;
        Ok(wal)
    }

    fn new_file(&self, st: &mut State) -> std::io::Result<File> {
        let path = self.dir.join(format!("{:020}.wal", st.next_lsn));
        let f = File::create(&path)?;
        sync_dir(&self.dir)?;
        st.current = path;
        st.current_bytes = 0;
        Ok(f)
    }

    fn run(&self, mut file: File) {
        let mut spare = Vec::new();
        loop {
            let mut st = lock(&self.state);
            while st.buf.is_empty() && !st.stop {
                st = self.wake.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            if st.buf.is_empty() {
                return;
            }
            std::mem::swap(&mut st.buf, &mut spare);
            let upto = st.next_lsn - 1;
            drop(st);
            let r = file.write_all(&spare).and_then(|()| file.sync_data());
            let mut st = lock(&self.state);
            match r {
                Ok(()) => {
                    st.durable = upto;
                    st.syncs += 1;
                    st.current_bytes += spare.len() as u64;
                    if st.current_bytes >= self.file_bytes && st.buf.is_empty() {
                        let old = (st.current.clone(), (upto, st.current_bytes));
                        match self.new_file(&mut st) {
                            Ok(f) => {
                                st.closed.insert(old.0, old.1);
                                file = f;
                            }
                            Err(e) => st.failed = Some(e.to_string()),
                        }
                    }
                }
                // After a failed sync the kernel may have dropped the pages,
                // so nothing more can be promised: refuse every write.
                Err(e) => st.failed = Some(e.to_string()),
            }
            let failed = st.failed.is_some();
            drop(st);
            spare.clear();
            spare.shrink_to(8 << 20);
            self.done.notify_all();
            if failed {
                return;
            }
        }
    }

    /// Adds a record and returns its number. Not durable until
    /// [`Wal::sync`] returns for that number.
    pub fn append(&self, mut r: Record) -> Result<u64> {
        let size = FIXED + r.index.len() + r.id.len() + r.source.as_deref().map_or(0, <[u8]>::len);
        if size > MAX_RECORD {
            return Err(Error::new(
                413,
                "content_too_long_exception",
                format!("the document is too large to store: {size} bytes, at most {MAX_RECORD}"),
            ));
        }
        let mut st = lock(&self.state);
        if let Some(e) = &st.failed {
            return Err(Error::internal(format!("the log cannot be written: {e}")));
        }
        r.lsn = st.next_lsn;
        st.next_lsn += 1;
        encode(&r, &mut st.buf);
        drop(st);
        self.wake.notify_one();
        Ok(r.lsn)
    }

    /// Waits until everything up to `lsn` is on disk.
    pub fn sync(&self, lsn: u64) -> Result<()> {
        let mut st = lock(&self.state);
        while st.durable < lsn {
            if let Some(e) = &st.failed {
                return Err(Error::internal(format!("the log cannot be written: {e}")));
            }
            st = self
                .done
                .wait_timeout(st, Duration::from_secs(1))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        Ok(())
    }

    /// Deletes files whose records are all numbered `below` or less.
    pub fn trim(&self, below: u64) -> Result<()> {
        let mut st = lock(&self.state);
        let old: Vec<PathBuf> = st
            .closed
            .iter()
            .filter(|(_, (last, _))| *last <= below)
            .map(|(p, _)| p.clone())
            .collect();
        for p in old {
            fs::remove_file(&p)?;
            st.closed.remove(&p);
        }
        Ok(())
    }

    pub fn last_lsn(&self) -> u64 {
        lock(&self.state).next_lsn - 1
    }

    /// Bytes on disk, and how many syncs were made.
    pub fn stats(&self) -> (u64, u64) {
        let st = lock(&self.state);
        let closed: u64 = st.closed.values().map(|(_, n)| n).sum();
        (closed + st.current_bytes, st.syncs)
    }

    pub fn failed(&self) -> Option<String> {
        lock(&self.state).failed.clone()
    }

    /// Lets the log thread finish what is queued and end.
    pub fn stop(&self) {
        lock(&self.state).stop = true;
        self.wake.notify_all();
    }
}

/// Returns how many bytes of the file hold whole records.
fn read_file(
    path: &Path,
    may_be_torn: bool,
    f: &mut dyn FnMut(Record) -> Result<()>,
) -> Result<u64> {
    let mut file = std::io::BufReader::with_capacity(1 << 20, File::open(path)?);
    let size = file.get_ref().metadata()?.len();
    let mut at = 0u64;
    let mut buf = Vec::new();
    while at < size {
        let mut head = [0u8; 8];
        let left = size - at;
        let damaged = |what: &str| {
            Err(Error::internal(format!(
                "log file {} is damaged at byte {at}: {what}",
                path.file_name().unwrap_or_default().to_string_lossy()
            )))
        };
        let torn = |what: &str| {
            if may_be_torn { Ok(at) } else { damaged(what) }
        };
        if left < 8 {
            return torn("short header");
        }
        file.read_exact(&mut head)?;
        let len = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let crc = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        if len as u64 > left - 8 {
            return torn("short record");
        }
        if len > MAX_RECORD {
            // All its bytes are there, so this is not a write cut short.
            return damaged("impossible length");
        }
        buf.resize(len, 0);
        file.read_exact(&mut buf)?;
        if crc32fast::hash(&buf) != crc {
            return torn("checksum");
        }
        let Some(r) = decode(&buf) else {
            return torn("content");
        };
        f(r)?;
        at += 8 + len as u64;
    }
    Ok(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: &str, src: Option<&[u8]>) -> Record {
        Record {
            lsn: 0,
            index: "u1".into(),
            id: id.into(),
            seq: 3,
            version: 4,
            source: src.map(<[u8]>::to_vec),
        }
    }

    fn read(dir: &Path) -> Result<(Vec<Record>, Arc<Wal>)> {
        let mut v = Vec::new();
        let keep = |_: &str, _: &[u8]| Ok(());
        let open = Wal::open(
            dir,
            200,
            0,
            |r| {
                v.push(r);
                Ok(())
            },
            keep,
        );
        let w = open?;
        Ok((v, w))
    }

    #[test]
    fn records_come_back_after_reopen_and_trim() {
        let d = tempfile::tempdir().unwrap();
        let (v, w) = read(d.path()).unwrap();
        assert!(v.is_empty());
        for i in 0..20 {
            let n = w
                .append(rec(&format!("d{i}"), (i % 5 != 0).then_some(b"{}")))
                .unwrap();
            w.sync(n).unwrap();
        }
        w.stop();
        let (v, w) = read(d.path()).unwrap();
        assert_eq!(v.len(), 20);
        assert_eq!((v[0].lsn, v[19].lsn), (1, 20));
        assert_eq!(v[0].source, None);
        assert_eq!(v[1].source.as_deref(), Some(&b"{}"[..]));
        w.trim(10).unwrap();
        w.stop();
        let (v, w) = read(d.path()).unwrap();
        assert!(v[0].lsn > 1 && v[0].lsn <= 11);
        assert_eq!(w.append(rec("x", None)).unwrap(), 21);
        w.stop();
    }

    #[test]
    fn a_torn_tail_is_dropped_and_other_damage_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let (_, w) = read(d.path()).unwrap();
        for i in 0..12 {
            w.sync(w.append(rec(&i.to_string(), Some(b"{\"a\":1}"))).unwrap())
                .unwrap();
        }
        w.stop();
        drop(w);
        let mut files: Vec<_> = fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        files.retain(|p| fs::metadata(p).unwrap().len() > 0);
        let last = files.last().unwrap();
        let n = fs::metadata(last).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(last)
            .unwrap()
            .set_len(n - 3)
            .unwrap();
        for f in fs::read_dir(d.path()).unwrap() {
            let p = f.unwrap().path();
            if fs::metadata(&p).unwrap().len() == 0 {
                fs::remove_file(p).unwrap();
            }
        }
        let (v, w) = read(d.path()).unwrap();
        assert_eq!(v.len(), 11);
        w.stop();
        let mut b = fs::read(&files[0]).unwrap();
        b[20] ^= 1;
        fs::write(&files[0], b).unwrap();
        let e = read(d.path()).err().unwrap();
        assert!(e.reason.contains("damaged"), "{}", e.reason);
    }

    #[test]
    fn a_record_that_could_not_be_read_back_is_not_written() {
        let d = tempfile::tempdir().unwrap();
        let (_, w) = read(d.path()).unwrap();
        let big = Record {
            source: Some(vec![b' '; MAX_RECORD]),
            ..rec("big", None)
        };
        assert_eq!(w.append(big).unwrap_err().status, 413);
        // It took no number, and what follows is safe.
        let n = w.append(rec("next", Some(b"{}"))).unwrap();
        assert_eq!(n, 1);
        w.sync(n).unwrap();
        w.stop();
        let (v, w) = read(d.path()).unwrap();
        assert_eq!((v.len(), &v[0].id[..]), (1, "next"));
        w.stop();
    }

    #[test]
    fn an_impossible_length_is_damage_if_the_bytes_are_there() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path()).unwrap();
        let p = d.path().join("00000000000000000001.wal");
        let len = MAX_RECORD as u32 + 1;
        fs::write(&p, [len.to_le_bytes(), [0; 4]].concat()).unwrap();
        // The bytes are a hole in the file, so this uses no disk.
        let f = OpenOptions::new().write(true).open(&p).unwrap();
        f.set_len(8 + u64::from(len)).unwrap();
        let e = read(d.path()).err().unwrap();
        assert!(e.reason.contains("damaged"), "{}", e.reason);
    }
}
