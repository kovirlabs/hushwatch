//! The sensor's side. Reads logs, writes nothing but the connection.

use crate::platform::file_id;
use crate::proto::{
    Ask, AskLog, At, CHUNK, Frame, MAX_ASK, MAX_LOGS, is_log, nanos, now, read_line, write_line,
};
use sha1::{Digest, Sha1};
use std::fs::File;
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

const PAUSE: Duration = Duration::from_millis(200);
const LOOK: Duration = Duration::from_secs(1);
const ALIVE: Duration = Duration::from_secs(5);
/// As much of the first line as makes up a file's id.
const HEAD: usize = 4096;

/// The files of a log, oldest first. Zeek writes `conn.log` and renames it to
/// `conn.<date>.log`; Suricata writes `eve-<date>.json` from the start.
fn files(root: &Path, log: &str) -> Vec<PathBuf> {
    let Some((tool, name)) = log.split_once('/') else {
        return vec![];
    };
    let dir = root.join(tool);
    let date = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit() || c == b'-');
    let ours = |f: &str| {
        if tool == "zeek" {
            f.strip_prefix(name)
                .and_then(|f| f.strip_prefix('.'))
                .and_then(|f| f.strip_suffix(".log"))
                .is_some_and(date)
        } else {
            f.strip_prefix(name)
                .and_then(|f| f.strip_prefix('-'))
                .and_then(|f| f.strip_suffix(".json"))
                .is_some_and(date)
        }
    };
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|f| ours(f))
        .collect();
    names.sort();
    if tool == "zeek" {
        names.push(format!("{name}.log"));
    }
    names.into_iter().map(|n| dir.join(n)).collect()
}

/// Opens a file, if it is one. Links are not followed: this program may be
/// allowed to read more than the logs.
fn open(p: &Path) -> Option<File> {
    let plain = std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    File::open(p).ok().filter(|_| plain)
}

/// What a file is known by: its first line. That holds a time and mostly an
/// id, stays when the file is renamed, and changes when it is written anew,
/// which the file's number does not. `None` while there is no whole line;
/// `over` when none will come any more.
fn id(f: &mut File, over: bool) -> io::Result<Option<String>> {
    let mut b = Vec::new();
    f.seek(SeekFrom::Start(0))?;
    f.take(HEAD as u64).read_to_end(&mut b)?;
    match b.iter().position(|c| *c == b'\n') {
        Some(n) => b.truncate(n + 1),
        None if b.len() == HEAD || (over && !b.is_empty()) => {}
        None => return Ok(None),
    }
    let sum = Sha1::digest(&b);
    Ok(Some(sum.iter().map(|b| format!("{b:02x}")).collect()))
}

fn changed(f: &File) -> i64 {
    let t = f.metadata().and_then(|m| m.modified());
    t.map_or(0, nanos)
}

/// A file that is ready to be read.
struct Ready {
    file: File,
    id: String,
    offset: u64,
    missed: bool,
    since: i64,
}

struct Log {
    name: String,
    /// The file being read, its id, and how far.
    at: Option<(File, String, u64)>,
    /// To be read when the one before has nothing more.
    next: Option<Ready>,
    /// Without a file: what to look for.
    since: i64,
    missed: bool,
    /// When it last looked for files. At once after a new one was begun, to
    /// catch up quickly.
    looked: Option<Instant>,
}

impl Log {
    /// The first of these files that has a line, from the front.
    fn first(files: &[PathBuf], wanted: impl Fn(&File) -> bool) -> Option<(File, String)> {
        for (i, p) in files.iter().enumerate() {
            let Some(mut f) = open(p).filter(&wanted) else {
                continue;
            };
            // Zeek's last name is there even when the file is not.
            let over = files[i + 1..].iter().any(|p| p.exists());
            match id(&mut f, over) {
                Ok(Some(id)) => return Some((f, id)),
                // Empty for good, or not to be read.
                _ if over => continue,
                // Its first line is on the way.
                _ => return None,
            }
        }
        None
    }

    fn start(root: &Path, ask: AskLog, hello: i64) -> Log {
        let mut log = Log {
            since: ask.since.unwrap_or(hello),
            missed: ask.at.is_some(),
            name: ask.name,
            at: None,
            next: None,
            looked: None,
        };
        if let Some(at) = ask.at {
            // Again when it is not there: it may have been renamed just while
            // the folder was being read.
            for _ in 0..3 {
                if let Some(file) = Log::find(&files(root, &log.name), &at) {
                    log.next = Some(Ready {
                        file,
                        id: at.id,
                        offset: at.offset,
                        missed: false,
                        since: log.since,
                    });
                    log.missed = false;
                    return log;
                }
                sleep(PAUSE);
            }
        } else if ask.since.is_none() {
            // The very first time: from the start of the newest file.
            let all = files(root, &log.name);
            let there: Vec<_> = all.into_iter().filter(|p| p.exists()).collect();
            if let [.., before, _] = &there[..] {
                log.since = open(before).map_or(log.since, |f| changed(&f));
            } else if !there.is_empty() {
                log.since = 0;
            }
        }
        log
    }

    fn find(files: &[PathBuf], at: &At) -> Option<File> {
        for (i, p) in files.iter().enumerate().rev() {
            let Some(mut f) = open(p) else { continue };
            if id(&mut f, i + 1 < files.len()).ok()?.as_ref() == Some(&at.id)
                && f.metadata().is_ok_and(|m| m.len() >= at.offset)
            {
                return Some(f);
            }
        }
        None
    }

    /// Looks whether there is a file to go on with.
    fn look(&mut self, root: &Path) {
        let all = files(root, &self.name);
        let Some((cur, cur_id, offset)) = &mut self.at else {
            let since = self.since;
            if let Some((file, id)) = Log::first(&all, |f| changed(f) > since) {
                self.next = Some(Ready {
                    file,
                    id,
                    offset: 0,
                    missed: std::mem::take(&mut self.missed),
                    since,
                });
            }
            return;
        };
        let Ok(m) = cur.metadata() else { return };
        let since = changed(cur);
        let here =
            |p: &PathBuf| std::fs::symlink_metadata(p).is_ok_and(|x| file_id(&x) == file_id(&m));
        let anew = m.len() < *offset || !matches!(id(cur, true), Ok(Some(i)) if i == *cur_id);
        let found = if anew {
            // Written anew in place. What was not read of it is gone.
            self.missed = true;
            all.iter()
                .position(here)
                .map(|i| Log::first(&all[i..], |_| true))
        } else {
            all.iter()
                .position(here)
                .map(|i| Log::first(&all[i + 1..], |_| true))
        };
        // Deleted, while it was still open here: whatever is newer.
        let found = found.unwrap_or_else(|| Log::first(&all, |f| changed(f) > since));
        if let Some((file, id)) = found {
            self.next = Some(Ready {
                file,
                id,
                offset: 0,
                missed: std::mem::take(&mut self.missed),
                since,
            });
        }
    }

    /// Sends some of what is there. Returns whether there may be more.
    fn send(
        &mut self,
        n: usize,
        root: &Path,
        buf: &mut [u8],
        out: &mut impl Write,
    ) -> io::Result<bool> {
        if let Some((f, _, offset)) = &mut self.at {
            f.seek(SeekFrom::Start(*offset))?;
            let len = f.read(buf)?;
            if len > 0 {
                write_line(out, &Frame::Data { log: n, len })?;
                out.write_all(&buf[..len])?;
                *offset += len as u64;
                return Ok(true);
            }
        }
        // The next file was there before the last look at this one, so nothing
        // more is written to this one, and it has been read to its end.
        if let Some(r) = self.next.take() {
            let frame = Frame::File {
                log: n,
                id: r.id,
                offset: r.offset,
                missed: r.missed,
                since: r.since,
            };
            write_line(out, &frame)?;
            let Frame::File { id, .. } = frame else {
                return Ok(true);
            };
            self.at = Some((r.file, id, r.offset));
            self.looked = None;
            return Ok(true);
        }
        if self.looked.is_none_or(|t| t.elapsed() >= LOOK) {
            self.looked = Some(Instant::now());
            self.look(root);
        }
        Ok(self.next.is_some())
    }
}

/// Answers one connection until it ends.
pub fn serve(root: &Path, mut input: impl BufRead, mut out: impl Write) -> io::Result<()> {
    let bad = |why| io::Error::new(io::ErrorKind::InvalidInput, why);
    let ask: Ask = read_line(&mut input, MAX_ASK)?.ok_or_else(|| bad("nothing was asked for"))?;
    if ask.logs.len() > MAX_LOGS || !ask.logs.iter().all(|l| is_log(&l.name)) {
        return Err(bad("asked for something that is no log"));
    }
    let hello = now();
    write_line(&mut out, &Frame::Hello { now: hello })?;
    out.flush()?;
    let mut logs: Vec<Log> = ask
        .logs
        .into_iter()
        .map(|l| Log::start(root, l, hello))
        .collect();
    let mut buf = vec![0; CHUNK];
    let mut said = Instant::now();
    loop {
        let mut more = false;
        for (n, log) in logs.iter_mut().enumerate() {
            more |= log.send(n, root, &mut buf, &mut out)?;
        }
        if said.elapsed() >= ALIVE {
            // This is also how a closed connection is noticed.
            write_line(&mut out, &Frame::Alive { now: now() })?;
            said = Instant::now();
        }
        out.flush()?;
        if !more {
            sleep(PAUSE);
        }
    }
}
