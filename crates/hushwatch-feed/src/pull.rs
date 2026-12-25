//! The engine's side. Connects, and writes the spool files.

use crate::platform::on_disk;
use crate::proto::{
    Ask, AskLog, At, CHUNK, Frame, MAX_FRAME, MAX_LOGS, is_id, is_log, now, read_line, write_line,
};
use fs4::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

/// The sensor says something every 5 seconds.
const DEAD: Duration = Duration::from_secs(60);
/// At most this many new files a second, since each one is forced to disk.
const NEW_FILE: Duration = Duration::from_millis(20);
const MEASURE: Duration = Duration::from_millis(100);
/// Clocks further apart than this are mentioned.
const CLOCK_MICROS: i64 = 5_000_000;

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Where the copy of a log stands. Written only when a new file begins; how
/// much of that file is there follows from the length of the spool.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Place {
    /// The sensor's file, and where in the spool it begins.
    file: Option<(String, u64)>,
    since: i64,
    /// How often lines may have been lost, because the sensor had deleted a
    /// file that was not read to its end.
    missed: u64,
}

struct Spool {
    name: String,
    file: File,
    len: u64,
    /// The sensor has said on this connection which file the data is from.
    open: bool,
}

/// `zeek/conn` is copied to `zeek-conn.log`.
pub fn spool_name(log: &str) -> String {
    let end = if log.starts_with("zeek/") {
        "log"
    } else {
        "json"
    };
    format!("{}.{end}", log.replace('/', "-"))
}

/// What the helper thread needs to see.
#[derive(Default)]
struct Watch {
    /// When the sensor last said something; `None` while waiting is right.
    heard: Option<Instant>,
    child: Option<Child>,
}

/// The lock on the folder. It is given back explicitly: closing the file is not
/// enough while a program that another thread is starting has a copy of it,
/// which it has until its `exec`.
struct Held(File);

impl Drop for Held {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

pub struct Puller {
    dir: PathBuf,
    max_bytes: u64,
    spools: Vec<Spool>,
    places: BTreeMap<String, Place>,
    watch: Arc<Mutex<Watch>>,
    clock_off_micros: i64,
    status_at: Option<Instant>,
    measured: Option<Instant>,
    /// Held so that no second puller writes to the same files.
    _lock: Held,
}

impl Puller {
    pub fn new(dir: &Path, logs: &[String], max_bytes: u64) -> io::Result<Puller> {
        if logs.is_empty() || logs.len() > MAX_LOGS || !logs.iter().all(|l| is_log(l)) {
            return Err(bad(
                "the list of logs is empty or names something that is no log",
            ));
        }
        let guard = File::create(dir.join("feed.lock"))?;
        if FileExt::try_lock(&guard).is_err() {
            return Err(bad("another hushwatch-feed writes to this folder"));
        }
        let guard = Held(guard);
        let places = match std::fs::read(dir.join("feed.json")) {
            Ok(b) => serde_json::from_slice(&b)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e),
        };
        let mut p = Puller {
            dir: dir.to_path_buf(),
            max_bytes,
            spools: Vec::new(),
            places,
            watch: Arc::default(),
            clock_off_micros: 0,
            status_at: None,
            measured: None,
            _lock: guard,
        };
        for name in logs {
            if p.spools.iter().any(|s| s.name == *name) {
                continue;
            }
            let path = dir.join(spool_name(name));
            let file = File::options()
                .read(true)
                .append(true)
                .create(true)
                .open(path)?;
            let mut s = Spool {
                name: name.clone(),
                len: file.metadata()?.len(),
                file,
                open: false,
            };
            if let Some((_, base)) = p.places.get_mut(name).and_then(|p| p.file.as_mut()) {
                if s.len + 1 == *base {
                    // Stopped between the two steps of beginning a file.
                    s.file.write_all(b"\n")?;
                    s.len += 1;
                } else if s.len < *base {
                    // Somebody emptied the spool. Twice is better than never.
                    *base = s.len;
                }
            }
            p.spools.push(s);
        }
        Ok(p)
    }

    fn save(&self) -> io::Result<()> {
        let new = self.dir.join("feed.new");
        let mut f = File::create(&new)?;
        f.write_all(&serde_json::to_vec(&self.places)?)?;
        f.sync_all()?;
        std::fs::rename(new, self.dir.join("feed.json"))?;
        // So that the new name is there after a power cut, too.
        File::open(&self.dir)?.sync_all()
    }

    fn ask(&self) -> Ask {
        let one = |s: &Spool| {
            let p = self.places.get(&s.name);
            let at = |(id, base): &(String, u64)| At {
                id: id.clone(),
                offset: s.len - base,
            };
            AskLog {
                name: s.name.clone(),
                at: p.and_then(|p| p.file.as_ref()).map(at),
                since: p.map(|p| p.since),
            }
        };
        Ask {
            logs: self.spools.iter().map(one).collect(),
        }
    }

    fn begin(
        &mut self,
        n: usize,
        id: String,
        offset: u64,
        missed: bool,
        since: i64,
    ) -> io::Result<()> {
        let s = self.spools.get_mut(n).ok_or_else(|| bad("no such log"))?;
        if !is_id(&id) {
            return Err(bad("not the id of a file"));
        }
        let place = self.places.entry(s.name.clone()).or_default();
        if let Some((known, base)) = &place.file {
            if !s.open && *known == id && offset > 0 && offset == s.len - base {
                s.open = true;
                return Ok(());
            }
            // Asked to go on at the start of the file.
            if !s.open && *known == id && offset == 0 && s.len == *base && !missed {
                s.open = true;
                return Ok(());
            }
        }
        if offset != 0 {
            return Err(bad("a new file does not begin at its start"));
        }
        sleep(NEW_FILE);
        // A file can end within a line when its writer was killed. A zero is
        // space that the engine gave back, which it does after whole lines.
        let mut last = [b'\n'];
        if s.len > 0 {
            s.file.seek(SeekFrom::Start(s.len - 1))?;
            s.file.read_exact(&mut last)?;
        }
        let cut = !matches!(last[0], b'\n' | 0);
        s.file.sync_data()?;
        place.file = Some((id, s.len + u64::from(cut)));
        place.since = since;
        place.missed += u64::from(missed);
        if missed {
            eprintln!(
                "hushwatch-feed: {}: the file read last is gone from the sensor; lines may be missing",
                s.name
            );
        }
        self.save()?;
        let s = &mut self.spools[n];
        if cut {
            s.file.write_all(b"\n")?;
            s.len += 1;
        }
        s.open = true;
        Ok(())
    }

    fn data(
        &mut self,
        n: usize,
        len: usize,
        from: &mut impl Read,
        buf: &mut [u8],
    ) -> io::Result<()> {
        let s = self.spools.get_mut(n).filter(|s| s.open);
        let s = s.ok_or_else(|| bad("data of no file"))?;
        let part = buf.get_mut(..len).filter(|b| !b.is_empty());
        let part = part.ok_or_else(|| bad("too much data at once, or none"))?;
        from.read_exact(part)?;
        let r = s.file.write_all(part);
        // What was written counts, also when the disk is full.
        s.len = s.file.metadata()?.len();
        r
    }

    fn used(&self) -> io::Result<u64> {
        let mut n = 0;
        for s in &self.spools {
            n += on_disk(&s.file.metadata()?);
        }
        Ok(n)
    }

    /// Waits while the spool is full. The sensor then waits too, and the data
    /// stays there in its files.
    fn wait_for_space(&mut self) -> io::Result<()> {
        if self.measured.is_some_and(|t| t.elapsed() < MEASURE) {
            return Ok(());
        }
        let mut full = false;
        while self.used()? > self.max_bytes {
            if !std::mem::replace(&mut full, true) {
                eprintln!("hushwatch-feed: the spool is full; waiting for the engine to read it");
                lock(&self.watch).heard = None;
            }
            self.status(true)?;
            sleep(Duration::from_secs(1));
        }
        self.measured = Some(Instant::now());
        Ok(())
    }

    /// Writes `feed-status.json` now and then: a sign of life, and what to
    /// look at first when something is wrong.
    fn status(&mut self, connected: bool) -> io::Result<()> {
        if self
            .status_at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(5))
        {
            return Ok(());
        }
        self.status_at = Some(Instant::now());
        let one = |s: &Spool| {
            let missed = self.places.get(&s.name).map_or(0, |p| p.missed);
            (
                s.name.clone(),
                json!({"bytes": s.len, "files_missed": missed}),
            )
        };
        let logs: serde_json::Map<_, _> = self.spools.iter().map(one).collect();
        let v = json!({
            "connected": connected,
            "spool_bytes_on_disk": self.used()?,
            "sensor_clock_off_secs": self.clock_off_micros as f64 / 1e6,
            "logs": logs,
        });
        let new = self.dir.join("feed-status.new");
        std::fs::write(&new, serde_json::to_vec_pretty(&v)?)?;
        std::fs::rename(new, self.dir.join("feed-status.json"))
    }

    fn hello(&mut self, sensor: i64) -> io::Result<()> {
        self.clock_off_micros = sensor.saturating_sub(now()) / 1000;
        if self.clock_off_micros.saturating_abs() > CLOCK_MICROS {
            eprintln!(
                "hushwatch-feed: the sensor's clock is off by {} s",
                self.clock_off_micros / 1_000_000
            );
        }
        // From here on nothing is left out: what a log without a file gets
        // later is read from its start, also after a broken connection.
        let mut new = false;
        for s in &self.spools {
            self.places.entry(s.name.clone()).or_insert_with(|| {
                new = true;
                Place {
                    since: sensor,
                    ..Place::default()
                }
            });
        }
        if new { self.save() } else { Ok(()) }
    }

    fn talk(&mut self, mut to: impl Write, from: impl Read) -> io::Result<()> {
        for s in &mut self.spools {
            s.open = false;
        }
        write_line(&mut to, &self.ask())?;
        to.flush()?;
        let mut from = BufReader::with_capacity(CHUNK, from);
        let mut buf = vec![0; CHUNK];
        let mut greeted = false;
        while let Some(f) = read_line::<Frame>(&mut from, MAX_FRAME)? {
            lock(&self.watch).heard = Some(Instant::now());
            match f {
                Frame::Hello { now } if !greeted => {
                    greeted = true;
                    self.hello(now)?;
                }
                _ if !greeted => return Err(bad("no greeting")),
                Frame::Hello { .. } => return Err(bad("greeted twice")),
                Frame::File {
                    log,
                    id,
                    offset,
                    missed,
                    since,
                } => self.begin(log, id, offset, missed, since)?,
                Frame::Data { log, len } => {
                    self.wait_for_space()?;
                    self.data(log, len, &mut from, &mut buf)?;
                }
                Frame::Alive { .. } => {}
            }
            self.status(true)?;
        }
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the connection was closed",
        ))
    }

    /// One connection, until it ends. `ssh` starts the sensor's side.
    pub fn connect(&mut self, ssh: &mut Command) -> io::Error {
        let child = ssh
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => return e,
        };
        let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let (Some(to), Some(from), Some(err)) = pipes else {
            return bad("no pipes");
        };
        spawn(move || pass_on(err));
        *lock(&self.watch) = Watch {
            heard: Some(Instant::now()),
            child: Some(child),
        };
        let e = match self.talk(to, from) {
            Ok(()) => bad("the connection ended"),
            Err(e) => e,
        };
        let child = lock(&self.watch).child.take();
        if let Some(mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
        e
    }

    /// Connects again and again.
    pub fn run(mut self, ssh: impl Fn() -> Command) -> io::Error {
        let watch = self.watch.clone();
        spawn(move || {
            loop {
                sleep(Duration::from_secs(5));
                let mut w = lock(&watch);
                if w.heard.is_some_and(|t| t.elapsed() > DEAD) {
                    if let Some(c) = &mut w.child {
                        eprintln!("hushwatch-feed: nothing from the sensor for {DEAD:?}");
                        let _ = c.kill();
                    }
                    w.heard = None;
                }
            }
        });
        let mut pause = 1;
        loop {
            let start = Instant::now();
            let e = self.connect(&mut ssh());
            if start.elapsed() > Duration::from_secs(30) {
                pause = 1;
            }
            eprintln!(
                "hushwatch-feed: {}; again in {pause} s",
                plain(&e.to_string())
            );
            for _ in 0..pause {
                self.status_at = None;
                if let Err(e) = self.status(false) {
                    eprintln!("hushwatch-feed: cannot write the status: {e}");
                }
                sleep(Duration::from_secs(1));
            }
            pause = (pause * 2).min(30);
        }
    }
}

/// Text from elsewhere, fit for a terminal.
fn plain(s: &str) -> String {
    let c = |c: char| {
        if c == ' ' || c.is_ascii_graphic() {
            c
        } else {
            '?'
        }
    };
    s.trim_end().chars().take(200).map(c).collect()
}

/// Shows the first lines of what `ssh` has to say, and drops the rest.
fn pass_on(err: impl Read) {
    let mut r = BufReader::new(err);
    for _ in 0..10 {
        let mut b = Vec::new();
        match r.by_ref().take(1000).read_until(b'\n', &mut b) {
            Ok(n) if n > 0 => eprintln!("ssh: {}", plain(&String::from_utf8_lossy(&b))),
            _ => return,
        }
    }
    let _ = io::copy(&mut r, &mut io::sink());
}

/// How to reach the sensor.
#[derive(Clone, Debug)]
pub struct Sensor {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub key: PathBuf,
    pub known_hosts: PathBuf,
}

impl Sensor {
    /// The `ssh` command. Everything is set here, nothing by a file or by
    /// what the sensor offers; and it only works with the known host key.
    pub fn ssh(&self) -> Command {
        let mut c = Command::new("ssh");
        c.args(["-F", "none", "-T", "-a", "-x"]);
        let options = [
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "PreferredAuthentications=publickey",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "UpdateHostKeys=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "ControlMaster=no",
            "ControlPath=none",
            "ConnectTimeout=10",
            "ServerAliveInterval=10",
            "ServerAliveCountMax=3",
            "LogLevel=ERROR",
        ];
        for o in options {
            c.args(["-o", o]);
        }
        c.arg("-o");
        c.arg(format!("UserKnownHostsFile={}", self.known_hosts.display()));
        c.arg("-i").arg(&self.key);
        c.args([
            "-p",
            &self.port.to_string(),
            "-l",
            &self.user,
            "--",
            &self.host,
        ]);
        c
    }

    pub fn check(&self) -> Result<(), String> {
        let word = |s: &str| {
            let ok = |c: u8| c.is_ascii_alphanumeric() || b".:-_".contains(&c);
            !s.is_empty() && !s.starts_with('-') && s.bytes().all(ok)
        };
        if !word(&self.host) || !word(&self.user) {
            return Err("the sensor's address or user is not a plain word".into());
        }
        for f in [&self.key, &self.known_hosts] {
            File::open(f).map_err(|e| format!("{}: {e}", f.display()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HELLO: &str = "{\"t\":\"hello\",\"now\":1000}\n";

    fn file(id: &str, offset: u64) -> String {
        format!(
            "{{\"t\":\"file\",\"log\":0,\"id\":\"{id}\",\"offset\":{offset},\"missed\":false,\"since\":5}}\n"
        )
    }

    fn data(s: &str) -> String {
        format!("{{\"t\":\"data\",\"log\":0,\"len\":{}}}\n{s}", s.len())
    }

    /// Plays a sensor's words to a puller, which is started anew.
    fn play(dir: &Path, words: &[&str]) -> (Ask, String) {
        let mut p = Puller::new(dir, &["zeek/conn".into()], u64::MAX).unwrap();
        let mut asked = Vec::new();
        let e = p.talk(&mut asked, words.concat().as_bytes()).unwrap_err();
        let ask = serde_json::from_slice(&asked).unwrap();
        (ask, e.to_string())
    }

    fn spool(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("zeek-conn.log")).unwrap()
    }

    #[test]
    fn goes_on_where_it_stopped() {
        let d = tempfile::tempdir().unwrap();
        let d = d.path();
        let (ask, _) = play(d, &[HELLO]);
        assert!(ask.logs[0].at.is_none() && ask.logs[0].since.is_none());
        let (ask, _) = play(d, &[HELLO, &file(A, 0), &data("one\ntw")]);
        assert_eq!(ask.logs[0].since, Some(1000));
        let (ask, _) = play(d, &[HELLO, &file(A, 6), &data("o\n")]);
        let at = |id: &str, offset| {
            Some(At {
                id: id.into(),
                offset,
            })
        };
        assert_eq!(ask.logs[0].at, at(A, 6));
        assert_eq!(ask.logs[0].since, Some(5));
        // The next file, and the end of one that was cut off.
        play(
            d,
            &[
                HELLO,
                &file(A, 8),
                &data("thr"),
                &file(B, 0),
                &data("four\n"),
            ],
        );
        assert_eq!(spool(d), "one\ntwo\nthr\nfour\n");
        assert_eq!(play(d, &[HELLO]).0.logs[0].at, at(B, 5));
    }

    #[test]
    fn a_crash_between_the_steps_of_a_new_file_loses_nothing() {
        let d = tempfile::tempdir().unwrap();
        let d = d.path();
        play(d, &[HELLO, &file(A, 0), &data("thr"), &file(B, 0)]);
        // As it is when the newline was not written yet.
        std::fs::write(d.join("zeek-conn.log"), "thr").unwrap();
        let (ask, _) = play(d, &[HELLO, &file(B, 0), &data("four\n")]);
        assert_eq!(ask.logs[0].at.as_ref().unwrap().offset, 0);
        assert_eq!(spool(d), "thr\nfour\n");
    }

    #[test]
    fn a_hostile_sensor_can_only_send_wrong_lines() {
        let no = [
            (file(A, 7), "a new file does not begin"),
            (file("../../etc/passwd", 0), "not the id"),
            (data("x"), "data of no file"),
            (file(A, 0).replace("\"log\":0", "\"log\":9"), "no such log"),
            (
                file(A, 0) + &data("x").replace("\"log\":0", "\"log\":9"),
                "data of no file",
            ),
            (
                file(A, 0) + "{\"t\":\"data\",\"log\":0,\"len\":99999999}\n",
                "too much data",
            ),
            (
                file(A, 0) + "{\"t\":\"data\",\"log\":0,\"len\":0}\n",
                "too much data",
            ),
            (
                file(A, 0) + "{\"t\":\"data\",\"log\":0,\"len\":-1}\n",
                "invalid value",
            ),
            (HELLO.to_string(), "greeted twice"),
            ("x".repeat(100_000), "too long"),
            (
                "{\"t\":\"run\",\"command\":\"id\"}\n".into(),
                "unknown variant",
            ),
        ];
        for (words, why) in no {
            let d = tempfile::tempdir().unwrap();
            let (_, e) = play(d.path(), &[HELLO, &words]);
            assert!(e.contains(why), "{words:.80}: {e}");
            let mut files: Vec<_> = std::fs::read_dir(d.path())
                .unwrap()
                .map(|f| f.unwrap().file_name().into_string().unwrap())
                .collect();
            files.sort();
            let own = [
                "feed-status.json",
                "feed.json",
                "feed.lock",
                "zeek-conn.log",
            ];
            assert_eq!(files, own);
            assert_eq!(spool(d.path()), "");
        }
        let d = tempfile::tempdir().unwrap();
        assert!(play(d.path(), &[&file(A, 0)]).1.contains("no greeting"));
    }

    #[test]
    fn one_writer_only() {
        let d = tempfile::tempdir().unwrap();
        let logs = ["zeek/conn".to_string()];
        let first = Puller::new(d.path(), &logs, 1).unwrap();
        assert!(Puller::new(d.path(), &logs, 1).is_err());
        drop(first);
        // Another test that starts a program just now can hold the lock too, in
        // the moment before that program runs.
        let again = || Puller::new(d.path(), &logs, 1).is_ok();
        assert!((0..100).any(|_| again() || {
            sleep(Duration::from_millis(20));
            false
        }));
        assert!(Puller::new(d.path(), &["zeek/../x".into()], 1).is_err());
    }

    #[test]
    fn what_ssh_says_is_made_harmless() {
        assert_eq!(plain("a\u{1b}[2Jb\r\n"), "a?[2Jb");
        assert_eq!(plain(&"x".repeat(999)).len(), 200);
    }
}
