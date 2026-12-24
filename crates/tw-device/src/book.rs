//! The register on disk, and orders from outside while the engine runs.
//!
//! Each device has a file of its own, written in one step. Only one program at
//! a time holds the lock of the folder and writes. Anybody else puts an order
//! into a folder and waits: the engine carries it out, and answers when the
//! outcome is on the disk. When no engine runs, whoever ordered gets the lock
//! and does the same work himself. An order that was interrupted is carried out
//! again, which changes nothing the second time.
//!
//! The program that has the lock can also be asked directly ([`Book::ask`]). That
//! is how orders from the page arrive.

use crate::device::Device;
use crate::register::{Change, General, Register, What};
use crate::{SECOND, Settings};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};
use tw_event::{Event, Mac, clean};

/// A device that has changed is saved after this long.
const SAVE: Duration = Duration::from_secs(300);
/// Files written in one go, to keep the pauses short.
const AT_ONCE: usize = 8;
/// Larger files are not ours.
const MAX_FILE: u64 = 16 << 20;
const MAX_ORDER: u64 = 4 << 10;
/// Orders carried out in one go.
const ORDERS: usize = 100;
/// How long to wait for the lock, and for the answer to an order.
const WAIT: Duration = Duration::from_secs(10);
const ANSWER: Duration = Duration::from_secs(30);
/// Answers nobody fetched are removed after this long.
const STALE: Duration = Duration::from_secs(600);
const GENERAL: &str = "general";
/// Who gave an order that came as a file.
const COMMAND: &str = "the command line";

/// What the owner can ask for.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Order {
    /// The device is known. With a name, it is called that from now on.
    Confirm { mac: Mac, name: Option<String> },
    /// Forget it and everything about it.
    Delete { mac: Mac },
}

/// An order from the page.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Request {
    /// The same one is carried out once, however often it is asked for.
    pub id: String,
    /// Who is signed in there.
    pub by: String,
    pub order: Order,
}

/// What became of it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Done {
    pub id: String,
    pub done: bool,
    pub text: String,
}

#[derive(Default)]
struct Asked {
    waiting: VecDeque<Request>,
    /// On the disk, and nobody was told yet.
    done: Vec<Done>,
}

#[derive(Serialize, Deserialize)]
struct Answer {
    done: bool,
    text: String,
}

/// The register with its folder. While it exists nobody else can change it.
pub struct Book {
    dir: PathBuf,
    register: Mutex<Register>,
    asked: Mutex<Asked>,
    _lock: File,
}

pub(crate) fn folder(state: &Path) -> PathBuf {
    state.join("devices")
}

fn says(p: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", p.display())
}

/// The name of a device's file.
fn file_of(m: Mac) -> String {
    m.0.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_micros() -> i64 {
    let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    t.map_or(0, |t| i64::try_from(t.as_micros()).unwrap_or(i64::MAX))
}

/// `None` if somebody else has it.
fn try_lock(dir: &Path) -> Result<Option<File>, String> {
    let p = dir.join("lock");
    let f = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&p)
        .map_err(|e| says(&p, e))?;
    match fs4::FileExt::try_lock(&f) {
        Ok(()) => Ok(Some(f)),
        Err(fs4::TryLockError::WouldBlock) => Ok(None),
        Err(fs4::TryLockError::Error(e)) => Err(says(&p, e)),
    }
}

/// Writes a file in one step.
fn write_whole(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let new = dir.join(format!("{name}.new"));
    let mut f = File::create(&new)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(new, dir.join(name))
}

fn remove(p: &Path) -> io::Result<()> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

pub(crate) struct Files {
    general: General,
    pub(crate) devices: Vec<Device>,
    bad: u64,
}

/// Reads all files. What cannot be understood is put aside if `aside`, and that
/// device is recorded from the start; otherwise it is only counted.
pub(crate) fn read_all(dir: &Path, aside: bool) -> Result<Files, String> {
    let mut all = Files {
        general: General::default(),
        devices: vec![],
        bad: 0,
    };
    for f in std::fs::read_dir(dir).map_err(|e| says(dir, e))? {
        let p = f.map_err(|e| says(dir, e))?.path();
        let name = p.file_name().and_then(|n| n.to_str());
        let Some(name) = name.and_then(|n| n.strip_suffix(".json")) else {
            continue;
        };
        // Not being allowed to read is no reason to forget everything. Files can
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
        let read = if name == GENERAL {
            serde_json::from_slice(&b).map(|g| all.general = g)
        } else {
            serde_json::from_slice::<Device>(&b).map(|d| {
                // Not a copy somebody made, say.
                if file_of(d.mac) == name {
                    all.devices.push(d);
                }
            })
        };
        if read.is_err() {
            all.bad += 1;
            if aside {
                eprintln!(
                    "hushwatch-engine: cannot understand {}, putting it aside",
                    p.display()
                );
                std::fs::rename(&p, p.with_extension("bad")).map_err(|e| says(&p, e))?;
            }
        }
    }
    Ok(all)
}

/// The orders that wait, oldest first.
fn waiting(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut all = Vec::new();
    for f in std::fs::read_dir(dir)? {
        let f = f?;
        let p = f.path();
        match p.extension().and_then(|e| e.to_str()) {
            Some("order") => all.push(p),
            Some("answer" | "new") => {
                let old = f.metadata().and_then(|m| m.modified());
                if old.is_ok_and(|t| t.elapsed().is_ok_and(|a| a > STALE)) {
                    let _ = remove(&p);
                }
            }
            _ => {}
        }
    }
    all.sort();
    all.truncate(ORDERS);
    Ok(all)
}

fn read_order(p: &Path) -> Result<Order, String> {
    if std::fs::metadata(p).map_err(|e| says(p, e))?.len() > MAX_ORDER {
        return Err("the order is too long".into());
    }
    let b = std::fs::read(p).map_err(|e| says(p, e))?;
    serde_json::from_slice(&b).map_err(|e| format!("this is no order: {e}"))
}

impl Book {
    /// Opens the folder `devices` in `state`. `internal` are the networks that
    /// count as inside.
    pub fn open(
        state: &Path,
        set: Settings,
        internal: Vec<IpNet>,
        now: Instant,
    ) -> Result<Book, String> {
        let dir = folder(state);
        std::fs::create_dir_all(dir.join("orders")).map_err(|e| says(&dir, e))?;
        // An order may be under way.
        let end = Instant::now() + WAIT;
        let lock = loop {
            match try_lock(&dir)? {
                Some(l) => break l,
                None if Instant::now() >= end => {
                    return Err(says(&dir, "is in use by another engine"));
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        Book::with(dir, lock, set, internal, now)
    }

    fn with(
        dir: PathBuf,
        lock: File,
        set: Settings,
        internal: Vec<IpNet>,
        now: Instant,
    ) -> Result<Book, String> {
        let files = read_all(&dir, true)?;
        let mut r = Register::new(set, internal, now);
        r.unreadable_files = files.bad;
        r.load(files.general, files.devices);
        Ok(Book {
            dir,
            register: Mutex::new(r),
            asked: Mutex::default(),
            _lock: lock,
        })
    }

    pub fn register(&self) -> MutexGuard<'_, Register> {
        self.register.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn asked(&self) -> MutexGuard<'_, Asked> {
        self.asked.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Takes an order, to be carried out the next time [`Book::work`] is called.
    pub fn ask(&self, r: Request) {
        let mut a = self.asked();
        let known = a.waiting.iter().any(|x| x.id == r.id) || a.done.iter().any(|x| x.id == r.id);
        if !known && a.waiting.len() < ORDERS {
            a.waiting.push_back(r);
        }
    }

    /// The orders that were carried out, with the outcome on the disk, and
    /// whether others wait.
    pub fn done(&self) -> (Vec<Done>, bool) {
        let a = self.asked();
        (a.done.clone(), !a.waiting.is_empty())
    }

    /// Whoever gave these orders knows now.
    pub fn told(&self, these: &[Done]) {
        self.asked().done.retain(|d| !these.contains(d));
    }

    /// See [`Register::see`].
    pub fn see(&self, line: (&str, u64), e: &Event, wall: i64, now: Instant) {
        self.register().see(line, e, wall, now);
    }

    pub fn last_line(&self, input: &str) -> u64 {
        self.register().last_line(input)
    }

    pub fn status(&self) -> Value {
        self.register().status()
    }

    /// Lets time go by, carries out orders and saves what is due; `all` is for
    /// the end. `round` is when the reader last began to go through its inputs.
    pub fn work(&self, round: Instant, wall: i64, now: Instant, all: bool) {
        let orders = waiting(&self.dir.join("orders")).unwrap_or_default();
        let asked: Vec<Request> = self.asked().waiting.iter().cloned().collect();
        let mut answers = Vec::new();
        let mut done = Vec::new();
        let mut r = self.register();
        r.tick(round, wall, now);
        for p in orders {
            let id = p.file_stem().unwrap_or_default().to_string_lossy();
            let what = read_order(&p).and_then(|o| obey(&mut r, &o, &id, COMMAND, wall, now));
            answers.push((p, what));
        }
        for q in &asked {
            let what = obey(&mut r, &q.order, &q.id, &q.by, wall, now);
            done.push(Done {
                id: q.id.clone(),
                done: what.is_ok(),
                text: what.unwrap_or_else(|e| e),
            });
        }
        // Everything, so that no old line can bring back what is deleted.
        let due = collect(&mut r, now, all || !answers.is_empty() || !done.is_empty());
        drop(r);
        // Without the lock: the disk may be slow.
        let failed = self.write(due);
        written(&mut self.register(), &failed);
        // Otherwise the orders stay, and are carried out again.
        if failed.is_empty() {
            for (p, done) in answers {
                if let Err(e) = answer(&p, done) {
                    eprintln!("hushwatch-engine: cannot answer {}: {e}", p.display());
                }
            }
            let mut a = self.asked();
            a.waiting.retain(|q| !done.iter().any(|d| d.id == q.id));
            a.done.append(&mut done);
        }
    }

    /// Returns the names of files that could not be written or removed.
    fn write(&self, due: Due) -> Vec<String> {
        let mut failed = Vec::new();
        let nothing = due.files.is_empty() && due.remove.is_empty();
        let mut done = |name: &str, r: io::Result<()>| {
            if let Err(e) = r {
                eprintln!("hushwatch-engine: cannot save the record of devices ({name}): {e}");
                failed.push(name.to_string());
            }
        };
        // First, because a device that is back has the same file again.
        for m in due.remove {
            let name = file_of(m);
            for end in ["json", "bad", "json.new"] {
                done(&name, remove(&self.dir.join(format!("{name}.{end}"))));
            }
        }
        for (name, bytes) in due.files {
            done(
                &name,
                write_whole(&self.dir, &format!("{name}.json"), &bytes),
            );
        }
        // So that the names last too. Not every system can do it.
        if !nothing && let Ok(d) = File::open(&self.dir) {
            let _ = d.sync_all();
        }
        failed
    }

    /// Whether everything that was taken in up to `t` is in the files. If not,
    /// it will be written next.
    pub fn saved_up_to(&self, t: Instant) -> bool {
        let mut r = self.register();
        let open = r.general.unsaved_since(t) || r.devices.values().any(|d| d.unsaved_since(t));
        if open {
            r.hurry = r.hurry.max(Some(t));
        }
        !open
    }
}

/// Carries out an order, and notes who gave it. What fails for want of the device
/// changes nothing; a deletion is noted all the same, because the engine may have
/// been stopped between deleting and noting.
fn obey(
    r: &mut Register,
    o: &Order,
    id: &str,
    by: &str,
    wall: i64,
    now: Instant,
) -> Result<String, String> {
    let id = clean(id, 64);
    if r.did(&id) {
        return Ok("this was done already".into());
    }
    let (what, mac, done) = match o {
        Order::Confirm { mac, name } => {
            let what = name.as_ref().map_or(What::Confirmed, |_| What::Named);
            (what, *mac, r.confirm(*mac, name.as_deref(), wall, now))
        }
        Order::Delete { mac } => {
            let done = r.delete(*mac, now);
            let what = done.as_ref().map_or(What::Missing, |_| What::Deleted);
            (what, *mac, done)
        }
    };
    if done.is_ok() || what == What::Missing {
        let by = clean(by, 64);
        // Without the address: this log cannot be made to forget.
        eprintln!("hushwatch-engine: record of devices: one {what:?} by {by}");
        let c = Change {
            at: wall,
            by,
            what,
            mac: Some(mac),
            id,
        };
        r.note(c, now);
    }
    done
}

/// What is to be written.
struct Due {
    files: Vec<(String, Vec<u8>)>,
    remove: Vec<Mac>,
}

fn collect(r: &mut Register, now: Instant, all: bool) -> Due {
    let mut due = Due {
        files: vec![],
        remove: std::mem::take(&mut r.remove).into_iter().collect(),
    };
    let hurry = r.hurry;
    let watched = r.watched;
    let pressed = |t: Instant| hurry.is_some_and(|h| t <= h);
    let old = |t: Instant| all || pressed(t) || now.saturating_duration_since(t) >= SAVE;
    let mut left = false;
    for (m, d) in &mut r.devices {
        let Some(t) = d.unsaved.filter(|t| old(*t)) else {
            continue;
        };
        if due.files.len() >= AT_ONCE && !all {
            left |= pressed(t);
            continue;
        }
        d.it.watched = watched;
        // Nothing in it can fail to be written as JSON.
        if let Ok(b) = serde_json::to_vec(&d.it) {
            d.writing = d.unsaved.take();
            due.files.push((file_of(*m), b));
        }
    }
    // The clock is in it, so it is written now and then in any case.
    let g = &mut r.general;
    let behind = watched - g.it.watched >= SAVE.as_secs() as i64 * SECOND;
    if all || behind || g.unsaved.is_some_and(old) {
        g.it.watched = watched;
        if let Ok(b) = serde_json::to_vec(&g.it) {
            g.writing = g.unsaved.take();
            due.files.push((GENERAL.into(), b));
        }
    }
    if !left {
        r.hurry = None;
    }
    due
}

/// Takes note of what became of the files.
fn written(r: &mut Register, failed: &[String]) {
    r.save_errors += failed.len() as u64;
    let again = |name: &str| failed.iter().any(|f| f == name);
    // The older of the two is the one that was being written.
    let g = &mut r.general;
    let since = g.writing.take();
    if again(GENERAL) {
        g.unsaved = since.or(g.unsaved);
    }
    for (m, d) in &mut r.devices {
        let since = d.writing.take();
        if since.is_some() && again(&file_of(*m)) {
            d.unsaved = since;
        }
    }
    // Files that could not be removed, of devices that are not back.
    for f in failed.iter().filter(|f| *f != GENERAL) {
        let byte = |i: usize| u8::from_str_radix(f.get(2 * i..2 * i + 2)?, 16).ok();
        let mac: Vec<u8> = (0..6).filter_map(byte).collect();
        if let Ok(m) = <[u8; 6]>::try_from(mac)
            && !r.devices.contains_key(&Mac(m))
        {
            r.remove.insert(Mac(m));
        }
    }
}

fn answer(order: &Path, done: Result<String, String>) -> io::Result<()> {
    let a = Answer {
        done: done.is_ok(),
        text: done.unwrap_or_else(|e| e),
    };
    let dir = order.parent().unwrap_or(Path::new("."));
    let name = order.with_extension("answer");
    let name = name.file_name().and_then(|n| n.to_str()).unwrap_or("x");
    write_whole(dir, name, json!(a).to_string().as_bytes())?;
    remove(order)
}

/// Gives an order and waits until it is carried out, by the engine that runs or
/// here if there is none. Returns what became of it.
pub fn carry_out(
    state: &Path,
    set: &Settings,
    internal: &[IpNet],
    order: &Order,
) -> Result<String, String> {
    let dir = folder(state);
    let orders = dir.join("orders");
    std::fs::create_dir_all(&orders).map_err(|e| says(&orders, e))?;
    let id = format!("{:020}-{}", now_micros(), std::process::id());
    write_whole(
        &orders,
        &format!("{id}.order"),
        json!(order).to_string().as_bytes(),
    )
    .map_err(|e| says(&orders, e))?;
    let reply = orders.join(format!("{id}.answer"));
    let end = Instant::now() + ANSWER;
    loop {
        if let Ok(b) = std::fs::read(&reply) {
            let _ = remove(&reply);
            let a: Answer = serde_json::from_slice(&b).map_err(|e| says(&reply, e))?;
            return if a.done { Ok(a.text) } else { Err(a.text) };
        }
        if Instant::now() >= end {
            return Err(
                "nobody has answered; the order stays and is carried out when the engine gets to it"
                    .into(),
            );
        }
        match try_lock(&dir)? {
            Some(lock) => {
                let now = Instant::now();
                let b = Book::with(dir.clone(), lock, set.clone(), internal.to_vec(), now)?;
                b.work(now, now_micros(), now, true);
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}
