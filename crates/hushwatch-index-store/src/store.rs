//! All indices together: names and aliases, templates, writes, and the
//! background work that makes writes searchable, keeps the log short and
//! deletes old days.

use crate::error::{Error, Result};
use crate::index::{
    Condition, Idx, Meta, Tuning, dir_bytes, flat_settings, parse_duration, readable,
};
use crate::mapping::{Mapping, Parsed, bool_of, deep_merge, depth, glob};
use crate::pipeline::{self, Outcome, Pipeline};
use crate::query::{self, Q};
use crate::search::Target;
use crate::shares::Limits;
use crate::templates;
use crate::wal::{Record, Wal, write_durable};
use jiff::Timestamp;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Config {
    pub dir: PathBuf,
    pub threads: usize,
    pub thread_bytes: usize,
    /// Keep the words of every value for searches that name no field.
    pub all: bool,
    /// Different message templates kept in one index of alerts; 0 switches
    /// templates off. More than this is dropped and counted.
    pub max_templates: usize,
    /// Sources with a share of that of their own ([`crate::shares`]); all
    /// further ones have a common one. 0 for one limit for all.
    pub max_template_sources: usize,
    /// Days that dated indices are kept; 0 keeps them for ever.
    pub keep_days: u32,
    /// Most disk the store may use; 0 for no limit.
    pub max_bytes: u64,
    /// Refuse writes when the disk has less than this left.
    pub min_free: u64,
    /// Writes waiting to become searchable before new ones must wait.
    pub max_queued: u64,
    /// How often a restart point is made, and the log size that forces one.
    pub hard_every: Duration,
    pub hard_bytes: u64,
    /// Largest document, in bytes, after its pipeline or update.
    pub max_doc: usize,
    /// How long to wait for another server to let go of the data folder.
    pub lock_wait: Duration,
}

impl Config {
    pub fn new(dir: impl Into<PathBuf>) -> Config {
        Config {
            dir: dir.into(),
            threads: 2,
            thread_bytes: 64 << 20,
            all: true,
            max_templates: 20_000,
            max_template_sources: 64,
            keep_days: 14,
            max_bytes: 20 << 30,
            min_free: 5 << 30,
            max_queued: 512 << 20,
            hard_every: Duration::from_secs(60),
            hard_bytes: 512 << 20,
            max_doc: 100 << 20,
            lock_wait: Duration::from_secs(30),
        }
    }
}

/// What is kept besides the indices.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Catalog {
    pub uuid: String,
    /// `_template`.
    pub templates: BTreeMap<String, Value>,
    /// `_index_template`.
    pub index_templates: BTreeMap<String, Value>,
    #[serde(default)]
    pub components: BTreeMap<String, Value>,
    pub pipelines: BTreeMap<String, Value>,
    #[serde(default)]
    pub settings: Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Index,
    Create,
    Update,
    Delete,
}

impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Action::Index => "index",
            Action::Create => "create",
            Action::Update => "update",
            Action::Delete => "delete",
        }
    }
}

/// One line pair of a bulk request.
#[derive(Clone, Debug)]
pub struct Op {
    pub action: Action,
    pub index: String,
    pub id: Option<String>,
    pub pipeline: Option<String>,
    pub cond: Condition,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Done {
    pub action: Action,
    pub index: String,
    pub id: Option<String>,
    pub result: std::result::Result<Applied, Error>,
}

#[derive(Clone, Debug)]
pub struct Applied {
    pub what: &'static str,
    pub status: u16,
    pub seq: u64,
    pub version: i64,
    /// The document after an update.
    pub source: Option<Arc<Vec<u8>>>,
}

#[derive(Default)]
pub struct Counters {
    pub indexed: AtomicU64,
    pub deleted: AtomicU64,
    /// Refused with an error.
    pub refused: AtomicU64,
    /// Dropped by an ingest pipeline.
    pub dropped: AtomicU64,
    /// Values kept but not searchable because they did not fit the mapping.
    pub ignored: AtomicU64,
    pub expired: AtomicU64,
}

/// What could not be used when the store was opened. It is all kept on disk
/// for repair, and shown in the statistics until someone deals with it.
#[derive(Clone, Debug, Default)]
pub struct Quarantine {
    /// Folders of indices that could not be opened, and why.
    pub indices: Vec<(String, String)>,
    /// Logged writes in `quarantine/records.ndjson`.
    pub records: u64,
    /// Bytes of log tails in `quarantine/`.
    pub tail_bytes: u64,
}

impl Quarantine {
    pub fn is_empty(&self) -> bool {
        self.indices.is_empty() && self.records == 0 && self.tail_bytes == 0
    }
}

/// Deepest document that is stored. The parser stops at 128; the rest is
/// room for what gets wrapped around a document.
const MAX_DOC_DEPTH: usize = 100;

pub struct Store {
    pub cfg: Config,
    wal: Arc<Wal>,
    indices: RwLock<BTreeMap<String, Arc<Idx>>>,
    catalog: RwLock<Catalog>,
    pipelines: RwLock<HashMap<String, Arc<Pipeline>>>,
    /// Held while indices are created or removed.
    changing: Mutex<()>,
    pub counters: Counters,
    pub quarantine: Quarantine,
    low_disk: AtomicBool,
    stop: AtomicBool,
    next_id: AtomicU64,
    id_salt: u64,
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    /// The locked file that keeps other servers out, until the store closes.
    lock: Mutex<Option<fs::File>>,
}

/// Locks the data folder: two servers would both write its log. The system
/// frees the lock when a process ends, however it ends.
fn lock_folder(dir: &Path, wait: Duration) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))?;
    let start = std::time::Instant::now();
    let mut told = false;
    loop {
        match fs4::FileExt::try_lock(&file) {
            Ok(()) => return Ok(file),
            Err(fs4::TryLockError::Error(e)) => return Err(e.into()),
            Err(fs4::TryLockError::WouldBlock) if start.elapsed() >= wait => {
                return Err(Error::internal(format!(
                    "the data folder {} is in use by another server",
                    dir.display()
                )));
            }
            Err(fs4::TryLockError::WouldBlock) => {
                if !told {
                    log("the data folder is in use by another server; waiting for it to stop");
                    told = true;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Logged writes that could not be applied, one JSON object a line.
struct Aside {
    dir: PathBuf,
    /// Log numbers already in the file: a crash before the log is shortened
    /// brings the same records again.
    seen: std::collections::HashSet<u64>,
    file: Option<fs::File>,
}

impl Aside {
    fn open(dir: &Path) -> Result<Aside> {
        let old = match fs::read(dir.join("records.ndjson")) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e.into()),
        };
        if old.last().is_some_and(|b| *b != b'\n') {
            // A crash cut the last line short; its record is still in the log.
            let whole = old.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            write_durable(&dir.join("records.ndjson"), &old[..whole])?;
        }
        let seen = old
            .split(|b| *b == b'\n')
            .filter_map(|l| serde_json::from_slice::<Value>(l).ok()?["lsn"].as_u64())
            .collect();
        Ok(Aside {
            dir: dir.to_path_buf(),
            seen,
            file: None,
        })
    }

    fn put(&mut self, r: &Record, why: &str) -> Result<()> {
        use std::io::Write;
        if !self.seen.insert(r.lsn) {
            return Ok(());
        }
        log(&format!("logged write {} is set aside: {why}", r.lsn));
        let mut f = match self.file.take() {
            Some(f) => f,
            None => {
                fs::create_dir_all(&self.dir)?;
                let mut o = fs::OpenOptions::new();
                o.create(true)
                    .append(true)
                    .open(self.dir.join("records.ndjson"))?
            }
        };
        // As text, not as JSON: it may be JSON that cannot be read.
        let src = r.source.as_deref().map(String::from_utf8_lossy);
        let line = json!({"lsn": r.lsn, "index": r.index, "id": r.id, "seq": r.seq,
            "version": r.version, "why": why, "source": src});
        f.write_all(format!("{line}\n").as_bytes())?;
        self.file = Some(f);
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if let Some(f) = self.file.take() {
            f.sync_all()?;
            crate::platform::sync_dir(&self.dir)?;
        }
        Ok(())
    }

    fn tail_bytes(&self) -> Result<u64> {
        let l = match fs::read_dir(&self.dir) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut n = 0;
        for e in l {
            let e = e?;
            if e.file_name().to_string_lossy().starts_with("tail-") {
                n += e.metadata()?.len();
            }
        }
        Ok(n)
    }
}

pub fn now_ms() -> i64 {
    Timestamp::now().as_millisecond()
}

fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}

fn random() -> u64 {
    // Keyed from the system's random source, freshly for each call.
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

const URL64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64(b: &[u8]) -> String {
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = c.iter().fold(0u32, |a, x| a << 8 | u32::from(*x)) << (8 * (3 - c.len()));
        for i in 0..=c.len() {
            out.push(URL64[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

fn uuid() -> String {
    base64(&[random().to_be_bytes(), random().to_be_bytes()].concat())
}

/// How index names in a request are treated.
#[derive(Clone, Copy, Debug)]
pub struct Lookup {
    pub ignore_unavailable: bool,
    pub allow_no_indices: bool,
    /// Also find indices whose own name starts with a dot. They hold the
    /// data of programs, such as the dashboard's.
    pub system: bool,
}

impl Default for Lookup {
    fn default() -> Self {
        Lookup {
            ignore_unavailable: false,
            allow_no_indices: true,
            system: true,
        }
    }
}

struct Ready {
    index: String,
    id: Option<String>,
    value: Value,
    source: Arc<Vec<u8>>,
    parsed: Option<(Arc<Mapping>, Parsed)>,
}

impl Store {
    pub fn open(cfg: Config) -> Result<Arc<Store>> {
        fs::create_dir_all(cfg.dir.join("indices"))?;
        let lock = lock_folder(&cfg.dir, cfg.lock_wait)?;
        let path = cfg.dir.join("catalog.json");
        let mut catalog: Catalog = match fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| Error::internal(format!("catalog.json: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Catalog::default(),
            Err(e) => return Err(e.into()),
        };
        if catalog.uuid.is_empty() {
            catalog.uuid = uuid();
            write_durable(
                &path,
                &serde_json::to_vec(&catalog).map_err(Error::internal)?,
            )?;
        }
        let tuning = Tuning {
            threads: cfg.threads.max(1),
            thread_bytes: cfg.thread_bytes,
            all: cfg.all,
            templates: Limits::new(cfg.max_templates, cfg.max_template_sources),
        };
        let mut quarantine = Quarantine::default();
        let mut dirs = Vec::new();
        for e in fs::read_dir(cfg.dir.join("indices"))? {
            let p = e?.path();
            let meta = match fs::read(p.join("index.json")) {
                // A removal or creation that did not finish.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::remove_dir_all(&p)?;
                    continue;
                }
                Err(e) => Err(Error::from(e)),
                Ok(b) => serde_json::from_slice::<Meta>(&b).map_err(Error::internal),
            };
            dirs.push((p, meta));
        }
        let tried: Vec<(PathBuf, Result<Idx>)> = dirs
            .into_par_iter()
            .map(|(p, m)| {
                let i = m.and_then(|m| Idx::open(&p, m, tuning));
                (p, i)
            })
            .collect();
        let mut opened: Vec<Arc<Idx>> = Vec::new();
        for (p, i) in tried {
            let i = i.and_then(|i| {
                if opened.iter().any(|o| o.name() == i.name()) {
                    return Err(Error::internal("another index has the same name"));
                }
                Ok(i)
            });
            match i {
                Ok(i) => opened.push(Arc::new(i)),
                Err(e) => {
                    let dir = p.file_name().unwrap_or_default().to_string_lossy();
                    log(&format!("index {dir} is left out: {}", e.reason));
                    quarantine.indices.push((dir.into_owned(), e.reason));
                }
            }
        }
        // Before the log is replayed, because that fills the shares.
        for i in &opened {
            follow(i, &opened);
        }
        let by_uuid: HashMap<String, Arc<Idx>> =
            opened.iter().map(|i| (i.uuid.clone(), i.clone())).collect();
        let left_out: Vec<String> = quarantine.indices.iter().map(|q| q.0.clone()).collect();
        // The log's numbers must go on from what the indices hold, or a
        // later restart would take new records for old ones.
        let floor = opened.iter().map(|i| i.log_position()).max().unwrap_or(0);
        let mut aside = Aside::open(&cfg.dir.join("quarantine"))?;
        let tails = aside.dir.clone();
        let wal = Wal::open(
            &cfg.dir.join("log"),
            64 << 20,
            floor,
            |r| match by_uuid.get(&r.index) {
                Some(i) => {
                    let copy = r.clone();
                    i.replay(r).or_else(|e| aside.put(&copy, &e.reason))
                }
                // The log is shortened later, so these are kept elsewhere.
                None if left_out.contains(&r.index) => {
                    aside.put(&r, "its index could not be opened")
                }
                // The index was deleted.
                None => Ok(()),
            },
            |name, bytes| {
                fs::create_dir_all(&tails)?;
                Ok(write_durable(
                    &tails.join(format!("tail-{name}.bin")),
                    bytes,
                )?)
            },
        )?;
        aside.finish()?;
        quarantine.records = aside.seen.len() as u64;
        quarantine.tail_bytes = aside.tail_bytes()?;
        if !quarantine.is_empty() {
            log(&format!(
                "set aside in the data folder: {} indices, {} logged writes, {} bytes cut off the log",
                quarantine.indices.len(),
                quarantine.records,
                quarantine.tail_bytes
            ));
        }
        opened.par_iter().try_for_each(|i| i.refresh())?;
        let pipelines = catalog
            .pipelines
            .iter()
            .map(|(k, v)| Ok((k.clone(), Arc::new(pipeline::parse(v)?))))
            .collect::<Result<_>>()?;
        let store = Arc::new(Store {
            cfg,
            wal,
            indices: RwLock::new(opened.into_iter().map(|i| (i.name(), i)).collect()),
            catalog: RwLock::new(catalog),
            pipelines: RwLock::new(pipelines),
            changing: Mutex::new(()),
            counters: Counters::default(),
            quarantine,
            low_disk: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            next_id: AtomicU64::new(0),
            id_salt: random(),
            threads: Mutex::new(vec![]),
            lock: Mutex::new(Some(lock)),
        });
        store.check_disk();
        for (name, f) in [
            ("refresh", Store::refresher as fn(&Store)),
            ("upkeep", Store::upkeep),
        ] {
            let s = store.clone();
            let h = std::thread::Builder::new()
                .name(name.into())
                .spawn(move || f(&s))?;
            store
                .threads
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(h);
        }
        Ok(store)
    }

    /// Makes a restart point and ends the background threads.
    pub fn close(&self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        for h in std::mem::take(&mut *self.threads.lock().unwrap_or_else(|e| e.into_inner())) {
            let _ = h.join();
        }
        self.harden()?;
        self.wal.stop();
        // Last: the next server may start from here on.
        drop(self.lock.lock().unwrap_or_else(|e| e.into_inner()).take());
        Ok(())
    }

    // ---- background ----

    fn refresher(&self) {
        while !self.stop.load(Ordering::Acquire) {
            let due: Vec<Arc<Idx>> = self
                .all()
                .into_iter()
                .filter(|i| i.needs_refresh((self.cfg.max_queued / 4) as usize))
                .collect();
            for group in due.chunks(4) {
                std::thread::scope(|s| {
                    for i in group {
                        s.spawn(|| {
                            if let Err(e) = i.refresh() {
                                log(&format!("commit of [{}] failed: {}", i.name(), e.reason));
                            }
                        });
                    }
                });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn upkeep(&self) {
        let mut hardened = Instant::now();
        let mut swept = Instant::now();
        while !self.stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(500));
            if hardened.elapsed() >= self.cfg.hard_every || self.wal.stats().0 > self.cfg.hard_bytes
            {
                if let Err(e) = self.harden() {
                    log(&format!("restart point failed: {}", e.reason));
                }
                for i in self.all() {
                    if let Err(e) = i.tidy(Duration::from_secs(300)) {
                        log(&format!(
                            "closing the writer of [{}] failed: {}",
                            i.name(),
                            e.reason
                        ));
                    }
                }
                hardened = Instant::now();
            }
            if swept.elapsed() >= Duration::from_secs(30) {
                self.check_disk();
                match self.expire(now_ms()) {
                    Ok(v) if !v.is_empty() => log(&format!("retention removed {}", v.join(", "))),
                    Err(e) => log(&format!("retention failed: {}", e.reason)),
                    _ => {}
                }
                swept = Instant::now();
            }
        }
    }

    /// Makes every index's documents part of its restart point, then drops
    /// the log records no index needs.
    pub fn harden(&self) -> Result<()> {
        self.wal.sync(self.wal.last_lsn())?;
        for i in self.all() {
            if i.log_needed_after() != u64::MAX {
                i.harden()?;
            }
        }
        let need = self
            .all()
            .iter()
            .map(|i| i.log_needed_after())
            .min()
            .unwrap_or(u64::MAX);
        self.wal.trim(need)
    }

    fn check_disk(&self) {
        if let Ok(free) = fs4::available_space(&self.cfg.dir) {
            let low = free < self.cfg.min_free;
            if low != self.low_disk.swap(low, Ordering::Relaxed) {
                log(if low {
                    "the disk is nearly full: writes are refused"
                } else {
                    "the disk has room again: writes are accepted"
                });
            }
        }
    }

    pub fn low_disk(&self) -> bool {
        self.low_disk.load(Ordering::Relaxed)
    }

    /// Removes dated indices that are too old, then the oldest until the
    /// store fits its limit. Today's always stay.
    ///
    /// The date in a name comes from an event, so it can be any date. One
    /// that lies ahead is not believed: such an index is as old as the day
    /// it was made, and the size limit may remove it at any time.
    pub fn expire(&self, now: i64) -> Result<Vec<String>> {
        const DAY: i64 = 86_400_000;
        let mut dated: Vec<(i64, String)> = Vec::new();
        let mut ahead = BTreeSet::new();
        for i in self.all() {
            let name = i.name().to_string();
            let Some(mut end) = index_day(&name) else {
                continue;
            };
            // A day is over at another time in another time zone, and weeks
            // are not counted the same way everywhere.
            let slack = if name.ends_with('w') { 14 } else { 2 };
            if end > now + slack * DAY {
                end = end.min((i.with_meta(|m| m.created_ms).div_euclid(DAY) + 1) * DAY);
                ahead.insert(name.clone());
            }
            dated.push((end, name));
        }
        dated.sort();
        let mut gone = Vec::new();
        if self.cfg.keep_days > 0 {
            let oldest = now - i64::from(self.cfg.keep_days) * 86_400_000;
            for (end, n) in &dated {
                if *end <= oldest {
                    self.delete_index(n)?;
                    gone.push(n.clone());
                }
            }
        }
        dated.retain(|(_, n)| !gone.contains(n));
        if self.cfg.max_bytes > 0 {
            let mut used = self.disk_bytes();
            for (end, n) in &dated {
                if used <= self.cfg.max_bytes {
                    break;
                }
                if *end > now && !ahead.contains(n) {
                    continue;
                }
                let size = self.index(n).map_or(0, |i| i.disk_bytes());
                self.delete_index(n)?;
                used = used.saturating_sub(size);
                gone.push(n.clone());
            }
        }
        self.counters
            .expired
            .fetch_add(gone.len() as u64, Ordering::Relaxed);
        Ok(gone)
    }

    // ---- indices ----

    pub fn all(&self) -> Vec<Arc<Idx>> {
        read(&self.indices).values().cloned().collect()
    }

    pub fn names(&self) -> Vec<String> {
        read(&self.indices).keys().cloned().collect()
    }

    pub fn index(&self, name: &str) -> Option<Arc<Idx>> {
        read(&self.indices).get(name).cloned()
    }

    pub fn disk_bytes(&self) -> u64 {
        dir_bytes(&self.cfg.dir)
    }

    pub fn log_stats(&self) -> (u64, u64) {
        self.wal.stats()
    }

    pub fn log_failed(&self) -> Option<String> {
        self.wal.failed()
    }

    pub fn catalog(&self) -> Catalog {
        read(&self.catalog).clone()
    }

    pub fn uuid(&self) -> String {
        read(&self.catalog).uuid.clone()
    }

    /// Changes the catalog and makes the change durable.
    pub fn change_catalog<T>(&self, f: impl FnOnce(&mut Catalog) -> Result<T>) -> Result<T> {
        let mut c = self.catalog.write().unwrap_or_else(|e| e.into_inner());
        let mut new = c.clone();
        let r = f(&mut new)?;
        let data = serde_json::to_vec(&new).map_err(Error::internal)?;
        readable::<Catalog>(&data)?;
        write_durable(&self.cfg.dir.join("catalog.json"), &data)?;
        *c = new;
        Ok(r)
    }

    pub fn put_pipeline(&self, name: &str, v: Value) -> Result<()> {
        let p = Arc::new(pipeline::parse(&v)?);
        self.change_catalog(|c| {
            c.pipelines.insert(name.into(), v);
            Ok(())
        })?;
        self.pipelines
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.into(), p);
        Ok(())
    }

    pub fn delete_pipeline(&self, name: &str) -> Result<bool> {
        let had = self.change_catalog(|c| Ok(c.pipelines.remove(name).is_some()))?;
        self.pipelines
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        Ok(had)
    }

    /// Creates an index from the templates that match its name and `body`.
    pub fn create_index(&self, name: &str, body: &Value) -> Result<Arc<Idx>> {
        valid_name(name)?;
        let _g = self.changing.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = self.index(name) {
            return Err(Error {
                index: Some(name.into()),
                ..Error::new(
                    400,
                    "resource_already_exists_exception",
                    format!("index [{name}/{}] already exists", i.uuid),
                )
            });
        }
        if self
            .all()
            .iter()
            .any(|i| i.with_meta(|m| m.aliases.contains_key(name)))
        {
            return Err(Error::new(
                400,
                "invalid_index_name_exception",
                format!("Invalid index name [{name}], already exists as alias"),
            ));
        }
        if let Some(k) = body.as_object().and_then(|o| {
            o.keys()
                .find(|k| !["settings", "mappings", "aliases"].contains(&k.as_str()))
        }) {
            return Err(Error::parsing(format!(
                "unknown key [{k}] for create index"
            )));
        }
        let mut layers = self.layers(name);
        layers.push(body.clone());
        let mut settings = BTreeMap::new();
        let mut aliases = BTreeMap::new();
        settings.insert("index.number_of_shards".into(), json!("1"));
        settings.insert("index.number_of_replicas".into(), json!("0"));
        let mut mapping = Mapping::new(json!({}), usize::MAX)?;
        for l in &layers {
            settings.extend(flat_settings(&l["settings"]));
            for (k, v) in l["aliases"].as_object().into_iter().flatten() {
                aliases.insert(k.replace("{index}", name), v.clone());
            }
            if let Some(m) = l["mappings"].as_object() {
                // Old clients put a type name around the mapping.
                let m = match m.get("_doc") {
                    Some(d) if m.len() == 1 => d.clone(),
                    _ => Value::Object(m.clone()),
                };
                mapping.merge(&m)?;
            }
        }
        let meta = Meta {
            name: name.into(),
            uuid: uuid(),
            created_ms: now_ms(),
            settings,
            mapping: mapping.json,
            aliases,
        };
        let tuning = Tuning {
            threads: self.cfg.threads.max(1),
            thread_bytes: self.cfg.thread_bytes,
            all: self.cfg.all,
            templates: Limits::new(self.cfg.max_templates, self.cfg.max_template_sources),
        };
        let dir = self.cfg.dir.join("indices").join(&meta.uuid);
        let idx = Idx::open(&dir, meta, tuning)?;
        idx.change(|_, _| Ok(()))?;
        crate::platform::sync_dir(&self.cfg.dir.join("indices"))?;
        let idx = Arc::new(idx);
        follow(&idx, &self.all());
        self.indices
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.into(), idx.clone());
        Ok(idx)
    }

    /// Templates for a new index, weakest first. A composable template
    /// replaces all the older kind.
    fn layers(&self, name: &str) -> Vec<Value> {
        let c = read(&self.catalog);
        let fits = |t: &Value| match &t["index_patterns"] {
            Value::Array(a) => a.iter().filter_map(Value::as_str).any(|p| glob(p, name)),
            Value::String(p) => glob(p, name),
            _ => false,
        };
        let best = c
            .index_templates
            .values()
            .filter(|t| fits(t))
            .max_by_key(|t| t["priority"].as_i64().unwrap_or(0));
        if let Some(t) = best {
            let mut v: Vec<Value> = t["composed_of"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| Some(c.components.get(n.as_str()?)?["template"].clone()))
                .collect();
            v.push(t["template"].clone());
            return v;
        }
        let mut v: Vec<&Value> = c.templates.values().filter(|t| fits(t)).collect();
        v.sort_by_key(|t| t["order"].as_i64().unwrap_or(0));
        v.into_iter().cloned().collect()
    }

    pub fn delete_index(&self, name: &str) -> Result<()> {
        let _g = self.changing.lock().unwrap_or_else(|e| e.into_inner());
        let i = self
            .indices
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        i.ok_or_else(|| Error::index_not_found(name))?.remove()
    }

    /// The indices a name stands for: names, aliases, `*` patterns, a
    /// comma-separated list, and `-name` to leave some out.
    pub fn lookup(&self, expr: &str, how: Lookup) -> Result<Vec<(Arc<Idx>, Option<Value>)>> {
        let all: Vec<(String, Arc<Idx>, BTreeMap<String, Value>)> = self
            .all()
            .into_iter()
            .map(|i| i.with_meta(|m| (m.name.clone(), i.clone(), m.aliases.clone())))
            .filter(|(name, ..)| how.system || !name.starts_with('.'))
            .collect();
        let mut out: BTreeMap<String, (Arc<Idx>, Option<Value>)> = BTreeMap::new();
        let expr = if expr.is_empty() || expr == "_all" {
            "*"
        } else {
            expr
        };
        for (n, part) in expr
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .enumerate()
        {
            if let (true, Some(p)) = (n > 0, part.strip_prefix('-')) {
                out.retain(|k, _| !glob(p, k));
                continue;
            }
            if part.starts_with('<') {
                return Err(Error::unsupported("date math in index names"));
            }
            if part.contains(':') {
                // Another cluster; there are none.
                if part.contains('*') || how.ignore_unavailable {
                    continue;
                }
                return Err(Error::new(
                    404,
                    "no_such_remote_cluster_exception",
                    format!("no such remote cluster: [{part}]"),
                ));
            }
            let mut any = false;
            for (name, i, aliases) in &all {
                let alias = aliases.iter().find(|(a, _)| glob(part, a));
                if glob(part, name) {
                    out.insert(name.clone(), (i.clone(), None));
                    any = true;
                } else if let Some((_, def)) = alias {
                    let f = def.get("filter").cloned();
                    out.entry(name.clone()).or_insert((i.clone(), f));
                    any = true;
                }
            }
            if !any && !part.contains('*') && !how.ignore_unavailable {
                return Err(Error::index_not_found(part));
            }
        }
        if out.is_empty() && !how.allow_no_indices {
            return Err(Error::index_not_found(expr));
        }
        Ok(out.into_values().collect())
    }

    pub fn targets(&self, expr: &str, how: Lookup) -> Result<Vec<Target>> {
        self.lookup(expr, how)?
            .into_iter()
            .map(|(i, f)| Ok(Target::new(&i, f.as_ref().map(query::parse).transpose()?)))
            .collect()
    }

    /// The single index behind a name that is written to or read by id.
    pub fn single(&self, name: &str) -> Result<Arc<Idx>> {
        if let Some(i) = self.index(name) {
            return Ok(i);
        }
        let mut found = Vec::new();
        for i in self.all() {
            if let Some(d) = i.with_meta(|m| m.aliases.get(name).cloned()) {
                if d["is_write_index"] == true {
                    return Ok(i);
                }
                found.push(i.clone());
            }
        }
        match found.len() {
            1 => Ok(found.remove(0)),
            0 => Err(Error::index_not_found(name)),
            _ => Err(Error::illegal(format!(
                "no write index is defined for alias [{name}]. The write index may be explicitly disabled using is_write_index=false or the alias points to multiple indices without one being designated as a write index"
            ))),
        }
    }

    fn for_write(&self, name: &str) -> Result<Arc<Idx>> {
        match self.single(name) {
            Err(e) if e.kind == "index_not_found_exception" => {
                match self.create_index(name, &json!({})) {
                    // Another writer was first.
                    Err(e) if e.kind == "resource_already_exists_exception" => self.single(name),
                    r => r,
                }
            }
            r => r,
        }
    }

    // ---- documents ----

    fn new_id(&self) -> String {
        // Time first, so that ids made together are near each other.
        let n = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut b = now_ms().to_be_bytes()[2..].to_vec();
        b.extend((n as u32).to_be_bytes());
        b.extend(&(self.id_salt ^ (n >> 32)).to_be_bytes()[..5]);
        base64(&b)
    }

    fn log_write(
        &self,
        i: &Idx,
        id: &str,
        source: Option<&[u8]>,
        seq: u64,
        version: u64,
    ) -> Result<u64> {
        self.wal.append(Record {
            lsn: 0,
            index: i.uuid.clone(),
            id: id.into(),
            seq,
            version,
            source: source.map(<[u8]>::to_vec),
        })
    }

    /// Applies writes in order and returns when all of them are on disk.
    pub fn bulk(&self, ops: Vec<Op>) -> Vec<Done> {
        let refused = if let Some(e) = self.wal.failed() {
            Some(Error::internal(format!("the log cannot be written: {e}")))
        } else if self.low_disk() {
            Some(Error::new(
                429,
                "cluster_block_exception",
                "the disk is nearly full; writes are refused until there is room",
            ))
        } else {
            None
        };
        if let Some(e) = refused {
            self.counters
                .refused
                .fetch_add(ops.len() as u64, Ordering::Relaxed);
            return ops
                .into_iter()
                .map(|o| Done {
                    action: o.action,
                    index: o.index,
                    id: o.id,
                    result: Err(e.clone()),
                })
                .collect();
        }
        // Wait while too much is queued, so that memory stays bounded.
        while self
            .all()
            .iter()
            .map(|i| i.queued_bytes.load(Ordering::Relaxed))
            .sum::<u64>()
            > self.cfg.max_queued
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        let ready: Vec<(Op, Result<Option<Ready>>)> = if ops.len() < 8 {
            ops.into_iter().map(|o| self.ready(o)).collect()
        } else {
            ops.into_par_iter().map(|o| self.ready(o)).collect()
        };
        let mut last = 0;
        let mut out: Vec<Done> = ready
            .into_iter()
            .map(|(op, r)| {
                let mut done = Done {
                    action: op.action,
                    index: op.index.clone(),
                    id: op.id.clone(),
                    result: Err(Error::internal("not applied")),
                };
                done.result = r.and_then(|r| self.apply(&op, r, &mut done, &mut last));
                done
            })
            .collect();
        if let Err(e) = self.wal.sync(last) {
            for d in &mut out {
                d.result = Err(e.clone());
            }
        }
        for d in &out {
            let c = &self.counters;
            let n = match &d.result {
                Err(_) => &c.refused,
                Ok(a) if a.what == "dropped" => &c.dropped,
                Ok(_) if d.action == Action::Delete => &c.deleted,
                Ok(_) => &c.indexed,
            };
            n.fetch_add(1, Ordering::Relaxed);
        }
        out
    }

    /// The part of a write that needs no order: reading the JSON, the
    /// pipeline, and typing the values.
    fn ready(&self, op: Op) -> (Op, Result<Option<Ready>>) {
        if matches!(op.action, Action::Delete | Action::Update) {
            return (op, Ok(None));
        }
        let r = (|| {
            let value: Value = serde_json::from_slice(&op.body).map_err(|e| {
                Error::new(
                    400,
                    "mapper_parsing_exception",
                    format!("failed to parse: {e}"),
                )
            })?;
            if !value.is_object() {
                return Err(Error::new(
                    400,
                    "mapper_parsing_exception",
                    "failed to parse: the document is not an object",
                ));
            }
            let mut r = Ready {
                index: op.index.clone(),
                id: op.id.clone(),
                value,
                source: Arc::new(vec![]),
                parsed: None,
            };
            let name = op.pipeline.clone().filter(|p| p != "_none");
            if let Some(p) = name {
                let p = read(&self.pipelines).get(&p).cloned().ok_or_else(|| {
                    Error::illegal(format!("pipeline with id [{p}] does not exist"))
                })?;
                let mut d = pipeline::Doc {
                    index: r.index,
                    id: r.id,
                    source: r.value,
                };
                if p.run(&mut d)? == Outcome::Drop {
                    return Ok(None);
                }
                (r.index, r.id, r.value) = (d.index, d.id, d.source);
                r.source = Arc::new(serde_json::to_vec(&r.value).map_err(Error::internal)?);
            } else {
                r.source = Arc::new(op.body.clone());
            }
            self.storable(&r.value, &r.source)?;
            if let Ok(i) = self.single(&r.index) {
                let m = i.mapping();
                let mut p = m.parse(&r.value)?;
                p.template = i.tag(&r.value);
                r.parsed = Some((m, p));
            }
            Ok(Some(r))
        })();
        (op, r)
    }

    fn apply(&self, op: &Op, r: Option<Ready>, done: &mut Done, last: &mut u64) -> Result<Applied> {
        match op.action {
            Action::Delete => {
                let id = op
                    .id
                    .as_deref()
                    .ok_or_else(|| Error::illegal("an id must be provided for a delete"))?;
                let i = self.single(&op.index)?;
                done.index = i.name();
                let p = i.delete(id, op.cond, |s, v| self.log_write(&i, id, None, s, v))?;
                Ok(match p {
                    Some(p) => {
                        *last = p.lsn;
                        Applied {
                            what: "deleted",
                            status: 200,
                            seq: p.seq,
                            version: p.version as i64,
                            source: None,
                        }
                    }
                    None => Applied {
                        what: "not_found",
                        status: 404,
                        seq: i.next_seq().saturating_sub(1),
                        version: 1,
                        source: None,
                    },
                })
            }
            Action::Update => self.update(op, done, last),
            Action::Index | Action::Create => {
                let Some(r) = r else {
                    return Ok(Applied {
                        what: "dropped",
                        status: 200,
                        seq: 0,
                        version: -3,
                        source: None,
                    });
                };
                done.index = r.index.clone();
                let i = self.for_write(&r.index)?;
                done.index = i.name();
                let fresh = r.id.is_none();
                let id = r.id.unwrap_or_else(|| self.new_id());
                valid_id(&id)?;
                done.id = Some(id.clone());
                let cond = Condition {
                    create: op.action == Action::Create || op.cond.create,
                    ..op.cond
                };
                if let Some((_, p)) = &r.parsed {
                    self.counters
                        .ignored
                        .fetch_add(p.ignored.len() as u64, Ordering::Relaxed);
                }
                let src = r.source.clone();
                let p = i.put(&id, fresh, cond, r.source, &r.value, r.parsed, |s, v| {
                    self.log_write(&i, &id, Some(&src), s, v)
                })?;
                *last = p.lsn;
                Ok(Applied {
                    what: if p.existed { "updated" } else { "created" },
                    status: if p.existed { 200 } else { 201 },
                    seq: p.seq,
                    version: p.version as i64,
                    source: None,
                })
            }
        }
    }

    /// Checks a document in its final form, before it gets a place in the
    /// log: a restart must be able to take it back.
    fn storable(&self, v: &Value, source: &[u8]) -> Result<()> {
        if source.len() > self.cfg.max_doc {
            return Err(Error::new(
                413,
                "content_too_long_exception",
                format!(
                    "the document is too large to store: {} bytes, at most {}",
                    source.len(),
                    self.cfg.max_doc
                ),
            ));
        }
        if depth(v) > MAX_DOC_DEPTH {
            return Err(Error::new(
                400,
                "mapper_parsing_exception",
                format!("failed to parse: the document nests deeper than {MAX_DOC_DEPTH}"),
            ));
        }
        Ok(())
    }

    fn update(&self, op: &Op, done: &mut Done, last: &mut u64) -> Result<Applied> {
        let body: Value = serde_json::from_slice(&op.body)
            .map_err(|e| Error::parsing(format!("failed to parse: {e}")))?;
        let o = body
            .as_object()
            .ok_or_else(|| Error::parsing("an update must be an object"))?;
        let known = [
            "doc",
            "upsert",
            "doc_as_upsert",
            "detect_noop",
            "_source",
            "script",
            "scripted_upsert",
            "lang",
            "params",
        ];
        if let Some(k) = o.keys().find(|k| !known.contains(&k.as_str())) {
            return Err(Error::parsing(format!(
                "[UpdateRequest] unknown field [{k}]"
            )));
        }
        if o.contains_key("script") {
            return Err(Error::unsupported("[script] in an update"));
        }
        let id = op
            .id
            .as_deref()
            .ok_or_else(|| Error::illegal("an id must be provided for an update"))?;
        valid_id(id)?;
        let on = |k: &str, d| o.get(k).and_then(bool_of).unwrap_or(d);
        let doc = o.get("doc").cloned();
        let insert = if on("doc_as_upsert", false) {
            doc.clone()
        } else {
            o.get("upsert").cloned()
        };
        let i = match (self.single(&op.index), &insert) {
            (Err(e), Some(_)) if e.kind == "index_not_found_exception" => {
                self.for_write(&op.index)?
            }
            (r, _) => r?,
        };
        done.index = i.name();
        // Another writer may change the document between the read and the
        // write; then the write is refused and the update starts again.
        for _ in 0..20 {
            let cur = i.get(id)?;
            let (new, cond) = match &cur {
                Some(c) => {
                    if op.cond.if_seq.is_some_and(|s| s != c.seq) {
                        return Err(Error::new(
                            409,
                            "version_conflict_engine_exception",
                            format!(
                                "[{id}]: version conflict, required seqNo [{}], primary term [1]. current document has seqNo [{}] and primary term [1]",
                                op.cond.if_seq.unwrap_or(0),
                                c.seq
                            ),
                        ));
                    }
                    let old: Value = serde_json::from_slice(&c.source).map_err(Error::internal)?;
                    let mut new = old.clone();
                    deep_merge(
                        &mut new,
                        doc.clone()
                            .ok_or_else(|| Error::parsing("an update needs [doc]"))?,
                    );
                    if on("detect_noop", true) && new == old {
                        return Ok(Applied {
                            what: "noop",
                            status: 200,
                            seq: c.seq,
                            version: c.version as i64,
                            source: Some(c.source.clone()),
                        });
                    }
                    (
                        new,
                        Condition {
                            if_seq: Some(c.seq),
                            ..Condition::default()
                        },
                    )
                }
                None => match &insert {
                    Some(d) => (
                        d.clone(),
                        Condition {
                            create: true,
                            ..Condition::default()
                        },
                    ),
                    None => {
                        return Err(Error {
                            index: Some(i.name()),
                            ..Error::new(
                                404,
                                "document_missing_exception",
                                format!("[_doc][{id}]: document missing"),
                            )
                        });
                    }
                },
            };
            let src = Arc::new(serde_json::to_vec(&new).map_err(Error::internal)?);
            self.storable(&new, &src)?;
            let s2 = src.clone();
            match i.put(id, false, cond, src.clone(), &new, None, |s, v| {
                self.log_write(&i, id, Some(&s2), s, v)
            }) {
                Err(e) if e.status == 409 => {}
                Err(e) => return Err(e),
                Ok(p) => {
                    *last = p.lsn;
                    return Ok(Applied {
                        what: if cur.is_some() { "updated" } else { "created" },
                        status: if cur.is_some() { 200 } else { 201 },
                        seq: p.seq,
                        version: p.version as i64,
                        source: Some(src),
                    });
                }
            }
        }
        Err(Error::new(
            409,
            "version_conflict_engine_exception",
            format!("[{id}]: version conflict after 20 tries"),
        ))
    }

    /// Deletes every match, by its id.
    pub fn delete_matching(&self, expr: &str, how: Lookup, q: &Q) -> Result<u64> {
        for (i, _) in self.lookup(expr, how)? {
            i.refresh()?;
        }
        let targets = self.targets(expr, how)?;
        let ids = crate::search::ids(&targets, q, now_ms())?;
        let ops = ids
            .into_iter()
            .map(|(t, id)| Op {
                action: Action::Delete,
                index: targets[t].name.clone(),
                id: Some(id),
                pipeline: None,
                cond: Condition::default(),
                body: vec![],
            })
            .collect();
        let mut n = 0;
        for d in self.bulk(ops) {
            n += u64::from(d.result?.what == "deleted");
        }
        Ok(n)
    }

    /// Adds and removes aliases; checks all actions before the first change.
    pub fn alias_actions(&self, actions: &[Value]) -> Result<()> {
        let mut plan: Vec<(Arc<Idx>, String, Option<Value>)> = Vec::new();
        let mut drop = Vec::new();
        for a in actions {
            let (kind, b) = a
                .as_object()
                .filter(|o| o.len() == 1)
                .and_then(|o| o.iter().next())
                .ok_or_else(|| Error::parsing("an alias action has one key"))?;
            // An empty list of names must never come to mean every index.
            let names = |one: &str, many: &str| -> Result<Vec<String>> {
                let list = match (b.get(one), b.get(many)) {
                    (Some(v), None) | (None, Some(v)) => v,
                    (None, None) => {
                        return Err(Error::illegal(format!(
                            "[{kind}] needs one of [{one}] or [{many}]"
                        )));
                    }
                    _ => {
                        return Err(Error::illegal(format!(
                            "[{kind}] takes only one of [{one}] and [{many}]"
                        )));
                    }
                };
                let list = match list {
                    Value::Array(a) => &a[..],
                    v => std::slice::from_ref(v),
                };
                let text = |v: &Value| {
                    let s = v.as_str().filter(|s| !s.trim().is_empty())?;
                    Some(s.to_string())
                };
                let list: Option<Vec<String>> = list.iter().map(text).collect();
                list.filter(|l| !l.is_empty()).ok_or_else(|| {
                    Error::illegal(format!(
                        "[{one}] of [{kind}] must be a name or a list of names"
                    ))
                })
            };
            if kind == "remove_index" {
                // Deletes data, so only for indices called by their own name.
                for n in names("index", "indices")? {
                    if self.index(&n).is_none() {
                        return Err(Error::index_not_found(&n));
                    }
                    drop.push(n);
                }
                continue;
            }
            let strict = Lookup {
                system: true,
                ignore_unavailable: false,
                allow_no_indices: false,
            };
            for (i, _) in self.lookup(&names("index", "indices")?.join(","), strict)? {
                match kind.as_str() {
                    "add" => {
                        let mut def = Map::new();
                        for k in ["filter", "is_write_index", "is_hidden"] {
                            if let Some(v) = b.get(k) {
                                def.insert(k.into(), v.clone());
                            }
                        }
                        if let Some(f) = def.get("filter") {
                            query::parse(f)?;
                        }
                        for alias in names("alias", "aliases")? {
                            valid_name(&alias)?;
                            if self.index(&alias).is_some() {
                                return Err(Error::new(
                                    400,
                                    "invalid_alias_name_exception",
                                    format!(
                                        "Invalid alias name [{alias}]: an index or data stream exists with the same name as the alias"
                                    ),
                                ));
                            }
                            plan.push((i.clone(), alias, Some(Value::Object(def.clone()))));
                        }
                    }
                    "remove" => plan.extend(
                        names("alias", "aliases")?
                            .into_iter()
                            .map(|a| (i.clone(), a, None)),
                    ),
                    k => return Err(Error::unsupported(format!("alias action [{k}]"))),
                }
            }
        }
        for (i, alias, def) in plan {
            i.change(|m, _| {
                match def {
                    Some(d) => {
                        m.aliases.insert(alias, d);
                    }
                    None => m.aliases.retain(|a, _| !glob(&alias, a)),
                }
                Ok(())
            })?;
        }
        drop.iter().try_for_each(|n| self.delete_index(n))
    }

    pub fn put_settings(&self, expr: &str, how: Lookup, body: &Value) -> Result<()> {
        let flat = flat_settings(body.get("settings").unwrap_or(body));
        if let Some(Value::String(s)) = flat.get("index.refresh_interval")
            && !s.starts_with('-')
            && parse_duration(s).is_none()
        {
            return Err(Error::illegal(format!(
                "failed to parse setting [index.refresh_interval] with value [{s}]"
            )));
        }
        for (i, _) in self.lookup(expr, how)? {
            i.change(|m, _| {
                for (k, v) in &flat {
                    if v.is_null() {
                        m.settings.remove(k)
                    } else {
                        m.settings.insert(k.clone(), v.clone())
                    };
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// Tells an index of alerts which one came before it: the one with the next
/// lower date in its name.
fn follow(i: &Idx, all: &[Arc<Idx>]) {
    let name = i.name();
    let Some(at) = name.rfind('-').filter(|_| templates::wanted(&name)) else {
        return;
    };
    let before = all
        .iter()
        .map(|o| (o.name(), o))
        .filter(|(n, _)| n.rfind('-') == Some(at) && n[..at] == name[..at] && *n < name)
        .max_by(|a, b| a.0.cmp(&b.0));
    if let Some((_, b)) = before {
        i.follows(b);
    }
}

fn log(s: &str) {
    eprintln!("hushwatch-index: {s}");
}

fn valid_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 512 {
        return Err(Error::illegal(format!(
            "id is too long or empty, must be no longer than 512 bytes but was: {}",
            id.len()
        )));
    }
    Ok(())
}

fn valid_name(n: &str) -> Result<()> {
    let bad = |why: &str| {
        Err(Error {
            index: Some(n.into()),
            ..Error::new(
                400,
                "invalid_index_name_exception",
                format!("Invalid index name [{n}], {why}"),
            )
        })
    };
    if n.is_empty() || n.len() > 255 {
        return bad("must be between 1 and 255 bytes");
    }
    if n.chars().any(char::is_uppercase) {
        return bad("must be lowercase");
    }
    if n.contains(['\\', '/', '*', '?', '"', '<', '>', '|', ' ', ',', '#', ':'])
        || n.chars().any(char::is_control)
    {
        return bad(
            "must not contain the following characters [ , \", *, \\, <, |, ,, >, /, ?, #, :]",
        );
    }
    if n.starts_with(['_', '-', '+']) || n == "." || n == ".." {
        return bad("must not start with '_', '-', or '+'");
    }
    Ok(())
}

/// The end, in milliseconds, of the day (`-2026.12.01`) or week (`-2026.49w`)
/// in an index name. `None` for an index that is not one of a dated series.
pub fn index_day(name: &str) -> Option<i64> {
    if name.starts_with('.') || name.starts_with("wazuh-states-") {
        return None;
    }
    let tail = name.rsplit_once('-')?.1;
    let p: Vec<&str> = tail.split('.').collect();
    let num = |s: &str, n: usize| {
        (s.len() == n && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<i16>().ok())?
    };
    let utc = |d: jiff::civil::Date| {
        Some(
            d.to_zoned_datetime(jiff::tz::TimeZone::UTC)
                .ok()?
                .timestamp()
                .as_millisecond(),
        )
    };
    match p[..] {
        [y, m, d] => {
            let d = jiff::civil::Date::new(num(y, 4)?, num(m, 2)? as i8, num(d, 2)? as i8).ok()?;
            Some(utc(d)? + 86_400_000)
        }
        [y, w] => {
            let w = w.strip_suffix('w')?;
            let w = num(w, w.len()).filter(|w| (1..=53).contains(w))?;
            let first = jiff::civil::Date::new(num(y, 4)?, 1, 1).ok()?;
            Some(utc(first)? + i64::from(w) * 7 * 86_400_000)
        }
        _ => None,
    }
}

pub fn exists(dir: &Path) -> bool {
    dir.join("catalog.json").exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dated_names() {
        let day = |n: &str| {
            index_day(n).map(|e| crate::dates::format(e, "yyyy-MM-dd", &jiff::tz::TimeZone::UTC))
        };
        assert_eq!(
            day("wazuh-alerts-4.x-2026.12.23").as_deref(),
            Some("2026-12-24")
        );
        assert_eq!(
            day("wazuh-monitoring-2026.52w").as_deref(),
            Some("2026-12-31")
        );
        for n in [
            ".kibana_1",
            "wazuh-states-inventory-x-2026.12.23",
            "plain",
            "a-2026.13.01",
            "a-1.2",
        ] {
            assert_eq!(day(n), None, "{n}");
        }
    }

    #[test]
    fn names_and_ids() {
        assert!(
            valid_name("a-1.x").is_ok()
                && valid_name("A").is_err()
                && valid_name("_a").is_err()
                && valid_name("a*").is_err()
        );
        assert_eq!(base64(b"\xff\xef\xbe"), "_---");
        assert_eq!(base64(b"ab").len(), 3);
        assert_ne!(uuid(), uuid());
        assert_eq!(uuid().len(), 22);
    }
}
