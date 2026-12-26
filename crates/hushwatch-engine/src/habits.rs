//! Whether a device is still what it was: `Memory` of `tw-signal` in the engine, and the
//! owner's orders to it.
//!
//! **Orders.** Only the program that holds the lock of the folder `habits` changes what is
//! locked. A command puts its order into that folder and waits: the engine that runs carries
//! it out, and says it is done when it is in the file. Without one the command gets the lock
//! and does the same itself.
//!
//! **Nothing is accepted behind anybody's back.** Unlike an order about a device, one that
//! nobody answered in time is taken back, and one that was left behind is never carried out. The
//! engine takes an order by giving its file another name, so either it has it or the command can take
//! it back, and not both. If the engine is ended just then, the command says that it does not
//! know, and `habit show` does.

use crate::config::Config;
use crate::index::now_micros;
use crate::platform::open_plain;
use crate::series::site;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant, SystemTime};
use tw_signal::{Changes, Feature, Habits, Hours, Key, Memory};

/// The program that writes gets so long to end when another one begins.
const LOCK: Duration = Duration::from_secs(10);
/// How long a command waits. The engine can be waiting for an index that does not answer.
const ANSWER: Duration = Duration::from_secs(90);
/// How long it waits on when the engine has the order.
const UNDER_WAY: Duration = Duration::from_secs(30);
/// Files that nobody fetched go after this long.
const STALE: Duration = Duration::from_secs(600);
const MAX_ORDER: u64 = 8 << 10;
/// An order dated further ahead is from before the clock was put back, so nobody knows how old
/// it is.
const AHEAD: Duration = Duration::from_secs(5);
/// Longest reason, in bytes. The library keeps no more.
const REASON: usize = 300;
/// Series that are kept for fewer days hold nothing to compare.
const COMPARED: u32 = 14;

/// Off unless `enabled` says otherwise, also with other settings in the section: it can be
/// prepared before it is switched on. The library takes them for being on.
pub fn read<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Habits, D::Error> {
    let mut t = toml::Table::deserialize(d)?;
    t.entry("enabled").or_insert(false.into());
    t.try_into().map_err(serde::de::Error::custom)
}

pub fn off() -> Habits {
    Habits {
        enabled: false,
        ..Habits::default()
    }
}

/// What it needs of the series.
pub fn fits(set: &Habits, series: &tw_signal::Settings) -> Result<(), String> {
    if !set.enabled {
        return Ok(());
    }
    if !series.enabled {
        return Err("it needs the series: set enabled = true in [series]".into());
    }
    let least = set.learn_days + COMPARED;
    if series.days < least {
        return Err(format!(
            "it needs series of at least {least} days ({} to learn from and {COMPARED} to compare), and [series] days is {}",
            set.learn_days, series.days
        ));
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum What {
    /// What was reported. The rule has to be said if there are two.
    Accept {
        rule: Option<String>,
    },
    Also {
        features: Vec<Feature>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct Order {
    key: Key,
    what: What,
    who: String,
    why: String,
}

#[derive(Serialize, Deserialize)]
struct Answer {
    done: bool,
    text: String,
}

/// While it exists nobody else can change what is locked.
pub struct Book {
    memory: Memory,
    dir: PathBuf,
    /// Orders that were carried out, and those that could not be or were too old.
    done: AtomicU64,
    refused: AtomicU64,
    /// Orders that could not be read, taken or answered.
    failed: AtomicU64,
    _lock: File,
}

fn says(p: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", p.display())
}

fn folder(cfg: &Config) -> PathBuf {
    cfg.state.join("habits")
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
fn write(p: &Path, v: &impl Serialize) -> Result<(), String> {
    let new = p.with_extension("new");
    let all = || {
        let mut f = File::create(&new)?;
        f.write_all(json!(v).to_string().as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&new, p)
    };
    all().map_err(|e| says(p, e))
}

/// Whether there is anything from when it was switched on.
pub fn kept(cfg: &Config) -> bool {
    let is = |n: &str| cfg.state.join(n).exists();
    is("habits.json") || is("habits.bad") || is("habits.new")
}

/// The habits, if they are switched on. If not, there can still be files from before, and
/// guests named since then go from these all the same.
pub fn open(cfg: &Config, series: Option<&tw_signal::Book>) -> Result<Option<Book>, String> {
    let on = series.filter(|_| cfg.habits.enabled);
    let dir = folder(cfg);
    if on.is_none() && !kept(cfg) && !dir.exists() {
        return Ok(None);
    }
    std::fs::create_dir_all(&dir).map_err(|e| says(&dir, e))?;
    let end = Instant::now() + LOCK;
    let lock = loop {
        match try_lock(&dir)? {
            Some(l) => break l,
            None if Instant::now() >= end => {
                return Err(format!("{}: another engine is using it", dir.display()));
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    let Some(series) = on else {
        // An order names somebody, too, and nobody is there to carry it out.
        clear(&dir, |_| true)?;
        if kept(cfg) {
            Memory::leave_out(&cfg.state, cfg.habits.clone(), &cfg.series, &site(cfg))?;
        }
        return Ok(None);
    };
    // What an engine that has ended left behind. Whoever waits for one of these is told that
    // it is not known. An order that nobody has taken is still wanted.
    clear(&dir, |ext| matches!(ext, "taken" | "new" | "answer"))?;
    let memory = Memory::open(&cfg.state, cfg.habits.clone(), series)?;
    Ok(Some(Book {
        memory,
        dir,
        done: AtomicU64::new(0),
        refused: AtomicU64::new(0),
        failed: AtomicU64::new(0),
        _lock: lock,
    }))
}

fn offline(cfg: &Config) -> Result<Memory, String> {
    Memory::without_book(&cfg.state, cfg.habits.clone(), &cfg.series, &site(cfg))
}

/// The extension of a file that [`give`] or an answer to it made. Whatever else lies in the
/// folder is somebody else's.
fn own(f: &std::fs::DirEntry) -> Option<&'static str> {
    let name = f.file_name();
    let (id, ext) = name.to_str()?.split_once('.')?;
    let (at, by) = id.split_once('-')?;
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    // Of the entry itself: a link is none.
    let plain = f.file_type().is_ok_and(|t| t.is_file());
    let known = ["order", "taken", "answer", "new"];
    let ext = known.into_iter().find(|e| *e == ext)?;
    (plain && at.len() == 20 && number(at) && number(by)).then_some(ext)
}

/// Removes its own files whose extension is meant.
fn clear(dir: &Path, is: impl Fn(&str) -> bool) -> Result<(), String> {
    for f in std::fs::read_dir(dir).map_err(|e| says(dir, e))? {
        let f = f.map_err(|e| says(dir, e))?;
        if own(&f).is_some_and(&is) {
            match std::fs::remove_file(f.path()) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(says(&f.path(), e)),
                _ => {}
            }
        }
    }
    Ok(())
}

/// How long ago that was, or how far ahead it is.
fn since(t: SystemTime) -> Result<Duration, Duration> {
    t.elapsed().map_err(|e| e.duration())
}

/// Reads a small file, and nothing that is none, whatever took its name meanwhile.
fn small(p: &Path, most: u64) -> std::io::Result<Vec<u8>> {
    let mut b = vec![];
    open_plain(p)?.take(most + 1).read_to_end(&mut b)?;
    Ok(b)
}

impl Book {
    /// Judges a day if one is over, and carries out orders. One day in each round is enough,
    /// and nobody waits for more.
    pub fn work(&self, series: &tw_signal::Book, waits: Option<&'static str>, look: bool) {
        self.orders();
        if look {
            let (wall, now) = (now_micros(), Instant::now());
            self.memory.look(series, waits, wall, now);
        }
    }

    pub fn reports(&self) -> Changes {
        self.memory.reports()
    }

    pub fn stored(&self, c: &Changes) {
        self.memory.stored(c);
    }

    pub fn save(&self) {
        self.memory.save();
    }

    /// Numbers only.
    pub fn status(&self) -> Value {
        let mut v = self.memory.status();
        for (name, n) in [
            ("orders_done", &self.done),
            ("orders_refused", &self.refused),
            ("orders_failed", &self.failed),
        ] {
            v[name] = n.load(Relaxed).into();
        }
        v
    }

    fn orders(&self) {
        let failed = |_| {
            self.failed.fetch_add(1, Relaxed);
        };
        let all = match std::fs::read_dir(&self.dir) {
            Ok(all) => all,
            Err(e) => return failed(e),
        };
        let mut waiting = vec![];
        for f in all.flatten() {
            let (p, Some(ext)) = (f.path(), own(&f)) else {
                continue;
            };
            let age = match f.metadata().and_then(|m| m.modified()) {
                Ok(t) => since(t),
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => {
                    failed(e);
                    continue;
                }
            };
            match (ext, age) {
                // Whoever gave it has long gone.
                ("order", Ok(old)) if old > ANSWER + LOCK => {
                    self.refused.fetch_add(1, Relaxed);
                    let _ = std::fs::remove_file(&p);
                }
                ("order", age) => waiting.push((p, age.err().is_some_and(|a| a > AHEAD))),
                (_, Ok(far) | Err(far)) if far > STALE => {
                    let _ = std::fs::remove_file(&p);
                }
                _ => {}
            }
        }
        waiting.sort();
        for (p, ahead) in waiting {
            let mine = p.with_extension("taken");
            match std::fs::rename(&p, &mine) {
                Ok(()) => {}
                // Taken back.
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => {
                    failed(e);
                    continue;
                }
            }
            let what = if ahead {
                Err("nothing was accepted: the order is dated in the future, so the clock of this machine was changed; give it again".into())
            } else {
                read_order(&mine).and_then(|o| obey(&self.memory, &o))
            };
            let n = if what.is_ok() {
                &self.done
            } else {
                &self.refused
            };
            n.fetch_add(1, Relaxed);
            let a = Answer {
                done: what.is_ok(),
                text: what.unwrap_or_else(|e| e),
            };
            if let Err(e) = write(&p.with_extension("answer"), &a) {
                eprintln!("hushwatch-engine: cannot answer an order about habits: {e}");
                self.failed.fetch_add(1, Relaxed);
            }
            let _ = std::fs::remove_file(&mine);
        }
    }
}

fn read_order(p: &Path) -> Result<Order, String> {
    let b = small(p, MAX_ORDER).map_err(|e| says(p, e))?;
    if b.len() as u64 > MAX_ORDER {
        return Err("the order is too long".into());
    }
    serde_json::from_slice(&b).map_err(|e| format!("this is no order: {e}"))
}

/// Carries out an order. `Ok` only if it is done and in the file.
fn obey(m: &Memory, o: &Order) -> Result<String, String> {
    let k = &o.key;
    let what = match &o.what {
        What::Accept { rule: Some(rule) } => m.accept(k, rule, &o.who, &o.why, now_micros())?,
        What::Accept { rule: None } => match m.told(k)[..] {
            [rule] => m.accept(k, rule, &o.who, &o.why, now_micros())?,
            // It says why there is nothing.
            [] => m.accept(k, "habit_changed", &o.who, &o.why, now_micros()).map_err(|e| {
                e.replace(" as habit_changed", ", so there is nothing to accept; for something that was not reported see: habit also")
            })?,
            _ => {
                return Err(format!(
                    "{k} was reported as {}. What is unproved can be forged by anybody on the network, so say which of them you accept, after the reason",
                    m.told(k).join(" and as ")
                ));
            }
        },
        What::Also { features } => m.accept_also(k, features, &o.who, &o.why, now_micros())?,
    };
    let what: Vec<String> = what.iter().map(Hours::text).collect();
    Ok(format!(
        "accepted for {k}, and learned anew from {} on:\n  {}\nIf that is not tomorrow, the clock of this machine is wrong: set it right, and accept it again. Until enough days are known, what was locked stays, and is still compared.",
        m.learns_from(k).unwrap_or_default(),
        what.join("\n  ")
    ))
}

/// Somebody on the command line. In a container nobody else is known.
fn who() -> String {
    let own = std::env::var("USER").ok().filter(|u| !u.trim().is_empty());
    own.map_or("the command line".into(), |u| {
        format!("{u} on the command line")
    })
}

fn device(cfg: &Config, name: &str) -> Result<Key, String> {
    if !cfg.habits.enabled {
        return Err("it is switched off ([habits] enabled)".into());
    }
    let k = Key::from_entity(name);
    k.ok_or_else(|| {
        format!("{name:?} is no device: write its address as in the report, such as 10.0.0.1, or account:NAME for an account")
    })
}

/// Accepts what was reported of `name`, under `rule` or under the only one there is.
/// Works whether an engine runs or not; `Ok` only if it is done.
pub fn accept(cfg: &Config, name: &str, why: &str, rule: Option<&str>) -> Result<String, String> {
    let what = What::Accept {
        rule: rule.map(str::to_string),
    };
    order(cfg, name, why, what)
}

/// Accepts features that are named, whether or not they were reported.
pub fn also(cfg: &Config, name: &str, why: &str, features: &[&str]) -> Result<String, String> {
    let one = |f: &&str| {
        let known = Feature::from_name(f);
        known.ok_or_else(|| format!("{f:?} is none of the words in brackets that are shown"))
    };
    let features = features.iter().map(one).collect::<Result<_, _>>()?;
    order(cfg, name, why, What::Also { features })
}

fn order(cfg: &Config, name: &str, why: &str, what: What) -> Result<String, String> {
    let key = device(cfg, name)?;
    let why = why.trim();
    if why.is_empty() {
        return Err("say why, so that it can be understood later".into());
    }
    if why.len() > REASON {
        return Err(format!("the reason is longer than {REASON} bytes"));
    }
    let order = Order {
        key,
        what,
        who: who(),
        why: why.into(),
    };
    let dir = folder(cfg);
    std::fs::create_dir_all(&dir).map_err(|e| says(&dir, e))?;
    if let Some(_lock) = try_lock(&dir)? {
        return obey(&offline(cfg)?, &order);
    }
    give(cfg, &dir, &order, ANSWER)
}

/// Hands an order to the engine that runs, and waits for its answer.
fn give(cfg: &Config, dir: &Path, order: &Order, wait: Duration) -> Result<String, String> {
    let id = format!("{:020}-{}", now_micros(), std::process::id());
    let mine = dir.join(format!("{id}.order"));
    let reply = dir.join(format!("{id}.answer"));
    write(&mine, order)?;
    let answer = || -> Result<Option<Answer>, String> {
        let Ok(b) = small(&reply, 8 * MAX_ORDER) else {
            return Ok(None);
        };
        let _ = std::fs::remove_file(&reply);
        serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| says(&reply, e))
    };
    let told = |a: Answer| if a.done { Ok(a.text) } else { Err(a.text) };
    let end = Instant::now() + wait;
    while Instant::now() < end {
        if let Some(a) = answer()? {
            return told(a);
        }
        // The engine has ended, and has not taken it.
        if let Some(_lock) = try_lock(dir)? {
            if std::fs::remove_file(&mine).is_ok() {
                return obey(&offline(cfg)?, order);
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if std::fs::remove_file(&mine).is_ok() {
        return Err(
            "nothing was accepted: the engine did not answer in time, and the order was taken back"
                .into(),
        );
    }
    let end = Instant::now() + UNDER_WAY;
    loop {
        if let Some(a) = answer()? {
            return told(a);
        }
        // With the lock free nobody is left who could answer. It may have done so just
        // before.
        if Instant::now() >= end || try_lock(dir)?.is_some() {
            if let Some(a) = answer()? {
                return told(a);
            }
            return Err(
                "it is not known whether it was accepted: the engine took the order and has not answered. See: habit show"
                    .into(),
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// How far off a device is, before anything of it is accepted that was not reported.
pub fn present(cfg: &Config, name: &str) -> Result<String, String> {
    let k = device(cfg, name)?;
    let text = show(cfg, &k.to_string())?;
    Ok(format!(
        "{}\nNothing was accepted. To accept some of it, give the reason and then the words in brackets.",
        text.trim_end()
    ))
}

/// What is locked, how far off everybody is and what was accepted.
pub fn show(cfg: &Config, only: &str) -> Result<String, String> {
    if !cfg.habits.enabled && !kept(cfg) {
        return Err(
            "it is switched off ([habits] enabled), and there is nothing from before".into(),
        );
    }
    tw_signal::habits(&cfg.state, &cfg.habits, &cfg.series, &site(cfg), only)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab() -> (tempfile::TempDir, Config, PathBuf, Order) {
        let d = tempfile::tempdir().unwrap();
        let toml = format!(
            "state = '{}'\ninput = []\n[index]\nurl = ''\nuser = ''\npassword_file = ''\n\
             ca_file = ''\n[series]\nenabled = true\n[habits]\nenabled = true\n",
            d.path().display()
        );
        let cfg: Config = toml::from_str(&toml).unwrap();
        let dir = folder(&cfg);
        std::fs::create_dir_all(&dir).unwrap();
        let order = Order {
            key: Key::from_entity("10.0.0.1").unwrap(),
            what: What::Accept { rule: None },
            who: "ann".into(),
            why: "x".into(),
        };
        (d, cfg, dir, order)
    }

    fn files(dir: &Path) -> Vec<PathBuf> {
        let all = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path());
        all.filter(|p| !p.ends_with("lock")).collect()
    }

    const SHORT: Duration = Duration::from_millis(300);

    /// An engine that is there and does nothing. The order must not be found later.
    #[test]
    fn an_order_nobody_takes_is_taken_back() {
        let (_d, cfg, dir, order) = lab();
        let _engine = try_lock(&dir).unwrap().unwrap();
        let e = give(&cfg, &dir, &order, SHORT).unwrap_err();
        assert!(e.starts_with("nothing was accepted"), "{e}");
        assert_eq!(files(&dir), Vec::<PathBuf>::new());
    }

    /// It takes the order and ends. Whether it was carried out nobody can tell.
    #[test]
    fn an_order_that_was_taken_and_not_answered_is_not_called_done() {
        let (_d, cfg, dir, order) = lab();
        let engine = try_lock(&dir).unwrap().unwrap();
        std::thread::scope(|s| {
            s.spawn(|| {
                let p = loop {
                    let all = files(&dir);
                    let is = |p: &&PathBuf| p.extension().is_some_and(|e| e == "order");
                    if let Some(p) = all.iter().find(is) {
                        break p.clone();
                    }
                };
                std::fs::rename(&p, p.with_extension("taken")).unwrap();
                drop(engine);
            });
            let e = give(&cfg, &dir, &order, SHORT * 10).unwrap_err();
            assert!(e.starts_with("it is not known"), "{e}");
        });
    }

    /// It ends before it takes the order: then the command does it itself.
    #[test]
    fn an_order_an_engine_leaves_behind_is_carried_out_by_who_gave_it() {
        let (_d, cfg, dir, order) = lab();
        let engine = try_lock(&dir).unwrap().unwrap();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(SHORT);
                drop(engine);
            });
            let e = give(&cfg, &dir, &order, SHORT * 100).unwrap_err();
            assert!(e.contains("nothing is locked"), "{e}");
        });
        assert_eq!(files(&dir), Vec::<PathBuf>::new());
    }

    /// The name of an order, as [`give`] makes it.
    fn own(n: u32, ext: &str) -> String {
        format!("{n:020}-7.{ext}")
    }

    fn engine(cfg: &Config) -> Book {
        let series = crate::series::open(cfg).unwrap().unwrap();
        open(cfg, Some(&series)).unwrap().unwrap()
    }

    fn dated(p: &Path, t: std::time::SystemTime) {
        let f = File::options().write(true).open(p).unwrap();
        f.set_modified(t).unwrap();
    }

    fn answer_in(p: &Path) -> Answer {
        serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
    }

    /// Whoever gave it went away long ago, and may have changed his mind.
    #[test]
    fn an_old_order_is_not_carried_out_and_nonsense_is_answered() {
        let (_d, cfg, dir, order) = lab();
        let b = engine(&cfg);
        write(&dir.join(own(1, "order")), &order).unwrap();
        let old = std::time::SystemTime::now() - 2 * ANSWER;
        dated(&dir.join(own(1, "order")), old);
        std::fs::write(dir.join(own(2, "order")), "{}").unwrap();
        std::fs::write(dir.join(own(3, "order")), vec![b'x'; 10_000]).unwrap();
        b.orders();
        let mut left = files(&dir);
        left.sort();
        assert_eq!(left, [2, 3].map(|n| dir.join(own(n, "answer"))));
        for p in left {
            let a = answer_in(&p);
            assert!(!a.done && !a.text.is_empty());
        }
        let s = b.status();
        assert_eq!(
            (&s["orders_done"], &s["orders_refused"]),
            (&0.into(), &3.into())
        );
        // Two at once would each write what it knows.
        assert!(try_lock(&dir).unwrap().is_none());
    }

    /// The clock was ahead when it was given, and is right again. Nobody knows how old it is.
    #[test]
    fn an_order_from_the_future_is_not_carried_out() {
        let (_d, cfg, dir, order) = lab();
        let b = engine(&cfg);
        let p = dir.join(own(1, "order"));
        for (ahead, says) in [
            (600, "clock"),
            (3 * 86_400, "clock"),
            (2, "nothing is locked"),
        ] {
            write(&p, &order).unwrap();
            dated(
                &p,
                std::time::SystemTime::now() + Duration::from_secs(ahead),
            );
            b.orders();
            let a = answer_in(&dir.join(own(1, "answer")));
            assert!(!a.done && a.text.contains(says), "{ahead}: {}", a.text);
        }
        assert_eq!(b.status()["orders_refused"], 3);
        // What nobody fetches goes at some time, whatever its date.
        let p = dir.join(own(1, "answer"));
        dated(&p, std::time::SystemTime::now() + 2 * STALE);
        b.orders();
        assert!(!p.exists());
    }

    /// Somebody's backup, and a folder, lie where the orders do.
    #[test]
    fn only_files_of_its_own_are_touched() {
        let (_d, mut cfg, dir, order) = lab();
        let others = [
            "habits.json.bak",
            "1.answer",
            "note.order",
            "x-1.new",
            "a.b",
        ];
        for n in others {
            std::fs::write(dir.join(n), "keep").unwrap();
        }
        let folders = ["old.answer".to_string(), own(9, "answer"), own(8, "order")];
        for n in &folders {
            std::fs::create_dir(dir.join(n)).unwrap();
            std::fs::write(dir.join(n).join("x"), "keep").unwrap();
        }
        let all = || {
            for n in others {
                assert_eq!(std::fs::read(dir.join(n)).unwrap(), b"keep", "{n}");
            }
            for n in &folders {
                assert!(dir.join(n).join("x").exists(), "{n}");
            }
        };
        for ext in ["answer", "taken", "new"] {
            std::fs::write(dir.join(own(1, ext)), "x").unwrap();
        }
        let b = engine(&cfg);
        b.orders();
        all();
        assert_eq!(files(&dir).len(), others.len() + folders.len());
        assert_eq!(b.status()["orders_refused"], 0);
        drop(b);
        write(&dir.join(own(1, "order")), &order).unwrap();
        cfg.habits.enabled = false;
        assert!(open(&cfg, None).unwrap().is_none());
        all();
        assert_eq!(files(&dir).len(), others.len() + folders.len());
    }

    /// The thread that carries out orders also stores what is found.
    #[cfg(unix)]
    #[test]
    fn a_pipe_or_a_link_does_not_hold_it_up() {
        let (d, cfg, dir, order) = lab();
        let b = engine(&cfg);
        let pipe = dir.join(own(1, "order"));
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let real = d.path().join("elsewhere");
        write(&real, &order).unwrap();
        std::os::unix::fs::symlink(&real, dir.join(own(2, "order"))).unwrap();
        let (done, is) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            b.orders();
            // One that takes its name between the look and the reading.
            let late = read_order(&pipe).is_err();
            done.send((b.status(), late)).unwrap();
        });
        let (s, late) = is.recv_timeout(Duration::from_secs(20)).expect("it waits");
        assert!(late);
        assert_eq!(
            (&s["orders_done"], &s["orders_refused"]),
            (&0.into(), &0.into())
        );
        assert!(real.exists());
        assert!(!dir.join(own(2, "answer")).exists());
    }
}
