//! The record of actions: one file, replaced as a whole, so that it is always
//! either the old or the new one. Every program that changes it holds a lock
//! meanwhile; reading needs none.

use crate::clock::Stamp;
use crate::config::Mode;
use fs4::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Error, ErrorKind, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Actions that are over and still remembered.
const REMEMBERED: usize = 2000;
/// For so long, in seconds.
const REMEMBER: i64 = 30 * 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// Decided. The firewall may have it or not.
    Planned,
    /// The firewall has it.
    Active,
    /// It has to go. The firewall may still have it.
    Lifting,
    /// The firewall does not have it any more.
    Ended,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    pub id: String,
    /// The request that led to it.
    pub request: String,
    pub address: IpAddr,
    pub rule: String,
    pub evidence: String,
    /// When what it is about was seen, microseconds since 1970.
    pub seen_micros: i64,
    /// Whether the firewall is really asked.
    pub live: bool,
    pub phase: Phase,
    /// How long it was meant to last.
    pub secs: i64,
    pub made: Stamp,
    /// Seconds that were left at `at`.
    pub left: i64,
    pub at: Stamp,
    /// The clock has jumped meanwhile, so the firewall may have dropped it.
    #[serde(default)]
    pub jumped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why_ended: Option<String>,
    #[serde(default)]
    pub undone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<Stamp>,
}

impl Action {
    /// Seconds it still has.
    pub fn left(&self, now: &Stamp) -> i64 {
        self.left - self.at.until(now)
    }

    pub fn over(&self) -> bool {
        self.phase == Phase::Ended
    }

    /// Whether it is meant to block.
    pub fn wanted(&self) -> bool {
        matches!(self.phase, Phase::Planned | Phase::Active)
    }

    pub fn lift(&mut self, why: &str) {
        if self.wanted() {
            self.phase = Phase::Lifting;
            self.why_ended = Some(why.into());
        }
    }

    pub fn end(&mut self, now: &Stamp) {
        self.phase = Phase::Ended;
        self.ended = Some(now.clone());
    }

    pub fn mode(&self) -> Mode {
        if self.live { Mode::Live } else { Mode::DryRun }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Halted {
    pub at: Stamp,
    pub why: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub actions: Vec<Action>,
    /// Nothing new is done until the owner says so.
    #[serde(default)]
    pub halted: Option<Halted>,
    /// When he last did. Actions before that do not count for the rate.
    #[serde(default)]
    pub resumed: Option<Stamp>,
    /// Time of day against time since the start, when last looked at.
    #[serde(default)]
    pub clock: Option<Stamp>,
}

impl State {
    /// Whether the firewall has, or may have, something of ours.
    pub fn any_live(&self) -> bool {
        self.actions.iter().any(|a| a.live && !a.over())
    }

    pub fn get(&mut self, id: &str) -> Option<&mut Action> {
        self.actions.iter_mut().find(|a| a.id == id)
    }

    /// Forgets what has been over for long.
    pub fn prune(&mut self, now: &Stamp) {
        let old = |a: &Action| a.ended.as_ref().is_some_and(|e| e.until(now) > REMEMBER);
        self.actions.retain(|a| !(a.over() && old(a)));
        let over = self.actions.iter().filter(|a| a.over()).count();
        let mut too_many = over.saturating_sub(REMEMBERED);
        self.actions.retain(|a| {
            let drop = a.over() && too_many > 0;
            too_many -= usize::from(drop);
            !drop
        });
    }
}

type Watcher = dyn Fn(&'static str) -> Result<(), Error> + Send + Sync;

/// The moments between which a crash makes a difference. Tests end the program
/// at each, or let the disk fail there.
#[derive(Clone, Default)]
pub struct Points(Option<Arc<Watcher>>);

impl Points {
    pub fn new(f: impl Fn(&'static str) -> Result<(), Error> + Send + Sync + 'static) -> Points {
        Points(Some(Arc::new(f)))
    }

    pub fn at(&self, what: &'static str) -> Result<(), Error> {
        self.0.as_ref().map_or(Ok(()), |f| f(what))
    }
}

pub struct Store {
    dir: PathBuf,
    points: Points,
    /// How long to wait for another program that is writing.
    patience: Duration,
}

impl Store {
    pub fn new(dir: &Path, points: Points) -> Store {
        Store {
            dir: dir.into(),
            points,
            patience: Duration::from_secs(10),
        }
    }

    pub fn patience(mut self, d: Duration) -> Store {
        self.patience = d;
        self
    }

    fn file(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    pub fn read(&self) -> Result<State, String> {
        let p = self.file();
        match std::fs::read(&p) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }

    fn write(&self, s: &State) -> Result<(), Error> {
        let new = self.dir.join("state.new");
        self.points.at("before writing")?;
        let mut f = File::create(&new)?;
        f.write_all(&serde_json::to_vec(s)?)?;
        f.sync_all()?;
        self.points.at("before replacing")?;
        std::fs::rename(new, self.file())?;
        // So that the new name lasts too.
        File::open(&self.dir)?.sync_all()?;
        self.points.at("after replacing")
    }

    /// Changes the record. What `f` returns only counts once the change is on
    /// the disk; if this fails, nothing was changed or it is not known.
    pub fn update<T>(&self, f: impl FnOnce(&mut State) -> T) -> Result<T, String> {
        let named = |e: Error| format!("{}: {e}", self.dir.display());
        let _lock = self.lock("state.lock").map_err(named)?;
        let mut s = self.read()?;
        let before = s.clone();
        let out = f(&mut s);
        if s != before {
            self.write(&s).map_err(named)?;
        }
        Ok(out)
    }

    fn lock(&self, name: &str) -> Result<File, Error> {
        let began = Instant::now();
        loop {
            if let Some(f) = self.try_lock(name)? {
                return Ok(f);
            }
            if began.elapsed() >= self.patience {
                return Err(Error::other(
                    "another program holds the record for too long",
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn try_lock(&self, name: &str) -> Result<Option<File>, Error> {
        let f = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join(name))?;
        match FileExt::try_lock(&f) {
            Ok(()) => Ok(Some(f)),
            Err(fs4::TryLockError::WouldBlock) => Ok(None),
            Err(fs4::TryLockError::Error(e)) => Err(e),
        }
    }

    /// Held by the one program that works on the firewall. `None` if another
    /// does.
    pub fn only_one(&self) -> Result<Option<File>, String> {
        self.try_lock("running.lock")
            .map_err(|e| format!("{}: {e}", self.dir.display()))
    }

    // ---- the owner's stop: a file, so that it needs no lock and no other
    // program ----

    fn stop_file(&self) -> PathBuf {
        self.dir.join("STOPPED")
    }

    /// Whether everything is to stand still. If that cannot be told, it is.
    pub fn stopped(&self) -> bool {
        !matches!(self.stop_file().try_exists(), Ok(false))
    }

    pub fn stop(&self) -> Result<(), String> {
        let p = self.stop_file();
        let make = || {
            File::create(&p)?.sync_all()?;
            File::open(&self.dir)?.sync_all()
        };
        make().map_err(|e| format!("{}: {e}", p.display()))
    }

    pub fn unstop(&self) -> Result<(), String> {
        let p = self.stop_file();
        match std::fs::remove_file(&p) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("{}: {e}", p.display())),
            _ => Ok(()),
        }
    }
}
