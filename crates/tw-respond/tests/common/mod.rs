//! A firewall and a clock that do what a test says.
#![allow(dead_code)]

pub mod server;

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Error;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use tw_respond::clock::{Clock, Stamp};
use tw_respond::config::Config;
use tw_respond::core::{Answer, Core};
use tw_respond::firewall::{Block, Firewall, Held};
use tw_respond::state::{Action, Phase, Points, State};

pub const START: i64 = 1_798_160_400;

/// Made up, as one that is planted.
pub const NAME: &str = "svc-tape";

/// The end of the program, as by `kill -9`.
struct Killed;

#[derive(Default)]
pub struct Inner {
    /// What is blocked, and until when by the firewall's own clock.
    pub held: Vec<(Held, i64)>,
    pub made: BTreeMap<String, u32>,
    /// Every request that came, reading too.
    pub asked: u32,
    pub down: bool,
    /// Do it, but do not say so.
    pub mute: bool,
    /// Stores no numbers, and does not end blocks by itself, as UniFi.
    pub simple: bool,
    next: u32,
    pub clock: Stamp,
    /// End the program at this step.
    pub kill_at: Option<u32>,
    pub step: u32,
    /// Is done right after a block was made.
    pub then: Option<Box<dyn FnOnce() + Send>>,
    /// Let the disk fail from this moment on.
    pub disk_full: bool,
}

#[derive(Clone, Default)]
pub struct World(pub Arc<Mutex<Inner>>);

impl World {
    pub fn get(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn step(&self) {
        let mut w = self.get();
        w.step += 1;
        if w.kill_at == Some(w.step) {
            drop(w);
            std::panic::resume_unwind(Box::new(Killed));
        }
    }

    pub fn blocked(&self) -> Vec<String> {
        let mut w = self.get();
        w.expire();
        w.held.iter().map(|h| h.0.address.to_string()).collect()
    }
}

impl Inner {
    fn expire(&mut self) {
        let (wall, simple) = (self.clock.wall, self.simple);
        self.held.retain(|h| simple || h.1 > wall);
    }
}

impl Clock for World {
    fn now(&self) -> Stamp {
        self.get().clock.clone()
    }
}

impl Firewall for World {
    fn name(&self) -> &'static str {
        "test"
    }

    fn takes(&self, _: IpAddr) -> Result<(), String> {
        Ok(())
    }

    fn make(&self, b: &Block) -> Result<(), String> {
        self.step();
        {
            let mut w = self.get();
            w.asked += 1;
            if w.down {
                return Err("away".into());
            }
            w.next += 1;
            let held = Held {
                id: (!w.simple).then(|| b.id.clone()),
                address: b.address,
                handle: w.next.to_string(),
            };
            let until = w.clock.wall + b.secs;
            w.held.push((held, until));
            *w.made.entry(b.id.clone()).or_default() += 1;
            if let Some(f) = w.then.take() {
                f();
            }
            if w.mute {
                return Err("no answer".into());
            }
        }
        self.step();
        Ok(())
    }

    fn ours(&self) -> Result<Vec<Held>, String> {
        self.step();
        let mut w = self.get();
        w.asked += 1;
        w.expire();
        if w.down {
            return Err("away".into());
        }
        Ok(w.held.iter().map(|h| h.0.clone()).collect())
    }

    fn lift(&self, h: &Held) -> Result<(), String> {
        self.step();
        {
            let mut w = self.get();
            w.asked += 1;
            if w.down {
                return Err("away".into());
            }
            w.held.retain(|x| x.0.handle != h.handle);
        }
        self.step();
        Ok(())
    }
}

pub struct Home {
    pub dir: tempfile::TempDir,
    pub world: World,
    pub settings: String,
}

/// In memory where there is such a place: thousands of files are written, and
/// a program that is killed loses nothing the system has already.
pub fn folder() -> tempfile::TempDir {
    tempfile::tempdir_in("/dev/shm").unwrap_or_else(|_| tempfile::tempdir().unwrap())
}

pub const LIVE: &str = "mode = 'live'\n";

impl Home {
    /// As the command does.
    pub fn stop(&self) -> Option<usize> {
        self.core().store().stop().unwrap();
        self.core().take_all_away(Default::default()).unwrap()
    }

    pub fn new(settings: &str) -> Home {
        let dir = folder();
        std::fs::write(dir.path().join("never"), "9.9.9.9\n").unwrap();
        let world = World::default();
        world.get().clock = Stamp {
            wall: START,
            boot: "one".into(),
            up: 5000,
        };
        Home {
            dir,
            world,
            settings: settings.into(),
        }
    }

    pub fn config(&self) -> Config {
        let d = self.dir.path().display();
        Config::parse(&format!(
            "{}\nstate = '{d}'\nsocket = '{d}/s'\nnever_touch = '{d}/never'\nown_public = ['7.7.7.7']\nplanted_names = ['svc-tape']\n\
             [crowdsec]\nurl = 'http://127.0.0.1:1'\nmachine = 'm'\npassword_file = '/p'\nlive = true\n",
            self.settings
        ))
        .unwrap()
    }

    /// The program, as it is after a start.
    pub fn core(&self) -> Core {
        let w = self.world.clone();
        let points = Points::new(move |what| {
            w.step();
            let full = w.get().disk_full && what != "after replacing";
            if full {
                Err(Error::other("no space"))
            } else {
                Ok(())
            }
        });
        let fw = Box::new(self.world.clone());
        Core::new(
            self.config(),
            Box::new(self.world.clone()),
            Some(fw),
            points,
        )
    }

    pub fn list(&self, text: &str) {
        std::fs::write(self.dir.path().join("never"), text).unwrap();
    }

    /// Time goes by for everybody.
    pub fn pass(&self, secs: i64) {
        let mut w = self.world.get();
        w.clock.wall += secs;
        w.clock.up += secs;
    }

    pub fn state(&self) -> State {
        self.core().store().read().unwrap()
    }

    pub fn action(&self, address: &str) -> Action {
        let s = self.state();
        let mine = s.actions.iter().rfind(|a| a.address.to_string() == address);
        mine.unwrap_or_else(|| panic!("no action about {address}"))
            .clone()
    }

    pub fn phase(&self, address: &str) -> Phase {
        self.action(address).phase
    }

    pub fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
    }

    /// A sign-in at a canary, seen now.
    pub fn touch(&self, address: &str) -> Value {
        touch(address, self.world.get().clock.wall)
    }

    pub fn ask(&self, address: &str) -> Answer {
        self.core().ask(self.touch(address).to_string().as_bytes())
    }
}

pub fn touch(address: &str, wall: i64) -> Value {
    let hash = |s: String| {
        let mut h = [0x811c_9dc5_u32; 5];
        for (i, b) in s.bytes().chain(0..25).enumerate() {
            let n = i % 5;
            h[n] = (h[n] ^ u32::from(b)).wrapping_mul(0x0100_0193) ^ h[(n + 4) % 5];
        }
        h.iter().map(|x| format!("{x:08x}")).collect::<String>()
    };
    let t = jiff::Timestamp::from_second(wall).unwrap();
    json!({"v": 1, "id": hash(format!("{address}/{wall}")), "tier": 1, "rule": "canary", "about": address,
        "summary": format!("{address} touched a canary"), "seen_micros": wall * 1_000_000,
        "evidence": [{"source": "opencanary", "event": {"logtype": 4002, "src_host": address, "src_port": 50000, "dst_host": "10.0.0.5",
            "dst_port": 22, "node_id": "canary-1",
            "utc_time": t.strftime("%Y-%m-%d %H:%M:%S.000000").to_string(),
            "logdata": {"USERNAME": NAME, "PASSWORD": "x"}}}]})
}

/// Runs `f` until it ends or the program is killed. `true` if it was killed.
pub fn killed(f: impl FnOnce()) -> bool {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(()) => false,
        Err(e) if e.is::<Killed>() => true,
        Err(e) => panic_any(e),
    }
}

pub fn path(h: &Home, name: &str) -> PathBuf {
    h.dir.path().join(name)
}

impl Home {
    pub fn action_id(&self, address: &str) -> String {
        self.action(address).id
    }
}
