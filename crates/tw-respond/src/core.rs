//! Decides about requests ([`Core::ask`]), and brings the firewall in line
//! with what was decided ([`Core::tick`]).
//!
//! The two never wait for each other: deciding only needs the record on the
//! disk, and only one thread of one program talks to the firewall.

use crate::address;
use crate::clock::{Clock, Stamp, shown};
use crate::config::{Config, Mode};
use crate::firewall::{Block, Firewall, Held};
use crate::log::Log;
use crate::never::Never;
use crate::request::Request;
use crate::state::{Action, Halted, Phase, Points, State, Store};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tw_event::clean;

/// At most this many actions in this many seconds.
pub const RATE: usize = 10;
pub const RATE_SECS: i64 = 600;
/// Evidence older than this, or this far ahead of the clock, is refused.
const OLD_SECS: i64 = 600;
const AHEAD_SECS: i64 = 300;
/// After an action was undone its address is left alone for a day.
const SPARED_SECS: i64 = 86_400;
/// How often the firewall is looked at when there is nothing to do.
const CHECK_SECS: i64 = 60;
/// A clock that has moved by more than this has jumped.
const JUMP_SECS: i64 = 60;
/// Longest pause after the firewall could not be reached.
const PAUSE_SECS: i64 = 30;
/// How often the same trouble is told again.
const AGAIN_SECS: i64 = 600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It is on the disk and will be done.
    Planned(String),
    /// It leads to nothing new.
    Known(String),
    Recorded,
    Refused(String),
    /// It could not be decided now. Ask again.
    Later(String),
}

impl Answer {
    pub fn json(&self) -> Value {
        let (verdict, why) = match self {
            Answer::Planned(id) => ("planned", id.as_str()),
            Answer::Known(why) => ("known", why.as_str()),
            Answer::Recorded => ("recorded", ""),
            Answer::Refused(why) => ("refused", why.as_str()),
            Answer::Later(why) => ("later", why.as_str()),
        };
        json!({"verdict": verdict, "why": why})
    }
}

/// How the last talks with the firewall went.
#[derive(Default)]
struct Talk {
    fails: u32,
    /// Seconds since the start of the machine.
    not_before: i64,
    next_check: i64,
    /// What was told, and when.
    told: Vec<(&'static str, i64)>,
    problem: Option<String>,
}

const STOPPED: &str = "everything was stopped by hand";

pub struct Core {
    cfg: Config,
    store: Store,
    log: Log,
    clock: Box<dyn Clock>,
    firewall: Option<Box<dyn Firewall>>,
    talk: Mutex<Talk>,
}

/// The command that undoes an action.
pub fn undo_command(id: &str) -> String {
    format!("tw-respond undo {id}")
}

fn about(a: &Action, now: &Stamp) -> Value {
    json!({
        "action": a.id, "address": a.address.to_string(), "mode": a.mode().name(),
        "rule": a.rule, "evidence": a.evidence, "request": a.request, "secs": a.secs,
        "until": shown(now.wall + a.left(now).max(0)), "undo": undo_command(&a.id),
    })
}

impl Core {
    pub fn new(
        cfg: Config,
        clock: Box<dyn Clock>,
        firewall: Option<Box<dyn Firewall>>,
        points: Points,
    ) -> Core {
        Core {
            store: Store::new(&cfg.state, points.clone()),
            log: Log::new(&cfg.state, points),
            talk: Mutex::default(),
            cfg,
            clock,
            firewall,
        }
    }

    pub fn cfg(&self) -> &Config {
        &self.cfg
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn now(&self) -> Stamp {
        self.clock.now()
    }

    pub fn log(&self) -> &Log {
        &self.log
    }

    // ---- deciding ----

    pub fn ask(&self, request: &[u8]) -> Answer {
        let now = self.clock.now();
        let r = match Request::parse(request) {
            Ok(r) => r,
            Err(why) => {
                let said = json!({"why": why, "bytes": request.len()});
                return self.written(&now, "refused", said, Answer::Refused(why));
            }
        };
        let answer = self.judge(&r, &now);
        let mut said = json!({
            "request": r.id, "tier": r.tier, "rule": r.rule, "about": r.about,
            "summary": r.summary, "seen": shown(r.seen_micros / 1_000_000),
        });
        let what = match &answer {
            // Written before it was planned.
            Answer::Planned(_) => return answer,
            Answer::Known(why) => {
                said["why"] = why.as_str().into();
                "known"
            }
            Answer::Recorded => "recorded",
            Answer::Refused(why) => {
                said["why"] = why.as_str().into();
                "refused"
            }
            Answer::Later(why) => {
                said["why"] = why.as_str().into();
                "put off"
            }
        };
        self.written(&now, what, said, answer)
    }

    fn written(&self, now: &Stamp, what: &str, mut said: Value, a: Answer) -> Answer {
        for v in said
            .as_object_mut()
            .into_iter()
            .flat_map(|o| o.values_mut())
        {
            // A detection may name the account it is about.
            if let Value::String(s) = v {
                *s = self.cfg.planted_names.hide(s);
            }
        }
        if let Err(e) = self.log.request(now.wall, what, said) {
            self.trouble("log", now, "cannot write down a request", &e);
        }
        a
    }

    fn judge(&self, r: &Request, now: &Stamp) -> Answer {
        let no = |why: &str| Answer::Refused(why.into());
        match r.tier {
            0 => return Answer::Recorded,
            1 => {}
            _ => return no("only tiers 0 and 1 are done here"),
        }
        if self.cfg.mode == Mode::Off {
            return no("it is switched off (mode = \"off\")");
        }
        if self.store.stopped() {
            return no("everything is stopped; tw-respond resume starts it again");
        }
        let age = now.wall.saturating_sub(r.seen_micros.div_euclid(1_000_000));
        if age > OLD_SECS {
            return no("what it is about was seen too long ago");
        }
        if age < -AHEAD_SECS {
            return no("what it is about lies in the future: a clock is wrong");
        }
        let lab = self.cfg.lab.documentation_addresses;
        let found = r.target(&self.cfg.own_public, lab, &self.cfg.planted_names);
        let judged = found.and_then(|(a, proof)| Ok((a, proof, r.mac()?)));
        let (address, evidence, mac) = match judged {
            Ok(x) => x,
            Err(why) => return Answer::Refused(why),
        };
        if let Some(Err(why)) = self.firewall.as_ref().map(|f| f.takes(address)) {
            return Answer::Refused(why);
        }
        match Never::read(&self.cfg.never_touch) {
            Err(e) => {
                self.trouble(
                    "never",
                    now,
                    "nothing is done without the never-touch list",
                    &e,
                );
                return Answer::Refused(e);
            }
            Ok(n) => {
                if let Some(line) = n.covers(address, mac) {
                    return Answer::Refused(format!("it is on the never-touch list: {line}"));
                }
            }
        }
        let planned = self.store.update(|s| {
            let a = self.plan(s, r, address, evidence, now);
            (a, s.halted.clone())
        });
        match planned {
            Ok((a, halted)) => {
                if let (Answer::Refused(why), Some(h)) = (&a, halted)
                    && h.at == *now
                {
                    self.log.loud(now.wall, "HALTED", why);
                }
                a
            }
            Err(e) => {
                self.trouble(
                    "record",
                    now,
                    "cannot record an action, so nothing is done",
                    &e,
                );
                Answer::Later(e)
            }
        }
    }

    /// The part of the decision that depends on other actions.
    fn plan(
        &self,
        s: &mut State,
        r: &Request,
        address: IpAddr,
        evidence: String,
        now: &Stamp,
    ) -> Answer {
        if let Some(a) = s.actions.iter().find(|a| a.request == r.id) {
            return Answer::Known(format!("this request led to action {}", a.id));
        }
        if let Some(h) = &s.halted {
            return Answer::Refused(format!("halted: {}", h.why));
        }
        let live = self.cfg.mode == Mode::Live;
        let same = |a: &&Action| a.live == live && a.address == address;
        if let Some(a) = s.actions.iter().filter(same).find(|a| !a.over()) {
            return Answer::Known(format!("action {} is about this address already", a.id));
        }
        let spared = |a: &&Action| {
            let ended = a.ended.as_ref();
            a.undone && ended.is_some_and(|e| e.until(now) < SPARED_SECS)
        };
        if let Some(a) = s.actions.iter().filter(same).find(spared) {
            return Answer::Refused(format!(
                "action {} about this address was undone by hand less than a day ago",
                a.id
            ));
        }
        // Read again after a restart of the engine.
        if s.actions
            .iter()
            .filter(same)
            .any(|a| a.seen_micros >= r.seen_micros)
        {
            return Answer::Known("a later one about this address was dealt with".into());
        }
        let counts = |a: &&Action| {
            let since = s.resumed.as_ref().is_none_or(|r| {
                // Made after the owner let it go on.
                a.made.until(now) <= r.until(now)
            });
            a.live == live && since && a.made.until(now) < RATE_SECS
        };
        if s.actions.iter().filter(counts).count() >= RATE {
            let why = format!(
                "{RATE} actions within {} minutes is the most, and one more was asked for, about {address}. Nothing new is done until: tw-respond resume",
                RATE_SECS / 60
            );
            s.halted = Some(Halted {
                at: now.clone(),
                why: why.clone(),
            });
            return Answer::Refused(why);
        }
        let again = s.actions.iter().any(|a| same(&a));
        let secs = if again {
            self.cfg.repeat_secs
        } else {
            self.cfg.first_secs
        };
        let a = Action {
            id: r.id.chars().take(12).collect(),
            request: r.id.clone(),
            address,
            rule: clean(&r.rule, 60),
            evidence,
            seen_micros: r.seen_micros,
            live,
            phase: Phase::Planned,
            secs,
            made: now.clone(),
            left: secs,
            at: now.clone(),
            jumped: false,
            why_ended: None,
            undone: false,
            ended: None,
        };
        if s.get(&a.id).is_some() {
            return Answer::Refused("its number is taken".into());
        }
        // Not without a trace of it.
        if let Err(e) = self.log.action(now.wall, "planned", about(&a, now)) {
            return Answer::Later(e);
        }
        let id = a.id.clone();
        s.actions.push(a);
        Answer::Planned(id)
    }

    // ---- doing ----

    /// What follows from time, the settings, the list and the stop. Doing it
    /// twice is the same as once.
    fn books(&self, s: &mut State, now: &Stamp, stopped: bool, never: Option<&Never>) {
        let jumped = s.clock.as_ref().is_some_and(|c| {
            c.boot == now.boot && c.offset().abs_diff(now.offset()) > JUMP_SECS.unsigned_abs()
        });
        if jumped || s.clock.as_ref().is_none_or(|c| c.boot != now.boot) {
            s.clock = Some(now.clone());
        }
        let lab = self.cfg.lab.documentation_addresses;
        for a in s.actions.iter_mut().filter(|a| !a.over()) {
            a.jumped |= jumped && a.live;
            // So that little is lost if the machine goes off and wakes up in
            // the past.
            if a.at.boot != now.boot || a.at.until(now) >= 300 {
                a.left = a.left(now);
                a.at = now.clone();
            }
            let listed = never.and_then(|n| n.covers(a.address, None));
            let own = address::may(a.address, &self.cfg.own_public, lab);
            let why = if stopped {
                Some(STOPPED.to_string())
            } else if a.mode() != self.cfg.mode {
                Some(format!("the mode is {} now", self.cfg.mode.name()))
            } else if let Some(line) = listed {
                Some(format!("it is on the never-touch list now: {line}"))
            } else if let Err(why) = own {
                Some(why)
            } else {
                (a.left(now) <= 0).then(|| "its time was up".to_string())
            };
            if let Some(why) = why {
                a.lift(&why);
            }
            if !a.live {
                match a.phase {
                    Phase::Planned => a.phase = Phase::Active,
                    Phase::Lifting => a.end(now),
                    _ => {}
                }
            }
        }
        s.prune(now);
    }

    /// Does what there is to do. Call it about once a second, and only while
    /// holding [`Store::only_one`].
    pub fn tick(&self) {
        let now = self.clock.now();
        let stopped = self.store.stopped();
        let never = Never::read(&self.cfg.never_touch);
        if let Err(e) = &never {
            self.trouble(
                "never",
                &now,
                "nothing is done without the never-touch list",
                e,
            );
        }
        let never = never.ok();
        let changed = self.store.update(|s| {
            let before = s.clone();
            self.books(s, &now, stopped, never.as_ref());
            (before != *s).then(|| (before, s.clone()))
        });
        let recorded = changed.is_ok();
        match changed {
            Ok(None) => {}
            Ok(Some((old, new))) => self.tell(&old, &new, &now),
            Err(e) => {
                let what = "cannot record what is done; nothing new is done meanwhile";
                self.trouble("record", &now, what, &e);
            }
        }
        // Blocks have to end even if that cannot be recorded.
        let state = self.store.read().map(|mut s| {
            self.books(&mut s, &now, stopped, never.as_ref());
            s
        });
        let r = self.talk(state, &now, recorded, never.is_some());
        let mut t = self.talking();
        match r {
            Ok(false) => {}
            Ok(true) => {
                if t.fails > 0 {
                    eprintln!("tw-respond: the firewall answers again");
                }
                t.told.retain(|(k, _)| *k != "firewall");
                (t.fails, t.problem) = (0, None);
            }
            Err(e) => {
                t.fails = t.fails.saturating_add(1);
                t.not_before = now.up + (1 << t.fails.min(6)).min(PAUSE_SECS);
                t.problem = Some(clean(&e, 300));
                drop(t);
                let what = "cannot do at the firewall what is to be done, and will try again";
                self.trouble("firewall", &now, what, &e);
            }
        }
    }

    /// Returns whether it talked with the firewall at all.
    fn talk(
        &self,
        state: Result<State, String>,
        now: &Stamp,
        recorded: bool,
        listed: bool,
    ) -> Result<bool, String> {
        let Some(f) = &self.firewall else {
            return Ok(false);
        };
        let live = self.cfg.mode == Mode::Live;
        {
            let t = self.talking();
            let busy = |s: &State| {
                (s.actions.iter())
                    .any(|a| a.live && matches!(a.phase, Phase::Planned | Phase::Lifting))
            };
            // Without `live` nothing was made, unless the record says so.
            let check = |s: &State| {
                (live || s.actions.iter().any(|a| a.live && !a.over())) && now.up >= t.next_check
            };
            let needed = state.as_ref().map_or(live, |s| busy(s) || check(s));
            if !needed || (t.fails > 0 && now.up < t.not_before) {
                return Ok(false);
            }
        }
        let mut held = f.ours()?;
        let s = match state {
            Ok(s) => s,
            Err(e) => {
                // Nobody knows any more how long these were to last.
                for h in &held {
                    f.lift(h)?;
                }
                let why = format!(
                    "{e}. {} blocks were lifted, and nothing new is done until this is mended",
                    held.len()
                );
                self.trouble("lost", now, "the record cannot be read", &why);
                return Ok(true);
            }
        };
        for a in s
            .actions
            .iter()
            .filter(|a| a.live && a.phase == Phase::Lifting)
        {
            self.take_away(f.as_ref(), &mut held, a, now)?;
        }
        if live && recorded && listed {
            for a in s
                .actions
                .iter()
                .filter(|a| a.live && a.phase == Phase::Planned)
            {
                self.put(f.as_ref(), &mut held, a)?;
            }
        }
        self.compare(f.as_ref(), &held)?;
        self.talking().next_check = now.up + CHECK_SECS;
        Ok(true)
    }

    fn take_away(
        &self,
        f: &dyn Firewall,
        held: &mut Vec<Held>,
        a: &Action,
        now: &Stamp,
    ) -> Result<(), String> {
        for h in held.iter().filter(|h| h.is(&a.id, a.address)) {
            f.lift(h)?;
        }
        held.retain(|h| !h.is(&a.id, a.address));
        self.change(&a.id, |x| {
            if x.phase == Phase::Lifting {
                x.end(now);
            }
        })
    }

    /// Makes sure that the firewall has the block once.
    fn put(&self, f: &dyn Firewall, held: &mut Vec<Held>, a: &Action) -> Result<(), String> {
        let is = |h: &&Held| h.is(&a.id, a.address);
        if !held.iter().any(|h| is(&h)) {
            // Anything may have changed while the ones before were made.
            let now = self.clock.now();
            let never = Never::read(&self.cfg.never_touch);
            let covered = never.map(|n| n.covers(a.address, None).is_some());
            if covered != Ok(false) || self.store.stopped() {
                return Ok(());
            }
            let secs = a.left(&now);
            if secs <= 0 {
                return Ok(());
            }
            f.make(&Block {
                id: a.id.clone(),
                address: a.address,
                secs,
            })?;
            *held = f.ours()?;
        }
        let mine: Vec<Held> = held.iter().filter(is).cloned().collect();
        let Some((_, more)) = mine.split_first() else {
            let why = "the firewall said yes but does not have it";
            self.log.loud(
                self.clock.now().wall,
                why,
                &about(a, &self.clock.now()).to_string(),
            );
            return self.change(&a.id, |x| x.lift(why));
        };
        // An answer that never came, and the same asked again.
        for h in more {
            f.lift(h)?;
            held.retain(|x| x != h);
        }
        // If it was undone meanwhile it stays so, and is lifted next.
        self.change(&a.id, |x| {
            if x.phase == Phase::Planned {
                x.phase = Phase::Active;
            }
        })
    }

    /// Lifts what nobody has on record, and notes what is gone.
    fn compare(&self, f: &dyn Firewall, held: &[Held]) -> Result<(), String> {
        let s = self.store.read()?;
        let now = self.clock.now();
        let open = || s.actions.iter().filter(|a| a.live && !a.over());
        for h in held {
            if !open().any(|a| h.is(&a.id, a.address)) {
                f.lift(h)?;
                let why =
                    json!({"address": h.address.to_string(), "why": "nobody has it on record"});
                let _ = self.log.action(now.wall, "lifted", why);
            }
        }
        for a in open().filter(|a| a.phase == Phase::Active) {
            if held.iter().any(|h| h.is(&a.id, a.address)) {
                continue;
            }
            self.change(&a.id, |x| {
                if x.phase != Phase::Active {
                } else if x.left(&now) <= CHECK_SECS {
                    x.lift("its time was up");
                    x.end(&now);
                } else if x.jumped {
                    // The firewall goes by the time of day and was misled.
                    x.phase = Phase::Planned;
                } else {
                    x.lift("somebody else took it away at the firewall");
                    x.end(&now);
                }
            })?;
        }
        Ok(())
    }

    fn change(&self, id: &str, f: impl FnOnce(&mut Action)) -> Result<(), String> {
        let now = self.clock.now();
        let (old, new) = self.store.update(|s| {
            let old = s.clone();
            if let Some(a) = s.get(id) {
                f(a);
            }
            (old, s.clone())
        })?;
        self.tell(&old, &new, &now);
        Ok(())
    }

    /// Writes down which actions have moved on.
    fn tell(&self, old: &State, new: &State, now: &Stamp) {
        for a in &new.actions {
            let before = old.actions.iter().find(|o| o.id == a.id).map(|o| o.phase);
            if before == Some(a.phase) {
                continue;
            }
            let what = match (a.phase, a.live) {
                (Phase::Planned, _) => "to be made again, the clock has jumped",
                (Phase::Active, true) => "blocked",
                (Phase::Active, false) => "would be blocked (dry-run)",
                (Phase::Lifting, _) => "to be lifted",
                (Phase::Ended, true) => "ended",
                (Phase::Ended, false) => "would have ended (dry-run)",
            };
            let mut v = about(a, now);
            v["why"] = a.why_ended.clone().into();
            if let Err(e) = self.log.action(now.wall, what, v) {
                self.trouble("log", now, "cannot write down what is done", &e);
            }
        }
    }

    fn talking(&self) -> std::sync::MutexGuard<'_, Talk> {
        self.talk.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Tells of a trouble, but the same one only now and then.
    fn trouble(&self, kind: &'static str, now: &Stamp, what: &str, why: &str) {
        let mut t = self.talking();
        if (t.told.iter()).any(|(k, at)| *k == kind && now.up - at < AGAIN_SECS) {
            return;
        }
        t.told.retain(|(k, _)| *k != kind);
        t.told.push((kind, now.up));
        drop(t);
        self.log.loud(now.wall, what, why);
    }

    /// What is wrong now, for whoever looks.
    pub fn problem(&self) -> Option<String> {
        self.talking().problem.clone()
    }

    // ---- the owner's commands ----

    /// Undoes those that `which` picks. Returns their numbers.
    pub fn undo(&self, which: impl Fn(&Action) -> bool) -> Result<Vec<String>, String> {
        let now = self.clock.now();
        let (old, new, ids) = self.store.update(|s| {
            let old = s.clone();
            let mut ids = vec![];
            for a in s.actions.iter_mut().filter(|a| !a.over() && which(a)) {
                a.lift("undone by hand");
                a.undone = true;
                ids.push(a.id.clone());
            }
            (old, s.clone(), ids)
        })?;
        self.tell(&old, &new, &now);
        Ok(ids)
    }

    /// Takes all blocks away, without waiting for the program that is running.
    /// For after [`Store::stop`]. Returns how many it took away, or `None` if
    /// nothing was live and so the firewall was not looked at.
    ///
    /// `again` is how long to wait before looking a second time, for a request
    /// that was already on its way to the firewall.
    pub fn take_all_away(&self, again: Duration) -> Result<Option<usize>, String> {
        let live = self.store.read().map_or(true, |s| s.any_live());
        if self.cfg.mode != Mode::Live && !live {
            return Ok(None);
        }
        let mut n = self.clear()?;
        std::thread::sleep(again);
        n += self.clear()?;
        Ok(Some(n))
    }

    fn reach(&self) -> Result<&dyn Firewall, String> {
        let none = "there is no firewall to ask with these settings";
        self.firewall.as_deref().ok_or_else(|| none.to_string())
    }

    /// Takes away all blocks the firewall has of this program.
    fn clear(&self) -> Result<usize, String> {
        let f = self.reach()?;
        let held = f.ours()?;
        for h in &held {
            f.lift(h)?;
        }
        Ok(held.len())
    }

    /// Takes away these, without the program that is running.
    pub fn clear_some(&self, ids: &[String]) -> Result<(), String> {
        let s = self.store.read()?;
        let mine: Vec<&Action> = (s.actions.iter())
            .filter(|a| a.live && ids.contains(&a.id))
            .collect();
        if mine.is_empty() {
            return Ok(());
        }
        let f = self.reach()?;
        for h in f.ours()? {
            if mine.iter().any(|a| h.is(&a.id, a.address)) {
                f.lift(&h)?;
            }
        }
        Ok(())
    }

    /// Lets new actions happen again after a stop or a halt.
    pub fn resume(&self) -> Result<(), String> {
        let now = self.clock.now();
        self.log.action(now.wall, "resumed by hand", json!({}))?;
        let stopped = self.store.stopped();
        let (old, new) = self.store.update(|s| {
            let old = s.clone();
            // The program that runs may have seen nothing of the stop. What was
            // to be taken away then must not come back.
            for a in s.actions.iter_mut().filter(|a| stopped && !a.over()) {
                a.lift(STOPPED);
            }
            s.halted = None;
            s.resumed = Some(now.clone());
            (old, s.clone())
        })?;
        self.tell(&old, &new, &now);
        self.store.unstop()
    }

    /// Waits until these are over, or for `most`.
    pub fn wait_over(&self, ids: &[String], most: Duration) -> bool {
        let began = Instant::now();
        loop {
            let s = self.store.read();
            let over =
                s.is_ok_and(|s| !(s.actions.iter()).any(|a| ids.contains(&a.id) && !a.over()));
            if over || began.elapsed() >= most {
                return over;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
