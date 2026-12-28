//! The stages.

use crate::attention::{self, Owner};
use crate::catalogue::{Catalogue, Due, Odd};
use crate::config::Config;
use crate::habits;
use crate::index::{Client, Doc, Stored, now_micros};
use crate::lists;
use crate::page;
use crate::profiles;
use crate::reflex;
use crate::respond::{self, Asker};
use crate::rhythms;
use crate::series::{self, CaughtUp, Said, Use, Useful};
use crate::tail::{MAX_LINE, Place, Tail, free};
use crate::watch::{Captures, Heard, News, State, Watch};
use serde_json::{Value, json};
use stagelanes_arch::{Priority, Topology};
use stagelanes_pipe::{CorePlan, StageCtx, StageSpec, link, spawn_stage};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::{JoinHandle, sleep};
use std::time::{Duration, Instant};
use tw_device::Book;
use tw_event::{Event, Source};
use tw_ingest::{Counts, Format, Reject, Tally, capture, capture_time, read_bytes};
use tw_rules::{Detection, Rules};
use tw_template::MASK_VERSION;
use tw_template::alert::{self, Found};

/// Entries between two stages. Few, because each can hold a large event.
const LINK: usize = 128;
/// Bytes of detections held in memory while the index does not answer. After
/// that the stages wait, and the files hold the rest.
const MAX_WAITING: usize = 32 << 20;
/// Largest file of detections the index refused. More are only counted.
const MAX_SET_ASIDE: u64 = 16 << 20;
const SECOND: Duration = Duration::from_secs(1);

struct Line {
    input: usize,
    text: Vec<u8>,
    place: Place,
}

struct Parsed {
    input: usize,
    event: Option<Box<Event>>,
    message: Option<Box<Message>>,
    /// A capture tool speaks of itself.
    said: Option<Said>,
    /// It should have been an event and is none.
    unread: bool,
    place: Place,
}

/// What the catalogue needs of a Wazuh alert.
struct Message {
    found: Option<Found>,
    /// The alert, if it did not become an event that has it.
    unread: Option<Event>,
    /// The start of a line that is no alert at all.
    broken: Option<String>,
}

/// Bytes kept of such a line.
const BROKEN: usize = 4 << 10;

impl Message {
    /// `event` is what the line became, or why it became none.
    fn new(event: Result<&Event, &Reject>, line: &[u8]) -> Message {
        let mut m = Message {
            found: None,
            unread: None,
            broken: None,
        };
        match event {
            Ok(e) => m.found = alert::read(&e.raw),
            Err(Reject::Empty) => {}
            Err(_) => match unread(&String::from_utf8_lossy(line)) {
                Some(e) => {
                    m.found = alert::read(&e.raw);
                    m.unread = Some(e);
                }
                None => {
                    let start = &line[..line.len().min(BROKEN)];
                    m.broken = Some(String::from_utf8_lossy(start).into_owned());
                }
            },
        }
        m
    }
}

/// An alert the reader has refused, because of its time, say. It may be a canary
/// or have a new message all the same.
fn unread(line: &str) -> Option<Event> {
    let v = tw_ingest::object(line).ok()?;
    let ts = v["timestamp"].as_str().and_then(tw_event::parse_timestamp);
    let mut e = Event::new(Source::Wazuh, "alert", v);
    e.ts_micros = ts;
    Some(e)
}

/// The group of the rules in `deploy/manager` for what a gateway's firewall logs.
const FIREWALL: &str = "unifi_firewall";

/// Whether the alert is such an entry. The rule says so and not the message, so
/// nobody can give this name to another one.
fn firewall_entry(e: &Event) -> bool {
    let groups = e.raw["rule"]["groups"].as_array();
    groups.is_some_and(|g| g.iter().any(|g| g == FIREWALL))
}

/// Returns whether the message is new or rare.
fn learn(
    c: &mut Catalogue,
    rules: &Rules,
    input: &str,
    p: &Parsed,
    wall: i64,
    now: Instant,
) -> Option<Odd> {
    let m = p.message.as_ref()?;
    if let Some(start) = &m.broken {
        c.unreadable((input, p.place.line), start, wall, now);
        return None;
    }
    let e = p.event.as_deref().or(m.unread.as_ref())?;
    if rules.is_canary(e) {
        c.canary();
        return None;
    }
    if firewall_entry(e) {
        c.firewall();
        return None;
    }
    let Some(f) = &m.found else {
        c.no_message();
        return None;
    };
    let line = (input, p.place.line);
    c.add(line, f, &e.raw, e.ts_micros, wall, now)
}

enum Out {
    Found(Box<Doc>),
    /// Every line of an input before this place has been looked at.
    Done(usize, Place),
}

#[derive(Default)]
struct Waiting {
    found: VecDeque<Doc>,
    bytes: usize,
    done: BTreeMap<usize, Place>,
}

#[derive(Default)]
struct Shared {
    stop: AtomicBool,
    tally: Mutex<Tally>,
    rules: Mutex<tw_rules::Stats>,
    waiting: Mutex<Waiting>,
    /// The last stage has ended; nothing more will be added to `waiting`.
    ended: AtomicBool,
    behind: Mutex<BTreeMap<String, u64>>,
    truncated: AtomicU64,
    lost_places: AtomicU64,
    files_not_read: AtomicU64,
    read_errors: AtomicU64,
    stored: AtomicU64,
    /// Taken from `waiting` and not stored yet.
    held: AtomicU64,
    without_evidence: AtomicU64,
    already: AtomicU64,
    not_compared: AtomicU64,
    set_aside: AtomicU64,
    failed_writes: AtomicU64,
    /// New lines per input, since `deliver` last looked.
    heard: Mutex<BTreeMap<usize, Heard>>,
    /// When the reader last began to go through all inputs.
    round: Mutex<Option<Instant>>,
    captures: Mutex<Captures>,
    names: Vec<String>,
    /// Held while what was learned is saved: no input begins meanwhile.
    recorded: Mutex<Recorded>,
    /// Held while `places.json` is written. Taken before `recorded`.
    writing: Mutex<()>,
    /// The sources, as [`Watch::status`] gives them.
    sources: Mutex<Value>,
    catalogue: Option<Mutex<Catalogue>>,
    devices: Option<Book>,
    series: Option<tw_signal::Book>,
    respond: Option<Arc<respond::Counts>>,
    rhythms: Option<rhythms::Book>,
    reflex: Option<reflex::Book>,
    profiles: Option<profiles::Book>,
    lists: Option<lists::Book>,
    absence: Option<tw_signal::Watcher>,
    habits: Option<habits::Book>,
    useful: Mutex<Useful>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn try_lock<T>(m: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match m.try_lock() {
        Ok(g) => Some(g),
        Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// Polls hard while there is work, then sleeps between polls.
struct Idler(u32);

impl Idler {
    fn worked(&mut self, ctx: &mut StageCtx) {
        self.0 = 0;
        ctx.busy();
    }
    fn wait(&mut self, ctx: &mut StageCtx) {
        self.0 = self.0.saturating_add(1);
        ctx.idle();
        if self.0 > 200 {
            sleep(Duration::from_millis(5));
        }
    }
}

/// The places to go on from, on disk.
type Places = BTreeMap<String, Place>;

fn places_file(state: &Path) -> PathBuf {
    state.join("places.json")
}

fn read_places(state: &Path) -> Result<Places, String> {
    let p = places_file(state);
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Places::new()),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

fn write_places(state: &Path, places: &Places) -> std::io::Result<()> {
    let new = state.join("places.new");
    let f = std::fs::File::create(&new)?;
    serde_json::to_writer(&f, places)?;
    f.sync_all()?;
    std::fs::rename(new, places_file(state))?;
    // So that the name lasts too, and before that of any file with what was
    // learned since. Not every system can do it.
    if let Ok(d) = std::fs::File::open(state) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// The places as they are to be on the disk.
#[derive(Default)]
struct Recorded {
    places: Places,
    /// How many inputs have begun without a place to go on from, and how many of
    /// these beginnings are on the disk.
    begun: u64,
    written: u64,
}

impl Recorded {
    /// Whether what was learned may be saved. If it were before it is known where
    /// reading began, the next start would count the same lines again.
    fn may_save(&self) -> bool {
        self.written == self.begun
    }
}

pub struct Engine {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl Engine {
    pub fn start(cfg: Config) -> Result<Engine, String> {
        let mut rules = Rules::new(cfg.rules.clone());
        let client = Client::new(&cfg.index)?;
        std::fs::create_dir_all(&cfg.state).map_err(|e| format!("{}: {e}", cfg.state.display()))?;
        let places = read_places(&cfg.state)?;
        let heard = State::read(&cfg.state);
        let name = |i: &crate::config::Input| i.path.display().to_string();
        let set = &cfg.templates;
        let open = || Catalogue::open(&cfg.state, set.clone(), MASK_VERSION, Instant::now());
        let catalogue = set.enabled.then(open).transpose()?;
        let (set, inside) = (&cfg.devices, &cfg.rules.internal);
        let open = || Book::open(&cfg.state, set.clone(), inside.clone(), Instant::now());
        let devices = set.enabled.then(open).transpose()?;
        let series = series::open(&cfg)?;
        let (asker, asking) = match &cfg.respond {
            Some(r) => {
                let (a, t) = Asker::start(r.socket.clone());
                (Some(a), Some(t))
            }
            None => (None, None),
        };
        let rhythms = rhythms::open(&cfg)?;
        let reflex = reflex::open(&cfg)?;
        let profiles = profiles::open(&cfg)?;
        let lists = lists::open(&cfg)?;
        let absence = series::absence(&cfg, series.as_ref())?;
        let habits = habits::open(&cfg, series.as_ref())?;
        let names: Vec<String> = cfg.inputs.iter().map(name).collect();
        let shared = Arc::new(Shared {
            respond: asker.as_ref().map(Asker::counts),
            captures: Mutex::new(Captures::from_before(&heard, &names)),
            names,
            catalogue: catalogue.map(Mutex::new),
            devices,
            series,
            rhythms,
            reflex,
            profiles,
            lists,
            absence,
            habits,
            recorded: Mutex::new(Recorded {
                places: places.clone(),
                ..Recorded::default()
            }),
            ..Shared::default()
        });

        let mut inputs = Vec::new();
        for i in &cfg.inputs {
            let format = Format::from_name(&i.format).ok_or("unknown format")?;
            let name = i.path.display().to_string();
            let learned = shared.catalogue.as_ref();
            let learned = learned.map_or(0, |c| lock(c).last_line(&name));
            let recorded = shared.devices.as_ref().map_or(0, |d| d.last_line(&name));
            let counted = shared.series.as_ref().map_or(0, |b| b.last_line(&name));
            let regular = shared.rhythms.as_ref().map_or(0, |b| b.last_line(&name));
            let judged = shared.reflex.as_ref().map_or(0, |b| b.last_line(&name));
            let held = shared.profiles.as_ref().map_or(0, |b| b.last_line(&name));
            let listed = shared.lists.as_ref().map_or(0, |b| b.last_line(&name));
            let known = [learned, recorded, counted, regular, judged, held, listed];
            // Only Wazuh has a file for each day. The others are one that grows.
            let days = (format == Format::WazuhAlerts).then_some(cfg.catch_up_days);
            let t = Tail::with_days(i.path.clone(), places.get(&name).copied(), days)
                .max_line(i.max_line_bytes.unwrap_or(MAX_LINE))
                .number_after(known.into_iter().max().unwrap_or(0))
                .tell_start();
            if t.lost_place {
                shared.lost_places.fetch_add(1, Relaxed);
                eprintln!(
                    "hushwatch-engine: {name} was replaced while the engine was stopped, and the rest of the file it was in is gone; lines may be missing"
                );
            }
            let news = News::new(heard.place(&name).filter(|_| !t.lost_place));
            inputs.push((name, format, t, news));
        }
        let formats: Vec<Format> = inputs.iter().map(|i| i.1).collect();
        let sources: Vec<String> = cfg.inputs.iter().map(|i| i.source_name()).collect();

        let mut cores = Vec::new();
        if cfg.pin {
            let t = Topology::detect().map_err(|e| format!("cores: {e}"))?;
            cores = CorePlan::for_socket(&t, 0)
                .take(4)
                .map_err(|e| e.to_string())?;
        }
        let spec = |name: &str, n: usize| StageSpec {
            name: name.into(),
            cpu: cores.get(n).copied(),
            priority: Priority::Normal,
        };
        let (mut line_tx, mut line_rx) = link::<Line, LINK>();
        let (mut event_tx, mut event_rx) = link::<Parsed, LINK>();
        let (mut out_tx, mut out_rx) = link::<Out, LINK>();
        let mut stages = Vec::new();

        let s = shared.clone();
        stages.push(spawn_stage(spec("read", 0), move |ctx| {
            let mut idler = Idler(0);
            let mut looked = Instant::now() - SECOND;
            ctx.ready();
            while !s.stop.load(Relaxed) {
                let mut n = 0;
                *lock(&s.round) = Some(Instant::now());
                for (input, (name, _, tail, news)) in inputs.iter_mut().enumerate() {
                    // Before any of its lines goes on. If something is just being
                    // saved, nothing would be delivered either.
                    if let Some(p) = tail.start {
                        let Some(mut r) = try_lock(&s.recorded) else {
                            continue;
                        };
                        r.places.insert(name.clone(), p);
                        r.begun += 1;
                        tail.start = None;
                    }
                    let mut new = None;
                    let r = tail.read(|text, place| {
                        if news.is_new(place) {
                            new = Some(place);
                        }
                        line_tx.send(Line { input, text, place });
                    });
                    if let Some(place) = new {
                        let h = Heard {
                            at: Instant::now(),
                            wall_micros: now_micros(),
                            place,
                        };
                        lock(&s.heard).insert(input, h);
                    }
                    for note in tail.notes.drain(..) {
                        eprintln!("hushwatch-engine: {name}: {note}");
                    }
                    match r {
                        Ok(k) => {
                            let k = k.max(usize::from(tail.busy()));
                            news.round(k);
                            n += k;
                        }
                        Err(_) => {
                            s.read_errors.fetch_add(1, Relaxed);
                        }
                    }
                }
                if looked.elapsed() >= SECOND {
                    looked = Instant::now();
                    let b = inputs
                        .iter()
                        .map(|(n, _, t, _)| (n.clone(), t.behind()))
                        .collect();
                    *lock(&s.behind) = b;
                    s.truncated
                        .store(inputs.iter().map(|i| i.2.truncated).sum(), Relaxed);
                    s.files_not_read
                        .store(inputs.iter().map(|i| i.2.not_read).sum(), Relaxed);
                }
                if n > 0 {
                    idler.worked(ctx)
                } else {
                    idler.wait(ctx)
                }
            }
        }));

        let s = shared.clone();
        stages.push(spawn_stage(spec("parse", 1), move |ctx| {
            let mut idler = Idler(0);
            ctx.ready();
            loop {
                let mut counts: BTreeMap<usize, Counts> = BTreeMap::new();
                let got = line_rx.recv_with(256, |l| {
                    let c = counts.entry(l.input).or_default();
                    c.lines_in += 1;
                    let r = read_bytes(formats[l.input], &l.text);
                    let message = (formats[l.input] == Format::WazuhAlerts)
                        .then(|| Box::new(Message::new(r.as_ref(), &l.text)));
                    let mut said = None;
                    let mut unread = false;
                    let event = match r {
                        Ok(e) => {
                            c.events_out += 1;
                            Some(Box::new(e))
                        }
                        Err(e) => {
                            *c.rejects.entry(e.reason()).or_default() += 1;
                            let text = std::str::from_utf8(&l.text).ok();
                            let skipped = matches!(e, Reject::Skipped(_));
                            unread = !skipped && e != Reject::Empty;
                            if let Some(x) = text
                                .filter(|_| skipped)
                                .and_then(|t| capture(formats[l.input], t))
                            {
                                let at = text.and_then(capture_time);
                                lock(&s.captures).add(l.input, now_micros(), at, x);
                                said = text.and_then(|t| Said::new(x, t));
                            }
                            None
                        }
                    };
                    event_tx.send(Parsed {
                        input: l.input,
                        event,
                        message,
                        said,
                        unread,
                        place: l.place,
                    });
                });
                for (i, c) in &counts {
                    lock(&s.tally).add(formats[*i].source(), c);
                }
                match got {
                    None => break,
                    Some(0) => idler.wait(ctx),
                    Some(_) => idler.worked(ctx),
                }
            }
        }));

        let s = shared.clone();
        stages.push(spawn_stage(spec("detect", 2), move |ctx| {
            let mut asker = asker;
            let mut idler = Idler(0);
            ctx.ready();
            loop {
                let mut done = BTreeMap::new();
                let now = now_micros();
                let began = Instant::now();
                let wall = now;
                let got = event_rx.recv_with(256, |mut p| {
                    let now = p.place.now(now);
                    // The rules have not seen it yet, and a canary is worth more
                    // than the right time.
                    let unread = p.message.as_mut().and_then(|m| m.unread.as_mut());
                    if let Some(e) = unread.filter(|e| rules.is_canary(e)) {
                        e.ts_micros.get_or_insert(now);
                        let found = rules.see(e, now).into_iter();
                        out_tx.send_all(found.map(|d| Out::Found(Box::new(Doc::new(&d)))));
                    }
                    let odd = s.catalogue.as_ref().and_then(|c| {
                        learn(&mut lock(c), &rules, &s.names[p.input], &p, now, began)
                    });
                    if let (Some(d), Some(e)) = (&s.devices, &p.event) {
                        d.see((&s.names[p.input], p.place.line), e, now, began);
                    }
                    if let Some(b) = &s.series {
                        let line = (&s.names[p.input][..], p.place.line);
                        let source = &sources[p.input];
                        let taken = if let Some(e) = &p.event {
                            match b.see(line, source, e, now, began) {
                                true => Use::Yes,
                                false if e.ts_micros.is_none() => Use::Unread,
                                false => Use::Ahead,
                            }
                        } else if let Some(x) = &p.said {
                            match b.said(line, source, (x.at, x.packets), now, began) {
                                true => Use::Yes,
                                false => Use::Ahead,
                            }
                        } else if p.unread {
                            Use::Unread
                        } else {
                            Use::Yes
                        };
                        if s.absence.is_some() {
                            lock(&s.useful).add(source, taken, began);
                        }
                    }
                    if let (Some(b), Some(e)) = (&s.rhythms, &p.event) {
                        b.see((&s.names[p.input], p.place.line), e, now, began);
                    }
                    if let Some(e) = &p.event {
                        let found = rules.see(e, now);
                        let hits = s.lists.as_ref().map_or(vec![], |b| b.look(e, wall));
                        if let Some(b) = &s.reflex {
                            let line = reflex::Line {
                                input: &s.names[p.input],
                                number: p.place.line,
                                event: e,
                                found: &found,
                                hits: &hits,
                            };
                            b.see(line, &rules, wall, began);
                        }
                        // Not among `found`: nobody is asked for a block because of a list.
                        if let Some(b) = &s.lists {
                            let line = lists::Line {
                                input: &s.names[p.input],
                                number: p.place.line,
                                event: e,
                                hits: &hits,
                            };
                            b.see(line, now, began);
                        }
                        // Only for its own reports: they go to nobody else here.
                        if let (Some(b), Some(d)) = (&s.profiles, &s.devices) {
                            let line = profiles::Line {
                                input: &s.names[p.input],
                                number: p.place.line,
                                event: e,
                                found: &found,
                            };
                            b.see(line, d, now, began);
                        }
                        if let Some(a) = &mut asker {
                            a.offer(rules.proven(e), e, &found, now);
                        }
                        let found = found.into_iter();
                        out_tx.send_all(found.map(|d| Out::Found(Box::new(Doc::new(&d)))));
                        let found = p.message.as_ref().and_then(|m| m.found.as_ref());
                        if let (Some(odd), Some(f)) = (odd, found) {
                            let d = rules.message(odd.rule(), &f.text, e, now).into_iter();
                            out_tx.send_all(d.map(|d| Out::Found(Box::new(Doc::new(&d)))));
                        }
                    }
                    done.insert(p.input, p.place);
                });
                out_tx.send_all(done.into_iter().map(|(i, p)| Out::Done(i, p)));
                // Here and not where detections are delivered, which may have to wait
                // for the index.
                if let Some(b) = &s.reflex {
                    b.tick(now_micros());
                }
                match got {
                    None => break,
                    Some(0) => idler.wait(ctx),
                    Some(_) => {
                        *lock(&s.rules) = rules.stats();
                        idler.worked(ctx);
                    }
                }
            }
        }));

        let s = shared.clone();
        stages.push(spawn_stage(spec("output", 3), move |ctx| {
            let mut idler = Idler(0);
            ctx.ready();
            loop {
                if lock(&s.waiting).bytes >= MAX_WAITING && !s.stop.load(Relaxed) {
                    idler.wait(ctx);
                    continue;
                }
                let got = out_rx.recv_with(256, |o| {
                    let mut w = lock(&s.waiting);
                    match o {
                        Out::Found(d) => {
                            w.bytes += d.size();
                            w.found.push_back(*d);
                        }
                        Out::Done(i, p) => {
                            w.done.insert(i, p);
                        }
                    }
                });
                match got {
                    None => break,
                    Some(0) => idler.wait(ctx),
                    Some(_) => idler.worked(ctx),
                }
            }
            s.ended.store(true, Relaxed);
        }));

        let mut threads: Vec<_> = asking.into_iter().collect();
        for h in stages {
            let h = h.map_err(|e| e.to_string())?;
            threads.push(std::thread::spawn(move || {
                if h.join().is_err() {
                    // A stage that has died cannot be mended here. Ending the
                    // program lets it start again from the recorded place.
                    eprintln!("hushwatch-engine: a stage failed");
                    std::process::exit(1);
                }
            }));
        }
        if shared.devices.is_some() {
            let s = shared.clone();
            // Of its own, so that the page works while detections wait.
            let client = Client::new(&cfg.index)?;
            threads.push(std::thread::spawn(move || {
                if let Some(d) = &s.devices {
                    let more = || {
                        let profiles = s.profiles.as_ref().map_or("off", profiles::Book::state);
                        [
                            ("sources", lock(&s.sources).clone()),
                            ("profiles", profiles.into()),
                        ]
                    };
                    page::run(d, &client, more, &s.stop);
                }
            }));
        }
        {
            let s = shared.clone();
            // Of its own as well: also without a record of devices, and an index that does
            // not know this page must not hold up the other one.
            let client = Client::new(&cfg.index)?;
            let set = attention::Set::new(&cfg);
            threads.push(std::thread::spawn(move || {
                let mut caught = CaughtUp::default();
                let mut states: Option<(Instant, Vec<Value>)> = None;
                let make = || s.attention(&set, &mut caught, &mut states);
                attention::run(&client, make, &s.stop);
            }));
        }
        if shared.lists.is_some() {
            let s = shared.clone();
            // Of its own: to read a long list takes seconds, and no event waits for it.
            threads.push(std::thread::spawn(move || {
                let Some(b) = &s.lists else { return };
                let mut looked = Instant::now();
                while !s.stop.load(Relaxed) {
                    if looked.elapsed() >= b.pause() {
                        b.refresh(now_micros(), Instant::now());
                        looked = Instant::now();
                    }
                    sleep(Duration::from_millis(100));
                }
            }));
        }
        let (s, state) = (shared.clone(), cfg.state.clone());
        // Of its own, so that detections do not wait for a slow disk.
        threads.push(std::thread::spawn(move || {
            let mut failed = false;
            while !s.ended.load(Relaxed) {
                if !lock(&s.recorded).may_save() {
                    let r = s.write_places(&state);
                    if let (Err(e), false) = (&r, failed) {
                        eprintln!(
                            "hushwatch-engine: cannot record where reading begins, and saves nothing that is learned until it can: {e}"
                        );
                    }
                    failed = r.is_err();
                }
                sleep(Duration::from_millis(if failed { 1000 } else { 20 }));
            }
        }));
        let s = shared.clone();
        let grace = Duration::from_secs(cfg.silence_grace_secs);
        let watch = Watch::new(&cfg.inputs, grace, heard, Instant::now());
        threads.push(std::thread::spawn(move || {
            deliver(&s, &cfg, &client, watch)
        }));
        Ok(Engine { shared, threads })
    }

    /// The counters, as also stored in the index.
    pub fn status(&self) -> Value {
        self.shared.status()
    }

    /// Stops reading, finishes what was read and stores it.
    pub fn stop(self) {
        self.shared.stop.store(true, Relaxed);
        for t in self.threads {
            let _ = t.join();
        }
    }
}

impl Shared {
    fn write_places(&self, state: &Path) -> std::io::Result<()> {
        let _one = lock(&self.writing);
        let r = lock(&self.recorded);
        let (places, begun) = (r.places.clone(), r.begun);
        // Without the lock: the disk may be slow.
        drop(r);
        write_places(state, &places)?;
        lock(&self.recorded).written = begun;
        Ok(())
    }

    /// Tells reflex what other parts report about devices and hosts, before that is
    /// noted as stored. Returns whether there was anything new for it.
    fn reflect(&self, reports: &[Detection]) -> bool {
        let Some(b) = &self.reflex else { return false };
        let mut new = false;
        for d in reports {
            let devices = self.devices.as_ref();
            let who = devices.and_then(|x| reflex::address_of(x, &d.entity));
            new |= b.told(d, who, now_micros(), Instant::now());
        }
        new
    }

    /// What the page about attention gets. Without reflex nobody is asked anything.
    fn attention(
        &self,
        set: &attention::Set,
        caught: &mut CaughtUp,
        states: &mut Option<(Instant, Vec<Value>)>,
    ) -> Value {
        let wall = now_micros();
        let Some(b) = &self.reflex else {
            return attention::off(wall);
        };
        if (states.as_ref()).is_none_or(|(t, _)| t.elapsed() >= attention::STATES) {
            let all = [
                self.devices.as_ref().map(Book::status),
                self.absence.as_ref().map(tw_signal::Watcher::status),
                self.rhythms.as_ref().map(rhythms::Book::status),
                self.habits.as_ref().map(habits::Book::status),
                self.lists.as_ref().map(|b| b.status(wall)),
                self.profiles.as_ref().map(|b| b.state().into()),
            ];
            *states = Some((Instant::now(), attention::states(set, all)));
        }
        let looks = states.as_ref().map(|(_, v)| v.clone());
        let reading = caught.check(&lock(&self.behind), Instant::now()).is_some();
        let sources = lock(&self.sources).clone();
        let packets = {
            let c = lock(&self.captures);
            set.packets(|input, limit| c.packets(input, limit, wall))
        };
        // The lock of reflex is free again before the record is asked and any text is made.
        let a = b.attention(wall);
        let more = json!({
            "doubts": attention::doubts(set, &sources, &packets, reading, &a),
            "sources": sources,
            "looks": looks,
            "reading": reading,
            "guests_left_out": set.guests,
            "networks_ignored": set.ignored,
        });
        let had = |who, from, to| {
            let Some(d) = &self.devices else {
                return vec![];
            };
            let r = d.register();
            let all = r.had(who, from, to).into_iter();
            let one = |(d, behind): (&tw_device::Device, bool)| Owner {
                mac: d.mac.to_string(),
                behind,
                unsure: !d.used(who, from, to),
            };
            all.map(one).collect()
        };
        let more = more.as_object().cloned().unwrap_or_default();
        attention::view(&a, &had, more, wall)
    }

    fn status(&self) -> Value {
        let now = jiff::Timestamp::now();
        let tally = lock(&self.tally).clone();
        json!({
            "@timestamp": now.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            "balanced": tally.balanced(),
            "sources": tally.by_source,
            "rules": *lock(&self.rules),
            "heard": *lock(&self.sources),
            "messages": self.catalogue.as_ref().map(|c| lock(c).status()),
            "devices": self.devices.as_ref().map(Book::status),
            "series": self.series.as_ref().map(tw_signal::Book::status),
            "respond": self.respond.as_ref().map(|c| c.status()),
            "rhythms": self.rhythms.as_ref().map(rhythms::Book::status),
            "reflex": self.reflex.as_ref().map(reflex::Book::status),
            "profiles": self.profiles.as_ref().map(profiles::Book::status),
            "lists": self.lists.as_ref().map(|b| b.status(now_micros())),
            "absence": self.absence.as_ref().map(tw_signal::Watcher::status),
            "habits": self.habits.as_ref().map(habits::Book::status),
            "capture": lock(&self.captures).status(|i| self.names[i].clone()),
            "bytes_not_read_yet": *lock(&self.behind),
            "detections_stored": self.stored.load(Relaxed),
            "detections_waiting": lock(&self.waiting).found.len() as u64 + self.held.load(Relaxed),
            "detections_without_evidence": self.without_evidence.load(Relaxed),
            "detections_already_stored": self.already.load(Relaxed),
            "detections_not_compared": self.not_compared.load(Relaxed),
            "detections_set_aside": self.set_aside.load(Relaxed),
            "failed_writes": self.failed_writes.load(Relaxed),
            "read_errors": self.read_errors.load(Relaxed),
            "inputs_truncated": self.truncated.load(Relaxed),
            "places_lost": self.lost_places.load(Relaxed),
            "files_not_read": self.files_not_read.load(Relaxed),
        })
    }
}

/// Keeps a detection the index will never take, where somebody can find it.
fn set_aside(state: &Path, d: &Doc, why: &str) {
    use std::io::Write;
    let p = state.join("set_aside.jsonl");
    let kept = (|| {
        let mut f = std::fs::File::options()
            .append(true)
            .create(true)
            .open(&p)?;
        if f.metadata()?.len() >= MAX_SET_ASIDE {
            return Err(std::io::Error::other("it is full"));
        }
        writeln!(f, "{}", d.body)
    })();
    match kept {
        Ok(()) => eprintln!(
            "hushwatch-engine: the index refused a detection; it is in {}: {why}",
            p.display()
        ),
        Err(e) => eprintln!(
            "hushwatch-engine: the index refused a detection ({why}), and {} cannot take it: {e}",
            p.display()
        ),
    }
}

/// Stores detections, then records how far the inputs are done with.
fn deliver(s: &Shared, cfg: &Config, client: &Client, mut watch: Watch) {
    let mut marks: BTreeMap<usize, VecDeque<(Instant, Place)>> = BTreeMap::new();
    let mut batch = Waiting::default();
    let mut due: Option<Due> = None;
    let mut handed: Option<tw_device::Handed> = None;
    let mut regular: Option<rhythms::Handed> = None;
    let mut missed: Option<tw_signal::Handed> = None;
    let mut other: Option<tw_signal::Changes> = None;
    let mut risen: Option<reflex::Handed> = None;
    let mut unfit: Option<profiles::Handed> = None;
    let mut listed: Option<lists::Handed> = None;
    let mut caught = CaughtUp::default();
    let mut prepared = false;
    let mut told = Instant::now() - Duration::from_secs(60);
    let mut tries_left = 5;
    loop {
        // `ended` first: what is taken after it was set is the last.
        let ended = s.ended.load(Relaxed);
        let stop = s.stop.load(Relaxed);
        if batch.found.is_empty() {
            batch = std::mem::take(&mut *lock(&s.waiting));
        }
        let heard = std::mem::take(&mut *lock(&s.heard));
        let round = lock(&s.round).unwrap_or_else(Instant::now);
        let reports = if stop {
            vec![]
        } else {
            watch.check(heard, round, Instant::now(), now_micros())
        };
        if let Some(c) = &s.catalogue {
            let mut c = lock(c);
            c.tick(round, Instant::now());
            // Not again before the last ones are stored and written.
            if due.is_none() {
                let d = c.collect(Instant::now(), ended);
                batch.found.extend(d.reports.iter().map(Doc::new));
                due = Some(d);
            }
        }
        if ended && !lock(&s.recorded).may_save() {
            // Nobody else does it any more. If it fails, nothing is saved.
            let _ = s.write_places(&cfg.state);
        }
        let recorded = lock(&s.recorded);
        let may_save = recorded.may_save();
        let mut reflected = false;
        // The record need not wait for the index: a report is in its files until
        // the index has it.
        if let Some(d) = s.devices.as_ref().filter(|_| may_save) {
            d.work(round, now_micros(), Instant::now(), ended);
            if handed.is_none() {
                let h = d.reports(Instant::now(), ended);
                batch.found.extend(h.reports.iter().map(Doc::lasting));
                reflected |= s.reflect(&h.reports);
                handed = Some(h);
            }
        }
        if let Some(book) = &s.series {
            book.clock(now_micros(), Instant::now());
            if may_save {
                book.work(Instant::now(), ended);
            }
            // Once for both, or one would be told that the other was just there.
            let waits = (!stop && (s.absence.is_some() || s.habits.is_some()))
                .then(|| caught.check(&lock(&s.behind), Instant::now()));
            // As with the devices.
            if let Some(a) = s.absence.as_ref().filter(|_| may_save && missed.is_none()) {
                let now = Instant::now();
                if let Some(waits) = waits {
                    for (name, lines, minutes, why) in lock(&s.useful).bad(a.patience(), now) {
                        a.unusable(&name, lines, minutes, why, now_micros());
                    }
                    a.look(book, waits, now_micros(), now);
                }
                let h = a.reports();
                batch.found.extend(h.reports.iter().map(Doc::lasting));
                reflected |= s.reflect(&h.reports);
                missed = Some(h);
            }
            if let Some(b) = s.habits.as_ref().filter(|_| may_save) {
                // Whoever waits for an answer does not wait for the index.
                b.work(book, waits.flatten(), waits.is_some() && other.is_none());
                if other.is_none() {
                    let h = b.reports();
                    batch.found.extend(h.reports.iter().map(Doc::lasting));
                    reflected |= s.reflect(&h.reports);
                    other = Some(h);
                }
            }
        }
        if let Some(b) = s.rhythms.as_ref().filter(|_| may_save) {
            b.work(Instant::now(), ended);
            if regular.is_none() {
                let h = b.reports();
                batch.found.extend(h.reports.iter().map(Doc::lasting));
                reflected |= s.reflect(&h.reports);
                regular = Some(h);
            }
        }
        // Not told to reflex: these are only notes.
        if let (Some(b), Some(d), true) = (&s.profiles, &s.devices, may_save) {
            b.work(d, now_micros(), Instant::now(), ended);
            if unfit.is_none() {
                let h = b.reports(now_micros());
                batch.found.extend(h.reports.iter().map(Doc::lasting));
                unfit = Some(h);
            }
        }
        // Reflex has had the hits already, when their events came.
        if let Some(b) = s.lists.as_ref().filter(|_| may_save) {
            b.work(now_micros(), Instant::now(), ended);
            if listed.is_none() {
                let h = b.reports(now_micros());
                batch.found.extend(h.reports.iter().map(Doc::lasting));
                listed = Some(h);
            }
        }
        // After the others, whose reports it has just been told.
        if let Some(b) = s.reflex.as_ref().filter(|_| may_save) {
            b.work(Instant::now(), ended || reflected);
            if risen.is_none() {
                let h = b.reports();
                batch.found.extend(h.reports.iter().map(Doc::lasting));
                risen = Some(h);
            }
        }
        drop(recorded);
        let reported = !reports.is_empty();
        for d in &reports {
            eprintln!("hushwatch-engine: {}", d.summary);
            batch.found.push_back(Doc::new(d));
        }
        *lock(&s.sources) = watch.status(now_micros());
        let r = (|| {
            if !prepared {
                client.prepare()?;
                prepared = true;
            }
            let mut out = Stored::default();
            let r = client.store(&mut batch.found, &mut out);
            s.held.store(batch.found.len() as u64, Relaxed);
            s.stored.fetch_add(out.stored, Relaxed);
            s.without_evidence.fetch_add(out.without_evidence, Relaxed);
            s.already.fetch_add(out.already, Relaxed);
            let odd = s.not_compared.fetch_add(out.not_compared, Relaxed);
            if odd == 0 && out.not_compared > 0 {
                eprintln!(
                    "hushwatch-engine: the index does not say what it has; a stronger report may be replaced"
                );
            }
            for (d, why) in &out.refused {
                set_aside(&cfg.state, d, why);
                s.set_aside.fetch_add(1, Relaxed);
            }
            r
        })();
        if let Err(e) = r {
            s.failed_writes.fetch_add(1, Relaxed);
            eprintln!("hushwatch-engine: cannot store detections, will try again: {e}");
            if stop {
                tries_left -= 1;
                if tries_left == 0 {
                    // The place is not recorded, so they are found again.
                    return;
                }
            }
            sleep(SECOND * 2);
            continue;
        }
        watch.save(&cfg.state, reported || ended, &s.captures);
        if let (Some(c), Some(d)) = (&s.catalogue, due.take()) {
            // Without the lock: the disk may be slow.
            let dir = lock(c).dir();
            // What is in it was learned before now, so its start is noted.
            let may_save = lock(&s.recorded).may_save();
            let failed = if may_save { d.write(&dir) } else { d.put_off() };
            lock(c).written(&failed);
        }
        if let (Some(d), Some(h)) = (&s.devices, handed.take()) {
            d.stored(&h, Instant::now());
            // A report was handed out, so where reading began is on the disk.
            if ended && lock(&s.recorded).may_save() {
                d.work(round, now_micros(), Instant::now(), true);
            }
        }
        if let (Some(b), Some(h)) = (&s.rhythms, regular.take()) {
            b.stored(h, Instant::now());
            if ended && lock(&s.recorded).may_save() {
                b.work(Instant::now(), true);
            }
        }
        if let (Some(b), Some(h)) = (&s.reflex, risen.take()) {
            b.stored(h, Instant::now());
            if ended && lock(&s.recorded).may_save() {
                b.work(Instant::now(), true);
            }
        }
        if let (Some(b), Some(d), Some(h)) = (&s.profiles, &s.devices, unfit.take()) {
            b.stored(h, Instant::now());
            if ended && lock(&s.recorded).may_save() {
                b.work(d, now_micros(), Instant::now(), true);
            }
        }
        if let (Some(b), Some(h)) = (&s.lists, listed.take()) {
            b.stored(h, Instant::now());
            if ended && lock(&s.recorded).may_save() {
                b.work(now_micros(), Instant::now(), true);
            }
        }
        if let (Some(a), Some(h)) = (&s.absence, missed.take()) {
            a.stored(&h);
            if ended {
                // So that it is in the file, too.
                a.save();
            }
        }
        if let (Some(b), Some(h)) = (&s.habits, other.take()) {
            b.stored(&h);
            if ended {
                b.save();
            }
        }
        let now = Instant::now();
        let mut changed = false;
        for (i, p) in std::mem::take(&mut batch.done) {
            let q = marks.entry(i).or_default();
            if q.back().is_none_or(|(t, _)| now - *t >= SECOND * 10) {
                q.push_back((now, p));
            }
        }
        let old = Duration::from_secs(cfg.replay_secs);
        let mut recorded = lock(&s.recorded);
        let saved = &mut recorded.places;
        for (i, q) in &mut marks {
            while q.len() > 1 && now - q[1].0 >= old {
                q.pop_front();
            }
            let Some((t, p)) = q.front() else { continue };
            let input = &cfg.inputs[*i];
            let name = input.path.display().to_string();
            // What is read before this place will not be read again, so it has to
            // be in the files of whatever learns from it.
            let learned = |c: &Mutex<Catalogue>| lock(c).saved_up_to(*t);
            if now - *t >= old
                && saved.get(&name) != Some(p)
                && s.catalogue.as_ref().is_none_or(learned)
                && s.devices.as_ref().is_none_or(|d| d.saved_up_to(*t))
                && s.series.as_ref().is_none_or(|b| b.saved_up_to(*t))
                && s.rhythms.as_ref().is_none_or(|b| b.saved_up_to(*t))
                && s.reflex.as_ref().is_none_or(|b| b.saved_up_to(*t))
                && s.profiles.as_ref().is_none_or(|b| b.saved_up_to(*t))
                && s.lists.as_ref().is_none_or(|b| b.saved_up_to(*t))
            {
                saved.insert(name, *p);
                changed = true;
            }
        }
        let saved = if changed {
            saved.clone()
        } else {
            Places::new()
        };
        drop(recorded);
        if changed {
            match s.write_places(&cfg.state) {
                Ok(()) => {
                    for i in cfg.inputs.iter().filter(|i| i.consume) {
                        if let Some(p) = saved.get(&i.path.display().to_string())
                            && let Err(e) = free(&i.path, *p)
                        {
                            eprintln!(
                                "hushwatch-engine: cannot free space of {}: {e}",
                                i.path.display()
                            );
                        }
                    }
                }
                Err(e) => eprintln!("hushwatch-engine: cannot record the places reached: {e}"),
            }
        }
        if told.elapsed() >= Duration::from_secs(30) || ended {
            told = Instant::now();
            let v = s.status();
            // The health check looks at the age of this file.
            let _ = std::fs::write(cfg.state.join("status.json"), v.to_string());
            if let Err(e) = client.status(&v) {
                eprintln!("hushwatch-engine: cannot store the status: {e}");
            }
        }
        if ended && lock(&s.waiting).found.is_empty() {
            return;
        }
        sleep(Duration::from_millis(500));
    }
}

/// Reads files once, in order of time, and returns what was found, without
/// an index.
pub fn once(
    rules: tw_rules::Config,
    files: &[(Format, PathBuf)],
) -> Result<(Vec<Detection>, Tally, tw_rules::Stats), String> {
    let mut events = Vec::new();
    let mut tally = Tally::default();
    for (f, p) in files {
        let r = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let c = tw_ingest::read(*f, std::io::BufReader::new(r), |e| events.push(e))
            .map_err(|e| format!("{}: {e}", p.display()))?;
        tally.add(f.source(), &c);
    }
    events.sort_by_key(|e| e.ts_micros);
    let mut rules = Rules::new(rules);
    let now = now_micros();
    let mut found: Vec<_> = events.iter().flat_map(|e| rules.see(e, now)).collect();
    found.extend(rules.finish());
    Ok((found, tally, rules.stats()))
}
