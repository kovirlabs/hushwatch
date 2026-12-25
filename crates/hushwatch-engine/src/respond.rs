//! Asks `tw-respond`, a program of its own, to deal with what was found.
//!
//! This is all the engine can do: it holds no key and has no way to a
//! firewall. It says what it has seen, and does not wait: when nobody answers,
//! requests are tried again for a while and then counted as unanswered.
//! `tw-respond` decides by its own rules, and may only be writing it down.
//!
//! A detection is only recorded there (tier 0). A block (tier 1) is asked for
//! when the event itself proves who it was; see `Rules::proven`.

use crate::platform;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tw_event::{Event, clean};
use tw_rules::Detection;

/// Requests that wait. More are counted and dropped.
const WAITING: usize = 256;
/// An address is not asked about again for this long.
const QUIET: i64 = 60_000_000;
/// Addresses of which that is remembered.
const REMEMBERED: usize = 4096;
const PATIENCE: Duration = Duration::from_secs(5);
/// How long a request is tried. After that it would be refused as too old.
const TRIED: Duration = Duration::from_secs(300);

#[derive(Default)]
pub struct Counts {
    answers: Mutex<HashMap<String, u64>>,
    unanswered: AtomicU64,
    dropped: AtomicU64,
    problem: Mutex<Option<String>>,
    /// The engine is stopping.
    ended: AtomicBool,
}

impl Counts {
    pub fn status(&self) -> Value {
        json!({
            "answers": *self.answers.lock().unwrap_or_else(|e| e.into_inner()),
            "unanswered": self.unanswered.load(Relaxed),
            "dropped": self.dropped.load(Relaxed),
            "problem": *self.problem.lock().unwrap_or_else(|e| e.into_inner()),
        })
    }

    fn problem(&self, now: Option<String>) {
        let mut p = self.problem.lock().unwrap_or_else(|e| e.into_inner());
        match (&*p, &now) {
            (None, Some(e)) => eprintln!("hushwatch-engine: tw-respond does not answer: {e}"),
            (Some(_), None) => eprintln!("hushwatch-engine: tw-respond answers again"),
            _ => {}
        }
        *p = now;
    }
}

pub struct Asker {
    tx: SyncSender<(Instant, String)>,
    counts: Arc<Counts>,
    asked: HashMap<IpAddr, i64>,
}

impl Drop for Asker {
    fn drop(&mut self) {
        self.counts.ended.store(true, Relaxed);
    }
}

fn number(rule: &str, about: &str, ts: i64) -> String {
    let h = Sha1::digest(format!("respond\n{rule}\n{about}\n{ts}"));
    h.iter().map(|b| format!("{b:02x}")).collect()
}

impl Asker {
    /// The thread ends when the asker is gone and what waits has been tried.
    pub fn start(socket: PathBuf) -> (Asker, JoinHandle<()>) {
        let (tx, rx) = sync_channel(WAITING);
        let counts = Arc::new(Counts::default());
        let c = counts.clone();
        let t = std::thread::spawn(move || send(&socket, &rx, &c));
        let asked = HashMap::new();
        (Asker { tx, counts, asked }, t)
    }

    pub fn counts(&self) -> Arc<Counts> {
        self.counts.clone()
    }

    /// Passes on what one event has led to. `who` is the address it proves.
    pub fn offer(&mut self, who: Option<IpAddr>, e: &Event, found: &[Detection], now: i64) {
        if let (Some(a), Some(ts)) = (who, e.ts_micros) {
            self.block(a, ts, e, now);
        }
        for d in found.iter().filter(|_| who.is_none()) {
            self.put(&json!({
                "v": 1, "tier": 0, "id": number(d.rule, &d.entity, d.ts_micros),
                "rule": d.rule, "about": clean(&d.entity, 200),
                "summary": clean(&d.summary, 600), "seen_micros": d.ts_micros,
            }));
        }
    }

    fn block(&mut self, a: IpAddr, ts: i64, e: &Event, now: i64) {
        let recent = |at: &i64| now.abs_diff(*at) < QUIET.unsigned_abs();
        if self.asked.get(&a).is_some_and(recent) {
            return;
        }
        if self.asked.len() >= REMEMBERED {
            self.asked.retain(|_, at| recent(at));
        }
        if self.asked.len() >= REMEMBERED {
            // At worst somebody is asked about twice, which leads to nothing.
            self.asked.clear();
        }
        self.asked.insert(a, now);
        // Not the names and passwords he tried, which can be as long as he
        // likes.
        let keys = [
            "logtype", "node_id", "src_host", "src_port", "dst_host", "dst_port", "utc_time",
        ];
        let mut event = json!({});
        for k in keys {
            event[k] = match &e.raw[k] {
                Value::String(s) => s.chars().take(200).collect::<String>().into(),
                v @ Value::Number(_) => v.clone(),
                _ => Value::Null,
            };
        }
        let about = a.to_string();
        self.put(&json!({
            "v": 1, "tier": 1, "id": number("canary", &about, ts), "rule": "canary",
            "summary": format!("{about} tried to sign in at a canary"), "about": about,
            "seen_micros": ts, "source": e.source.name(), "event": event,
        }));
    }

    fn put(&self, r: &Value) {
        if self.tx.try_send((Instant::now(), r.to_string())).is_err() {
            self.counts.dropped.fetch_add(1, Relaxed);
        }
    }
}

fn send(socket: &std::path::Path, rx: &Receiver<(Instant, String)>, counts: &Counts) {
    // Until the asker is gone and nothing waits any more.
    while let Ok((since, r)) = rx.recv() {
        let mut pause = Duration::from_millis(200);
        loop {
            let said = platform::say(socket, &r, PATIENCE);
            let said = said.map_err(|e| e.to_string()).and_then(|s| {
                let v: Value = serde_json::from_str(&s).map_err(|e| e.to_string())?;
                let verdict = v["verdict"].as_str().ok_or("it says nothing")?;
                Ok((
                    clean(verdict, 20),
                    clean(v["why"].as_str().unwrap_or(""), 300),
                ))
            });
            let why = match said {
                Ok((v, _)) if v != "later" => {
                    let mut a = counts.answers.lock().unwrap_or_else(|e| e.into_inner());
                    *a.entry(v).or_default() += 1;
                    drop(a);
                    counts.problem(None);
                    break;
                }
                Ok((_, why)) => why,
                Err(e) => e,
            };
            counts.problem(Some(why));
            // When the engine ends each is tried once; after the next start the
            // same events are read again.
            if since.elapsed() >= TRIED || counts.ended.load(Relaxed) {
                counts.unanswered.fetch_add(1, Relaxed);
                break;
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_secs(5));
        }
    }
}
