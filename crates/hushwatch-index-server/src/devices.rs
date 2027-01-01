//! Between the page about devices and the engine, which keeps the record.
//!
//! The engine is reached by nobody. Every few seconds it calls here, says what
//! became of the orders it got, takes the new ones, and once a minute hands
//! over what the page shows. That is only held in memory: nothing about a
//! device is written to a file of the index, so nothing has to be deleted from
//! one.
//!
//! What it hands over is lines of JSON: what is new about orders, then the list,
//! then one line for each device. They hold text from strangers. Here it is
//! passed on as it is, and the page has to treat it as such.

use crate::App;
use crate::auth::Role;
use crate::http::{Call, Payload, Reply};
use hushwatch_index_store::{Error, Result};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::MutexGuard;
use std::time::{Duration, Instant, SystemTime};

/// Largest report that is taken.
const MAX_REPORT: usize = 64 << 20;
const MAX_ORDER: usize = 4 << 10;
/// Longest name of a device in bytes, as the engine keeps it.
const NAME: usize = 64;
/// Orders that can wait at a time.
const OPEN: usize = 100;
/// Without a call for this long the engine counts as stopped, and no order is
/// taken: it could otherwise be carried out when nobody expects it.
pub const AWAY: Duration = Duration::from_secs(30);
/// After this nobody waits for an order any more.
const PATIENCE: Duration = Duration::from_secs(120);
/// Outcomes that are kept, and for how long.
const OUTCOMES: usize = 200;
const KEEP: Duration = Duration::from_secs(600);

struct List {
    at: Instant,
    head: String,
    /// By hardware address.
    devices: HashMap<String, String>,
    /// What each is called, for the page about attention.
    names: HashMap<String, Value>,
}

struct Order {
    id: String,
    by: String,
    at: Instant,
    what: Value,
}

struct Outcome {
    id: String,
    at: Instant,
    done: bool,
    text: String,
}

#[derive(Default)]
pub struct Desk {
    /// When the engine called last.
    called: Option<Instant>,
    list: Option<List>,
    open: VecDeque<Order>,
    outcomes: VecDeque<Outcome>,
    orders: u64,
}

fn ago(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Written the one way that the engine writes it, or not at all.
fn address(s: &str) -> Result<&str> {
    let digit = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    let right = |(i, b): (usize, u8)| if i % 3 == 2 { b == b':' } else { digit(b) };
    if s.len() == 17 && s.bytes().enumerate().all(right) {
        Ok(s)
    } else {
        Err(Error::illegal("this is no hardware address"))
    }
}

pub fn refused(why: &str) -> Error {
    Error::new(403, "security_exception", why)
}

fn written(s: String) -> Reply {
    Reply {
        status: 200,
        body: Payload::Written(s.into_bytes()),
    }
}

/// Answers a call below `/_hushwatch/devices`. This is the only place that
/// decides who may do what there:
///
/// - `reader` and `owner` may look, as they may at alerts;
/// - only `owner` may change something;
/// - only `engine` may report, and take orders.
///
/// `admin` may do none of it: programs that have no business with the habits of
/// the house sign in with it, such as the manager.
pub fn route(app: &App, c: &Call, path: &[&str]) -> Result<Reply> {
    let role = c.user.role;
    match (c.method.as_str(), path) {
        ("POST", ["report"]) if role == Role::Engine => report(app, c),
        ("GET", ["report"]) | (_, ["report"]) => Err(refused("only the engine reports here")),
        ("GET", _) if !matches!(role, Role::Reader | Role::Owner) => Err(refused(
            "the devices are shown to users with the role reader or owner",
        )),
        ("GET", []) => Ok(list(app, c)),
        ("GET", ["order", id]) if role == Role::Owner => Ok(outcome(app, id)),
        ("GET", ["order", _]) => Err(refused("only the owner can ask about orders")),
        ("GET", [mac]) => one(app, address(mac)?),
        ("POST", [mac, what @ ("confirm" | "single" | "kind" | "delete")]) => {
            if role != Role::Owner {
                return Err(refused("only a user with the role owner can change this"));
            }
            order(app, c, address(mac)?, what)
        }
        _ => Err(Error::unsupported("this call about devices")),
    }
}

pub fn desk(app: &App) -> MutexGuard<'_, Desk> {
    app.desk.lock().unwrap_or_else(|e| e.into_inner())
}

impl Desk {
    /// When the engine last called about devices.
    pub fn called(&self) -> Option<Instant> {
        self.called
    }

    /// What a device is called, if it is in the record. One that was deleted is not.
    pub fn name(&self, mac: &str) -> Option<&Value> {
        self.list.as_ref()?.names.get(mac)
    }

    fn away(&self) -> bool {
        self.called.is_none_or(|t| t.elapsed() > AWAY)
    }

    fn sweep(&mut self) {
        self.open.retain(|o| o.at.elapsed() < PATIENCE);
        self.outcomes.retain(|o| o.at.elapsed() < KEEP);
        while self.outcomes.len() > OUTCOMES {
            self.outcomes.pop_front();
        }
    }
}

/// The engine calls. Either all of it is taken or nothing.
fn report(app: &App, c: &Call) -> Result<Reply> {
    if c.body.len() > MAX_REPORT {
        return Err(Error::new(413, "content_too_long_exception", "too long"));
    }
    // The text of a mistake would show what is in the report.
    let bad = |_| Error::parsing("this is no report about devices");
    let text = std::str::from_utf8(&c.body).map_err(|_| bad(()))?;
    let mut lines = text.lines();
    let object = |l: &str| -> Result<Value> {
        let v: Value = serde_json::from_str(l).map_err(|_| bad(()))?;
        v.is_object().then_some(v).ok_or_else(|| bad(()))
    };
    let first = object(lines.next().unwrap_or(""))?;
    let new = match lines.next() {
        None => None,
        Some(head) => {
            object(head)?;
            let (mut devices, mut names) = (HashMap::new(), HashMap::new());
            for l in lines {
                let v = object(l)?;
                let mac = address(v["mac"].as_str().unwrap_or("")).map_err(|_| bad(()))?;
                let name = json!({"mac": mac, "label": v["label"], "calls_itself": v["calls_itself"],
                    "gateway_calls_it": v["gateway_calls_it"]});
                names.insert(mac.to_string(), name);
                devices.insert(mac.to_string(), l.to_string());
            }
            Some(List {
                at: Instant::now(),
                head: head.to_string(),
                devices,
                names,
            })
        }
    };
    let mut d = desk(app);
    let now = Instant::now();
    d.called = Some(now);
    for o in first["done"].as_array().into_iter().flatten() {
        let id = o["id"].as_str().unwrap_or("");
        // The answer names the device, and a deleted one is to be forgotten.
        let named = d
            .open
            .iter()
            .any(|x| x.id == id && x.what["delete"].is_null());
        d.open.retain(|x| x.id != id);
        let failed = o["done"] != true;
        let text = o["text"].as_str().filter(|_| named || failed);
        d.outcomes.push_back(Outcome {
            id: id.into(),
            at: now,
            done: !failed,
            text: text.unwrap_or("").into(),
        });
    }
    // In the same step, so that nobody sees a device that is reported deleted.
    if new.is_some() {
        d.list = new;
    }
    d.sweep();
    let open = d.open.iter();
    let orders: Vec<Value> = open
        .map(|o| json!({"id": o.id, "by": o.by, "order": o.what}))
        .collect();
    Ok(Reply::ok(
        json!({"orders": orders, "have_list": d.list.is_some()}),
    ))
}

/// Who asks, and how old what is known here is. Ages are measured here, so the
/// clocks of the engine and the browser do not matter.
fn about(d: &Desk, c: &Call) -> Value {
    json!({
        "user": c.user.name,
        "may_change": c.user.role == Role::Owner,
        "engine_called_ms_ago": d.called.map(ago),
        "engine_away": d.away(),
        "list_ms_ago": d.list.as_ref().map(|l| ago(l.at)),
    })
}

fn list(app: &App, c: &Call) -> Reply {
    let mut v = json!({"alerts_kept_days": app.store.cfg.keep_days});
    let d = desk(app);
    v["about"] = about(&d, c);
    let mut s = v.to_string();
    if let Some(l) = &d.list {
        s.pop();
        s += &format!(",\"list\":{}}}", l.head);
    }
    written(s)
}

fn one(app: &App, mac: &str) -> Result<Reply> {
    let d = desk(app);
    let l = d.list.as_ref().and_then(|l| l.devices.get(mac));
    let none = || Error::new(404, "resource_not_found_exception", "no such device");
    l.cloned().map(written).ok_or_else(none)
}

/// Takes an order for the engine. The user may give it; see [`route`].
fn order(app: &App, c: &Call, mac: &str, what: &str) -> Result<Reply> {
    // A form or a link of another site cannot send this header, and a script of
    // one must ask first, which nobody here answers.
    if !c.on_purpose {
        return Err(refused(
            "a change needs the header [x-hushwatch: change] and a body of type application/json",
        ));
    }
    if c.body.len() > MAX_ORDER {
        return Err(Error::illegal("the order is too long"));
    }
    let b = c.json_body()?;
    let what = if what == "delete" {
        json!({"delete": {"mac": mac}})
    } else if what == "single" {
        let Some(yes) = b["yes"].as_bool() else {
            return Err(Error::illegal("say {\"yes\": true} or {\"yes\": false}"));
        };
        json!({"single": {"mac": mac, "yes": yes}})
    } else if what == "kind" {
        // Which kinds there are is known to the engine.
        let kind = match b.get("kind") {
            Some(Value::Null) => None,
            Some(Value::String(s)) if s.len() <= NAME => Some(s),
            _ => {
                return Err(Error::illegal(
                    "say {\"kind\": \"camera\"}, or {\"kind\": null} for none",
                ));
            }
        };
        json!({"kind": {"mac": mac, "kind": kind}})
    } else {
        let name = match &b["name"] {
            Value::Null => None,
            Value::String(s) if s.trim().len() <= NAME => Some(s.trim()),
            Value::String(_) => {
                return Err(Error::illegal(format!(
                    "the name is longer than {NAME} bytes"
                )));
            }
            _ => return Err(Error::illegal("the name must be a text")),
        };
        json!({"confirm": {"mac": mac, "name": name}})
    };
    let mut d = desk(app);
    d.sweep();
    let busy = |why: &str| Error::new(503, "service_unavailable", why);
    if d.away() {
        return Err(busy("the engine is not running, so nothing was changed"));
    }
    if d.open.len() >= OPEN {
        return Err(busy("too many changes are waiting; nothing was changed"));
    }
    d.orders += 1;
    // Different also after a restart, because the engine remembers them.
    let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let id = format!("{}-{}", t.unwrap_or_default().as_micros(), d.orders);
    d.open.push_back(Order {
        id: id.clone(),
        by: c.user.name.clone(),
        at: Instant::now(),
        what,
    });
    Ok(Reply::with(202, json!({ "order": id })))
}

fn outcome(app: &App, id: &str) -> Reply {
    let mut d = desk(app);
    d.sweep();
    let v = if let Some(o) = d.outcomes.iter().find(|o| o.id == id) {
        json!({"state": if o.done { "done" } else { "failed" }, "text": o.text})
    } else if d.open.iter().any(|o| o.id == id) {
        json!({"state": "waiting"})
    } else {
        json!({"state": "unknown"})
    };
    Reply::ok(v)
}
