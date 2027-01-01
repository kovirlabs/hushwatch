//! Between the page "What needs attention" and the engine.
//!
//! The engine calls every few seconds and hands over all that the page shows. As with the
//! devices, that is only held in memory and written to no file, and the engine is told
//! nothing: from this page nothing can be changed.
//!
//! What a device is called does not come with it. It is looked up in the record of devices
//! when somebody asks, so that a device that was deleted there has no name here either.
//!
//! The texts in it come from strangers. They are passed on as they are, and the page has to
//! treat them as such.

use crate::App;
use crate::auth::Role;
use crate::devices::{AWAY, desk, refused};
use crate::http::{Call, Reply};
use hushwatch_index_store::{Error, Result};
use serde_json::{Value, json};
use std::sync::MutexGuard;
use std::time::Instant;

/// Largest report that is taken. The engine sends less.
const MAX_REPORT: usize = 4 << 20;

pub struct Board {
    /// When this server was started.
    up: Instant,
    /// The latest report, and when it came.
    last: Option<(Instant, Value)>,
}

impl Board {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Board {
        Board {
            up: Instant::now(),
            last: None,
        }
    }
}

fn board(app: &App) -> MutexGuard<'_, Board> {
    app.board.lock().unwrap_or_else(|e| e.into_inner())
}

fn ago(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn away(t: Option<Instant>) -> bool {
    t.is_none_or(|t| t.elapsed() > AWAY)
}

/// Whether the engine runs, from when it last called about devices and here. One that runs
/// and does not call here is an older one, or something is wrong. One that was stopped
/// ends both at the same time, and must not count as running for a while after it.
fn runs(devices: Option<Instant>, here: Option<Instant>) -> bool {
    let later = |d: Instant| here.is_none_or(|h| d.saturating_duration_since(h) > AWAY / 2);
    !away(here) || (!away(devices) && devices.is_some_and(later))
}

/// Answers a call below `/_hushwatch/attention`. Who may look at devices may look here, and
/// nobody else, because it says as much about the house. Only the engine may report.
pub fn route(app: &App, c: &Call, path: &[&str]) -> Result<Reply> {
    let role = c.user.role;
    match (c.method.as_str(), path) {
        ("POST", ["report"]) if role == Role::Engine => report(app, c),
        (_, ["report"]) => Err(refused("only the engine reports here")),
        ("GET", _) if !matches!(role, Role::Reader | Role::Owner) => Err(refused(
            "what needs attention is shown to users with the role reader or owner",
        )),
        ("GET", []) => Ok(whole(app)),
        ("GET", ["count"]) => Ok(count(app)),
        _ if !matches!(role, Role::Reader | Role::Owner) => {
            Err(refused("nothing can be changed here"))
        }
        _ => Err(Error::unsupported("this call about attention")),
    }
}

/// Either all of it is taken or nothing.
fn report(app: &App, c: &Call) -> Result<Reply> {
    if c.body.len() > MAX_REPORT {
        return Err(Error::new(413, "content_too_long_exception", "too long"));
    }
    // The text of a mistake would show what is in the report.
    let bad = || Error::parsing("this is no report about attention");
    let v: Value = serde_json::from_slice(&c.body).map_err(|_| bad())?;
    let hosts = v["hosts"].as_array().ok_or_else(bad)?;
    if !v["reflex"].is_string() || !hosts.iter().all(Value::is_object) {
        return Err(bad());
    }
    board(app).last = Some((Instant::now(), v));
    Ok(Reply::ok(json!({"taken": true})))
}

/// The latest report, and how old what is known here is. Ages are measured here, so the
/// clocks of the engine and the browser do not matter.
fn whole(app: &App) -> Reply {
    let (up, last) = {
        let b = board(app);
        (b.up, b.last.clone())
    };
    let d = desk(app);
    let at = last.as_ref().map(|l| l.0);
    let mut report = last.map(|l| l.1);
    // Whoever is not in the record, or was deleted there, is nobody here either.
    let named = |own: &mut Value| {
        *own = match own["mac"].as_str().and_then(|m| d.name(m)) {
            None => Value::Null,
            Some(name) => {
                let mut v = name.clone();
                v["behind"] = own["behind"].clone();
                v["unsure"] = own["unsure"].clone();
                v
            }
        };
    };
    let all = |x: Option<&mut Value>| {
        let by = x.and_then(|x| x.get_mut("by")?.as_array_mut());
        by.into_iter().flatten().for_each(&named);
    };
    let hosts = report.as_mut().and_then(|r| r["hosts"].as_array_mut());
    for h in hosts.into_iter().flatten() {
        h.get_mut("device").into_iter().for_each(&named);
        all(h.get_mut("now"));
        let signs = h.get_mut("signs").and_then(Value::as_array_mut);
        signs
            .into_iter()
            .flatten()
            .for_each(|s| all(s.get_mut("had")));
    }
    Reply::ok(json!({
        "about": {
            "server_up_ms": ago(up),
            "reported_ms_ago": at.map(ago),
            "away": away(at),
            "engine_runs": runs(d.called(), at),
        },
        "report": report,
    }))
}

/// For the mark at the links of other pages: how many hosts, if that is known now.
fn count(app: &App) -> Reply {
    let b = board(app);
    let now = b.last.as_ref().filter(|l| !away(Some(l.0)));
    let Some((_, v)) = now else {
        return Reply::ok(json!({"state": "unknown"}));
    };
    if v["reflex"] != "on" {
        return Reply::ok(json!({"state": "off"}));
    }
    let n = |level: &str| {
        let shown = v["hosts"].as_array().into_iter().flatten();
        let more = v["left_out"][level].as_u64().unwrap_or(0);
        shown.filter(|h| h["level"] == level).count() as u64 + more
    };
    // Whether the page would hesitate to say that nothing needs attention. The engine knows.
    let doubt = v["doubts"].as_array().is_none_or(|d| !d.is_empty());
    Reply::ok(json!({"state": "on", "act": n("act"), "watch": n("watch"), "doubt": doubt}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn an_engine_that_was_stopped_does_not_run() {
        // Seconds since the calls. The clock of a machine that has just started may not go
        // back that far.
        let ago = |s: u64| Instant::now().checked_sub(Duration::from_secs(s));
        assert!(!runs(None, None));
        assert!(runs(ago(1), ago(1)));
        assert!(runs(None, ago(1)));
        // An older one, and one that was replaced by an older one.
        assert!(runs(ago(1), None));
        assert!(runs(ago(1), ago(50)));
        // Stopped: the last calls were close together.
        assert!(!runs(ago(28), ago(32)));
        assert!(!runs(ago(40), ago(45)));
        assert!(!runs(ago(40), None));
    }
}
