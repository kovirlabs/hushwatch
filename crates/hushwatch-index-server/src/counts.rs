//! `GET /_hushwatch/counts`: how many alerts of each source, template and
//! rule there were by time, exactly. Meant as the baseline of a detector.
//!
//! `from` (required) and `to` (now) are times as in a search; `by` is `hour`
//! (the default), `day` or `week_hour`, all in UTC; `agent` and `location`
//! ask for one of them only.

use crate::App;
use crate::http::{Call, Payload, Reply};
use crate::search::lookup;
use hushwatch_index_store::counts::{Ask, By, Counts, counts};
use hushwatch_index_store::store::now_ms;
use hushwatch_index_store::{Error, Result, dates, templates};
use jiff::tz::TimeZone;
use serde_json::Value;
use std::sync::{Mutex, TryLockError};

const ALERTS: &str = "wazuh-alerts-*";

fn ask(c: &Call) -> Result<Ask> {
    let known = ["from", "to", "by", "agent", "location"];
    if let Some(k) = c.query.keys().find(|k| !known.contains(&k.as_str())) {
        return Err(Error::illegal(format!("unrecognized parameter: [{k}]")));
    }
    let time = |s: &str| dates::parse(s, dates::DEFAULT_FORMAT, &TimeZone::UTC, false);
    Ok(Ask {
        from: time(
            c.get("from")
                .ok_or_else(|| Error::illegal("[from] is missing"))?,
        )?,
        to: c.get("to").map_or_else(|| Ok(now_ms()), time)?,
        by: match c.get("by") {
            None | Some("hour") => By::Hour,
            Some("day") => By::Day,
            Some("week_hour") => By::WeekHour,
            Some(b) => {
                return Err(Error::illegal(format!(
                    "[by] is hour, day or week_hour, not [{b}]"
                )));
            }
        },
        agent: c.get("agent").map(Into::into),
        location: c.get("location").map(Into::into),
    })
}

/// A large count takes much memory, so there is one at a time.
static ONE: Mutex<()> = Mutex::new(());

pub fn reply(app: &App, c: &Call) -> Result<Reply> {
    let a = ask(c)?;
    let _one = match ONE.try_lock() {
        Ok(g) => g,
        Err(TryLockError::Poisoned(p)) => p.into_inner(),
        Err(TryLockError::WouldBlock) => {
            return Err(Error::new(
                429,
                "rejected_execution_exception",
                "another count is being made; ask again",
            ));
        }
    };
    let n = counts(&app.store.targets(ALERTS, lookup(c))?, &a)?;
    Ok(Reply {
        status: 200,
        body: Payload::Written(text(&a, &n).into_bytes()),
    })
}

/// Written straight to text: a tree of this many numbers would take several
/// times the memory.
fn text(a: &Ask, n: &Counts) -> String {
    use std::fmt::Write;
    let alerts: u64 = n.rows.iter().flat_map(|r| &r.1).map(|c| c.1).sum();
    let mut out = format!(
        "{{\"from\":{},\"to\":{},\"exact\":true,\"counted\":{alerts},\"rows\":[",
        a.from, a.to,
    );
    for (i, (r, counts)) in n.rows.iter().enumerate() {
        let or_null = |s: &Option<std::sync::Arc<str>>| {
            s.as_ref().map_or(Value::Null, |s| Value::from(s.as_ref()))
        };
        // Writing to a string cannot fail.
        let _ = write!(
            out,
            "{}{{\"agent\":{},\"location\":{},\"rule\":{},\"template\":{},\"counts\":[",
            if i > 0 { "," } else { "" },
            or_null(&r.agent),
            or_null(&r.location),
            or_null(&r.rule),
            r.template
                .map_or(Value::Null, |t| Value::from(templates::show(t)))
        );
        for (j, (at, n)) in counts.iter().enumerate() {
            let _ = write!(out, "{}[{at},{n}]", if j > 0 { "," } else { "" });
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}
