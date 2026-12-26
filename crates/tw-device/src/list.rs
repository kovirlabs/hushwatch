//! The record as text, for somebody to go through.

use crate::book::{folder, read_all};
use crate::device::{Address, Days, Device, How, NamedBy, To, Whose, day_of, whose};
use crate::{DAY, Settings};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;
use std::path::Path;
use tw_event::Mac;

/// A name that more devices use says nothing: many phones have the same.
const SHARED: usize = 4;
/// Suggestions in one list.
const SUGGESTIONS: usize = 50;

/// Two records that may be one device. Only the owner can know.
#[derive(Clone, Debug, PartialEq)]
pub struct Suggestion {
    pub devices: [Mac; 2],
    /// What both call themselves.
    pub name: String,
    /// One was no longer seen when the other one came.
    pub one_after_the_other: bool,
}

/// Finds devices that call themselves the same and of which at least one made
/// its address up, or that were not there at the same time. Anybody can choose a
/// name, so this proves nothing.
pub fn suggestions<'a>(all: impl IntoIterator<Item = &'a Device>) -> Vec<Suggestion> {
    let mut by_name: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for d in all {
        for n in d.names.iter().filter(|n| n.by == NamedBy::Itself) {
            let v = by_name.entry(n.text.to_lowercase()).or_default();
            if !v.iter().any(|x| x.mac == d.mac) {
                v.push(d);
            }
        }
    }
    let mut out: Vec<Suggestion> = Vec::new();
    for (name, mut v) in by_name {
        if v.len() > SHARED {
            continue;
        }
        v.sort_by_key(|d| (d.first, d.mac));
        for (i, a) in v.iter().enumerate() {
            for b in &v[i + 1..] {
                let after = a.last <= b.first;
                let devices = [a.mac, b.mac];
                let made_up = a.mac.is_local() || b.mac.is_local();
                let known = out.iter().any(|s| s.devices == devices);
                if (after || made_up) && !known && out.len() < SUGGESTIONS {
                    out.push(Suggestion {
                        devices,
                        name: name.clone(),
                        one_after_the_other: after,
                    });
                }
            }
        }
    }
    out
}

fn time(micros: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(micros).unwrap_or_default();
    t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub(crate) fn day(d: i32) -> String {
    let t = jiff::Timestamp::from_microsecond(i64::from(d) * DAY).unwrap_or_default();
    t.strftime("%Y-%m-%d").to_string()
}

/// The records in the files, with the engine's own clock. They can be a few
/// minutes behind.
pub fn read(state: &Path) -> Result<(Vec<Device>, i64), String> {
    let mut all = read_all(&folder(state), false)?.devices;
    all.sort_by_key(|d| (d.mac.is_local(), d.confirmed.is_none(), d.first, d.mac));
    let watched = all.iter().map(|d| d.watched).max().unwrap_or(0);
    Ok((all, watched))
}

fn called(by: NamedBy) -> &'static str {
    match by {
        NamedBy::Itself => "calls itself",
        NamedBy::Gateway => "the gateway calls it",
    }
}

/// What it was called last.
pub(crate) fn latest(d: &Device, by: NamedBy) -> Option<&str> {
    let same = d.names.iter().filter(|n| n.by == by);
    same.max_by_key(|n| n.last).map(|n| n.text.as_str())
}

fn one_line(d: &Device, set: &Settings, watched: i64) -> String {
    let mut s = d.mac.to_string();
    if let Some(l) = &d.label {
        let _ = write!(s, "  {l}");
    }
    if d.confirmed.is_some() {
        s += "  confirmed";
    }
    if d.single {
        s += "  has a single purpose";
    }
    if let Some(k) = &d.kind {
        let _ = write!(s, "  is of the kind {k}");
    }
    for by in [NamedBy::Itself, NamedBy::Gateway] {
        if let Some(n) = latest(d, by) {
            let _ = write!(s, "  {} {n:?}", called(by));
        }
    }
    let router = d.passes_on(set, watched);
    let own = |a: &&Address| a.how == How::Given || !router;
    if let Some(a) = d.addresses.iter().filter(own).max_by_key(|a| a.to) {
        let _ = write!(s, "  {}", a.addr);
    }
    if router {
        s += "  passes on traffic of others";
    }
    let _ = write!(s, "  {} to {}", time(d.first), time(d.last));
    if set.reports && d.news.learning(watched, true) {
        s += "  is being learned";
    }
    s
}

fn details(
    out: &mut String,
    d: &Device,
    routers: &HashSet<Mac>,
    set: &Settings,
    disputed: impl Fn(&Address) -> bool,
    today: i32,
) {
    let router = routers.contains(&d.mac);
    for n in &d.names {
        let (a, b) = (time(n.first), time(n.last));
        let _ = writeln!(out, "    {} {:?}, {a} to {b}", called(n.by), n.text);
    }
    for a in &d.addresses {
        let how = match a.how {
            How::Given => "was given",
            How::Seen if router => "behind it was",
            How::Seen => "was seen with",
        };
        let (from, to) = (time(a.from), time(a.to));
        let two = if disputed(a) {
            ", disputed: another device uses it too"
        } else {
            ""
        };
        let _ = writeln!(out, "    {how} {}, {from} to {to}{two}", a.addr);
    }
    if let Some(p) = &d.passing {
        let (a, b) = (time(p.first), time(p.last));
        let _ = writeln!(out, "    was seen with addresses not its own, {a} to {b}");
    }
    if let Some(h) = &d.dhcp {
        let (n, last) = (h.exchanges, time(h.last));
        let _ = write!(out, "    DHCP: {n} exchanges, last {last}");
        for (what, a) in [("asked for", h.requested), ("server", h.server)] {
            if let Some(a) = a {
                let _ = write!(out, ", {what} {a}");
            }
        }
        if let Some(l) = h.lease_secs {
            let _ = write!(out, ", lease {l} s");
        }
        let _ = writeln!(out, " ({})", h.messages.join(" "));
    }
    for (v, last) in &d.vlans {
        let _ = writeln!(out, "    VLAN {v}, last {}", time(*last));
    }
    // What was only seen with the hardware address of a router is not its own.
    let when = |x: &Days| {
        let unsure = if router && !x.given {
            ", or what is behind it"
        } else {
            ""
        };
        format!("{} to {}{unsure}", day(x.first), day(x.last))
    };
    for o in &d.services {
        let p = match o.proto {
            tw_event::proto::TCP => "tcp".into(),
            tw_event::proto::UDP => "udp".into(),
            n => n.to_string(),
        };
        let _ = writeln!(out, "    offers {p}/{}, {}", o.port, when(&o.days));
    }
    let first = today - set.destination_days as i32;
    for t in d.talks.iter().filter(|t| t.days.last >= first) {
        let to = match &t.to {
            To::Name(n) => n.clone(),
            To::Address(a) => a.to_string(),
            To::Device(m) if routers.contains(m) => format!("device {m} or what is behind it"),
            To::Device(m) => format!("device {m}"),
        };
        let _ = writeln!(out, "    talks to {to}, {}", when(&t.days));
    }
    if d.not_kept > 0 {
        let n = d.not_kept;
        let _ = writeln!(out, "    {n} times a service or destination found no room");
    }
}

/// All devices, one line each, and what may belong together. With `only`, those
/// with this in their hardware address or a name, or with this address, and
/// everything about them.
pub fn list(state: &Path, set: &Settings, wall: i64, only: &str) -> Result<String, String> {
    let (all, watched) = read(state)?;
    let only = only.to_lowercase();
    let hit = |d: &&Device| {
        let mut names = d.names.iter().map(|n| &n.text).chain(&d.label);
        d.mac.to_string().contains(&only)
            || names.any(|n| n.to_lowercase().contains(&only))
            || d.addresses.iter().any(|a| a.addr.to_string() == only)
    };
    let routers = all.iter().filter(|d| d.passes_on(set, watched));
    let routers: HashSet<Mac> = routers.map(|d| d.mac).collect();
    let mut out = String::new();
    let mut group = None;
    let mut shown = HashSet::new();
    for d in all.iter().filter(hit) {
        if group != Some(d.mac.is_local()) {
            group = Some(d.mac.is_local());
            out += if d.mac.is_local() {
                "Devices with an address they made up:\n"
            } else {
                "Devices:\n"
            };
        }
        shown.insert(d.mac);
        let _ = writeln!(out, "  {}", one_line(d, set, watched));
        if !only.is_empty() {
            let disputed = |a: &Address| {
                let all = all.iter().filter(|d| !set.routers.contains(&d.mac));
                a.live(wall) && whose(all, a.addr, wall) == Whose::Disputed
            };
            details(&mut out, d, &routers, set, disputed, day_of(wall));
        }
    }
    let mut may = suggestions(&all);
    may.retain(|s| s.devices.iter().any(|m| shown.contains(m)));
    if !may.is_empty() {
        out += "These may be one device each; names prove nothing:\n";
    }
    for s in may {
        let [a, b] = s.devices;
        let how = if s.one_after_the_other {
            "one came after the other was gone"
        } else {
            "both were there at the same time"
        };
        let name = s.name;
        let _ = writeln!(out, "  {a} and {b}: both call themselves {name:?}, {how}");
    }
    if out.is_empty() {
        out += "no devices\n";
    }
    Ok(out)
}
