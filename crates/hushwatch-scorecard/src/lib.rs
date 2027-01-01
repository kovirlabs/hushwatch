//! hushwatch-scorecard: after a test of the own network, what did hushwatch report,
//! how soon, and what did it miss?
//!
//! It reads a journal of the test and what is stored in hushwatch-index. It writes
//! nothing there, and nothing in hushwatch reads its result: a test must not
//! change what is reported.

#![forbid(unsafe_code)]

pub mod index;
pub mod journal;
pub mod judge;
pub mod kinds;
pub mod platform;
pub mod record;
pub mod report;
pub mod show;
pub mod time;

use index::Index;
use journal::{Journal, Step};
use judge::{Card, Clock, Device, Known, Settings, Trace};
use record::{Record, Status};
use report::Report;
use serde::Serialize;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use time::{DAY, SECOND, iso};
use tw_event::clean;

/// Fields of a Wazuh alert that hold an address.
const ALERT: [&str; 9] = [
    "data.srcip",
    "data.src",
    "data.unifi_src_client_ip",
    "data.unifi_client_ip",
    "data.win.eventdata.ipAddress",
    "data.win.eventdata.sourceIp",
    "data.dstip",
    "data.dst",
    "agent.ip",
];

/// The whole result, as it is in the JSON file.
#[derive(Serialize)]
pub struct Outcome {
    pub made: String,
    pub clocks: String,
    pub clocks_known: bool,
    pub hushwatch_ahead_secs: time::Secs,
    pub notes: Vec<String>,
    #[serde(flatten)]
    pub card: Card,
    pub journal_bad_lines: usize,
    pub journal_bad: Vec<(usize, String)>,
    pub journal_entries_left_out: usize,
    /// Whether the index could be read.
    #[serde(skip)]
    pub seen: bool,
    #[serde(skip)]
    pub text: String,
}

/// Refuses a user who could do more than read.
pub fn only_reads(index: &Index) -> Result<(), String> {
    let v = index.get("/_plugins/_security/authinfo")?;
    let roles = v.as_ref().and_then(|v| v["backend_roles"].as_array());
    match roles {
        Some(r) if r.iter().any(|r| r == "admin") => {
            Err("this user may change the index; use one that may only read".into())
        }
        Some(_) => Ok(()),
        None => Err("the index does not say what this user may do".to_string()),
    }?;
    // The owner of the devices has the same roles there. Only that one may ask about
    // orders, and asking changes nothing.
    match index.get("/_hushwatch/devices/order/none") {
        Err(e) if e == index::REFUSED => Ok(()),
        Ok(Some(_)) => {
            Err("this user may change the record of devices; use one that may only read".into())
        }
        Ok(None) => Err("the index does not say whether this user may change devices".into()),
        Err(e) => Err(e),
    }
}

/// Reads a journal from a file that may be anything.
pub fn read_journal(p: &Path, stated: Option<i64>, now: i64) -> Result<(Journal, Clock), String> {
    let named = |e: std::io::Error| format!("{}: {e}", p.display());
    let f = std::fs::File::open(p).map_err(named)?;
    let mut bytes = Vec::new();
    let mut f = std::io::Read::take(f, journal::MAX_BYTES + 1);
    std::io::Read::read_to_end(&mut f, &mut bytes).map_err(named)?;
    if bytes.len() as u64 > journal::MAX_BYTES {
        return Err(format!(
            "{} is too large for a journal (more than {} bytes)",
            p.display(),
            journal::MAX_BYTES
        ));
    }
    let j = Journal::read(&bytes, |r| now - Clock::new(r, stated).ahead.from);
    let clock = Clock::new(&j.clocks, stated);
    Ok((j, clock))
}

/// All reports that can matter, and why some may be missing.
fn reports(
    index: &Index,
    j: &Journal,
    clock: &Clock,
) -> Result<(Vec<Report>, Option<String>), String> {
    let from = j
        .steps
        .iter()
        .map(|s| s.start.from + clock.ahead.from)
        .min();
    let to = j.steps.iter().map(|s| s.end.to + clock.ahead.to).max();
    let (Some(from), Some(to)) = (from, to) else {
        return Ok((vec![], None));
    };
    let mut any = vec![json!({"range": {"@timestamp":
        {"gte": iso(from - record::BACK), "lte": iso(to + 2 * DAY)}}})];
    let once: Vec<&str> = kinds::all()
        .iter()
        .flat_map(|k| k.rules)
        .copied()
        .filter(|r| kinds::once(r))
        .collect();
    any.push(json!({"terms": {"rule": once}}));
    let q = json!({"bool": {"should": any, "minimum_should_match": 1}});
    let f = index.all("hushwatch-detections-*", &q, &json!(true))?;
    let all: Vec<Report> = f.hits.iter().filter_map(Report::read).collect();
    let odd = f.hits.len() - all.len();
    let blind = if !f.whole {
        Some("there are more reports in the index than can be looked at".into())
    } else if odd > 0 {
        Some(format!("{odd} stored report(s) cannot be read"))
    } else {
        None
    };
    Ok((all, blind))
}

/// What the stored alerts of Wazuh show of a step.
fn trace(index: &Index, s: &Step, clock: &Clock, sensor: i64) -> Result<Trace, String> {
    let from = s.start.from + clock.ahead.from - sensor;
    // An alert comes a little later than what it is about.
    let to = s.end.to + clock.ahead.to + sensor + 60 * SECOND;
    let names = |all: &[IpAddr]| -> Value {
        let all: Vec<String> = all.iter().map(|a| a.to_string()).collect();
        let of = ALERT.iter().map(|f| json!({"terms": {*f: all}}));
        json!({"bool": {"should": of.collect::<Vec<_>>(), "minimum_should_match": 1}})
    };
    let hosts: Vec<IpAddr> = s
        .nets()
        .filter(|n| n.prefix_len() == n.max_prefix_len())
        .map(|n| n.addr())
        .collect();
    let time = json!({"range": {"timestamp": {"gte": iso(from), "lte": iso(to)}}});
    let ask = |must: Value, not: Value| {
        index.search(
            "wazuh-alerts-*",
            &json!({"query": {"bool": {"filter": must, "must_not": not}}, "size": 5,
                "track_total_hits": true, "sort": [{"timestamp": "asc"}],
                "_source": ["timestamp", "rule.id", "rule.description"]}),
        )
    };
    let n = |v: &Value| v["hits"]["total"]["value"].as_u64().unwrap_or(0);
    let v = ask(json!([time, names(&s.source)]), json!([]))?;
    let say = |h: &Value| {
        let s = &h["_source"];
        let t = |v: &Value, n| clean(v.as_str().unwrap_or("?"), n);
        format!(
            "{} rule {}: {}",
            t(&s["timestamp"], 30),
            t(&s["rule"]["id"], 12),
            t(&s["rule"]["description"], 160)
        )
    };
    let mut out = Trace {
        of_source: n(&v),
        of_target: 0,
        examples: v["hits"]["hits"]
            .as_array()
            .into_iter()
            .flatten()
            .map(say)
            .collect(),
    };
    if !hosts.is_empty() {
        out.of_target = n(&ask(
            json!([time, names(&hosts)]),
            json!([names(&s.source)]),
        )?);
    }
    Ok(out)
}

/// Devices whose addresses are looked up. A home has fewer.
const DEVICES: usize = 1000;

/// The devices in hushwatch's record, with the addresses each had and when, and what
/// is lacking in that. `off`: hushwatch keeps no such record.
fn devices(
    get: impl Fn(&str) -> Result<Option<Value>, String>,
    off: bool,
) -> (Vec<Device>, Option<String>) {
    let lacks = |why: &str| {
        Some(format!(
            "hushwatch's record of devices could not be read ({why}), so a report can be about another address of the red node"
        ))
    };
    let v = match get("/_hushwatch/devices") {
        Ok(v) => v.unwrap_or_default(),
        Err(e) => return (vec![], lacks(&e)),
    };
    let Some(list) = v["list"]["devices"].as_array() else {
        let none = "it is not there now";
        return (vec![], if off { None } else { lacks(none) });
    };
    let micros = |v: &Value| v.as_i64()?.checked_mul(1000);
    let one = |d: &Value| {
        let mac: tw_event::Mac = d["mac"].as_str()?.parse().ok()?;
        let whole = get(&format!("/_hushwatch/devices/{mac}")).ok()??;
        // What a router passes on has its hardware address, and is another's.
        let own = |a: &&Value| a["how"] != "behind";
        let had = whole["addresses"].as_array()?.iter().filter(own);
        let had = had.map(|a| {
            let ip: IpAddr = a["address"].as_str()?.parse().ok()?;
            // It is written down when it is seen, to the millisecond.
            let to = micros(&a["to"])? + 1000;
            Some((
                journal::folded(ip),
                time::Span::new(micros(&a["from"])?, to),
            ))
        });
        Some(Device {
            mac: mac.to_string(),
            first: micros(&d["first"])?,
            had: had.collect::<Option<_>>()?,
        })
    };
    let all: Vec<Option<Device>> = list.iter().take(DEVICES).map(one).collect();
    let bad = all.iter().filter(|d| d.is_none()).count();
    let why = if bad > 0 {
        lacks(&format!("{bad} of {} devices", list.len()))
    } else if list.len() > DEVICES {
        lacks(&format!("it has more than {DEVICES} devices"))
    } else {
        None
    };
    (all.into_iter().flatten().collect(), why)
}

/// Makes the card. Without the index nothing is known, and that is what it says.
pub fn card(
    index: Result<&Index, String>,
    j: &Journal,
    clock: Clock,
    record: &Record,
    set: &Settings,
    mut notes: Vec<String>,
) -> Outcome {
    let got = index.clone().and_then(|i| reports(i, j, &clock));
    let seen = got.is_ok();
    let (reports, blind) = got.unwrap_or_else(|e| {
        let e = format!("the index could not be read: {e}");
        notes.push(e.clone());
        (vec![], Some(e))
    });
    let index = index.ok().filter(|_| seen);
    let one = |s: &Step| index.and_then(|i| trace(i, s, &clock, set.sensor).ok());
    let traces: Vec<Option<Trace>> = j.steps.iter().map(one).collect();
    let status: Option<Status> = index.and_then(|i| record::status(i).ok());
    let off = status.as_ref().is_some_and(|s| s.devices.off);
    let devices = index.map(|i| devices(|p| i.get(p), off));
    let (devices, lacks) = devices.unwrap_or_default();
    notes.extend(lacks.clone());
    if record.is_empty() {
        notes.push("there is no record of what hushwatch did during the test, so no step can be called missed, and it is not known when a report was stored".into());
    }
    if record.bad_lines > 0 {
        notes.push(format!(
            "{} line(s) of the watch files cannot be read",
            record.bad_lines
        ));
    }
    let known = Known {
        journal: j,
        clock,
        reports: &reports,
        blind: blind.as_deref(),
        record,
        status: status.as_ref(),
        devices: &devices,
        devices_doubt: lacks.as_deref(),
        traces: &traces,
    };
    let card = judge::judge(&known, set);
    let made = time::show(time::now());
    let text = show::text(&card, j, &clock, &made, &notes);
    Outcome {
        made,
        clocks: clock.text(),
        clocks_known: clock.known,
        hushwatch_ahead_secs: clock.ahead.secs(),
        notes,
        card,
        journal_bad_lines: j.bad_lines,
        journal_bad: j.shown.clone(),
        journal_entries_left_out: j.too_many,
        seen,
        text,
    }
}

/// Whether git leaves out the files that are written there. Only git knows its rules.
fn left_out(dir: &Path) -> Result<bool, String> {
    let there = dir.ancestors().find(|p| p.is_dir()).unwrap_or(dir);
    for name in ["card-1.txt", "card-1.json", "watch-1.jsonl"] {
        let mut git = std::process::Command::new("git");
        // These would make it look at another repository.
        for v in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"] {
            git.env_remove(v);
        }
        git.arg("-C").arg(there);
        git.args(["check-ignore", "-q", "--"]).arg(dir.join(name));
        let o = git
            .output()
            .map_err(|e| format!("git cannot be asked: {e}"))?;
        match o.status.code() {
            Some(0) => (),
            Some(1) => return Ok(false),
            _ => return Err("git gives no answer".into()),
        }
    }
    Ok(true)
}

/// Whether results may be written there: they hold real addresses, and must not end
/// up in a repository. In hushwatch's own, git ignores `deploy/local`.
pub fn fit_folder(dir: &Path) -> Result<PathBuf, String> {
    let named = |e: std::io::Error| format!("{}: {e}", dir.display());
    // What is not there yet is made in the nearest folder that is.
    let whole = std::path::absolute(dir).map_err(named)?;
    if whole
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(format!("{}: write it without ..", dir.display()));
    }
    let there = whole.ancestors().find(|p| p.exists());
    let there = there.ok_or("there is no such place")?;
    let rest = whole.strip_prefix(there).unwrap_or(Path::new(""));
    let real = there.canonicalize().map_err(named)?.join(rest);
    if !real.ancestors().any(|p| p.join(".git").exists()) {
        return Ok(real);
    }
    let why = match left_out(&real) {
        Ok(true) => return Ok(real),
        Ok(false) => "git would take in what is written there".to_string(),
        Err(e) => e,
    };
    Err(format!(
        "{} is inside a git repository ({why}). The result holds addresses of your network: use deploy/local/scorecard, or a folder outside",
        dir.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "/_hushwatch/devices";
    const M: &str = "00:00:5e:00:53:42";

    fn both(list: Value, one: Result<Option<Value>, String>) -> (Vec<Device>, Option<String>) {
        let get = |p: &str| match p {
            LIST => Ok(Some(list.clone())),
            _ => one.clone(),
        };
        devices(get, false)
    }

    #[test]
    fn what_cannot_be_looked_up_about_devices_is_said() {
        let list = json!({"list": {"devices": [{"mac": M, "first": 1000}]}});
        let had = json!({"address": "192.0.2.66", "how": "seen", "from": 1000, "to": 2000});
        let whole = json!({"addresses": [had]});
        let (d, lacks) = both(list.clone(), Ok(Some(whole)));
        assert_eq!((d.len(), d[0].had.len(), lacks), (1, 1, None));

        // The list, or one of them, or a part of that.
        for r in [Err("timeout".to_string()), Ok(None), Ok(Some(json!({})))] {
            let (d, lacks) = devices(|_| r.clone(), false);
            assert!(d.is_empty() && lacks.is_some(), "{r:?}");
            assert!(both(list.clone(), r.clone()).1.is_some(), "{r:?}");
        }
        let odd = json!({"addresses": [{"address": "x", "how": "seen", "from": 1, "to": 2}]});
        assert!(both(list, Ok(Some(odd))).1.is_some());
        let odd = json!({"list": {"devices": [{"mac": "x", "first": 1}]}});
        assert!(both(odd, Ok(None)).1.is_some());
        let many = vec![json!({"mac": M, "first": 1}); DEVICES + 1];
        let many = json!({"list": {"devices": many}});
        let (_, lacks) = both(many, Ok(Some(json!({"addresses": []}))));
        assert!(lacks.is_some_and(|l| l.contains("more than")));

        // hushwatch keeps no such record: then none is missing.
        let (_, lacks) = devices(|_| Ok(Some(json!({"about": {}}))), true);
        assert_eq!(lacks, None);
        assert!(devices(|_| Err("timeout".into()), true).1.is_some());
    }
}
