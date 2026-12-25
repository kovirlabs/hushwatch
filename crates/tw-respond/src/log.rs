//! What was asked, decided and done: one JSON object on each line.
//!
//! Text from outside is cleaned before it gets here and escaped by JSON, so it
//! cannot start a line of its own. Two files, so that a flood of requests that
//! are refused cannot push out what was done: `actions.jsonl` and
//! `requests.jsonl`, each with the one before it.

use crate::clock::shown;
use crate::state::Points;
use serde_json::{Map, Value, json};
use std::fs::File;
use std::io::{Error, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tw_event::clean;

/// Largest file, in bytes, before a new one is begun.
const MOST: u64 = 16 << 20;

pub struct Log {
    dir: PathBuf,
    points: Points,
    one: Mutex<()>,
}

/// Every text in it made safe, whoever wrote it.
fn safe(v: Value) -> Value {
    match v {
        Value::String(s) => clean(&s, 600).into(),
        Value::Array(a) => a.into_iter().map(safe).collect(),
        Value::Object(o) => o
            .into_iter()
            .map(|(k, v)| (clean(&k, 60), safe(v)))
            .collect::<Map<_, _>>()
            .into(),
        v => v,
    }
}

impl Log {
    pub fn new(dir: &Path, points: Points) -> Log {
        Log {
            dir: dir.into(),
            points,
            one: Mutex::new(()),
        }
    }

    fn add(&self, name: &str, wall: i64, what: &str, about: Value) -> Result<(), String> {
        let mut line = Map::new();
        line.insert("time".into(), shown(wall).into());
        line.insert("what".into(), what.into());
        if let Value::Object(o) = safe(about) {
            line.extend(o);
        }
        let _one = self.one.lock().unwrap_or_else(|e| e.into_inner());
        let p = self.dir.join(name);
        let write = || {
            self.points.at("log")?;
            if std::fs::metadata(&p).is_ok_and(|m| m.len() >= MOST) {
                std::fs::rename(&p, self.dir.join(format!("{name}.1")))?;
            }
            let mut f = File::options().append(true).create(true).open(&p)?;
            // In one piece, on a line of its own even if the last one was cut.
            let cut = ends_cut(&p)?;
            let text = format!("{}{}\n", if cut { "\n" } else { "" }, Value::Object(line));
            f.write_all(text.as_bytes())?;
            f.sync_data()
        };
        write().map_err(|e: Error| format!("{}: {e}", p.display()))
    }

    /// Something that was done or is about to be, or a command of the owner's.
    pub fn action(&self, wall: i64, what: &str, about: Value) -> Result<(), String> {
        eprintln!("tw-respond: {what}: {}", brief(&about));
        self.add("actions.jsonl", wall, what, about)
    }

    /// A request that leads to nothing.
    pub fn request(&self, wall: i64, what: &str, about: Value) -> Result<(), String> {
        self.add("requests.jsonl", wall, what, about)
    }

    /// Cannot be missed, and goes on even if the disk does not take it.
    pub fn loud(&self, wall: i64, what: &str, why: &str) {
        let line = "*".repeat(60);
        eprintln!("{line}\ntw-respond: {what}: {}\n{line}", clean(why, 600));
        let r = self.add("actions.jsonl", wall, what, json!({"why": why}));
        if let Err(e) = r {
            eprintln!("tw-respond: this could not be written down: {e}");
        }
    }
}

fn ends_cut(p: &Path) -> Result<bool, Error> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = File::open(p)?;
    if f.metadata()?.len() == 0 {
        return Ok(false);
    }
    f.seek(SeekFrom::End(-1))?;
    let mut b = [0];
    f.read_exact(&mut b)?;
    Ok(b[0] != b'\n')
}

fn brief(v: &Value) -> String {
    let text = |k: &str| v[k].as_str().map(|s| clean(s, 200));
    let all = ["action", "address", "why", "until", "undo"];
    let all: Vec<String> = all.iter().filter_map(|k| text(k)).collect();
    all.join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stranger_cannot_write_a_line() {
        let d = tempfile::tempdir().unwrap();
        let l = Log::new(d.path(), Points::default());
        let bad = "x\n{\"what\":\"forged\"}\r\u{1b}[2J\u{202e}\u{0}\u{2028}";
        l.request(0, "refused", json!({"why": bad, bad: [bad, {bad: 1}]}))
            .unwrap();
        l.request(0, "refused", json!({})).unwrap();
        let s = std::fs::read_to_string(d.path().join("requests.jsonl")).unwrap();
        assert_eq!(s.lines().count(), 2, "{s}");
        assert!(!s.contains(|c: char| c != '\n' && c.is_control()));
        assert!(!s.contains(['\u{202e}', '\u{2028}']));
        for l in s.lines() {
            let v: Value = serde_json::from_str(l).unwrap();
            assert_eq!(v["what"], "refused");
        }
    }

    #[test]
    fn what_was_cut_off_spoils_one_line() {
        let d = tempfile::tempdir().unwrap();
        let l = Log::new(d.path(), Points::default());
        std::fs::write(d.path().join("actions.jsonl"), "{\"what\":\"cu").unwrap();
        l.action(0, "made", json!({})).unwrap();
        let s = std::fs::read_to_string(d.path().join("actions.jsonl")).unwrap();
        assert!(serde_json::from_str::<Value>(s.lines().nth(1).unwrap()).is_ok());
    }
}
