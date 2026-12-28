//! Made-up lists and events. All addresses are for documentation or reserved, so the
//! settings here allow them; [`tw_marks::Settings::default`] does not.
#![allow(dead_code)]

use serde_json::{Value, json};
use tw_event::Event;
use tw_ingest::{Format as Line, read_line};
use tw_marks::{Format, Hit, List, Matcher, Settings, Store, Verdict};

/// 2026-12-25 12:00 UTC, in seconds and microseconds.
pub const T: i64 = 1_798_200_000;
pub const NOW: i64 = T * 1_000_000;
pub const DAY: i64 = 86_400_000_000;

pub fn settings(formats: &[(&str, Format)]) -> Settings {
    let one = |(n, f): &(&str, Format)| List {
        name: n.to_string(),
        format: *f,
    };
    Settings {
        lists: formats.iter().map(one).collect(),
        never_networks: vec![],
        ..Settings::default()
    }
}

/// A store in a folder of its own.
pub struct Lists {
    pub dir: tempfile::TempDir,
    pub store: Store,
}

pub fn store(set: Settings) -> Lists {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), set).unwrap();
    Lists { dir, store }
}

/// One list, taken now.
pub fn with(set: Settings, content: &str) -> (Lists, Matcher) {
    let l = store(set);
    let name = l.store.settings().lists[0].name.clone();
    let o = l
        .store
        .offer(&name, content.as_bytes(), NOW, false)
        .unwrap();
    assert_eq!(o.verdict, Verdict::Taken, "{o:?}");
    let m = l.store.load(NOW);
    (l, m)
}

pub const THREATFOX: &str = "################################################################
# ThreatFox IOCs: made up                                      #
################################################################
#
# \"first_seen_utc\",\"ioc_id\",\"ioc_value\",\"ioc_type\",\"threat_type\",\"fk_malware\",\"malware_alias\",\"malware_printable\",\"last_seen_utc\",\"confidence_level\",\"is_compromised\",\"reference\",\"tags\",\"anonymous\",\"reporter\"
";

/// A line of ThreatFox, first seen a day ago.
pub fn fox(value: &str, kind: &str, confidence: u8) -> String {
    format!(
        "\"2026-12-24 12:00:00\", \"1\", \"{value}\", \"{kind}\", \"botnet_cc\", \"win.made_up\", \"None\", \"Made Up\", \"\", \"{confidence}\", \"False\", \"\", \"a,b\", \"0\", \"nobody\"\n"
    )
}

pub fn threatfox(lines: &[(&str, &str)]) -> String {
    let all: String = lines.iter().map(|(v, k)| fox(v, k, 100)).collect();
    format!("{THREATFOX}{all}")
}

pub fn read(f: Line, v: Value) -> Event {
    read_line(f, &v.to_string()).expect("a generated event")
}

/// Zeek's record of a connection.
pub fn conn(to: &str, port: u16, proto: &str, history: &str) -> Event {
    let from = if to.contains(':') {
        "fd00::5"
    } else {
        "10.0.0.5"
    };
    read(
        Line::ZeekConn,
        json!({"ts": 5.0, "uid": "C1", "id.orig_h": from, "id.orig_p": 50000,
        "id.resp_h": to, "id.resp_p": port, "proto": proto, "history": history}),
    )
}

pub fn dns(name: &str) -> Event {
    read(
        Line::ZeekDns,
        json!({"ts": 5.0, "uid": "C2", "id.orig_h": "10.0.0.5", "id.orig_p": 50001,
        "id.resp_h": "10.0.0.1", "id.resp_p": 53, "proto": "udp", "query": name, "qtype_name": "A"}),
    )
}

pub fn ssl(name: &str, established: bool) -> Event {
    read(
        Line::ZeekSsl,
        json!({"ts": 5.0, "uid": "C3", "id.orig_h": "10.0.0.5", "id.orig_p": 50002,
        "id.resp_h": "198.51.100.200", "id.resp_p": 443, "version": "TLSv12", "server_name": name,
        "established": established}),
    )
}

/// A completed connection.
pub const DONE: &str = "ShADadFf";

/// The kinds and the worth of hits, to compare.
pub fn short(h: &[Hit]) -> Vec<String> {
    let one = |h: &Hit| format!("{} {:?}", h.kind.name(), h.worth);
    h.iter().map(one).collect()
}
