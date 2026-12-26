//! Readers that turn one input line into one normalised [`Event`], with
//! counts that balance: for every source, **lines in = events out +
//! counted rejects** ([`Counts::balanced`]).
//!
//! Formats (all JSON, one record per line):
//!
//! - Zeek logs written with `LogAscii::use_json=T`: `conn`, `dns`, `ssl`,
//!   `http`, `ssh`, `x509`, `dhcp`; `stats` and `capture_loss` are about Zeek
//!   itself and counted as skipped. Community ID is read from `conn.log` when the
//!   `community-id-logging` policy script is loaded. `ssl.log` fields from
//!   the `ssl-log-ext` policy script are read when present.
//! - Suricata EVE (`eve.json`), every `event_type`; `stats` records are
//!   counted as skipped.
//! - Wazuh alerts (`alerts.json`), Windows event channel fields and the
//!   generic `data.srcip`/`data.dstip` decoder fields.
//! - flowlanes JSON output: `flow` events; its other event kinds
//!   (`template`, `counters`, `collector_*`) are counted as skipped.
//! - OpenCanary JSON log.
//! - Events of the decoy kit (`deploy/decoys`), `events/*.jsonl`; what it says about
//!   itself is counted as skipped.
//!
//! What the capture tools say about themselves is read by [`capture`].
//!
//! Fingerprints are taken from the source's fields as written, never
//! recomputed. The original record is kept in [`Event::raw`].

#![forbid(unsafe_code)]

mod capture;
mod decoys;
mod eve;
mod flowlanes;
mod opencanary;
mod util;
mod wazuh;
mod zeek;

pub use capture::{Capture, capture, capture_time};

use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::Path;
use tw_event::{Event, Source};

/// An input format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    ZeekConn,
    ZeekDns,
    ZeekSsl,
    ZeekHttp,
    ZeekSsh,
    ZeekX509,
    ZeekDhcp,
    ZeekStats,
    ZeekCaptureLoss,
    SuricataEve,
    WazuhAlerts,
    Flowlanes,
    Opencanary,
    Decoys,
}

impl Format {
    pub const ALL: [Format; 14] = [
        Format::ZeekConn,
        Format::ZeekDns,
        Format::ZeekSsl,
        Format::ZeekHttp,
        Format::ZeekSsh,
        Format::ZeekX509,
        Format::ZeekDhcp,
        Format::ZeekStats,
        Format::ZeekCaptureLoss,
        Format::SuricataEve,
        Format::WazuhAlerts,
        Format::Flowlanes,
        Format::Opencanary,
        Format::Decoys,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Format::ZeekConn => "zeek-conn",
            Format::ZeekDns => "zeek-dns",
            Format::ZeekSsl => "zeek-ssl",
            Format::ZeekHttp => "zeek-http",
            Format::ZeekSsh => "zeek-ssh",
            Format::ZeekX509 => "zeek-x509",
            Format::ZeekDhcp => "zeek-dhcp",
            Format::ZeekStats => "zeek-stats",
            Format::ZeekCaptureLoss => "zeek-capture-loss",
            Format::SuricataEve => "suricata-eve",
            Format::WazuhAlerts => "wazuh-alerts",
            Format::Flowlanes => "flowlanes",
            Format::Opencanary => "opencanary",
            Format::Decoys => "decoys",
        }
    }

    /// A format by its [`Format::name`].
    pub fn from_name(name: &str) -> Option<Format> {
        Format::ALL.into_iter().find(|f| f.name() == name)
    }

    /// The format a file's name implies: Zeek's `conn.log`, `dns.log`, ...
    /// (also with a rotation suffix such as `conn.10:00:00-11:00:00.log`),
    /// `eve.json`, `alerts.json`, `flowlanes*.json`, `opencanary*.json`.
    /// The files of the decoy kit are called like the decoys, so their names
    /// imply nothing.
    pub fn for_path(path: &Path) -> Option<Format> {
        let name = path.file_name()?.to_str()?.to_ascii_lowercase();
        let stem = name.split('.').next()?;
        match stem {
            "conn" => Some(Format::ZeekConn),
            "dns" => Some(Format::ZeekDns),
            "ssl" => Some(Format::ZeekSsl),
            "http" => Some(Format::ZeekHttp),
            "ssh" => Some(Format::ZeekSsh),
            "x509" => Some(Format::ZeekX509),
            "dhcp" => Some(Format::ZeekDhcp),
            "stats" => Some(Format::ZeekStats),
            "capture_loss" => Some(Format::ZeekCaptureLoss),
            "eve" => Some(Format::SuricataEve),
            "alerts" | "wazuh-alerts" => Some(Format::WazuhAlerts),
            s if s.starts_with("flowlanes") => Some(Format::Flowlanes),
            s if s.starts_with("opencanary") => Some(Format::Opencanary),
            _ => None,
        }
    }

    pub fn source(self) -> Source {
        match self {
            Format::ZeekConn
            | Format::ZeekDns
            | Format::ZeekSsl
            | Format::ZeekHttp
            | Format::ZeekSsh
            | Format::ZeekX509
            | Format::ZeekDhcp
            | Format::ZeekStats
            | Format::ZeekCaptureLoss => Source::Zeek,
            Format::SuricataEve => Source::Suricata,
            Format::WazuhAlerts => Source::Wazuh,
            Format::Flowlanes => Source::Flowlanes,
            Format::Opencanary => Source::Opencanary,
            Format::Decoys => Source::Decoys,
        }
    }
}

/// Why a line did not become an event. Every reject is counted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reject {
    /// A blank line.
    Empty,
    /// Not JSON.
    Malformed,
    /// JSON, but not an object.
    NotObject,
    /// A field the format requires is absent.
    MissingField(&'static str),
    /// A field is present but its value cannot be used (bad address, port
    /// out of range, unknown protocol name).
    BadValue(&'static str),
    /// A valid record that is not an event (Suricata and Zeek `stats`, flowlanes
    /// `template`): counted, not an error.
    Skipped(String),
}

impl Reject {
    /// The key it is counted under.
    pub fn reason(&self) -> String {
        match self {
            Reject::Empty => "empty".into(),
            Reject::Malformed => "malformed_json".into(),
            Reject::NotObject => "not_object".into(),
            Reject::MissingField(f) => format!("missing:{f}"),
            Reject::BadValue(f) => format!("bad_value:{f}"),
            Reject::Skipped(k) => format!("skipped:{k}"),
        }
    }
}

/// Line counts for one source.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub lines_in: u64,
    pub events_out: u64,
    /// Rejects by [`Reject::reason`].
    pub rejects: BTreeMap<String, u64>,
}

impl Counts {
    pub fn rejected(&self) -> u64 {
        self.rejects.values().sum()
    }

    /// Lines in = events out + counted rejects.
    pub fn balanced(&self) -> bool {
        self.lines_in == self.events_out + self.rejected()
    }

    pub fn add(&mut self, other: &Counts) {
        self.lines_in += other.lines_in;
        self.events_out += other.events_out;
        for (k, v) in &other.rejects {
            *self.rejects.entry(k.clone()).or_default() += v;
        }
    }

    fn record(&mut self, r: &Result<Event, Reject>) {
        self.lines_in += 1;
        match r {
            Ok(_) => self.events_out += 1,
            Err(e) => *self.rejects.entry(e.reason()).or_default() += 1,
        }
    }
}

/// Counts per source, over any number of inputs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Tally {
    pub by_source: BTreeMap<Source, Counts>,
}

impl Tally {
    pub fn add(&mut self, source: Source, c: &Counts) {
        self.by_source.entry(source).or_default().add(c);
    }

    pub fn balanced(&self) -> bool {
        self.by_source.values().all(Counts::balanced)
    }
}

/// Reads one line. Bytes that are no UTF-8 are replaced by U+FFFD: a name in
/// an event can hold anything, and must not hide the event.
pub fn read_bytes(format: Format, line: &[u8]) -> Result<Event, Reject> {
    read_line(format, &String::from_utf8_lossy(line))
}

/// The line with every half of a surrogate pair (`\ud800`) replaced by U+FFFD,
/// if there is one. JSON allows them, but they stand for no character and the
/// parser refuses the whole line.
fn mend(line: &str) -> Option<String> {
    let half = |s: &str| {
        let hex = s.strip_prefix("\\u")?.get(..4)?;
        let n = u16::from_str_radix(hex, 16).ok()?;
        (0xd800..0xe000).contains(&n).then_some(n)
    };
    let (mut out, mut from, mut at, mut mended) = (String::new(), 0, 0, false);
    while let Some(i) = line[at..].find('\\') {
        let i = at + i;
        let rest = &line[i..];
        at = match (half(rest), rest.get(6..).and_then(half)) {
            (Some(..0xdc00), Some(0xdc00..)) => i + 12,
            (Some(_), _) => {
                out.push_str(&line[from..i]);
                out.push('\u{fffd}');
                mended = true;
                from = i + 6;
                from
            }
            // An escaped backslash begins no other escape.
            _ if rest.starts_with("\\\\") => i + 2,
            _ => i + 1,
        };
    }
    out.push_str(&line[from..]);
    mended.then_some(out)
}

/// The JSON object in a line, whatever it is about.
pub fn object(line: &str) -> Result<Value, Reject> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.trim().is_empty() {
        return Err(Reject::Empty);
    }
    let v: Value = serde_json::from_str(line)
        .or_else(|e| mend(line).map_or(Err(e), |l| serde_json::from_str(&l)))
        .map_err(|_| Reject::Malformed)?;
    if !v.is_object() {
        return Err(Reject::NotObject);
    }
    Ok(v)
}

/// Reads one line.
pub fn read_line(format: Format, line: &str) -> Result<Event, Reject> {
    let v = object(line)?;
    match format {
        Format::ZeekConn => zeek::conn(v),
        Format::ZeekDns => zeek::dns(v),
        Format::ZeekSsl => zeek::ssl(v),
        Format::ZeekHttp => zeek::http(v),
        Format::ZeekSsh => zeek::ssh(v),
        Format::ZeekX509 => zeek::x509(v),
        Format::ZeekDhcp => zeek::dhcp(v),
        Format::ZeekStats => Err(Reject::Skipped("stats".into())),
        Format::ZeekCaptureLoss => Err(Reject::Skipped("capture_loss".into())),
        Format::SuricataEve => eve::read(v),
        Format::WazuhAlerts => wazuh::read(v),
        Format::Flowlanes => flowlanes::read(v),
        Format::Opencanary => opencanary::read(v),
        Format::Decoys => decoys::read(v),
    }
}

/// Reads every line of `text`.
pub fn read_str(format: Format, text: &str) -> (Vec<Event>, Counts) {
    let mut events = Vec::new();
    let mut counts = Counts::default();
    for line in text.lines() {
        let r = read_line(format, line);
        counts.record(&r);
        if let Ok(e) = r {
            events.push(e);
        }
    }
    (events, counts)
}

/// Reads every line from `reader`, handing each event to `sink`. Lines
/// that are no JSON are counted as `malformed_json`.
pub fn read<R: BufRead>(
    format: Format,
    mut reader: R,
    mut sink: impl FnMut(Event),
) -> std::io::Result<Counts> {
    let mut counts = Counts::default();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        let r = read_bytes(format, &buf);
        counts.record(&r);
        if let Ok(e) = r {
            sink(e);
        }
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_by_name_and_path() {
        for f in Format::ALL {
            assert_eq!(Format::from_name(f.name()), Some(f));
        }
        assert_eq!(
            Format::for_path(Path::new("x/conn.log")),
            Some(Format::ZeekConn)
        );
        assert_eq!(
            Format::for_path(Path::new("dns.10:00:00-11:00:00.log")),
            Some(Format::ZeekDns)
        );
        assert_eq!(
            Format::for_path(Path::new("eve.json")),
            Some(Format::SuricataEve)
        );
        assert_eq!(Format::for_path(Path::new("weird.txt")), None);
    }

    #[test]
    fn counts_balance_with_rejects() {
        let text = "\n{not json\n[1]\n{\"event_type\":\"stats\"}\n{\"ts\":1}\n";
        let (ev, c) = read_str(Format::SuricataEve, text);
        assert!(ev.is_empty());
        assert_eq!(c.lines_in, 5);
        assert!(c.balanced());
        assert_eq!(c.rejects["empty"], 1);
        assert_eq!(c.rejects["malformed_json"], 1);
        assert_eq!(c.rejects["not_object"], 1);
        assert_eq!(c.rejects["skipped:stats"], 1);
        assert_eq!(c.rejects["missing:event_type"], 1);
    }

    /// Names in an event come from outside, so nobody may hide one by putting
    /// something odd into a name.
    #[test]
    fn odd_text_does_not_cost_the_event() {
        let line = |user: &[u8]| {
            let mut l = br#"{"timestamp":"2026-12-01T10:00:00.000+0000","rule":{"id":"1"},"data":{"srcuser":""#.to_vec();
            l.extend(user);
            l.extend(b"\"}}\n");
            l
        };
        for (user, read_as) in [
            (&b"a\xffb"[..], "a\u{fffd}b"),
            (br"a\ud800b", "a\u{fffd}b"),
            (br"a\udc00\ud83d\ude00", "a\u{fffd}\u{1f600}"),
            (br"a\ud800\ud83d\ude00", "a\u{fffd}\u{1f600}"),
            (br"\ud800\\ud800", "\u{fffd}\\ud800"),
            (br"\ud800", "\u{fffd}"),
        ] {
            let mut events = vec![];
            let c = read(Format::WazuhAlerts, &line(user)[..], |e| events.push(e)).unwrap();
            assert!(c.balanced());
            assert_eq!(c.events_out, 1, "{read_as}");
            assert_eq!(events[0].account.as_deref(), Some(read_as));
        }
    }

    #[test]
    fn non_utf8_lines_are_counted() {
        let data: &[u8] = b"\xff\xfe\n{\"event\":\"template\"}\n";
        let c = read(Format::Flowlanes, data, |_| {}).unwrap();
        assert_eq!(c.lines_in, 2);
        assert!(c.balanced());
        assert_eq!(c.rejects["malformed_json"], 1);
        assert_eq!(c.rejects["skipped:template"], 1);
    }
}
