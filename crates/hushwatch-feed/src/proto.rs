//! What goes over the connection. The puller sends one line, an [`Ask`]. The
//! sensor answers with lines, each a [`Frame`], and after a `data` frame that
//! many bytes.

use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

/// Most bytes after one `data` frame.
pub const CHUNK: usize = 64 << 10;
/// Longest frame.
pub const MAX_FRAME: usize = 512;
pub const MAX_ASK: usize = 64 << 10;
pub const MAX_LOGS: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    pub logs: Vec<AskLog>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskLog {
    pub name: String,
    /// The file last read, and how far.
    pub at: Option<At>,
    /// Files last changed at or before this have been read. Nanoseconds since
    /// 1970 by the sensor's clock, as all times here.
    pub since: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct At {
    pub id: String,
    pub offset: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum Frame {
    Hello {
        now: i64,
    },
    /// The data of this log that follows is from this file, from `offset` on.
    File {
        log: usize,
        id: String,
        offset: u64,
        /// The file asked for is gone, so lines may be missing.
        missed: bool,
        /// For the next `since`.
        since: i64,
    },
    Data {
        log: usize,
        len: usize,
    },
    /// Sent when there is nothing else, so that a dead connection shows.
    Alive {
        now: i64,
    },
}

/// Whether this names a log: `suricata/eve`, or `zeek/` and a plain name. The
/// names of files are made from it, so nothing else will do.
pub fn is_log(name: &str) -> bool {
    let plain = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_';
    match name.split_once('/') {
        Some(("suricata", "eve")) => true,
        Some(("zeek", n)) => (1..=40).contains(&n.len()) && n.bytes().all(plain),
        _ => false,
    }
}

pub fn is_id(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn nanos(t: SystemTime) -> i64 {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

pub fn now() -> i64 {
    nanos(SystemTime::now())
}

fn bad(why: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

/// Reads one line of JSON of limited length. `None` at the end.
pub fn read_line<T: for<'a> Deserialize<'a>>(
    r: &mut impl BufRead,
    max: usize,
) -> io::Result<Option<T>> {
    let mut b = Vec::new();
    r.by_ref().take(max as u64).read_until(b'\n', &mut b)?;
    if b.is_empty() {
        return Ok(None);
    }
    if b.pop() != Some(b'\n') {
        return Err(bad("a line is too long or was cut off"));
    }
    serde_json::from_slice(&b).map(Some).map_err(bad)
}

pub fn write_line(w: &mut impl Write, v: &impl Serialize) -> io::Result<()> {
    let mut b = serde_json::to_vec(v)?;
    b.push(b'\n');
    w.write_all(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in [
            "suricata/eve",
            "zeek/conn",
            "zeek/capture_loss",
            "zeek/x509",
        ] {
            assert!(is_log(ok), "{ok}");
        }
        for no in [
            "",
            "zeek",
            "zeek/",
            "zeek/../x",
            "zeek/a/b",
            "zeek/A",
            "zeek/.shadow",
            "zeek/a.log",
            "suricata/suricata",
            "/etc/passwd",
            "../zeek/conn",
            "zeek/a\n",
            "zeek/a\0",
        ] {
            assert!(!is_log(no), "{no}");
        }
    }

    #[test]
    fn lines_are_limited() {
        let read = |s: &str| read_line::<Frame>(&mut s.as_bytes(), 60);
        assert_eq!(read("").unwrap(), None);
        let f = read("{\"t\":\"data\",\"log\":1,\"len\":5}\nmore").unwrap();
        assert_eq!(f, Some(Frame::Data { log: 1, len: 5 }));
        let long = format!("{{\"t\":\"alive\",\"now\":1{}}}\n", " ".repeat(60));
        for no in [
            &long,
            "{\"t\":\"alive\",\"now\":1}",
            "{\"t\":\"run\"}\n",
            "\n",
            "[]\n",
        ] {
            assert!(read(no).is_err(), "{no}");
        }
    }
}
