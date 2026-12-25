//! Generated log lines, and a book with a clock that the test moves.
#![allow(dead_code)]

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tw_device::{Book, Device, Settings};
use tw_event::Mac;
use tw_ingest::{Format, read_line};
use tw_rules::Detection;

pub const WALL: i64 = 1_796_083_200_000_000;
pub const SECOND: i64 = 1_000_000;
pub const DAY: u64 = 86_400;

/// An address from a maker (in the range of IANA), or one that was made up.
pub fn mac(made_up: bool, n: u32) -> Mac {
    let [_, a, b, c] = n.to_be_bytes();
    if made_up {
        Mac([0x02, 0, 0x5e, a, b, c])
    } else {
        Mac([0, 0, 0x5e, a, b, c])
    }
}

pub fn inside() -> Vec<ipnet::IpNet> {
    ["10.0.0.0/8", "fe80::/10", "fd00::/8"]
        .map(|n| n.parse().unwrap())
        .into()
}

pub struct Sim {
    pub dir: tempfile::TempDir,
    pub set: Settings,
    pub book: Option<Book>,
    start: Instant,
    pub secs: u64,
    /// Everything that was said, with the time.
    pub log: Vec<(Format, String, u64)>,
    /// What an index would hold: by rule, entity and time, as the engine makes
    /// its ids. The last version, and how often it was stored.
    pub index: BTreeMap<(&'static str, String, i64), (Detection, usize)>,
}

impl Sim {
    pub fn new(set: Settings) -> Sim {
        // In memory where that is possible: many files are forced to disk here.
        let dir = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir());
        let mut s = Sim {
            dir: dir.unwrap(),
            set,
            book: None,
            start: Instant::now(),
            secs: 0,
            log: vec![],
            index: BTreeMap::new(),
        };
        s.restart();
        s
    }
    pub fn restart(&mut self) {
        self.book = None;
        let now = self.now();
        let b = Book::open(self.dir.path(), self.set.clone(), inside(), now);
        self.book = Some(b.unwrap());
    }
    pub fn b(&self) -> &Book {
        self.book.as_ref().unwrap()
    }
    pub fn now(&self) -> Instant {
        self.start + Duration::from_secs(self.secs)
    }
    pub fn wall(&self) -> i64 {
        WALL + self.secs as i64 * SECOND
    }
    /// The time as Zeek writes it.
    pub fn ts(&self) -> f64 {
        self.wall() as f64 / 1e6
    }
    pub fn work(&self, all: bool) {
        self.b().work(self.now(), self.wall(), self.now(), all);
    }
    pub fn wait(&mut self, secs: u64) {
        self.secs += secs;
        self.work(false);
    }
    pub fn store(&mut self, handed: &tw_device::Handed) {
        for d in &handed.reports {
            let id = (d.rule, d.entity.clone(), d.ts_micros);
            let n = self.index.get(&id).map_or(0, |x| x.1);
            self.index.insert(id, (d.clone(), n + 1));
        }
    }
    /// What the engine does all the time: files, then the index, then a note.
    pub fn deliver(&mut self) {
        self.work(false);
        let h = self.b().reports(self.now(), false);
        self.store(&h);
        self.b().stored(&h, self.now());
    }
    /// Lets time go by with deliveries.
    pub fn pass(&mut self, secs: u64) {
        let end = self.secs + secs;
        while self.secs < end {
            self.secs = end.min(self.secs + 900);
            self.deliver();
        }
        self.deliver();
    }
    pub fn found(&self, rule: &str) -> Vec<Detection> {
        let same = self.index.values().filter(|d| d.0.rule == rule);
        same.map(|d| d.0.clone()).collect()
    }
    /// Lines of each format are an input of their own. Reads number `i` of all.
    pub fn read(&self, i: usize) {
        let (format, text, _) = &self.log[i];
        let line = self.log[..=i].iter().filter(|l| l.0 == *format).count() as u64;
        let e = read_line(*format, text).unwrap();
        self.b()
            .see((format.name(), line), &e, self.wall(), self.now());
    }
    pub fn say(&mut self, format: Format, v: Value) {
        self.log.push((format, v.to_string(), self.secs));
        self.read(self.log.len() - 1);
    }
    pub fn get(&self, m: Mac) -> Option<Device> {
        self.b().register().get(m).cloned()
    }
    pub fn dhcp(&mut self, m: Mac, ip: &str, name: &str) {
        let v = json!({"ts": self.ts(), "uids": ["C"], "mac": m, "host_name": name,
            "assigned_addr": ip, "requested_addr": ip, "server_addr": "10.20.0.1",
            "lease_time": 86400.0, "msg_types": ["DISCOVER", "OFFER", "REQUEST", "ACK"]});
        self.say(Format::ZeekDhcp, v);
    }
    /// A connection that was accepted, as Zeek reports it.
    pub fn conn(&mut self, a: (Mac, &str), b: (Mac, &str), port: u16, vlan: u16) {
        let v = conn(self.ts(), a, b, port, vlan);
        self.say(Format::ZeekConn, v);
    }
    pub fn tls(&mut self, from: &str, name: &str) {
        let v = json!({"ts": self.ts(), "uid": "C", "id.orig_h": from, "id.orig_p": 50000,
            "id.resp_h": "203.0.113.80", "id.resp_p": 443, "server_name": name});
        self.say(Format::ZeekSsl, v);
    }
}

pub fn conn(ts: f64, a: (Mac, &str), b: (Mac, &str), port: u16, vlan: u16) -> Value {
    json!({"ts": ts, "uid": "C", "id.orig_h": a.1, "id.orig_p": 50000, "id.resp_h": b.1,
        "id.resp_p": port, "proto": "tcp", "duration": 0.0, "conn_state": "SF",
        "history": "ShADadFf", "orig_pkts": 5, "resp_pkts": 5, "vlan": vlan,
        "orig_l2_addr": a.0, "resp_l2_addr": b.0})
}
