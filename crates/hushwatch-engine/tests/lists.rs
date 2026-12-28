//! What is on a list of known bad marks: what is reported, how it is put together, what
//! reflex makes of it, and above all what is not reported. All lists and events are made
//! up, with addresses that are for documentation or reserved for tests.

use hushwatch_engine::lists::{Book, Line, Settings, Site};
use hushwatch_engine::reflex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tw_device::Guests;
use tw_ingest::{Format, read_line};
use tw_marks::{Fetch, List, Store, Verdict, Wanted};
use tw_reflex::Level;
use tw_rules::{Confidence, Config, Detection, Rules};

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
const DAY: i64 = 24 * HOUR;
/// 2026-12-01T08:00:00Z
const START: i64 = 1_796_112_000 * SECOND;
const FEODO: &str =
    "\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n";
const CERT: &str = "0123456789abcdef0123456789abcdef01234567";
/// On the list, with port 8443.
const BAD: &str = "198.51.100.7";
const DONE: &str = "ShADadFf";

fn feodo(ips: &[&str]) -> String {
    let one = |ip: &&str| {
        format!("\"2026-11-30 10:00:00\",\"{ip}\",\"8443\",\"online\",\"2026-12-01\",\"Made Up\"\n")
    };
    format!("{FEODO}{}", ips.iter().map(one).collect::<String>())
}

fn certs() -> String {
    format!("# Listingdate,SHA1,Listingreason\n2026-11-30 10:00:00,{CERT},Also Made Up C&C\n")
}

fn settings() -> Settings {
    let mut s = Settings::default();
    s.marks.never_networks = vec![];
    s
}

struct Sim {
    dir: tempfile::TempDir,
    set: Settings,
    site: Site,
    book: Option<Book>,
    reflex: reflex::Book,
    rules: Rules,
    wall: i64,
    line: u64,
    start: Instant,
    /// By rule, entity and time, as the engine makes ids.
    index: BTreeMap<(String, String, i64), Detection>,
    writes: usize,
}

impl Sim {
    fn new() -> Sim {
        Sim::with(settings(), |_| ())
    }

    fn with(mut set: Settings, change: impl Fn(&mut Site)) -> Sim {
        let dir = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir());
        let dir = dir.unwrap();
        set.dir = dir.path().join("feeds");
        let mut site = Site {
            internal: vec!["10.0.0.0/8".parse().unwrap(), "fd00::/16".parse().unwrap()],
            ..Site::default()
        };
        change(&mut site);
        let start = Instant::now();
        let other = reflex::Site {
            internal: site.internal.clone(),
            ignore: site.ignore.clone(),
            guests: site.guests.clone(),
        };
        let on = reflex::Settings {
            enabled: true,
            ..reflex::Settings::default()
        };
        let reflex = reflex::Book::open(&dir.path().join("r"), on, other, START, start);
        let mut s = Sim {
            reflex: reflex.unwrap(),
            rules: Rules::new(Config::parse("internal = ['10.0.0.0/8', 'fd00::/16']").unwrap()),
            dir,
            set,
            site,
            book: None,
            wall: START,
            line: 0,
            start,
            index: BTreeMap::new(),
            writes: 0,
        };
        s.take("feodo", &feodo(&[BAD]));
        s.take("sslbl-certificates", &certs());
        s.take(
            "sslbl-addresses",
            "# Firstseen,DstIP,DstPort\n2026-11-30 10:00:00,198.51.100.9,8443\n",
        );
        s.open();
        s
    }

    fn now(&self) -> Instant {
        self.start + Duration::from_micros((self.wall - START) as u64)
    }

    fn open(&mut self) {
        self.book = None;
        let (set, site) = (self.set.clone(), self.site.clone());
        let b = Book::open(self.dir.path(), set, site, self.wall, self.now());
        self.book = Some(b.unwrap());
    }

    fn b(&self) -> &Book {
        self.book.as_ref().unwrap()
    }

    /// As the program that fetches does it.
    fn store(&self) -> Store {
        let set = tw_marks::Settings {
            lists: self.set.feeds.clone(),
            ..self.set.marks.clone()
        };
        Store::open(&self.set.dir, set).unwrap()
    }

    fn take(&self, name: &str, content: &str) {
        let o = self
            .store()
            .offer(name, content.as_bytes(), self.wall, false);
        assert_eq!(o.unwrap().verdict, Verdict::Taken);
    }

    fn refresh(&self) {
        self.b().refresh(self.wall, self.now());
    }

    fn event(&mut self, f: Format, v: &Value) {
        self.line += 1;
        self.again(self.line, f, v);
    }

    /// As the engine does it.
    fn again(&mut self, number: u64, f: Format, v: &Value) {
        let e = read_line(f, &v.to_string()).unwrap();
        let found = self.rules.see(&e, self.wall);
        let hits = self.b().look(&e, self.wall);
        let now = self.now();
        let l = reflex::Line {
            input: "log",
            number,
            event: &e,
            found: &found,
            hits: &hits,
        };
        self.reflex.see(l, &self.rules, self.wall, now);
        let l = Line {
            input: "log",
            number,
            event: &e,
            hits: &hits,
        };
        self.b().see(l, self.wall, now);
    }

    fn ts(&self) -> f64 {
        self.wall as f64 / 1e6
    }

    /// Zeek's record of a connection.
    fn conn(&mut self, from: &str, to: (&str, u16), history: &str) {
        let port = 40_000 + (self.line % 20_000) as u16;
        self.conn_by(from, port, to, "tcp", history);
    }

    fn conn_by(&mut self, from: &str, port: u16, to: (&str, u16), proto: &str, history: &str) {
        let v = json!({"ts": self.ts(), "uid": "C1", "id.orig_h": from, "id.orig_p": port,
            "id.resp_h": to.0, "id.resp_p": to.1, "proto": proto, "history": history,
            "orig_pkts": 5, "resp_pkts": 5});
        self.event(Format::ZeekConn, &v);
    }

    /// The hello of the same connection, with a certificate.
    fn ssl(&mut self, from: &str, port: u16, to: (&str, u16), cert: &str) {
        let v = json!({"ts": self.ts(), "uid": "C1", "id.orig_h": from, "id.orig_p": port,
            "id.resp_h": to.0, "id.resp_p": to.1, "version": "TLSv12", "established": true,
            "server_name": "www.shop.example", "cert_chain_fps": [cert]});
        self.event(Format::ZeekSsl, &v);
    }

    fn deliver(&mut self) {
        let h = self.b().reports(self.wall);
        self.writes += h.reports.len();
        for d in &h.reports {
            let k = (d.rule.to_string(), d.entity.clone(), d.ts_micros);
            self.index.insert(k, d.clone());
        }
        self.b().stored(h, self.now());
    }

    fn found(&mut self, rule: &str) -> Vec<Detection> {
        self.deliver();
        let all = self.index.values().filter(|d| d.rule == rule);
        all.cloned().collect()
    }

    fn hits(&mut self) -> Vec<Detection> {
        self.found("list_hit")
    }

    fn level(&self, who: &str) -> Level {
        self.reflex.level(who.parse().unwrap(), self.wall)
    }

    fn evidence(&self) -> Value {
        let e = self.reflex.status()["events"]["evidence"].clone();
        assert!(e.is_object(), "it is somewhere else now");
        e
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("lists.json")
    }

    fn state(&self, list: &str) -> String {
        let s = self.b().status(self.wall);
        let all = s["lists"].as_array().unwrap();
        let l = all.iter().find(|l| l["name"] == list).unwrap();
        l["state"].as_str().unwrap().into()
    }
}

#[test]
fn a_call_to_a_listed_server_is_reported_once() {
    let mut s = Sim::new();
    s.conn_by("10.0.0.5", 50_000, (BAD, 8443), "tcp", DONE);
    let all = s.hits();
    assert_eq!(all.len(), 1, "{all:?}");
    let d = &all[0];
    assert_eq!((&*d.entity, d.observed), ("addr:10.0.0.5", 1));
    assert_eq!(d.confidence, Confidence::Medium);
    assert_eq!(d.values, ["198.51.100.7:8443 (Made Up)"]);
    for w in [
        "\"feodo\"",
        "198.51.100.7:8443",
        "Made Up",
        "there was an answer",
        "Nothing was done",
    ] {
        assert!(d.summary.contains(w), "{w}: {}", d.summary);
    }
    assert!(!d.summary.contains("proves little"), "{}", d.summary);
    // Nothing of a list but what was hit, and nobody is told to block.
    let text = format!("{d:?}").to_lowercase();
    assert!(
        !text.contains("198.51.100.9") && !text.contains("block"),
        "{text}"
    );
    // Other tools and logs tell of the same connection, one of them late.
    s.wall += 300 * SECOND;
    s.conn_by("10.0.0.5", 50_000, (BAD, 8443), "tcp", DONE);
    let t = jiff::Timestamp::from_microsecond(s.wall).unwrap();
    let v = json!({"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S%.6f+0000").to_string(), "event_type": "flow",
        "proto": "TCP", "src_ip": "10.0.0.5", "src_port": 50_000, "dest_ip": BAD, "dest_port": 8443,
        "flow": {"pkts_toserver": 5, "pkts_toclient": 5, "state": "closed"},
        "tcp": {"syn": true, "ack": true, "state": "closed"}});
    s.event(Format::SuricataEve, &v);
    assert_eq!((s.hits(), s.writes), (all, 1));
    // Another connection is another.
    s.conn_by("10.0.0.5", 50_001, (BAD, 8443), "tcp", DONE);
    let all = s.hits();
    assert_eq!((all.len(), all[0].observed), (1, 2));
    assert!(
        all[0].summary.contains("2 connections"),
        "{}",
        all[0].summary
    );
}

#[test]
fn what_proves_nothing_is_a_weak_report_until_more_comes() {
    let mut s = Sim::new();
    s.conn("10.0.0.5", (BAD, 8443), "S");
    let weak = s.hits();
    assert_eq!((weak.len(), weak[0].confidence), (1, Confidence::Low));
    assert!(
        weak[0].summary.contains("proves little"),
        "{}",
        weak[0].summary
    );
    assert!(weak[0].summary.contains("nobody is seen to have answered"));
    // Called from outside, by a port of somebody else, over UDP: still weak, whoever answers.
    s.conn(BAD, ("10.0.0.6", 22), DONE);
    s.conn_by("10.0.0.7", 1234, (BAD, 8443), "udp", "Dd");
    s.conn("10.0.0.8", (BAD, 9), DONE);
    let all = s.hits();
    assert_eq!(all.len(), 4, "{all:?}");
    assert!(all.iter().all(|d| d.confidence == Confidence::Low));
    assert!(s.evidence()["signature"].is_null(), "{}", s.evidence());
    // The first one now gets its answer. It is the same report, and told at once.
    let writes = s.writes;
    s.wall += HOUR;
    s.conn("10.0.0.5", (BAD, 8443), DONE);
    let all = s.hits();
    assert_eq!((all.len(), s.writes), (4, writes + 1));
    let d = all.iter().find(|d| d.entity == "addr:10.0.0.5").unwrap();
    assert_eq!((d.confidence, d.observed), (Confidence::Medium, 2));
    assert_eq!(d.ts_micros, weak[0].ts_micros);
    assert!(!d.summary.contains("proves little"), "{}", d.summary);
}

/// Days of a house in which nothing is wrong.
#[test]
fn ordinary_life_is_not_reported() {
    let mut s = Sim::new();
    // One on a network that many share, and one of the owner's that is over.
    s.take("feodo", &feodo(&[BAD, "104.16.1.1"]));
    let own = s.dir.path().join("lists");
    let own = Store::reading(&s.set.dir, &own, s.set.marks.clone()).unwrap();
    let w = Wanted {
        mark: "198.51.100.20",
        by: "me",
        why: "an attack of last month",
        until: Some((START - DAY) / SECOND),
        ..Wanted::default()
    };
    own.add(w, START - 10 * DAY).unwrap();
    s.refresh();
    for hour in 0..72 {
        s.wall = START + hour * HOUR;
        for host in ["10.0.0.5", "10.0.0.6", "fd00::5"] {
            let six = host.contains(':');
            let peers: &[(&str, u16)] = match six {
                true => &[("2001:db8::80", 443), ("fd00::1", 53)],
                false => &[
                    ("203.0.113.80", 443),
                    ("198.51.100.8", 443),
                    // The neighbours of a bad one, an old one and a shared one.
                    ("198.51.100.20", 8443),
                    ("104.16.1.1", 8443),
                    ("10.0.0.1", 53),
                    ("10.0.0.200", 445),
                ],
            };
            for p in peers {
                s.conn(host, *p, DONE);
                s.ssl(host, 50_100, *p, &"ab".repeat(20));
            }
        }
        let v = json!({"ts": s.ts(), "uid": "C2", "id.orig_h": "10.0.0.5", "id.orig_p": 5353,
            "id.resp_h": "10.0.0.1", "id.resp_p": 53, "proto": "udp", "query": "www.shop.example", "qtype_name": "A"});
        s.event(Format::ZeekDns, &v);
        s.refresh();
        // The source has nothing new and says so.
        if hour % 12 == 0 {
            let all: Vec<String> = s.set.feeds.iter().map(|l| l.name.clone()).collect();
            all.iter()
                .for_each(|n| s.store().unchanged(n, s.wall).unwrap());
        }
        s.deliver();
    }
    assert!(s.index.is_empty(), "{:?}", s.index);
    assert!(s.evidence()["signature"].is_null() && s.evidence()["signature_seen"].is_null());
    assert_eq!(s.level("10.0.0.5"), Level::Quiet);
    let st = s.b().status(s.wall);
    assert_eq!(st["events"]["hit"], 0, "{st}");
    // Two hosts, and two logs each time.
    assert_eq!(st["events"]["expired"], 288, "{st}");
    assert_eq!(st["events"]["off"]["shared_address"], 288, "{st}");
}

#[test]
fn lists_stay_apart_and_make_each_other_no_stronger() {
    let alone = |both: bool| {
        let mut s = Sim::new();
        if both {
            let v = format!("# Firstseen,DstIP,DstPort\n2026-11-30 10:00:00,{BAD},8443\n");
            s.take("sslbl-addresses", &v);
            s.refresh();
        }
        s.conn("10.0.0.5", (BAD, 8443), DONE);
        let all = s.hits();
        (all, s.evidence(), s.level("10.0.0.5"))
    };
    let (one, one_evidence, one_level) = alone(false);
    let (two, two_evidence, two_level) = alone(true);
    assert_eq!((one.len(), two.len()), (1, 2));
    // Exactly what it was, and the other list has its own report beside it.
    assert!(two.contains(&one[0]));
    assert!(
        two.iter()
            .any(|d| d.summary.contains("\"sslbl-addresses\""))
    );
    assert_eq!((one_evidence, one_level), (two_evidence, two_level));
    assert!(one_level < Level::Act);
}

/// The server is bad and so is its certificate: one connection, in two logs.
#[test]
fn reflex_hears_of_one_vote_and_never_acts_on_lists_alone() {
    let mut s = Sim::new();
    s.conn_by("10.0.0.5", 50_000, (BAD, 8443), "tcp", DONE);
    s.ssl("10.0.0.5", 50_000, (BAD, 8443), CERT);
    assert_eq!(s.level("10.0.0.5"), Level::Watch);
    // A signature is in the same channel, so it makes no second vote.
    let t = jiff::Timestamp::from_microsecond(s.wall).unwrap();
    let v = json!({"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S%.6f+0000").to_string(), "event_type": "alert",
        "proto": "TCP", "app_proto": "tls", "src_ip": "10.0.0.5", "src_port": 50_000, "dest_ip": BAD, "dest_port": 8443,
        "direction": "to_server", "flow": {"pkts_toserver": 4, "pkts_toclient": 5, "src_ip": "10.0.0.5", "dest_ip": BAD},
        "alert": {"gid": 1, "signature_id": 9_000_001, "signature": "invented", "severity": 1,
            "category": "Malware Command and Control Activity Detected"}});
    s.event(Format::SuricataEve, &v);
    for i in 0..50 {
        s.wall += 60 * SECOND;
        s.conn_by("10.0.0.5", 51_000 + i, (BAD, 8443), "tcp", DONE);
    }
    assert_eq!(s.level("10.0.0.5"), Level::Watch);
    assert_eq!(s.reflex.status()["days"]["2026-12-01"]["act"], 0);
    // The report of the hit is no second piece of evidence.
    let d = s.hits().remove(0);
    let before = s.evidence();
    s.reflex.told(&d, None, s.wall, s.now());
    assert_eq!(s.evidence(), before);
}

/// One weak thing alone is not even Watch, however many events and lists tell of it.
#[test]
fn a_weak_hit_is_one_weak_sign() {
    let mut s = Sim::new();
    let v = format!("# Firstseen,DstIP,DstPort\n2026-11-30 10:00:00,{BAD},8443\n");
    s.take("sslbl-addresses", &v);
    s.refresh();
    for _ in 0..20 {
        s.conn("10.0.0.5", (BAD, 8443), "S");
        s.wall += 60 * SECOND;
    }
    assert_eq!(s.level("10.0.0.5"), Level::Quiet);
    assert_eq!(s.evidence()["signature_seen"], 20);
}

#[test]
fn guests_and_ignored_sources_are_left_out() {
    let set = tw_device::Settings {
        guest_networks: vec!["10.0.9.0/24".parse().unwrap()],
        guest_vlans: [9].into(),
        ..tw_device::Settings::default()
    };
    let mut s = Sim::with(settings(), |x| {
        x.guests = Guests::new(&set, &x.internal);
        x.ignore = vec!["10.0.0.66/32".parse().unwrap()];
    });
    s.conn("10.0.9.5", (BAD, 8443), DONE);
    s.conn("10.0.0.66", (BAD, 8443), DONE);
    s.conn(BAD, ("10.0.9.5", 22), DONE);
    // By the VLAN, whatever the address is.
    let v = json!({"ts": s.ts(), "uid": "C1", "id.orig_h": "10.0.0.7", "id.orig_p": 50_000, "vlan": 9,
        "id.resp_h": BAD, "id.resp_p": 8443, "proto": "tcp", "history": DONE, "orig_pkts": 5, "resp_pkts": 5});
    s.event(Format::ZeekConn, &v);
    assert!(s.hits().is_empty(), "{:?}", s.index);
    let st = s.b().status(s.wall);
    assert_eq!(
        (
            &st["left_out"]["guests"],
            &st["left_out"]["ignored_sources"]
        ),
        (&json!(3), &json!(1))
    );
    s.b().work(s.wall, s.now(), true);
    let kept = std::fs::read_to_string(s.file()).unwrap_or_default();
    assert!(
        !kept.contains("10.0.9.5") && !kept.contains("10.0.0.7"),
        "{kept}"
    );
    assert!(s.evidence()["signature"].is_null());
    // One who is at home, and turns out to be on a network of guests.
    s.conn("10.0.8.5", (BAD, 8443), DONE);
    assert_eq!(s.hits().len(), 1);
    let more = tw_device::Settings {
        guest_networks: vec!["10.0.8.0/23".parse().unwrap()],
        ..set
    };
    s.site.guests = Guests::new(&more, &s.site.internal);
    s.open();
    s.b().work(s.wall, s.now(), true);
    let kept = std::fs::read_to_string(s.file()).unwrap();
    assert!(!kept.contains("10.0.8.5"), "{kept}");
}

#[test]
fn nobody_is_blamed_when_it_is_not_known_who_it_was() {
    let mut s = Sim::new();
    // Both outside, as seen on the wrong side of a gateway.
    s.conn("203.0.113.5", (BAD, 8443), DONE);
    assert!(s.hits().is_empty());
    assert_eq!(s.b().status(s.wall)["left_out"]["nobody_at_home"], 1);
}

/// Whoever forges senders can fill the room for weak reports, and no other.
#[test]
fn forged_ones_do_not_hide_a_sure_one() {
    let mut set = settings();
    set.reports_per_day = 3;
    let mut s = Sim::with(set, |_| ());
    for i in 0..40 {
        s.conn(&format!("10.0.1.{i}"), (BAD, 8443), "S");
    }
    s.conn("10.0.0.5", (BAD, 8443), DONE);
    let all = s.hits();
    assert_eq!(all.len(), 4, "{all:?}");
    assert_eq!(
        all.iter()
            .filter(|d| d.confidence == Confidence::Medium)
            .count(),
        1
    );
    let more = s.found("list_hits");
    assert_eq!((more.len(), more[0].observed), (1, 37));
    // One event can be on two lists, and then it is two hits.
    assert_eq!(more[0].counted, "hits without a report of their own");
    assert!(
        more[0].summary.starts_with("37 more hits on lists"),
        "{more:?}"
    );
}

/// What the index keeps of a report.
fn doc(d: &Detection) -> Value {
    json!({"confidence": if d.confidence == Confidence::Low { "low" } else { "medium" },
        "observed": d.observed, "weight": d.weight, "summary": d.summary, "values": d.values,
        "evidence": d.evidence})
}

/// Whoever forges senders does not get into what is certain about a machine: not its marks,
/// its events, its number, nor what is remembered to count a connection once.
#[test]
fn forged_ones_stay_apart_inside_a_report() {
    let mut s = Sim::new();
    let ips: Vec<String> = (101..=145).map(|i| format!("198.51.100.{i}")).collect();
    let ips: Vec<&str> = ips.iter().map(|i| &**i).collect();
    s.take("feodo", &feodo(&ips));
    s.refresh();
    for ip in &ips[..40] {
        s.conn(ip, ("10.0.0.5", 22), "S");
    }
    let weak = s.hits().remove(0);
    assert_eq!((weak.confidence, weak.observed), (Confidence::Low, 40));
    s.conn_by("10.0.0.5", 50_001, ("198.51.100.144", 8443), "tcp", DONE);
    s.conn_by("10.0.0.5", 50_002, ("198.51.100.145", 8443), "tcp", DONE);
    let all = s.hits();
    assert_eq!(all.len(), 1, "it is the same report: {all:?}");
    let d = &all[0];
    assert_eq!(d.confidence, Confidence::Medium);
    assert_eq!(d.ts_micros, weak.ts_micros);
    let sure = [
        "198.51.100.144:8443 (Made Up)",
        "198.51.100.145:8443 (Made Up)",
    ];
    assert_eq!(d.values[..2], sure, "{:?}", d.values);
    assert_eq!(d.values.len(), 2 + 10 + 1, "{:?}", d.values);
    assert_eq!(d.values.last().unwrap(), "and others");
    for w in [
        "198.51.100.144:8443",
        "there was an answer",
        "There were 2 connections like this",
        "40 more",
    ] {
        assert!(d.summary.contains(w), "{w}: {}", d.summary);
    }
    assert!(!d.summary.contains("42"), "{}", d.summary);
    // All of them, so that the number never gets smaller, and beside it those that are certain.
    assert_eq!((d.observed, &d.weight[..]), (42, &[2][..]));
    let votes: Vec<_> = d.evidence.iter().map(|e| e["vote"].clone()).collect();
    assert_eq!(votes, [true, true, false], "{:?}", d.evidence);
    // The index takes the new one as it is: nothing in it is less than before.
    let kept = hushwatch_engine::keep::keep(&doc(d).to_string(), &doc(&weak)).unwrap();
    assert_eq!(kept, hushwatch_engine::keep::Kept::New);
    // More forged ones than are remembered, and then another log tells of the first real one.
    for i in 0..100 {
        let ip = ips[usize::from(i % 40)];
        s.conn_by(ip, 20_000 + i, ("10.0.0.5", 23), "tcp", "S");
    }
    s.conn_by("10.0.0.5", 50_001, ("198.51.100.144", 8443), "tcp", DONE);
    s.wall += DAY + HOUR;
    let all = s.hits();
    assert_eq!((all.len(), all[0].weight[0]), (1, 2), "{:?}", all[0]);
    assert_eq!(all[0].values[..2], sure);
}

/// One connection whose end is seen later is one, also after a crash in between.
#[test]
fn a_connection_that_turns_out_to_be_certain_is_not_counted_twice() {
    let mut s = Sim::new();
    s.conn_by("10.0.0.5", 50_000, (BAD, 8443), "tcp", "S");
    let weak = s.hits().remove(0);
    s.b().work(s.wall, s.now(), true);
    s.open();
    s.wall += 5 * SECOND;
    s.conn_by("10.0.0.5", 50_000, (BAD, 8443), "tcp", DONE);
    // Told at once, though there are no more than before.
    let h = s.b().reports(s.wall);
    assert_eq!(h.reports.len(), 1);
    drop(h);
    s.open();
    let d = s.hits().remove(0);
    assert_eq!(
        (d.ts_micros, d.confidence),
        (weak.ts_micros, Confidence::Medium)
    );
    assert_eq!((d.observed, &d.weight[..]), (1, &[1][..]));
    assert!(!d.summary.contains("proves little") && !d.summary.contains("prove little"));
    assert_eq!(d.values, ["198.51.100.7:8443 (Made Up)"]);
    // In the index it takes the place of the weak one, of which nothing stays.
    let kept = hushwatch_engine::keep::keep(&doc(&d).to_string(), &doc(&weak)).unwrap();
    assert_eq!(kept, hushwatch_engine::keep::Kept::New);
    // A late record without the answer takes nothing back.
    s.conn_by("10.0.0.5", 50_000, (BAD, 8443), "tcp", "S");
    s.wall += 2 * DAY;
    assert_eq!(s.hits(), [d]);
}

/// The file of an engine that wrote it otherwise is put aside, and it goes on.
#[test]
fn a_file_of_another_shape_is_put_aside() {
    let mut s = Sim::new();
    let old = json!({"lines": {"log": 9}, "found": [{"day": START / DAY, "host": "10.0.0.5",
        "list": "feodo", "origin": "feed", "at": START, "vote": true, "what": "x", "n": 3, "told": 3,
        "told_vote": true, "changed": START, "connections": ["1:a"], "marks": ["m"], "more_marks": false,
        "events": []}]});
    std::fs::write(s.file(), old.to_string()).unwrap();
    s.open();
    assert_eq!(s.b().last_line("log"), 0);
    assert!(s.file().with_extension("bad").exists());
    s.conn("10.0.0.5", (BAD, 8443), DONE);
    assert_eq!(s.hits().len(), 1);
}

#[test]
fn a_crash_loses_nothing_and_counts_nothing_twice() {
    let mut s = Sim::new();
    s.conn_by("10.0.0.5", 50_000, (BAD, 8443), "tcp", DONE);
    // Handed out, and the program ends before the index has it.
    let h = s.b().reports(s.wall);
    assert_eq!(h.reports.len(), 1);
    drop(h);
    s.open();
    assert_eq!(s.b().last_line("log"), 1);
    let v = json!({"ts": s.ts(), "uid": "C1", "id.orig_h": "10.0.0.5", "id.orig_p": 50_000,
        "id.resp_h": BAD, "id.resp_p": 8443, "proto": "tcp", "history": DONE});
    s.again(1, Format::ZeekConn, &v);
    assert_eq!(s.b().status(s.wall)["seen_before"], 1);
    let all = s.hits();
    assert_eq!((all.len(), all[0].observed, s.writes), (1, 1, 1));
    s.b().work(s.wall, s.now(), true);
    s.open();
    assert_eq!((s.hits(), s.writes), (all, 1));
    // Not everything was saved: the place where reading goes on may not move on.
    let t = s.now();
    s.wall += SECOND;
    s.conn_by("10.0.0.6", 50_000, (BAD, 8443), "tcp", DONE);
    assert!(s.b().saved_up_to(t) && !s.b().saved_up_to(s.now()));
    s.b().work(s.wall, s.now(), false);
    assert!(s.b().saved_up_to(s.now()));
    // A broken file does not stop the engine.
    std::fs::write(s.file(), "{").unwrap();
    s.open();
    assert_eq!(s.b().last_line("log"), 0);
}

#[test]
fn a_list_can_be_missing_damaged_empty_old_or_refused() {
    let mut s = Sim::new();
    let list = s.set.dir.join("feodo.list");
    assert_eq!(s.state("feodo"), "good");
    assert_eq!(s.state("local"), "empty");
    // Nobody is left to list. That is as good as any other list.
    s.take("feodo", FEODO);
    s.refresh();
    assert_eq!(s.state("feodo"), "empty");
    assert!(s.found("list_trouble").is_empty());
    // Refused, and what was there is still used.
    s.take("feodo", &feodo(&[BAD]));
    let o = s
        .store()
        .offer("feodo", &b"<html>"[..], s.wall, false)
        .unwrap();
    assert!(matches!(o.verdict, Verdict::Refused(_)));
    s.refresh();
    assert_eq!(s.state("feodo"), "newer_ones_refused");
    let t = s.found("list_trouble");
    assert_eq!((t.len(), t[0].observed), (1, 1));
    assert!(
        t[0].values[0].contains("feodo: newer ones were not taken (format)"),
        "{t:?}"
    );
    // Damaged. More of the matter on the same day is the same report.
    let good = std::fs::read(&list).unwrap();
    std::fs::write(&list, &good[..good.len() - 3]).unwrap();
    s.refresh();
    s.refresh();
    assert_eq!(s.state("feodo"), "damaged");
    let t = s.found("list_trouble");
    assert_eq!((t.len(), t[0].observed), (1, 2));
    s.conn("10.0.0.5", (BAD, 8443), DONE);
    assert_eq!(s.hits().len(), 1);
    // After a start there is no good one in memory, and it runs all the same.
    s.open();
    assert_eq!(s.state("feodo"), "damaged");
    s.conn("10.0.0.6", (BAD, 8443), DONE);
    assert_eq!(s.hits().len(), 1);
    // Never fetched: no matter for the first hour.
    std::fs::remove_dir_all(&s.set.dir).unwrap();
    s.wall += DAY;
    s.open();
    assert_eq!(s.state("feodo"), "never_fetched");
    s.refresh();
    let days = |s: &mut Sim| s.found("list_trouble").len();
    assert_eq!(days(&mut s), 1);
    s.wall += HOUR;
    s.refresh();
    assert_eq!(days(&mut s), 2);
    // It comes, and then nobody confirms it any more.
    for (n, c) in [("feodo", feodo(&[BAD])), ("sslbl-certificates", certs())] {
        s.take(n, &c);
    }
    s.take("sslbl-addresses", "# Firstseen,DstIP,DstPort\n");
    s.refresh();
    assert_eq!(
        (s.state("feodo"), s.state("sslbl-addresses")),
        ("good".into(), "empty".into())
    );
    s.wall += 49 * HOUR;
    s.refresh();
    assert_eq!(
        (s.state("feodo"), s.state("sslbl-addresses")),
        ("too_old".into(), "too_old".into())
    );
    assert_eq!(s.state("local"), "empty");
    assert_eq!(days(&mut s), 3);
    s.conn("10.0.0.7", (BAD, 8443), DONE);
    assert_eq!(
        s.hits()
            .iter()
            .filter(|d| d.entity == "addr:10.0.0.7")
            .count(),
        1
    );
}

/// Somebody deletes the file while the engine runs.
#[test]
fn a_list_that_was_taken_away_is_reported_and_so_is_its_age() {
    let mut s = Sim::new();
    std::fs::remove_file(s.set.dir.join("feodo.list")).unwrap();
    s.refresh();
    assert_eq!(s.state("feodo"), "gone");
    let t = s.found("list_trouble");
    assert_eq!(t.len(), 1, "{t:?}");
    assert!(t[0].summary.contains("feodo: its file is gone"), "{t:?}");
    // What is in memory gets old all the same.
    s.wall += 20 * DAY;
    s.refresh();
    assert_eq!(s.state("feodo"), "gone");
    let t = s.found("list_trouble");
    let all = t.last().unwrap().values.join("\n");
    for w in [
        "feodo: its file is gone",
        "feodo: its source has not confirmed it for 480 hours",
    ] {
        assert!(all.contains(w), "{w}: {all}");
    }
    // After a start there is nothing in memory, but it is known that there was one.
    for n in ["sslbl-certificates", "sslbl-addresses"] {
        s.store().unchanged(n, s.wall).unwrap();
    }
    let f = Fetch {
        good_at: Some(START),
        ..Fetch::default()
    };
    s.store().write_fetch("feodo", &f).unwrap();
    s.wall += DAY;
    s.open();
    assert_eq!(s.state("feodo"), "gone");
    let t = s.found("list_trouble");
    let last = t.last().unwrap();
    assert_eq!(last.observed, 1, "{last:?}");
    assert!(last.summary.contains("nothing is compared with it"));
}

/// The clock was a year ahead during one fetch. What it wrote down is not believed.
#[test]
fn a_clock_that_was_ahead_hides_no_age() {
    let mut s = Sim::new();
    let c = feodo(&[BAD, "198.51.100.8"]);
    let o = s
        .store()
        .offer("feodo", c.as_bytes(), START + 300 * DAY, false);
    assert_eq!(o.unwrap().verdict, Verdict::Taken);
    s.refresh();
    // In use, and the owner hears that nobody knows how old it is.
    assert_eq!(s.state("feodo"), "clock_wrong");
    let t = s.found("list_trouble");
    assert_eq!(t.len(), 1, "{t:?}");
    assert!(t[0].summary.contains("feodo: its date lies ahead"), "{t:?}");
    s.conn("10.0.0.5", (BAD, 8443), DONE);
    assert_eq!(s.hits().len(), 1);
    // The source confirms it, with the right clock. From then on its age is known.
    s.wall += HOUR;
    s.store().unchanged("feodo", s.wall).unwrap();
    s.refresh();
    assert_eq!(s.state("feodo"), "good");
    let age = s.b().status(s.wall)["lists"][0]["list"]["age_secs"].clone();
    assert_eq!(age, 0);
    // Its addresses end 30 days after that, and it is called too old: also on the day that the
    // wrong clock had.
    for days in [100, 301] {
        s.wall = START + days * DAY;
        s.refresh();
        assert_eq!(s.state("feodo"), "too_old", "{days}");
        s.conn("10.0.0.6", (BAD, 8443), DONE);
        assert_eq!(s.hits().len(), 1, "{days}");
    }
}

/// A clock that is behind now, as after a start without a battery, throws nothing away.
#[test]
fn a_clock_that_is_behind_keeps_the_lists() {
    let mut s = Sim::new();
    for back in [400 * DAY, 10 * 60 * SECOND] {
        s.wall = START - back;
        // The same whether it was running or starts.
        for start in [false, true] {
            let hits = s.hits().len();
            match start {
                true => s.open(),
                false => s.refresh(),
            }
            assert_eq!(s.state("feodo"), "clock_wrong");
            s.conn(
                &format!("10.0.{}.{}", back / DAY % 200, 5 + u8::from(start)),
                (BAD, 8443),
                DONE,
            );
            assert_eq!(s.hits().len(), hits + 1);
        }
    }
    // A few minutes are nothing.
    s.wall = START - 60 * SECOND;
    s.refresh();
    assert_eq!(s.state("feodo"), "good");
    assert_eq!(s.b().status(s.wall)["lists"][0]["list"]["age_secs"], 0);
    s.wall = START + HOUR;
    s.refresh();
    assert_eq!(s.state("feodo"), "good");
    assert_eq!(s.b().status(s.wall)["lists"][0]["list"]["age_secs"], 3600);
}

/// Each state is made once, and all but those in which nothing is wrong are reported.
#[test]
fn every_state_but_the_harmless_is_reported() {
    type Way = (&'static str, bool, fn(&mut Sim));
    let ways: [Way; 9] = [
        ("good", false, |_| ()),
        ("empty", false, |s| s.take("feodo", FEODO)),
        ("never_fetched", true, |s| {
            std::fs::remove_dir_all(&s.set.dir).unwrap();
            s.open();
            s.wall += HOUR;
        }),
        ("gone", true, |s| {
            std::fs::remove_file(s.set.dir.join("feodo.list")).unwrap();
        }),
        ("damaged", true, |s| {
            std::fs::write(s.set.dir.join("feodo.list"), "{}\n").unwrap();
        }),
        ("too_large", true, |s| {
            (s.set.marks.max_marks, s.set.marks.max_all_marks) = (1, 1);
            s.open();
        }),
        ("clock_wrong", true, |s| {
            s.store().unchanged("feodo", s.wall + DAY).unwrap();
        }),
        ("too_old", true, |s| s.wall += 49 * HOUR),
        ("newer_ones_refused", true, |s| {
            let o = s.store().offer("feodo", &b"<html>"[..], s.wall, false);
            assert!(matches!(o.unwrap().verdict, Verdict::Refused(_)));
        }),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (state, told, make) in ways {
        let mut s = Sim::new();
        make(&mut s);
        s.refresh();
        assert_eq!(s.state("feodo"), state);
        let t = s.found("list_trouble");
        assert_eq!(t.len(), usize::from(told), "{state}: {t:?}");
        assert!(!told || t[0].values.iter().any(|v| v.starts_with("feodo: ")));
        seen.insert(state);
    }
    let all = hushwatch_engine::lists::State::ALL.map(|s| s.name());
    assert_eq!(seen, all.into(), "a state without a test");
}

#[test]
fn that_a_source_gives_nothing_out_any_more_is_said() {
    let mut s = Sim::new();
    let f = |refused, problem: &str| Fetch {
        tried_at: START,
        failed: 3,
        status: Some(403),
        refused,
        problem: Some(problem.into()),
        ..Fetch::default()
    };
    // A server that is away for a while is no matter for the owner; the status has it.
    s.store()
        .write_fetch("feodo", &f(false, "no answer"))
        .unwrap();
    s.refresh();
    assert!(s.found("list_trouble").is_empty());
    let st = s.b().status(s.wall);
    assert_eq!(st["lists"][0]["fetching"]["problem"], "no answer", "{st}");
    s.store()
        .write_fetch("feodo", &f(true, "403\u{1b}[2J"))
        .unwrap();
    s.refresh();
    let t = s.found("list_trouble");
    assert_eq!(t.len(), 1);
    let text = format!("{}{}", t[0].summary, t[0].values.join(""));
    assert!(
        text.contains("does not give it out: 403") && !text.contains('\u{1b}'),
        "{text}"
    );
}

#[test]
fn the_owners_own_list() {
    let mut s = Sim::new();
    let own = Store::reading(&s.set.dir, &s.dir.path().join("lists"), s.set.marks.clone()).unwrap();
    let w = Wanted {
        mark: "bad.example",
        by: "me",
        why: "seen in the attack\u{7} of May",
        under: true,
        until: None,
    };
    own.add(w, s.wall).unwrap();
    s.refresh();
    // The name in the event is a stranger's.
    let v = json!({"ts": s.ts(), "uid": "C2", "id.orig_h": "10.0.0.5", "id.orig_p": 5353,
        "id.resp_h": "10.0.0.1", "id.resp_p": 53, "proto": "udp", "query": "x$(reboot).\u{1b}[2J.bad.example", "qtype_name": "A"});
    s.event(Format::ZeekDns, &v);
    let v = json!({"ts": s.ts(), "uid": "C2", "id.orig_h": "10.0.0.5", "id.orig_p": 5354,
        "id.resp_h": "10.0.0.1", "id.resp_p": 53, "proto": "udp", "query": "a.bad.example", "qtype_name": "A"});
    s.event(Format::ZeekDns, &v);
    let all = s.hits();
    assert_eq!(all.len(), 1, "{all:?}");
    let text = format!(
        "{}{}{}",
        all[0].summary,
        all[0].values.join(""),
        json!(all[0].evidence)
    );
    assert!(
        text.contains("your own list") && text.contains("added by me"),
        "{text}"
    );
    assert!(
        !text.contains(char::is_control) && !text.contains("\\u001b"),
        "{text}"
    );
    assert_eq!(all[0].confidence, Confidence::Low);
}

#[test]
fn settings_are_checked() {
    let one = |f: fn(&mut Settings)| {
        let mut s = Settings::default();
        f(&mut s);
        s.check().unwrap_err()
    };
    assert!(!Settings::default().enabled && Settings::default().check().is_ok());
    assert!(one(|s| s.reports_per_day = 0).contains("reports_per_day"));
    assert!(one(|s| s.refresh_secs = 0).contains("refresh_secs"));
    assert!(one(|s| s.old_after_hours = 0).contains("old_after_hours"));
    assert!(one(|s| s.marks.address_days = 0).contains("address_days"));
    assert!(one(|s| s.marks.internal = vec!["10.0.0.0/8".parse().unwrap()]).contains("internal"));
    let l = List {
        name: "x".into(),
        format: tw_marks::Format::Urls,
    };
    let mut s = Settings::default();
    s.marks.lists = vec![l];
    assert!(s.check().unwrap_err().contains("feeds"));
    assert!(one(|s| s.feeds[0].name = "../x".into()).contains("../x"));
}

/// Events go on while a new list is read and put in place of the one before.
#[test]
fn lists_change_while_events_run() {
    let s = Sim::new();
    let many = |from: u32| {
        let ip = |i| std::net::Ipv4Addr::from(0xc612_0000 + from + i).to_string();
        let all = (0..60_000).map(ip).chain([BAD.to_string()]);
        let all: Vec<String> = all.collect();
        feodo(&all.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let (a, b) = (many(0), many(60_000));
    s.store()
        .offer("feodo", a.as_bytes(), s.wall, true)
        .unwrap();
    s.refresh();
    let event = |to: &str| {
        let v = json!({"ts": START as f64 / 1e6, "uid": "C1", "id.orig_h": "10.0.0.5", "id.orig_p": 5000,
            "id.resp_h": to, "id.resp_p": 8443, "proto": "tcp", "history": DONE});
        read_line(Format::ZeekConn, &v.to_string()).unwrap()
    };
    // One of the first list, one of the second, and one of both.
    let [x, y, z] = ["198.18.0.5", "198.18.234.101", BAD].map(event);
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|t| {
        let looks = t.spawn(|| {
            let (mut n, mut seen) = (0, [0; 2]);
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                seen[0] += s.b().look(&x, START).len();
                seen[1] += s.b().look(&y, START).len();
                // At no moment is there no list, or half of one.
                assert_eq!(s.b().look(&z, START).len(), 1);
                n += 1;
            }
            assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
            n
        });
        for i in 0..6 {
            let c = if i % 2 == 0 { &b } else { &a };
            s.store()
                .offer("feodo", c.as_bytes(), START + i, true)
                .unwrap();
            s.refresh();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(looks.join().unwrap() > 1000);
    });
    assert_eq!(
        (s.b().look(&x, START).len(), s.b().look(&y, START).len()),
        (1, 0)
    );
}

/// The file is in a folder of the engine's own, but it is read with care all the same: it
/// waits for no pipe, follows no link, and takes in no file of any size.
#[cfg(unix)]
#[test]
fn its_own_file_is_only_a_plain_file() {
    let mut s = Sim::new();
    let mine = s.dir.path().join("mine");
    std::fs::write(&mine, "keep").unwrap();
    std::os::unix::fs::symlink(&mine, s.file().with_extension("new")).unwrap();
    s.conn("10.0.0.5", (BAD, 8443), "ShADadFf");
    assert_eq!(s.hits().len(), 1);
    assert!(s.file().symlink_metadata().unwrap().is_file());
    assert_eq!(std::fs::read_to_string(&mine).unwrap(), "keep");
    let open = |s: &Sim| {
        let t = Instant::now();
        let r = Book::open(s.dir.path(), s.set.clone(), s.site.clone(), s.wall, s.now());
        assert!(t.elapsed() < Duration::from_secs(5), "it waits");
        r.err()
    };
    let file = s.file();
    let again = || std::fs::remove_file(&file).unwrap();
    again();
    std::os::unix::fs::symlink(&mine, &file).unwrap();
    assert!(open(&s).is_some());
    again();
    let pipe = std::process::Command::new("mkfifo").arg(&file).status();
    assert!(pipe.unwrap().success());
    assert!(open(&s).is_some());
    again();
    let huge = std::fs::File::create(&file).unwrap();
    huge.set_len(1 << 40).unwrap();
    let e = open(&s).expect("it is far too large");
    assert!(e.contains("larger"), "{e}");
    again();
    assert_eq!(open(&s), None);
}
